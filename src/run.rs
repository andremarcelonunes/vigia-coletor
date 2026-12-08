//! O coletor em funcionamento: quem escuta a rede, quem guarda em disco e quem envia.
//!
//! Cada entrada tem a sua fila e o seu envio, para que o vigia fora do ar para uma não pare
//! a outra. Quem escuta nunca espera o vigia: grava na fila e volta a escutar.

use crate::config::{Config, Input};
use crate::sink::{Outcome, Sink};
use crate::spool::Spool;
use crate::email::{Reply, Session};
use crate::tail::{self, Tail};
use crate::guard::{Allow, Limiter};
use crate::tls::{Acceptor, Conn};
use crate::{event, snmp, syslog};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime};

const MAX_MESSAGE: usize = 64 * 1024;
const MAX_CONNECTIONS: u64 = 256;
const TICK: Duration = Duration::from_millis(200);

#[derive(Default)]
pub struct Stats {
    pub received: AtomicU64,
    /// Syslog abaixo da severidade mínima: recebido e não enviado, de propósito.
    pub filtered: AtomicU64,
    pub malformed: AtomicU64,
    pub sent: AtomicU64,
    /// Eventos que o vigia recusou em definitivo.
    pub refused: AtomicU64,
    /// Eventos que não puderam ser gravados na fila.
    pub lost: AtomicU64,
    pub connections: AtomicU64,
    /// Recusados por virem de uma rede que não está na lista.
    pub denied: AtomicU64,
    /// Largados por quem os mandou ter passado do teto por segundo.
    pub limited: AtomicU64,
}

pub struct Running {
    pub syslog_udp: Option<SocketAddr>,
    pub syslog_tcp: Option<SocketAddr>,
    pub syslog_tls: Option<SocketAddr>,
    pub snmp_udp: Option<SocketAddr>,
    pub email_smtp: Option<SocketAddr>,
    pub stats: Arc<Stats>,
    /// Como estão o Beyla e o perfilador, quando há `apm.*`.
    pub(crate) apm_health: Option<Arc<crate::apm::health::Health>>,
    spools: Vec<Arc<Mutex<Spool>>>,
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

impl Running {
    /// Para de escutar e de enviar. O que está na fila fica no disco, para a próxima vez.
    pub fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }

    /// Eventos largados por a fila estar cheia, e bytes à espera de entrega.
    pub fn queue(&self) -> (u64, u64) {
        self.spools.iter().fold((0, 0), |(dropped, pending), s| {
            let s = s.lock().unwrap_or_else(|e| e.into_inner());
            (dropped + s.dropped, pending + s.pending_bytes())
        })
    }

    /// Eventos à espera de entrega, em todas as filas.
    pub fn queued_events(&self) -> u64 {
        self.spools.iter().map(|s| s.lock().unwrap_or_else(|e| e.into_inner()).pending_events()).sum()
    }
}

struct Shared {
    name: String,
    /// O lugar onde o coletor está, carimbado em cada evento que sai.
    site: Option<String>,
    stats: Arc<Stats>,
    stop: Arc<AtomicBool>,
    log: Arc<dyn Fn(&str) + Send + Sync>,
}

/// O evento com o site do coletor, quando ele tem um.
fn stamped(shared: &Shared, line: &str) -> Option<String> {
    shared.site.as_ref().map(|site| event::with(line, "site", site))
}

fn keep(spool: &Mutex<Spool>, shared: &Shared, line: &str) {
    let with_site = stamped(shared, line);
    let line = with_site.as_deref().unwrap_or(line);
    let mut spool = spool.lock().unwrap_or_else(|e| e.into_inner());
    if let Err(e) = spool.push(line) {
        shared.stats.lost.fetch_add(1, Ordering::Relaxed);
        (shared.log)(&format!("an event could not be written to the queue: {e}"));
    }
}

fn telemetry(
    running: &mut Running,
    sink: &Arc<dyn Sink>,
    shared: &Arc<Shared>,
    input: Input,
    spool: Spool,
    name: &'static str,
    every: u64,
    mut cycle: impl FnMut(&AtomicBool, &mut dyn FnMut(String)) + Send + 'static,
) -> io::Result<()> {
    let spool = Arc::new(Mutex::new(spool));
    running.spools.push(spool.clone());
    let (collected, worker) = (spool.clone(), shared.clone());
    running.threads.push(thread::Builder::new().name(name.into()).spawn(move || {
        let interval = Duration::from_secs(every);
        let mut next = std::time::Instant::now();
        while !worker.stop.load(Ordering::Relaxed) {
            if let Some(left) = next.checked_duration_since(std::time::Instant::now()) {
                thread::sleep(left.min(TICK));
                continue;
            }
            next = std::time::Instant::now() + interval;
            cycle(&worker.stop, &mut |data| {
                if !worker.stop.load(Ordering::Relaxed) {
                    worker.stats.received.fetch_add(1, Ordering::Relaxed);
                    let event = event::exec(&worker.name, name, &data, "", "info", SystemTime::now());
                    keep(&collected, &worker, &event);
                }
            });
        }
    })?);
    let (shared, sink) = (shared.clone(), sink.clone());
    running.threads.push(thread::Builder::new().name(format!("{name}-out")).spawn(move || deliver(input, spool, sink, shared))?);
    Ok(())
}

/// O que o syslog deixa passar: a severidade mínima, as palavras que fazem largar, e o teto
/// de cada um que manda.
struct SyslogIn {
    min: u8,
    drop: Vec<String>,
    rate: u32,
    limiter: Mutex<Limiter>,
}

fn on_syslog(raw: &[u8], peer: &str, how: &SyslogIn, spool: &Mutex<Spool>, shared: &Shared) {
    if let Some(line) = syslog_event(raw, peer, how, shared) {
        keep(spool, shared, &line);
    }
}

/// Pede ao sistema um buffer de recepção grande para uma porta UDP: é ele que segura o que
/// chega enquanto o coletor trabalha. O sistema dá o que o limite dele deixa; se for pouco, é dito.
fn roomy(socket: &UdpSocket, what: &str, shared: &Shared) {
    let sock = socket2::SockRef::from(socket);
    let _ = sock.set_recv_buffer_size(16 << 20);
    if sock.recv_buffer_size().is_ok_and(|got| got < 1 << 20) {
        let _ = sock.set_recv_buffer_size(4 << 20);
    }
    if let Ok(got) = sock.recv_buffer_size() {
        if got < 1 << 20 {
            (shared.log)(&format!("{what}: the system gives this port a receive buffer of only {} KB; a burst larger than that is lost (on Linux, raise net.core.rmem_max)", got / 1024));
        }
    }
}

/// O evento que uma mensagem de syslog vira, se ela passa pelo teto, pela severidade e pelas
/// palavras a largar.
fn syslog_event(raw: &[u8], peer: &str, how: &SyslogIn, shared: &Shared) -> Option<String> {
    shared.stats.received.fetch_add(1, Ordering::Relaxed);
    if how.rate > 0 && !how.limiter.lock().unwrap_or_else(|e| e.into_inner()).allows(peer, how.rate, std::time::Instant::now()) {
        shared.stats.limited.fetch_add(1, Ordering::Relaxed);
        return None;
    }
    let message = syslog::parse(raw);
    let unwanted = !how.drop.is_empty() && {
        let text = message.text.to_lowercase();
        how.drop.iter().any(|w| text.contains(w.as_str()))
    };
    if message.severity > how.min || unwanted {
        shared.stats.filtered.fetch_add(1, Ordering::Relaxed);
        return None;
    }
    Some(event::with(&event::syslog(&shared.name, peer, SystemTime::now(), &message), "dup", &event::dup("syslog", peer, raw)))
}

fn connection(mut stream: Conn, peer: String, min: Arc<SyslogIn>, spool: Arc<Mutex<Spool>>, shared: Arc<Shared>) {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 8192];
    while !shared.stop.load(Ordering::Relaxed) {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buffer.extend_from_slice(&chunk[..n]);
                for frame in syslog::frames(&mut buffer, MAX_MESSAGE) {
                    on_syslog(&frame, &peer, &min, &spool, &shared);
                }
            }
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted) => {}
            Err(_) => break,
        }
    }
    // O que ficou sem quebra de linha no fim da conexão ainda é uma mensagem.
    if !buffer.is_empty() && buffer.len() <= MAX_MESSAGE {
        on_syslog(&buffer, &peer, &min, &spool, &shared);
    }
    shared.stats.connections.fetch_sub(1, Ordering::Relaxed);
}

/// Uma conversa SMTP: recebe mensagens e as põe na fila. Só confirma uma mensagem ao cliente
/// depois de ela estar gravada.
fn smtp(stream: TcpStream, peer: String, config: Arc<Config>, tls: Option<Arc<Acceptor>>, spool: Arc<Mutex<Spool>>, shared: Arc<Shared>) {
    let _ = stream.set_read_timeout(Some(TICK));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let mut stream = Conn::Plain(stream);
    let say = |stream: &mut Conn, line: &str| stream.write_all(format!("{line}\r\n").as_bytes()).and_then(|_| stream.flush()).is_ok();
    if !say(&mut stream, "220 vigia-coletor") {
        shared.stats.connections.fetch_sub(1, Ordering::Relaxed);
        return;
    }
    let mut session = if tls.is_some() { Session::offering_tls(config.email_max_bytes) } else { Session::new(config.email_max_bytes) };
    let mut buffer: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    let started = std::time::Instant::now();
    'conversation: while !shared.stop.load(Ordering::Relaxed) && started.elapsed() < Duration::from_secs(300) {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buffer.extend_from_slice(&chunk[..n]),
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted) => continue,
            Err(_) => break,
        }
        while let Some(end) = buffer.iter().position(|b| *b == b'\n') {
            let mut line: Vec<u8> = buffer.drain(..=end).collect();
            line.pop();
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            let ok = match session.line(&line) {
                Reply::Line("") => true,
                Reply::Line(text) => say(&mut stream, text),
                Reply::StartData => say(&mut stream, "354 end with a dot on a line by itself"),
                Reply::Accepted(mail) => {
                    shared.stats.received.fetch_add(1, Ordering::Relaxed);
                    keep(&spool, &shared, &event::email(&shared.name, &peer, SystemTime::now(), &mail, &config.email_recovered, &config.email_problem));
                    say(&mut stream, "250 kept")
                }
                Reply::Quit => {
                    say(&mut stream, "221 bye");
                    break 'conversation;
                }
                Reply::StartTls => {
                    let Some(acceptor) = &tls else { break 'conversation };
                    if !say(&mut stream, "220 go ahead") {
                        break 'conversation;
                    }
                    // Daqui em diante, sob TLS, e do começo: o que foi dito às claras não vale mais.
                    stream = match acceptor.upgrade(stream) {
                        Ok(secure) => secure,
                        Err(_) => break 'conversation,
                    };
                    session = Session::new(config.email_max_bytes);
                    buffer.clear();
                    continue 'conversation;
                }
            };
            if !ok {
                break 'conversation;
            }
        }
        // Uma linha de comando que não acaba não é SMTP.
        if buffer.len() > config.email_max_bytes.max(MAX_MESSAGE) {
            break;
        }
    }
    shared.stats.connections.fetch_sub(1, Ordering::Relaxed);
}

/// Aceita conexões e entrega cada uma a `serve`, com um teto de conexões ao mesmo tempo.
fn accept(listener: TcpListener, allow: Allow, shared: Arc<Shared>, serve: impl Fn(TcpStream, String) + Send + Sync + 'static) {
    let serve = Arc::new(serve);
    let mut workers: Vec<JoinHandle<()>> = Vec::new();
    while !shared.stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((_, peer)) if !allow.allows(peer.ip()) => {
                shared.stats.denied.fetch_add(1, Ordering::Relaxed);
            }
            Ok((stream, peer)) => {
                // Um teto de conexões: quem escuta numa rede não escolhe quem liga.
                if shared.stats.connections.load(Ordering::Relaxed) >= MAX_CONNECTIONS {
                    continue;
                }
                shared.stats.connections.fetch_add(1, Ordering::Relaxed);
                let _ = stream.set_nonblocking(false);
                let serve = serve.clone();
                workers.retain(|w| !w.is_finished());
                workers.push(thread::spawn(move || serve(stream, peer.ip().to_string())));
            }
            Err(_) => thread::sleep(Duration::from_millis(50)),
        }
    }
    for w in workers {
        let _ = w.join();
    }
}

/// Envia o que está na fila, em ordem, e só tira dela o que o vigia aceitou.
fn deliver(input: Input, spool: Arc<Mutex<Spool>>, sink: Arc<dyn Sink>, shared: Arc<Shared>) {
    let mut wait = Duration::from_millis(500);
    let mut said = String::new();
    let pause = |d: Duration, stop: &AtomicBool| {
        let until = std::time::Instant::now() + d;
        while std::time::Instant::now() < until && !stop.load(Ordering::Relaxed) {
            thread::sleep(TICK.min(d));
        }
    };
    while !shared.stop.load(Ordering::Relaxed) {
        let batch = spool.lock().unwrap_or_else(|e| e.into_inner()).peek(500, 512 * 1024);
        let (lines, to) = match batch {
            Ok(b) => b,
            Err(e) => {
                (shared.log)(&format!("the queue of {} could not be read: {e}", input.source));
                pause(Duration::from_secs(5), &shared.stop);
                continue;
            }
        };
        if lines.is_empty() {
            // Linhas vazias também se dão por lidas, para a fila andar.
            let _ = spool.lock().unwrap_or_else(|e| e.into_inner()).commit(to);
            pause(TICK, &shared.stop);
            continue;
        }
        let body = lines.join("\n");
        let outcome = sink.send(&input.source, &input.key, body.as_bytes());
        let mut commit = false;
        match &outcome {
            Outcome::Accepted => {
                shared.stats.sent.fetch_add(lines.len() as u64, Ordering::Relaxed);
                commit = true;
                if !said.is_empty() {
                    (shared.log)(&format!("{}: vigia is taking events again", input.source));
                }
                said.clear();
                wait = Duration::from_millis(500);
            }
            Outcome::Refused(why) => {
                // Guardar não adianta: o que o vigia recusa hoje, recusa amanhã.
                shared.stats.refused.fetch_add(lines.len() as u64, Ordering::Relaxed);
                (shared.log)(&format!("{}: vigia refused {} events, which are dropped: {why}", input.source, lines.len()));
                commit = true;
            }
            Outcome::Later(why) | Outcome::Unauthorized(why) => {
                // Dito uma vez por motivo, e não a cada tentativa.
                if *why != said {
                    let what = if matches!(outcome, Outcome::Unauthorized(_)) { "vigia does not accept the key; events are kept in the queue" } else { "vigia cannot be reached; events are kept in the queue" };
                    (shared.log)(&format!("{}: {what}: {why}", input.source));
                    said = why.clone();
                }
            }
        }
        if commit {
            if let Err(e) = spool.lock().unwrap_or_else(|e| e.into_inner()).commit(to) {
                (shared.log)(&format!("the queue of {} could not be advanced: {e}", input.source));
            }
        } else {
            pause(wait, &shared.stop);
            wait = (wait * 2).min(Duration::from_secs(60));
        }
    }
}

/// Um número que o sistema sorteia: serve para não repetir, não para guardar segredo.
fn random() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    std::collections::hash_map::RandomState::new().build_hasher().finish()
}

/// O identificador do coletor como autoridade de SNMP v3, e quantas vezes ele já subiu. O
/// identificador é sorteado uma vez e guardado: quem manda INFORMs o aprende e conta com ele.
fn engine(dir: &std::path::Path) -> io::Result<(Vec<u8>, u32)> {
    std::fs::create_dir_all(dir)?;
    let path = dir.join("snmp.engine");
    let saved = std::fs::read_to_string(&path).unwrap_or_default();
    let mut parts = saved.split_whitespace();
    let id: Option<Vec<u8>> = parts.next().filter(|h| h.len() == 26 && h.is_ascii()).and_then(|h| (0..13).map(|i| u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).ok()).collect());
    let boots = parts.next().and_then(|b| b.parse::<u32>().ok()).unwrap_or(0);
    // O formato da RFC 3411: o primeiro bit ligado, e oito octetos à escolha de quem o cria.
    let id = id.unwrap_or_else(|| [&[0x80, 0, 0, 0, 5][..], &random().to_be_bytes()].concat());
    // A norma para em 2^31-1; lá, as chaves têm de ser trocadas.
    let boots = boots.saturating_add(1).min(0x7fff_ffff);
    std::fs::write(&path, format!("{} {boots}\n", id.iter().map(|b| format!("{b:02x}")).collect::<String>()))?;
    Ok((id, boots))
}

/// Põe o coletor para funcionar. `log` recebe o que uma pessoa precisa saber.
pub fn start(config: &Config, sink: Arc<dyn Sink>, log: Arc<dyn Fn(&str) + Send + Sync>) -> io::Result<Running> {
    let stats = Arc::new(Stats::default());
    let stop = Arc::new(AtomicBool::new(false));
    let shared = Arc::new(Shared { name: config.name.clone(), site: config.site.clone(), stats: stats.clone(), stop: stop.clone(), log });
    let mut running = Running { syslog_udp: None, syslog_tcp: None, syslog_tls: None, snmp_udp: None, email_smtp: None, stats, apm_health: None, spools: Vec::new(), stop, threads: Vec::new() };
    let whole = Arc::new(config.clone());
    // O certificado do coletor, para o syslog sob TLS e o STARTTLS do e-mail.
    let acceptor = match &config.tls {
        Some(tls) => Some(Arc::new(Acceptor::new(&tls.cert_pem, &tls.key_pem, tls.client_ca_pem.as_deref()).map_err(io::Error::other)?)),
        None => None,
    };
    let named = |what: &str| thread::Builder::new().name(what.to_string());

    if let Some(input) = &config.syslog {
        let spool = Arc::new(Mutex::new(Spool::open(&config.dir.join("syslog"), config.queue_bytes)?));
        running.spools.push(spool.clone());
        let min = Arc::new(SyslogIn { min: config.syslog_min, drop: config.syslog_drop.clone(), rate: config.syslog_rate, limiter: Mutex::new(Limiter::default()) });
        if let Some(addr) = input.udp {
            let socket = UdpSocket::bind(addr)?;
            socket.set_read_timeout(Some(TICK))?;
            running.syslog_udp = Some(socket.local_addr()?);
            roomy(&socket, "syslog", &shared);
            // Um fio só tira os datagramas da porta, o mais depressa que dá; outro os lê e
            // os grava na fila, muitos de cada vez. Numa rajada, o que espera fica entre os
            // dois, e não no buffer do sistema, que é pequeno e larga o que não cabe.
            let (hand, take) = std::sync::mpsc::sync_channel::<(Vec<u8>, std::net::IpAddr)>(65_536);
            let (reading, allow) = (shared.clone(), config.syslog_allow.clone());
            running.threads.push(named("syslog-udp").spawn(move || {
                let mut buffer = vec![0u8; MAX_MESSAGE];
                while !reading.stop.load(Ordering::Relaxed) {
                    if let Ok((n, peer)) = socket.recv_from(&mut buffer) {
                        if !allow.allows(peer.ip()) {
                            reading.stats.denied.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        if hand.send((buffer[..n].to_vec(), peer.ip())).is_err() {
                            return;
                        }
                    }
                }
            })?);
            let (spool, shared, min) = (spool.clone(), shared.clone(), min.clone());
            running.threads.push(named("syslog-queue").spawn(move || {
                let mut lines: Vec<String> = Vec::with_capacity(512);
                // Termina quando o fio que lê a porta termina, depois de gravar o que ele deixou.
                while let Ok(first) = take.recv() {
                    lines.clear();
                    let mut next = Some(first);
                    while let Some((raw, peer)) = next {
                        if let Some(line) = syslog_event(&raw, &peer.to_string(), &min, &shared) {
                            lines.push(line);
                        }
                        next = if lines.len() < 512 { take.try_recv().ok() } else { None };
                    }
                    let kept = spool.lock().unwrap_or_else(|e| e.into_inner()).push_all(&lines);
                    if let Err(e) = kept {
                        shared.stats.lost.fetch_add(lines.len() as u64, Ordering::Relaxed);
                        (shared.log)(&format!("{} events could not be written to the queue: {e}", lines.len()));
                    }
                }
            })?);
        }
        if let Some(addr) = input.tcp {
            let listener = TcpListener::bind(addr)?;
            listener.set_nonblocking(true)?;
            running.syslog_tcp = Some(listener.local_addr()?);
            let (spool, shared, min, allow) = (spool.clone(), shared.clone(), min.clone(), config.syslog_allow.clone());
            running.threads.push(named("syslog-tcp").spawn(move || {
                let each = shared.clone();
                accept(listener, allow, shared, move |stream, peer| {
                    let _ = stream.set_read_timeout(Some(TICK));
                    connection(Conn::Plain(stream), peer, min.clone(), spool.clone(), each.clone())
                })
            })?);
        }
        if let (Some(addr), Some(acceptor)) = (config.syslog_tls, &acceptor) {
            let listener = TcpListener::bind(addr)?;
            listener.set_nonblocking(true)?;
            running.syslog_tls = Some(listener.local_addr()?);
            let (spool, shared, acceptor, min, allow) = (spool.clone(), shared.clone(), acceptor.clone(), min.clone(), config.syslog_allow.clone());
            running.threads.push(named("syslog-tls").spawn(move || {
                let each = shared.clone();
                accept(listener, allow, shared, move |stream, peer| {
                    let _ = stream.set_read_timeout(Some(TICK));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                    match acceptor.accept(stream) {
                        Ok(secure) => connection(secure, peer, min.clone(), spool.clone(), each.clone()),
                        Err(_) => {
                            each.stats.connections.fetch_sub(1, Ordering::Relaxed);
                        }
                    }
                })
            })?);
        }
        let (input, sink, shared) = (input.clone(), sink.clone(), shared.clone());
        running.threads.push(named("syslog-out").spawn(move || deliver(input, spool, sink, shared))?);
    }

    if let Some(input) = &config.snmp {
        let spool = Arc::new(Mutex::new(Spool::open(&config.dir.join("snmp"), config.queue_bytes)?));
        running.spools.push(spool.clone());
        if let Some(addr) = input.udp {
            let socket = UdpSocket::bind(addr)?;
            socket.set_read_timeout(Some(TICK))?;
            roomy(&socket, "snmp", &shared);
            running.snmp_udp = Some(socket.local_addr()?);
            let (spool, shared, names, users) = (spool.clone(), shared.clone(), config.trap_names.clone(), config.snmp_users.clone());
            let (allow, rate, objects) = (config.snmp_allow.clone(), config.snmp_rate, config.objects.clone());
            let mut limiter = Limiter::default();
            // Com usuários de v3, o coletor é autoridade: tem identificador próprio, que não
            // muda, e conta as vezes em que subiu. É o que deixa responder a INFORMs v3.
            let engine = if users.is_empty() { None } else { Some(engine(&config.dir)?) };
            let started = std::time::Instant::now();
            let mut refused = String::new();
            running.threads.push(named("snmp-udp").spawn(move || {
                let mut buffer = vec![0u8; MAX_MESSAGE];
                let mut unique = random();
                while !shared.stop.load(Ordering::Relaxed) {
                    let Ok((n, peer)) = socket.recv_from(&mut buffer) else { continue };
                    if !allow.allows(peer.ip()) {
                        shared.stats.denied.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let from = peer.ip().to_string();
                    if rate > 0 && !limiter.allows(&from, rate, std::time::Instant::now()) {
                        shared.stats.received.fetch_add(1, Ordering::Relaxed);
                        shared.stats.limited.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    unique = unique.wrapping_add(1);
                    let authority = engine.as_ref().map(|(id, boots)| snmp::Authority { id, boots: *boots, time: started.elapsed().as_secs() as u32, unique });
                    match snmp::receive(&buffer[..n], &users, authority.as_ref()) {
                        Ok(snmp::Got::Trap(trap)) => {
                            shared.stats.received.fetch_add(1, Ordering::Relaxed);
                            keep(&spool, &shared, &event::with(&event::snmp_named(&shared.name, &from, SystemTime::now(), &trap, &names, &objects), "dup", &event::dup("snmp", &from, &buffer[..n])));
                            // Quem mandou um INFORM espera a resposta, e repete se não a recebe.
                            if let Some(reply) = &trap.reply {
                                let _ = socket.send_to(reply, peer);
                            }
                        }
                        // Quem pergunta quem o coletor é, ou está com o relógio fora, não mandou evento.
                        Ok(snmp::Got::Reply(reply)) => {
                            let _ = socket.send_to(&reply, peer);
                        }
                        Err(snmp::Malformed(why)) => {
                            shared.stats.received.fetch_add(1, Ordering::Relaxed);
                            shared.stats.malformed.fetch_add(1, Ordering::Relaxed);
                            // Uma recusa de v3 é quase sempre senha ou usuário errado: dito uma vez por motivo.
                            if why.contains("v3") && refused != why {
                                refused = why.to_string();
                                (shared.log)(&format!("snmp: a message from {} was refused: {why}", peer.ip()));
                            }
                        }
                    }
                }
            })?);
        }
        let (input, sink, shared) = (input.clone(), sink.clone(), shared.clone());
        running.threads.push(named("snmp-out").spawn(move || deliver(input, spool, sink, shared))?);
    }

    if let Some(input) = &config.email {
        let spool = Arc::new(Mutex::new(Spool::open(&config.dir.join("email"), config.queue_bytes)?));
        running.spools.push(spool.clone());
        if let Some(addr) = input.tcp {
            let listener = TcpListener::bind(addr)?;
            listener.set_nonblocking(true)?;
            running.email_smtp = Some(listener.local_addr()?);
            let (spool, shared, whole, acceptor, allow) = (spool.clone(), shared.clone(), whole.clone(), acceptor.clone(), config.email_allow.clone());
            running.threads.push(named("email-smtp").spawn(move || {
                let each = shared.clone();
                accept(listener, allow, shared, move |stream, peer| smtp(stream, peer, whole.clone(), acceptor.clone(), spool.clone(), each.clone()))
            })?);
        }
        let (input, sink, shared) = (input.clone(), sink.clone(), shared.clone());
        running.threads.push(named("email-out").spawn(move || deliver(input, spool, sink, shared))?);
    }

    if let Some(input) = &config.file {
        let spool = Arc::new(Mutex::new(Spool::open(&config.dir.join("file"), config.queue_bytes)?));
        running.spools.push(spool.clone());
        let positions = config.dir.join("file-positions");
        std::fs::create_dir_all(&positions)?;
        let (files, out, shared_in) = (config.files.clone(), spool.clone(), shared.clone());
        running.threads.push(named("file-tail").spawn(move || {
            let mut tails: Vec<Tail> = files.iter().enumerate().map(|(n, f)| Tail::open(&f.path, &positions.join(format!("{n}.pos")))).collect();
            let mut complained = vec![false; files.len()];
            while !shared_in.stop.load(Ordering::Relaxed) {
                for (n, tail) in tails.iter_mut().enumerate() {
                    match tail.poll() {
                        Ok(lines) => {
                            complained[n] = false;
                            if lines.is_empty() {
                                continue;
                            }
                            for line in &lines {
                                shared_in.stats.received.fetch_add(1, Ordering::Relaxed);
                                if tail::excluded(line, &files[n].excludes) {
                                    shared_in.stats.filtered.fetch_add(1, Ordering::Relaxed);
                                    continue;
                                }
                                match tail::matches(line, &files[n].matches) {
                                    Some(word) => keep(&out, &shared_in, &event::file(&shared_in.name, &files[n].path.to_string_lossy(), line, word, &files[n].severity, SystemTime::now())),
                                    None => {
                                        shared_in.stats.filtered.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                            }
                            // A posição só anda depois de as linhas estarem na fila.
                            if let Err(e) = tail.save() {
                                (shared_in.log)(&format!("the position in {} could not be saved: {e}", files[n].path.display()));
                            }
                        }
                        // Dito uma vez, até o arquivo voltar a ser lido.
                        Err(e) if !complained[n] => {
                            complained[n] = true;
                            (shared_in.log)(&format!("{} cannot be read: {e}", files[n].path.display()));
                        }
                        Err(_) => {}
                    }
                }
                thread::sleep(TICK);
            }
        })?);
        let (input, sink, shared) = (input.clone(), sink.clone(), shared.clone());
        running.threads.push(named("file-out").spawn(move || deliver(input, spool, sink, shared))?);
    }

    // Cada comando roda em seu processo, e cada linha que ele escreve vira um evento. Se o
    // comando termina, é rodado de novo depois de uma pausa: um script que cai não some.
    for exec in &config.execs {
        let spool = Arc::new(Mutex::new(Spool::open(&config.dir.join(format!("exec-{}", exec.name)), config.queue_bytes)?));
        running.spools.push(spool.clone());
        let (input, out, shared_in) = (exec.clone(), spool.clone(), shared.clone());
        running.threads.push(named("exec").spawn(move || {
            use std::io::BufRead;
            use std::process::{Command, Stdio};
            let mut said = false;
            while !shared_in.stop.load(Ordering::Relaxed) {
                let mut command = if cfg!(windows) { Command::new("cmd") } else { Command::new("sh") };
                // No Windows a linha de comando vai como foi escrita: as aspas são do cmd, e não
                // podem ser reescritas no caminho.
                #[cfg(windows)]
                {
                    use std::os::windows::process::CommandExt;
                    command.arg("/C").raw_arg(&input.command);
                }
                #[cfg(not(windows))]
                command.arg("-c").arg(&input.command);
                command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
                // Num grupo só dele: parar o coletor encerra o comando e tudo o que ele lançou.
                #[cfg(unix)]
                {
                    use std::os::unix::process::CommandExt;
                    command.process_group(0);
                }
                match command.spawn() {
                    Ok(mut child) => {
                        said = false;
                        let lines = std::io::BufReader::new(child.stdout.take().expect("piped"));
                        // Quem lê a saída fica preso até a próxima linha: outro fio mata o processo quando o coletor para.
                        let (id, stop) = (child.id(), shared_in.stop.clone());
                        let done = Arc::new(AtomicBool::new(false));
                        let finished = done.clone();
                        let watcher = thread::spawn(move || {
                            while !stop.load(Ordering::Relaxed) && !finished.load(Ordering::Relaxed) {
                                thread::sleep(TICK);
                            }
                            if !finished.load(Ordering::Relaxed) {
                                // O grupo inteiro (ou a árvore, no Windows): o filho de um shell segura a saída aberta.
                                let _ = if cfg!(windows) {
                                    Command::new("taskkill").args(["/F", "/T", "/PID", &id.to_string()]).stdout(Stdio::null()).stderr(Stdio::null()).status()
                                } else {
                                    Command::new("kill").args(["-TERM", "--", &format!("-{id}")]).stderr(Stdio::null()).status()
                                };
                            }
                        });
                        for line in lines.split(b'\n') {
                            let Ok(line) = line else { break };
                            let line = String::from_utf8_lossy(&line);
                            let line = line.trim_end_matches('\r');
                            if line.trim().is_empty() || line.len() > MAX_MESSAGE {
                                continue;
                            }
                            shared_in.stats.received.fetch_add(1, Ordering::Relaxed);
                            if tail::excluded(line, &input.excludes) {
                                shared_in.stats.filtered.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                            match tail::matches(line, &input.matches) {
                                Some(word) => keep(&out, &shared_in, &event::exec(&shared_in.name, &input.name, line, word, &input.severity, SystemTime::now())),
                                None => {
                                    shared_in.stats.filtered.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                        done.store(true, Ordering::Relaxed);
                        let _ = child.wait();
                        let _ = watcher.join();
                    }
                    Err(e) if !said => {
                        said = true;
                        (shared_in.log)(&format!("the command {:?} could not be run: {e}", input.name));
                    }
                    Err(_) => {}
                }
                // Antes de rodar de novo, uma pausa: um comando que cai sem parar não gira o processador.
                let until = std::time::Instant::now() + Duration::from_secs(5);
                while std::time::Instant::now() < until && !shared_in.stop.load(Ordering::Relaxed) {
                    thread::sleep(TICK);
                }
            }
        })?);
        let lane = Input { udp: None, tcp: None, source: exec.source.clone(), key: exec.key.clone() };
        let (sink, shared) = (sink.clone(), shared.clone());
        running.threads.push(named("exec-out").spawn(move || deliver(lane, spool, sink, shared))?);
    }

    // O log de eventos do Windows: um fio por canal, cada um com o marcador de até onde leu.
    if let Some(input) = &config.winlog {
        #[cfg(not(windows))]
        {
            let _ = input;
            return Err(io::Error::other("the Windows event log (`winlog.channels`) is read only on Windows"));
        }
        #[cfg(windows)]
        {
            let spool = Arc::new(Mutex::new(Spool::open(&config.dir.join("winlog"), config.queue_bytes)?));
            running.spools.push(spool.clone());
            let marks = config.dir.join("winlog-marks");
            std::fs::create_dir_all(&marks)?;
            for channel in &config.winlog_channels {
                let (channel, level, spool, shared) = (channel.clone(), config.winlog_level, spool.clone(), shared.clone());
                let mark = marks.join(format!("{}.xml", channel.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '_' }).collect::<String>()));
                running.threads.push(named("winlog").spawn(move || {
                    let mut said = false;
                    while !shared.stop.load(Ordering::Relaxed) {
                        let followed = crate::winlog::follow(&channel, level, &mark, &shared.stop, |record, message| {
                            shared.stats.received.fetch_add(1, Ordering::Relaxed);
                            keep(&spool, &shared, &crate::winlog::event(&shared.name, record, message, SystemTime::now()));
                        });
                        if let Err(e) = followed {
                            if !said {
                                said = true;
                                (shared.log)(&e.to_string());
                            }
                            // Um canal que não existe hoje pode existir amanhã: tenta de novo, sem girar.
                            let until = std::time::Instant::now() + Duration::from_secs(30);
                            while std::time::Instant::now() < until && !shared.stop.load(Ordering::Relaxed) {
                                thread::sleep(TICK);
                            }
                        }
                    }
                })?);
            }
            let (input, sink, shared) = (input.clone(), sink.clone(), shared.clone());
            running.threads.push(named("winlog-out").spawn(move || deliver(input, spool, sink, shared))?);
        }
    }

    for poll in config.snmp_polls.clone() {
        let spool = Spool::open(&config.dir.join(&poll.name), config.queue_bytes)?;
        let mut poller = crate::snmp_poll::Poller::default();
        let name: &'static str = Box::leak(poll.name.clone().into_boxed_str());
        telemetry(&mut running, &sink, &shared, poll.input.clone(), spool, name, poll.every,
                  move |stop, emit| poller.cycle(&poll, stop, emit))?;
    }

    // As impressoras ditas uma a uma, pelo Printer-MIB.
    for poll in config.printer_polls.clone() {
        let spool = Spool::open(&config.dir.join(&poll.name), config.queue_bytes)?;
        let name: &'static str = Box::leak(poll.name.clone().into_boxed_str());
        telemetry(&mut running, &sink, &shared, poll.input.clone(), spool, name, poll.every,
                  move |stop, emit| crate::snmp_poll::printer::cycle(&poll, stop, emit))?;
    }

    // As filas do CUPS desta máquina, no ritmo das medidas dela.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if let Some(printers) = config.host_printers.clone() {
        let spool = Spool::open(&config.dir.join("host-printers"), config.queue_bytes)?;
        let every = printers.every;
        telemetry(&mut running, &sink, &shared, printers.input, spool, "vigia-host-printers", every,
                  move |_, emit| crate::discovery::cups::cycle(every, emit))?;
    }
    // No Windows, as do spooler (as USB também), no mesmo ritmo.
    #[cfg(windows)]
    if let Some(printers) = config.host_printers.clone() {
        let spool = Spool::open(&config.dir.join("host-printers"), config.queue_bytes)?;
        let every = printers.every;
        telemetry(&mut running, &sink, &shared, printers.input, spool, "vigia-host-printers", every,
                  move |_, emit| crate::host_windows::printers_cycle(every, emit))?;
    }

    // Os dispositivos USB desta máquina; a leitura anterior fica em host-usb.json.
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    if let Some(usb) = config.host_usb.clone() {
        let spool = Spool::open(&config.dir.join("host-usb"), config.queue_bytes)?;
        let (every, saved) = (usb.every, config.dir.join("host-usb.json"));
        telemetry(&mut running, &sink, &shared, usb.input, spool, "vigia-host-usb", every,
                  move |_, emit| crate::host_usb::cycle(every, &saved, emit))?;
    }

    if let Some(host) = config.host_metrics.clone() {
        let spool = Spool::open(&config.dir.join("host-metrics"), config.queue_bytes)?;
        let mut monitor = crate::host_metrics::Monitor::default();
        let every = host.every;
        telemetry(&mut running, &sink, &shared, host.input, spool, "vigia-host-metrics", every,
                  move |_, emit| emit(monitor.cycle(every, SystemTime::now())))?;
    }

    // A ficha da máquina: ao subir e de tanto em tanto tempo. Quando ela ligou fica guardado,
    // para a próxima ficha dizer se religou.
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    if let Some(inventory) = config.host_inventory.clone() {
        let spool = Spool::open(&config.dir.join("host-inventory"), config.queue_bytes)?;
        let (every, saved) = (inventory.every, config.dir.join("host-inventory.json"));
        telemetry(&mut running, &sink, &shared, inventory.input, spool, "vigia-host-inventory", every,
                  move |_, emit| emit(crate::host_inventory::inventory(every, &saved, SystemTime::now())))?;
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    if let Some(discovery) = config.discovery.clone() {
        let spool = Spool::open(&config.dir.join("discovery"), config.queue_bytes)?;
        let mut monitor = crate::discovery::Monitor::new();
        telemetry(&mut running, &sink, &shared, discovery.input.clone(), spool, "vigia-discovery", discovery.every,
                  move |stop, emit| monitor.cycle(&discovery, stop, emit))?;
    }

    // Um cluster Kubernetes, visto de dentro: os fatos dele a cada ciclo, e as linhas de log
    // dos pods pedidos, cada log com a sua fila e a sua fonte.
    if let Some(k) = config.kubernetes.clone() {
        if k.every > 0 {
            let spool = Spool::open(&config.dir.join("kubernetes"), config.queue_bytes)?;
            let mut monitor = crate::kubernetes::Monitor::new(k.every, shared.log.clone());
            let (input, every, cluster) = (k.input.clone(), k.every, k.clone());
            telemetry(&mut running, &sink, &shared, input, spool, "vigia-kubernetes", every,
                      move |stop, emit| monitor.cycle(&cluster, stop, emit))?;
        }
        if !k.logs.is_empty() {
            let mut spools = Vec::new();
            for logs in &k.logs {
                let spool = Arc::new(Mutex::new(Spool::open(&config.dir.join(&logs.name), config.queue_bytes)?));
                running.spools.push(spool.clone());
                let (input, sink, shared) = (logs.input.clone(), sink.clone(), shared.clone());
                let out = spool.clone();
                running.threads.push(named("kubernetes-logs-out").spawn(move || deliver(input, out, sink, shared))?);
                spools.push(spool);
            }
            let into = shared.clone();
            let emit: crate::kubernetes::logs::Emit = Arc::new(move |n: usize, event: Option<String>| {
                into.stats.received.fetch_add(1, Ordering::Relaxed);
                match event {
                    Some(event) => keep(&spools[n], &into, &event),
                    None => {
                        into.stats.filtered.fetch_add(1, Ordering::Relaxed);
                    }
                }
            });
            let (name, state, stop, log) = (shared.name.clone(), config.dir.join("kubernetes-logs.marks"), shared.stop.clone(), shared.log.clone());
            std::fs::create_dir_all(&config.dir)?;
            running.threads.push(named("kubernetes-logs").spawn(move || crate::kubernetes::logs::run(k, name, state, stop, emit, log))?);
        }
    }

    // As ferramentas que o cliente já tem, lidas pela API: os alertas vão à fonte da
    // ferramenta, tal como o webhook dela os mandaria; os fatos, à de observação. Cada uma com
    // a sua fila, e um fio que lê a ferramenta no ritmo de cada ciclo.
    for pull in config.pulls.clone() {
        let alerts = Arc::new(Mutex::new(Spool::open(&config.dir.join(&pull.name), config.queue_bytes)?));
        let facts = Arc::new(Mutex::new(Spool::open(&config.dir.join(format!("{}-facts", pull.name)), config.queue_bytes)?));
        for (spool, input) in [(&alerts, pull.alerts.clone()), (&facts, pull.facts.clone())] {
            running.spools.push(spool.clone());
            let (spool, sink, shared) = (spool.clone(), sink.clone(), shared.clone());
            running.threads.push(named("pull-out").spawn(move || deliver(input, spool, sink, shared))?);
        }
        std::fs::create_dir_all(&config.dir)?;
        let (worker, name) = (shared.clone(), pull.name.clone());
        let mut puller = crate::pull::Puller::new(pull, &config.dir, shared.log.clone());
        running.threads.push(named("pull").spawn(move || {
            while !worker.stop.load(Ordering::Relaxed) {
                puller.tick(&worker.stop, &mut |out| {
                    worker.stats.received.fetch_add(1, Ordering::Relaxed);
                    match out {
                        crate::pull::Out::Alert(body) => keep(&alerts, &worker, &body),
                        crate::pull::Out::Fact(fact) => keep(&facts, &worker, &event::exec(&worker.name, &name, &fact, "", "info", SystemTime::now())),
                    }
                });
                thread::sleep(TICK);
            }
        })?);
    }

    // As aplicações: o Beyla ao lado, lido a cada `apm.every`, com a sua fila e o seu envio. O
    // rótulo app.kubernetes.io/part-of que o Beyla não deu é lido pela API do cluster: a dita
    // em `kubernetes.*`, senão a da conta de serviço do pod, quando há.
    if let Some(apm) = config.apm.clone() {
        let spool = Spool::open(&config.dir.join("apm"), config.queue_bytes)?;
        let cluster = config.kubernetes.clone().or_else(|| crate::apm::in_cluster(&apm));
        let mut monitor = crate::apm::Monitor::new(apm.clone(), cluster.clone(), shared.log.clone());
        let local = monitor.local.clone();
        let health = monitor.health.clone();
        running.apm_health = Some(health.clone());
        telemetry(&mut running, &sink, &shared, apm.input.clone(), spool, "vigia-apm", apm.every,
                  move |_, emit| monitor.cycle(SystemTime::now(), emit))?;
        // O diagnóstico do nó (`node.preflight`): ao subir, quando muda e a cada hora. No
        // Kubernetes, o nó e o pod vêm da API descendente (NODE_NAME, POD_NAMESPACE, POD_NAME).
        let env = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
        let node = cluster.as_ref().and_then(|_| env("NODE_NAME")).unwrap_or_else(crate::apm::preflight::hostname);
        let pod = cluster.as_ref().and_then(|_| Some((env("POD_NAMESPACE")?, env("POD_NAME")?)));
        let mut preflight = crate::apm::preflight::Preflight::new(crate::apm::preflight::Host::real(), cluster.as_ref().map(|_| apm.cluster.clone()), node,
                                                                  cluster.as_ref().and_then(|k| crate::kubernetes::Api::new(k).ok()), pod, health.clone(), shared.log.clone());
        // Numa máquina, o journal das unidades do Beyla e do perfilador diz se o silêncio é falta de permissão.
        if cluster.is_none() {
            preflight.machine_log = Some(crate::apm::preflight::unit_journal);
        }
        let spool = Spool::open(&config.dir.join("apm-preflight"), config.queue_bytes)?;
        telemetry(&mut running, &sink, &shared, apm.input.clone(), spool, "vigia-apm-preflight", crate::apm::preflight::CHECK,
                  move |_, emit| preflight.cycle(std::time::Instant::now(), SystemTime::now(), emit))?;
        // O perfil sob demanda: um fio recebe do perfilador as pilhas; outro pergunta ao vigia,
        // a cada 5 s, se há pedido, e manda os perfis que acabaram, pela sua fila.
        if let Some(listen) = apm.profiles {
            // Numa máquina sem cluster, o serviço de um perfil se acha também pela unidade do systemd.
            let machine = cluster.is_none().then(|| std::path::PathBuf::from("/proc"));
            let profiles = Arc::new(Mutex::new(crate::apm::profile::Profiles { open: Vec::new(), machine }));
            let listener = TcpListener::bind(listen)?;
            let (into, stop, log) = (profiles.clone(), shared.stop.clone(), shared.log.clone());
            running.threads.push(named("apm-profiles-in").spawn(move || crate::apm::profile::receive(listener, into, health, stop, log))?);
            let api = cluster.as_ref().and_then(|k| crate::kubernetes::Api::new(k).ok());
            let mut poller = crate::apm::profile::Poller {
                name: shared.name.clone(), key: apm.input.key.clone(), cluster: apm.cluster.clone(), hz: apm.profiles_hz, sink: sink.clone(), profiles,
                local, api, log: shared.log.clone(), said: None, machine: cluster.is_none(),
            };
            let spool = Spool::open(&config.dir.join("apm-profiles"), config.queue_bytes)?;
            telemetry(&mut running, &sink, &shared, apm.input.clone(), spool, "vigia-apm-profile", 5,
                      move |_, emit| poller.cycle(SystemTime::now(), emit))?;
        }
    }

    // As verificações sintéticas: um fio que as põe para rodar, cada uma no seu ritmo, com a
    // sua fila e o seu envio; uma verificação lenta não segura nenhuma outra entrada.
    if let Some(checks) = config.checks.clone() {
        let spool = Arc::new(Mutex::new(Spool::open(&config.dir.join("checks"), config.queue_bytes)?));
        running.spools.push(spool.clone());
        let (out, sink_, shared_) = (spool.clone(), sink.clone(), shared.clone());
        running.threads.push(named("checks-out").spawn(move || deliver(checks.input, out, sink_, shared_))?);
        std::fs::create_dir_all(&config.dir)?;
        let worker = shared.clone();
        let scheduler = crate::checks::Scheduler::new(checks.list, &config.dir, shared.log.clone());
        running.threads.push(named("checks").spawn(move || {
            scheduler.run(&worker.stop, &mut |fact| {
                if !worker.stop.load(Ordering::Relaxed) {
                    worker.stats.received.fetch_add(1, Ordering::Relaxed);
                    keep(&spool, &worker, &event::exec(&worker.name, "checks", &fact, "", "info", SystemTime::now()));
                }
            });
        })?);
    }

    // Os bancos de dados nos contêineres do Docker: o fio acorda a cada 15 s e verifica os
    // que venceram (cada um a cada `db.every`, o MongoDB a cada `db.mongo_every`).
    if let Some(databases) = config.databases.clone() {
        let spool = Spool::open(&config.dir.join("databases"), config.queue_bytes)?;
        std::fs::create_dir_all(&config.dir)?;
        let mut monitor = crate::databases::Monitor::new(databases.clone(), &config.dir, shared.log.clone());
        telemetry(&mut running, &sink, &shared, databases.input, spool, "vigia-databases", 15,
                  move |_, emit| monitor.cycle(SystemTime::now(), emit))?;
    }

    // O sinal de vida não passa pela fila: um sinal de vida de ontem não diz nada de hoje.
    if let Some(input) = &config.heartbeat {
        let (input, sink, shared, every, spools) = (input.clone(), sink.clone(), shared.clone(), Duration::from_secs(config.heartbeat_secs), running.spools.clone());
        running.threads.push(named("heartbeat").spawn(move || {
            let mut next = std::time::Instant::now();
            let mut said = false;
            while !shared.stop.load(Ordering::Relaxed) {
                if std::time::Instant::now() < next {
                    thread::sleep(TICK);
                    continue;
                }
                next = std::time::Instant::now() + every;
                let (dropped, queued) = spools.iter().fold((0, 0), |(d, q), s| {
                    let s = s.lock().unwrap_or_else(|e| e.into_inner());
                    (d + s.dropped, q + s.pending_bytes())
                });
                let s = &shared.stats;
                let body = event::heartbeat(&shared.name, env!("CARGO_PKG_VERSION"), s.received.load(Ordering::Relaxed), s.sent.load(Ordering::Relaxed), s.refused.load(Ordering::Relaxed), s.lost.load(Ordering::Relaxed), dropped, queued, SystemTime::now());
                let body = stamped(&shared, &body).unwrap_or(body);
                match sink.send(&input.source, &input.key, body.as_bytes()) {
                    Outcome::Accepted => said = false,
                    Outcome::Later(why) | Outcome::Unauthorized(why) | Outcome::Refused(why) if !said => {
                        said = true;
                        (shared.log)(&format!("the heartbeat could not be sent: {why}"));
                    }
                    _ => {}
                }
            }
        })?);
    }
    Ok(running)
}
