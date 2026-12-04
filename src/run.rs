//! O coletor em funcionamento: quem escuta a rede, quem guarda em disco e quem envia.
//!
//! Cada entrada tem a sua fila e o seu envio, para que o vigia fora do ar para uma não pare
//! a outra. Quem escuta nunca espera o vigia: grava na fila e volta a escutar.

use crate::config::{Config, Input};
use crate::sink::{Outcome, Sink};
use crate::spool::Spool;
use crate::{event, snmp, syslog};
use std::io::{self, Read};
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
}

pub struct Running {
    pub syslog_udp: Option<SocketAddr>,
    pub syslog_tcp: Option<SocketAddr>,
    pub snmp_udp: Option<SocketAddr>,
    pub stats: Arc<Stats>,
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
}

struct Shared {
    name: String,
    stats: Arc<Stats>,
    stop: Arc<AtomicBool>,
    log: Arc<dyn Fn(&str) + Send + Sync>,
}

fn keep(spool: &Mutex<Spool>, shared: &Shared, line: &str) {
    let mut spool = spool.lock().unwrap_or_else(|e| e.into_inner());
    if let Err(e) = spool.push(line) {
        shared.stats.lost.fetch_add(1, Ordering::Relaxed);
        (shared.log)(&format!("an event could not be written to the queue: {e}"));
    }
}

fn on_syslog(raw: &[u8], peer: &str, min: u8, spool: &Mutex<Spool>, shared: &Shared) {
    shared.stats.received.fetch_add(1, Ordering::Relaxed);
    let message = syslog::parse(raw);
    if message.severity > min {
        shared.stats.filtered.fetch_add(1, Ordering::Relaxed);
        return;
    }
    keep(spool, shared, &event::syslog(&shared.name, peer, SystemTime::now(), &message));
}

fn connection(mut stream: TcpStream, peer: String, min: u8, spool: Arc<Mutex<Spool>>, shared: Arc<Shared>) {
    let _ = stream.set_read_timeout(Some(TICK));
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 8192];
    while !shared.stop.load(Ordering::Relaxed) {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buffer.extend_from_slice(&chunk[..n]);
                for frame in syslog::frames(&mut buffer, MAX_MESSAGE) {
                    on_syslog(&frame, &peer, min, &spool, &shared);
                }
            }
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted) => {}
            Err(_) => break,
        }
    }
    // O que ficou sem quebra de linha no fim da conexão ainda é uma mensagem.
    if !buffer.is_empty() && buffer.len() <= MAX_MESSAGE {
        on_syslog(&buffer, &peer, min, &spool, &shared);
    }
    shared.stats.connections.fetch_sub(1, Ordering::Relaxed);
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

/// Põe o coletor para funcionar. `log` recebe o que uma pessoa precisa saber.
pub fn start(config: &Config, sink: Arc<dyn Sink>, log: Arc<dyn Fn(&str) + Send + Sync>) -> io::Result<Running> {
    let stats = Arc::new(Stats::default());
    let stop = Arc::new(AtomicBool::new(false));
    let shared = Arc::new(Shared { name: config.name.clone(), stats: stats.clone(), stop: stop.clone(), log });
    let mut running = Running { syslog_udp: None, syslog_tcp: None, snmp_udp: None, stats, spools: Vec::new(), stop, threads: Vec::new() };
    let named = |what: &str| thread::Builder::new().name(what.to_string());

    if let Some(input) = &config.syslog {
        let spool = Arc::new(Mutex::new(Spool::open(&config.dir.join("syslog"), config.queue_bytes)?));
        running.spools.push(spool.clone());
        let min = config.syslog_min;
        if let Some(addr) = input.udp {
            let socket = UdpSocket::bind(addr)?;
            socket.set_read_timeout(Some(TICK))?;
            running.syslog_udp = Some(socket.local_addr()?);
            let (spool, shared) = (spool.clone(), shared.clone());
            running.threads.push(named("syslog-udp").spawn(move || {
                let mut buffer = vec![0u8; MAX_MESSAGE];
                while !shared.stop.load(Ordering::Relaxed) {
                    if let Ok((n, peer)) = socket.recv_from(&mut buffer) {
                        on_syslog(&buffer[..n], &peer.ip().to_string(), min, &spool, &shared);
                    }
                }
            })?);
        }
        if let Some(addr) = input.tcp {
            let listener = TcpListener::bind(addr)?;
            listener.set_nonblocking(true)?;
            running.syslog_tcp = Some(listener.local_addr()?);
            let (spool, shared) = (spool.clone(), shared.clone());
            running.threads.push(named("syslog-tcp").spawn(move || {
                let mut workers: Vec<JoinHandle<()>> = Vec::new();
                while !shared.stop.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, peer)) => {
                            // Um teto de conexões: quem escuta numa rede não escolhe quem liga.
                            if shared.stats.connections.load(Ordering::Relaxed) >= MAX_CONNECTIONS {
                                continue;
                            }
                            shared.stats.connections.fetch_add(1, Ordering::Relaxed);
                            let _ = stream.set_nonblocking(false);
                            let (spool, shared) = (spool.clone(), shared.clone());
                            workers.retain(|w| !w.is_finished());
                            workers.push(thread::spawn(move || connection(stream, peer.ip().to_string(), min, spool, shared)));
                        }
                        Err(_) => thread::sleep(Duration::from_millis(50)),
                    }
                }
                for w in workers {
                    let _ = w.join();
                }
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
            running.snmp_udp = Some(socket.local_addr()?);
            let (spool, shared) = (spool.clone(), shared.clone());
            running.threads.push(named("snmp-udp").spawn(move || {
                let mut buffer = vec![0u8; MAX_MESSAGE];
                while !shared.stop.load(Ordering::Relaxed) {
                    let Ok((n, peer)) = socket.recv_from(&mut buffer) else { continue };
                    shared.stats.received.fetch_add(1, Ordering::Relaxed);
                    match snmp::parse(&buffer[..n]) {
                        Ok(trap) => {
                            keep(&spool, &shared, &event::snmp(&shared.name, &peer.ip().to_string(), SystemTime::now(), &trap));
                            // Quem mandou um INFORM espera a resposta, e repete se não a recebe.
                            if let Some(reply) = &trap.reply {
                                let _ = socket.send_to(reply, peer);
                            }
                        }
                        Err(_) => {
                            shared.stats.malformed.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            })?);
        }
        let (input, sink, shared) = (input.clone(), sink.clone(), shared.clone());
        running.threads.push(named("snmp-out").spawn(move || deliver(input, spool, sink, shared))?);
    }
    Ok(running)
}
