//! O coletor de ponta a ponta: pacotes de verdade pela rede local, um vigia de mentira do
//! outro lado, e o adaptador HTTP de verdade no meio.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use vigia_coletor::config::{Config, Input};
use vigia_coletor::{run, sink};

#[derive(Default)]
struct Vigia {
    /// (caminho, autorização, corpo) de cada pedido recebido.
    got: Vec<(String, String, String)>,
    /// O que responder aos próximos pedidos; depois deles, 202.
    answers: Vec<u16>,
    /// O que o coletor que se apresenta deve fazer: a versão e a configuração.
    told: Option<(u64, String)>,
    /// O que cada coletor que se apresentou disse de si.
    reports: Vec<String>,
    /// O programa que o vigia oferece: a versão, os bytes, o SHA-256 que ele diz, e a
    /// assinatura em base64, se manda uma.
    program: Option<(String, Vec<u8>, String, Option<String>)>,
}

/// Um vigia de mentira: aceita pedidos, guarda-os e responde o que o teste mandou.
fn vigia() -> (String, Arc<Mutex<Vigia>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let state = Arc::new(Mutex::new(Vigia::default()));
    let shared = state.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream);
            let mut first = String::new();
            if reader.read_line(&mut first).is_err() {
                continue;
            }
            let path = first.split(' ').nth(1).unwrap_or("").to_string();
            let (mut auth, mut length) = (String::new(), 0usize);
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                let lower = line.to_ascii_lowercase();
                if let Some(v) = lower.strip_prefix("content-length:") {
                    length = v.trim().parse().unwrap_or(0);
                }
                if lower.starts_with("authorization:") {
                    auth = line[14..].trim().to_string();
                }
            }
            let mut body = vec![0u8; length];
            reader.read_exact(&mut body).unwrap();
            if path.starts_with("/collectors/") && path.contains("/program") {
                let mut s = shared.lock().unwrap();
                s.reports.push(format!("{path} {auth}"));
                let mut stream: TcpStream = reader.into_inner();
                if let Some((version, bytes, sum, signature)) = &s.program {
                    let signature = signature.as_ref().map(|s| format!("X-Vigia-Collector-Program-Signature: {s}\r\n")).unwrap_or_default();
                    let _ = write!(stream, "HTTP/1.1 200 X\r\nX-Vigia-Collector-Program: {version}\r\nX-Vigia-Collector-Program-Sha256: {sum}\r\n{signature}Content-Length: {}\r\nConnection: close\r\n\r\n", bytes.len());
                    let _ = stream.write_all(bytes);
                } else {
                    let _ = write!(stream, "HTTP/1.1 404 X\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno");
                }
                continue;
            }
            if path.starts_with("/collectors/") {
                // Um coletor se apresentando: a configuração, se ele não roda a versão certa.
                let said = String::from_utf8_lossy(&body).to_string();
                let mut s = shared.lock().unwrap();
                s.reports.push(format!("{path} {auth} {said}"));
                let mut stream: TcpStream = reader.into_inner();
                let offer = s.program.as_ref().map(|(v, _, _, _)| format!("X-Vigia-Collector-Program: {v}\r\n")).unwrap_or_default();
                let _ = match &s.told {
                    None => write!(stream, "HTTP/1.1 401 X\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno"),
                    Some((version, _)) if said.contains(&format!("\"applied\":{version},")) => write!(stream, "HTTP/1.1 204 X\r\nX-Vigia-Collector-Version: {version}\r\n{offer}Connection: close\r\n\r\n"),
                    Some((version, config)) => write!(stream, "HTTP/1.1 200 X\r\nX-Vigia-Collector-Version: {version}\r\n{offer}Content-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{config}", config.len()),
                };
                continue;
            }
            let status = {
                let mut s = shared.lock().unwrap();
                let status = if s.answers.is_empty() { 202 } else { s.answers.remove(0) };
                if status == 202 {
                    s.got.push((path, auth, String::from_utf8_lossy(&body).to_string()));
                }
                status
            };
            let answer = if status == 202 { "{\"accepted\":1}" } else { "{\"error\":\"no\"}" };
            let mut stream: TcpStream = reader.into_inner();
            let _ = write!(stream, "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}", answer.len());
        }
    });
    (url, state)
}

fn temp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vigia-coletor-e2e-{}-{}", name, std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn config(url: &str, dir: &PathBuf) -> Config {
    let any = "127.0.0.1:0".parse().ok();
    let mut c = Config::bare(url, dir);
    c.name = "teste".into();
    c.queue_bytes = 16 << 20;
    c.syslog = Some(Input { udp: any, tcp: any, source: "syslog".into(), key: "vgk_sys".into() });
    c.snmp = Some(Input { udp: any, tcp: None, source: "rede".into(), key: "vgk_snmp".into() });
    c
}

fn http(url: &str) -> Arc<sink::Http> {
    Arc::new(sink::Http::new(url, None, None).unwrap())
}

fn eventually(what: &str, mut ok: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while !ok() {
        assert!(Instant::now() < deadline, "never happened: {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn lines(v: &Arc<Mutex<Vigia>>, path: &str) -> Vec<String> {
    v.lock().unwrap().got.iter().filter(|(p, _, _)| p == path).flat_map(|(_, _, body)| body.lines().map(str::to_string).collect::<Vec<_>>()).collect()
}

// Um trap v2c de linkDown, montado byte a byte: é o que um switch manda.
fn link_down() -> Vec<u8> {
    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag, content.len() as u8];
        out.extend(content);
        out
    }
    let uptime = tlv(0x30, &[tlv(0x06, &[0x2b, 6, 1, 2, 1, 1, 3, 0]), tlv(0x43, &[0x2a])].concat());
    let what = tlv(0x30, &[tlv(0x06, &[0x2b, 6, 1, 6, 3, 1, 1, 4, 1, 0]), tlv(0x06, &[0x2b, 6, 1, 6, 3, 1, 1, 5, 3])].concat());
    let index = tlv(0x30, &[tlv(0x06, &[0x2b, 6, 1, 2, 1, 2, 2, 1, 1, 7]), tlv(0x02, &[7])].concat());
    let pdu = [tlv(0x02, &[1]), tlv(0x02, &[0]), tlv(0x02, &[0]), tlv(0x30, &[uptime, what, index].concat())].concat();
    tlv(0x30, &[tlv(0x02, &[1]), tlv(0x04, b"segredo"), tlv(0xa7, &pdu)].concat())
}

#[test]
fn syslog_and_traps_reach_vigia_each_as_its_own_source() {
    let (url, vigia) = vigia();
    let dir = temp("reach");
    let logged = Arc::new(Mutex::new(Vec::<String>::new()));
    let log = logged.clone();
    let running = run::start(&config(&url, &dir), http(&url), Arc::new(move |l: &str| log.lock().unwrap().push(l.to_string()))).unwrap();
    let from = UdpSocket::bind("127.0.0.1:0").unwrap();

    // syslog por UDP: o erro segue; o informativo fica, por estar abaixo do mínimo
    from.send_to(b"<27>Oct 11 22:14:15 fw-01 kernel: link eth0 down", running.syslog_udp.unwrap()).unwrap();
    from.send_to(b"<30>Oct 11 22:14:16 fw-01 cron: job done", running.syslog_udp.unwrap()).unwrap();
    // por TCP, duas mensagens numa conexão, e uma sem quebra de linha no fim
    let mut tcp = TcpStream::connect(running.syslog_tcp.unwrap()).unwrap();
    tcp.write_all(b"<26>1 2026-12-03T10:00:00Z db-01 postgres 99 - - disk \"full\"\n<28>Oct 11 22:14:17 db-01 app: slow").unwrap();
    drop(tcp);
    // uma trap, e lixo na porta das traps
    from.send_to(&link_down(), running.snmp_udp.unwrap()).unwrap();
    from.send_to(b"not a trap", running.snmp_udp.unwrap()).unwrap();

    eventually("the three syslog events", || lines(&vigia, "/in/syslog").len() == 3);
    eventually("the trap", || lines(&vigia, "/in/rede").len() == 1);
    let syslog = lines(&vigia, "/in/syslog");
    assert!(syslog.iter().any(|l| l.contains(r#""host":"fw-01""#) && l.contains(r#""severity":"err""#) && l.contains(r#""message":"link eth0 down""#) && l.contains(r#""collector":"teste""#)), "{syslog:?}");
    assert!(syslog.iter().any(|l| l.contains(r#""host":"db-01""#) && l.contains(r#""message":"disk \"full\"""#) && l.contains(r#""ts":"2026-12-03T10:00:00Z""#)), "{syslog:?}");
    assert!(syslog.iter().any(|l| l.contains(r#""message":"slow""#) && l.contains(r#""severity":"warning""#)), "{syslog:?}");
    assert!(!syslog.iter().any(|l| l.contains("job done")), "what is below the minimum severity was sent");
    let trap = &lines(&vigia, "/in/rede")[0];
    assert!(trap.contains(r#""trap":"linkDown","object":"link","state":"triggered""#) && trap.contains(r#""if_index":7"#) && trap.contains(r#""peer":"127.0.0.1""#), "{trap}");
    assert!(!trap.contains("segredo"), "the community was sent on");
    // cada entrada com a chave da sua fonte
    for (path, auth, _) in &vigia.lock().unwrap().got {
        assert_eq!(auth, if path == "/in/syslog" { "Bearer vgk_sys" } else { "Bearer vgk_snmp" });
    }
    let s = &running.stats;
    eventually("the counters", || s.sent.load(Ordering::Relaxed) == 4);
    assert_eq!((s.received.load(Ordering::Relaxed), s.filtered.load(Ordering::Relaxed), s.malformed.load(Ordering::Relaxed), s.refused.load(Ordering::Relaxed)), (6, 1, 1, 0));
    assert_eq!(running.queue().0, 0);
    running.stop();
    assert!(logged.lock().unwrap().is_empty(), "nothing went wrong, and something was logged: {:?}", logged.lock().unwrap());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn nothing_is_lost_while_vigia_is_away_or_the_collector_restarts() {
    let (url, vigia) = vigia();
    // O vigia começa fora do ar: três recusas seguidas.
    vigia.lock().unwrap().answers = vec![503, 503, 503];
    let dir = temp("away");
    let logged = Arc::new(Mutex::new(Vec::<String>::new()));
    let log = logged.clone();
    let mut cfg = config(&url, &dir);
    cfg.snmp = None;
    let running = run::start(&cfg, http(&url), Arc::new(move |l: &str| log.lock().unwrap().push(l.to_string()))).unwrap();
    let from = UdpSocket::bind("127.0.0.1:0").unwrap();
    for n in 0..5 {
        from.send_to(format!("<27>Oct 11 22:14:15 h app: event {n}").as_bytes(), running.syslog_udp.unwrap()).unwrap();
        std::thread::sleep(Duration::from_millis(15));
    }
    eventually("the events to arrive once vigia is back", || lines(&vigia, "/in/syslog").len() == 5);
    // em ordem, e cada um uma vez só
    let got = lines(&vigia, "/in/syslog");
    for (n, line) in got.iter().enumerate() {
        assert!(line.contains(&format!("event {n}")), "position {n}: {line}");
    }
    let said = logged.lock().unwrap().join(" | ");
    assert!(said.contains("vigia cannot be reached; events are kept in the queue: HTTP 503") && said.contains("vigia is taking events again"), "{said}");
    assert_eq!(said.matches("cannot be reached").count(), 1, "the same trouble is said once, not at every attempt");

    // O coletor para com o vigia recusando a chave: o que chegou fica no disco.
    vigia.lock().unwrap().answers = vec![401; 200];
    from.send_to(b"<27>Oct 11 22:14:15 h app: kept on disk", running.syslog_udp.unwrap()).unwrap();
    eventually("the wrong key to be noticed", || logged.lock().unwrap().iter().any(|l| l.contains("does not accept the key")));
    running.stop();
    assert_eq!(lines(&vigia, "/in/syslog").len(), 5);
    // Outro coletor, na mesma pasta, com o vigia de volta: entrega o que ficou.
    vigia.lock().unwrap().answers.clear();
    let again = run::start(&cfg, http(&url), Arc::new(|_: &str| {})).unwrap();
    eventually("what was on disk to be delivered", || lines(&vigia, "/in/syslog").len() == 6);
    assert!(lines(&vigia, "/in/syslog")[5].contains("kept on disk"));

    // O que o vigia recusa em definitivo é largado e contado, e não trava o que vem depois.
    vigia.lock().unwrap().answers = vec![400];
    from.send_to(b"<27>Oct 11 22:14:15 h app: refused", again.syslog_udp.unwrap()).unwrap();
    eventually("the refusal to be counted", || again.stats.refused.load(Ordering::Relaxed) == 1);
    from.send_to(b"<27>Oct 11 22:14:15 h app: after", again.syslog_udp.unwrap()).unwrap();
    eventually("the next event", || lines(&vigia, "/in/syslog").iter().any(|l| l.contains("after")));
    assert!(!lines(&vigia, "/in/syslog").iter().any(|l| l.contains("refused")));
    again.stop();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn an_inform_is_answered() {
    let (url, _vigia) = vigia();
    let dir = temp("inform");
    let mut cfg = config(&url, &dir);
    cfg.syslog = None;
    let running = run::start(&cfg, http(&url), Arc::new(|_: &str| {})).unwrap();
    let from = UdpSocket::bind("127.0.0.1:0").unwrap();
    from.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut inform = link_down();
    let at = inform.iter().position(|b| *b == 0xa7).unwrap();
    inform[at] = 0xa6;
    from.send_to(&inform, running.snmp_udp.unwrap()).unwrap();
    let mut answer = [0u8; 512];
    let (n, _) = from.recv_from(&mut answer).expect("the sender of an INFORM gets its answer");
    assert_eq!(n, inform.len());
    assert_eq!(answer[at], 0xa2);
    running.stop();
    std::fs::remove_dir_all(dir).unwrap();
}

/// Conversa SMTP como uma ferramenta faria, e devolve o que o coletor respondeu a cada passo.
fn send_mail(to: std::net::SocketAddr, lines: &[&str]) -> Vec<String> {
    let stream = TcpStream::connect(to).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut writer = stream;
    let mut answers = Vec::new();
    let mut read = |answers: &mut Vec<String>| {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        answers.push(line.trim_end().to_string());
    };
    read(&mut answers);
    let mut in_data = false;
    for line in lines {
        writer.write_all(format!("{line}\r\n").as_bytes()).unwrap();
        if !in_data || *line == "." {
            read(&mut answers);
        }
        in_data = (in_data || *line == "DATA") && *line != ".";
    }
    answers
}

#[test]
fn mail_log_lines_and_the_heartbeat_reach_vigia() {
    let (url, vigia) = vigia();
    let dir = temp("more");
    std::fs::create_dir_all(&dir).unwrap();
    let log_file = dir.join("app.log");
    std::fs::write(&log_file, "what was there before\n").unwrap();
    let mut cfg = Config::bare(&url, &dir);
    cfg.name = "teste".into();
    cfg.email = Some(Input { udp: None, tcp: "127.0.0.1:0".parse().ok(), source: "email".into(), key: "vgk_mail".into() });
    cfg.file = Some(Input { udp: None, tcp: None, source: "arquivo".into(), key: "vgk_file".into() });
    cfg.files = vec![vigia_coletor::config::FileInput { path: log_file.clone(), matches: vec!["ERROR".into()], excludes: vec![], severity: "crit".into() }];
    cfg.heartbeat = Some(Input { udp: None, tcp: None, source: "coletor".into(), key: "vgk_beat".into() });
    cfg.heartbeat_secs = 5;
    let running = run::start(&cfg, http(&url), Arc::new(|_: &str| {})).unwrap();

    // Um e-mail de problema e o de recuperação dele, na mesma conexão.
    let answers = send_mail(
        running.email_smtp.unwrap(),
        &[
            "EHLO tool.local",
            "MAIL FROM:<nagios@tool.local>",
            "RCPT TO:<noc@acme.com>",
            "DATA",
            "From: Nagios <nagios@tool.local>",
            "Subject: PROBLEM: Disk full on db-1",
            "",
            "/var is at 97%",
            ".",
            "MAIL FROM:<nagios@tool.local>",
            "RCPT TO:<noc@acme.com>",
            "DATA",
            "Subject: RECOVERY: Disk full on db-1",
            "",
            "back to 60%",
            ".",
            "QUIT",
        ],
    );
    assert_eq!(answers[0], "220 vigia-coletor");
    assert_eq!(answers.iter().filter(|a| *a == "250 kept").count(), 2, "{answers:?}");
    assert_eq!(answers.last().unwrap(), "221 bye");
    eventually("the two mails", || lines(&vigia, "/in/email").len() == 2);
    let mails = lines(&vigia, "/in/email");
    assert!(mails[0].contains(r#""state":"triggered","object":"disk full on db-1""#) && mails[0].contains(r#""body":"/var is at 97%""#) && mails[0].contains(r#""from":"Nagios <nagios@tool.local>""#), "{}", mails[0]);
    assert!(mails[1].contains(r#""state":"recovered","object":"disk full on db-1""#), "{}", mails[1]);

    // Linhas novas no arquivo: só a que interessa segue; a que já estava lá não é novidade.
    {
        let mut f = std::fs::OpenOptions::new().append(true).open(&log_file).unwrap();
        f.write_all(b"2026-12-04 INFO all good\n2026-12-04 ERROR \"disk\" failed\n").unwrap();
    }
    eventually("the line that matters", || lines(&vigia, "/in/arquivo").len() == 1);
    let line = &lines(&vigia, "/in/arquivo")[0];
    assert!(line.contains(r#""line":"2026-12-04 ERROR \"disk\" failed""#) && line.contains(r#""severity":"crit""#) && line.contains(r#""match":"ERROR""#) && line.contains("app.log"), "{line}");

    // O sinal de vida sai logo ao subir, com os contadores.
    eventually("the heartbeat", || !lines(&vigia, "/in/coletor").is_empty());
    let beat = &lines(&vigia, "/in/coletor")[0];
    assert!(beat.contains(r#""type":"collector_heartbeat","collector":"teste""#) && beat.contains(r#""version":""#) && beat.contains(r#""queued_bytes":"#), "{beat}");
    for (path, auth, _) in &vigia.lock().unwrap().got {
        let want = match path.as_str() {
            "/in/email" => "Bearer vgk_mail",
            "/in/arquivo" => "Bearer vgk_file",
            _ => "Bearer vgk_beat",
        };
        assert_eq!(auth, want, "{path}");
    }
    running.stop();

    // Parado e de volta: as linhas escritas enquanto estava fora seguem, e nenhuma se repete.
    {
        let mut f = std::fs::OpenOptions::new().append(true).open(&log_file).unwrap();
        f.write_all(b"ERROR while it was away\n").unwrap();
    }
    cfg.heartbeat = None;
    let again = run::start(&cfg, http(&url), Arc::new(|_: &str| {})).unwrap();
    eventually("the line written while it was away", || lines(&vigia, "/in/arquivo").len() == 2);
    assert!(lines(&vigia, "/in/arquivo")[1].contains("while it was away"));
    again.stop();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn the_collector_goes_out_through_a_proxy() {
    // Um proxy de mentira: para HTTP, o cliente lhe pede o endereço inteiro do destino.
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_url = format!("http://{}", proxy.local_addr().unwrap());
    let asked = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen = asked.clone();
    std::thread::spawn(move || {
        for stream in proxy.incoming().flatten() {
            let mut reader = BufReader::new(stream);
            let mut first = String::new();
            let _ = reader.read_line(&mut first);
            let mut length = 0usize;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = v.trim().parse().unwrap_or(0);
                }
            }
            let mut body = vec![0u8; length];
            let _ = reader.read_exact(&mut body);
            seen.lock().unwrap().push(first.trim_end().to_string());
            let mut stream: TcpStream = reader.into_inner();
            let _ = write!(stream, "HTTP/1.1 202 X\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}");
        }
    });
    let dir = temp("proxy");
    // O destino não existe: se o pedido chega, é porque passou pelo proxy.
    let mut cfg = Config::bare("http://vigia.invalid:8080/api", &dir);
    cfg.syslog = Some(Input { udp: "127.0.0.1:0".parse().ok(), tcp: None, source: "syslog".into(), key: "k".into() });
    let through = Arc::new(sink::Http::new(&cfg.vigia, Some(&proxy_url), None).unwrap());
    let running = run::start(&cfg, through, Arc::new(|_: &str| {})).unwrap();
    UdpSocket::bind("127.0.0.1:0").unwrap().send_to(b"<27>Oct 11 22:14:15 h app: via proxy", running.syslog_udp.unwrap()).unwrap();
    eventually("the request at the proxy", || !asked.lock().unwrap().is_empty());
    assert_eq!(asked.lock().unwrap()[0], "POST http://vigia.invalid:8080/api/in/syslog HTTP/1.1");
    eventually("the event to be counted as sent", || running.stats.sent.load(Ordering::Relaxed) == 1);
    running.stop();
    std::fs::remove_dir_all(dir).unwrap();
}

/// Roda o `snmptrap` do net-snmp, o emissor que quase todo equipamento Linux usa.
fn snmptrap(args: &[&str], to: std::net::SocketAddr) -> bool {
    let mut all: Vec<String> = args.iter().map(|a| a.to_string()).collect();
    all.push(to.to_string());
    // sem tempo de atividade explícito, e um linkDown na interface 7
    all.extend(["", "1.3.6.1.6.3.1.1.5.3", "1.3.6.1.2.1.2.2.1.1.7", "i", "7"].map(String::from));
    std::process::Command::new("snmptrap").args(&all).output().map(|o| o.status.success()).unwrap_or(false)
}

#[test]
fn traps_from_a_real_sender_are_read_in_every_version() {
    // O Windows tem um snmptrap.exe próprio, que é outro programa: só serve o do net-snmp.
    let version = std::process::Command::new("snmptrap").arg("-V").output().map(|o| format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))).unwrap_or_default();
    if !version.contains("NET-SNMP") {
        eprintln!("skipped: no snmptrap of net-snmp on this machine");
        return;
    }
    use vigia_coletor::usm::{Auth, Privacy, User};
    let (url, vigia) = vigia();
    let dir = temp("real-snmp");
    let logged = Arc::new(Mutex::new(Vec::<String>::new()));
    let log = logged.clone();
    let mut cfg = config(&url, &dir);
    cfg.syslog = None;
    cfg.snmp_users = vec![
        User::new("cifrado", Some((Auth::Sha1, "authpass123")), Some((Privacy::Aes128, "privpass123"))).unwrap(),
        User::new("antigo", Some((Auth::Md5, "authpass123")), Some((Privacy::Des, "privpass123"))).unwrap(),
        User::new("assinado", Some((Auth::Sha1, "authpass123")), None).unwrap(),
        User::new("aberto", None, None).unwrap(),
    ];
    let running = run::start(&cfg, http(&url), Arc::new(move |l: &str| log.lock().unwrap().push(l.to_string()))).unwrap();
    let to = running.snmp_udp.unwrap();
    let engine = ["-e", "0x8000000001020304"];
    let sent = [
        ("2c", snmptrap(&["-v", "2c", "-c", "public"], to)),
        ("3 SHA+AES", snmptrap(&[&["-v", "3"], &engine[..], &["-u", "cifrado", "-a", "SHA", "-A", "authpass123", "-x", "AES", "-X", "privpass123", "-l", "authPriv"]].concat(), to)),
        ("3 MD5+DES", snmptrap(&[&["-v", "3"], &engine[..], &["-u", "antigo", "-a", "MD5", "-A", "authpass123", "-x", "DES", "-X", "privpass123", "-l", "authPriv"]].concat(), to)),
        ("3 SHA only", snmptrap(&[&["-v", "3"], &engine[..], &["-u", "assinado", "-a", "SHA", "-A", "authpass123", "-l", "authNoPriv"]].concat(), to)),
        ("3 open", snmptrap(&[&["-v", "3"], &engine[..], &["-u", "aberto", "-l", "noAuthNoPriv"]].concat(), to)),
    ];
    for (what, ok) in sent {
        assert!(ok, "snmptrap could not send {what}");
    }
    eventually("the five traps", || lines(&vigia, "/in/rede").len() == 5);
    let got = lines(&vigia, "/in/rede");
    for line in &got {
        assert!(line.contains(r#""trap":"linkDown","object":"link","state":"triggered""#) && line.contains(r#""if_index":7"#), "{line}");
    }
    assert_eq!(got.iter().filter(|l| l.contains(r#""version":"3""#)).count(), 4);
    assert_eq!(got.iter().filter(|l| l.contains(r#""version":"2c""#)).count(), 1);
    assert!(got.iter().all(|l| !l.contains("authpass123") && !l.contains("privpass123") && !l.contains("public")));
    assert!(logged.lock().unwrap().is_empty(), "{:?}", logged.lock().unwrap());

    // Quem erra a senha, quem não é conhecido e quem manda com menos segurança do que tem: recusados.
    let refused = [
        snmptrap(&[&["-v", "3"], &engine[..], &["-u", "cifrado", "-a", "SHA", "-A", "wrongpass123", "-x", "AES", "-X", "privpass123", "-l", "authPriv"]].concat(), to),
        snmptrap(&[&["-v", "3"], &engine[..], &["-u", "cifrado", "-a", "SHA", "-A", "authpass123", "-x", "AES", "-X", "wrongpass123", "-l", "authPriv"]].concat(), to),
        snmptrap(&[&["-v", "3"], &engine[..], &["-u", "estranho", "-l", "noAuthNoPriv"]].concat(), to),
        snmptrap(&[&["-v", "3"], &engine[..], &["-u", "cifrado", "-a", "SHA", "-A", "authpass123", "-l", "authNoPriv"]].concat(), to),
    ];
    assert!(refused.iter().all(|ok| *ok), "snmptrap could not send");
    eventually("the four refusals", || running.stats.malformed.load(Ordering::Relaxed) == 4);
    assert_eq!(lines(&vigia, "/in/rede").len(), 5, "a refused trap was sent on");
    // A contagem sobe antes de a linha ser escrita: espera-se pela linha.
    for want in ["authentication is wrong", "privacy password may be wrong", "user that is not known", "less security than its user has"] {
        eventually(want, || logged.lock().unwrap().iter().any(|l| l.contains(want)));
    }
    running.stop();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn the_output_of_a_command_becomes_events() {
    let (url, vigia) = vigia();
    let dir = temp("exec");
    let mut cfg = Config::bare(&url, &dir);
    cfg.name = "teste".into();
    // Um comando que escreve três linhas e fica no ar, como um que acompanha um log.
    let command = if cfg!(windows) { r#"echo {"id": 7036, "message": "service stopped"}& echo plain failed line& echo noise& ping -n 600 127.0.0.1 > nul"# } else { r#"echo '{"id": 7036, "message": "service stopped"}'; echo 'plain failed line'; echo noise; sleep 600"# };
    cfg.execs = vec![vigia_coletor::config::ExecInput { name: "eventos".into(), command: command.into(), matches: vec!["stopped".into(), "FAILED".into()], excludes: vec![], severity: "warning".into(), source: "comando".into(), key: "vgk_exec".into() }];
    let started = Instant::now();
    let running = run::start(&cfg, http(&url), Arc::new(|_: &str| {})).unwrap();
    eventually("the two lines that matter", || lines(&vigia, "/in/comando").len() == 2);
    let got = lines(&vigia, "/in/comando");
    assert!(got[0].contains(r#""command":"eventos""#) && got[0].contains(r#""data":{"id": 7036, "message": "service stopped"}"#) && got[0].contains(r#""match":"stopped""#), "{}", got[0]);
    assert!(got[1].contains(r#""line":"plain failed line""#) && got[1].contains(r#""severity":"warning""#), "{}", got[1]);
    assert_eq!(vigia.lock().unwrap().got[0].1, "Bearer vgk_exec");
    assert_eq!(running.stats.filtered.load(Ordering::Relaxed), 1);
    // Parar o coletor mata o comando: não espera os dez minutos dele.
    running.stop();
    assert!(started.elapsed() < Duration::from_secs(60), "stopping waited for the command");
    std::fs::remove_dir_all(dir).unwrap();
}

/// Um Prometheus de mentira: um alerta disparando, a CPU de um alvo e o alvo.
fn prometheus() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream);
            let mut first = String::new();
            let _ = reader.read_line(&mut first);
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
            }
            let target = first.split(' ').nth(1).unwrap_or("").to_string();
            let data = match target.split('?').next().unwrap_or("") {
                "/api/v1/alerts" => r#"{"alerts":[{"labels":{"alertname":"TaxaDeErroAlta","severity":"critical","instance":"app-0:9100"},"annotations":{},"state":"firing","activeAt":"2026-12-01T10:00:00Z","value":"1"}]}"#,
                "/api/v1/rules" => r#"{"groups":[{"name":"app","rules":[{"name":"TaxaDeErroAlta","type":"alerting"}]}]}"#,
                "/api/v1/targets" => r#"{"activeTargets":[{"labels":{"instance":"app-0:9100","job":"node"},"scrapeUrl":"http://10.0.0.10:9100/metrics","health":"up"}]}"#,
                _ if target.contains("node_cpu") => r#"{"resultType":"vector","result":[{"metric":{"instance":"app-0:9100"},"value":[1764583200,"12.5"]}]}"#,
                _ => r#"{"resultType":"vector","result":[]}"#,
            };
            let answer = format!(r#"{{"status":"success","data":{data}}}"#);
            let mut stream: TcpStream = reader.into_inner();
            let _ = write!(stream, "HTTP/1.1 200 X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}", answer.len());
        }
    });
    url
}

#[test]
fn a_tool_the_customer_has_is_read_and_its_alerts_go_to_its_own_source() {
    let (url, vigia) = vigia();
    let dir = temp("pull");
    let mut cfg = Config::bare(&url, &dir);
    cfg.name = "teste".into();
    let input = |source: &str| Input { udp: None, tcp: None, source: source.into(), key: "vgk_pull".into() };
    cfg.pulls = vec![vigia_coletor::config::Pull {
        name: "pull-1".into(), tool: vigia_coletor::config::Tool::Prometheus, url: prometheus(), token: None, user: None, passhash: None,
        api_key: None, app_key: None, ca_pem: None, state_every: 60, metrics_every: 300, inventory_every: 3600,
        alerts: input("alertmanager"), facts: input("observacao"),
    }];
    let running = run::start(&cfg, http(&url), Arc::new(|_: &str| {})).unwrap();
    eventually("the alert, the sample and the inventory", || lines(&vigia, "/in/alertmanager").len() == 1 && lines(&vigia, "/in/observacao").len() == 2);
    let alert = &lines(&vigia, "/in/alertmanager")[0];
    assert!(alert.contains(r#""status":"firing""#) && alert.contains(r#""alertname":"TaxaDeErroAlta""#) && alert.contains(r#""fingerprint":""#), "{alert}");
    let facts = lines(&vigia, "/in/observacao");
    assert!(facts.iter().any(|f| f.contains(r#""type":"metric.sample""#) && f.contains(r#""metric":"cpu_percent""#) && f.contains(r#""value":12.5"#)), "{facts:?}");
    assert!(facts.iter().any(|f| f.contains(r#""type":"tool.inventory""#)), "{facts:?}");
    running.stop();
    // o que estava aberto ficou em disco, para o próximo ciclo dizer só o que mudou
    assert!(std::fs::read_to_string(dir.join("pull-1.state.json")).unwrap().contains("TaxaDeErroAlta"));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn observations_keep_their_time_when_the_spool_is_replayed() {
    let (url, vigia) = vigia();
    let dir = temp("observations-replay");
    let observation = r#"{"type":"printer.status","schema_version":1,"resource_id":"lab-printer","observed_at":"2026-12-05T00:30:00Z","ttl_seconds":90,"status":"ok"}"#;
    let (produce, idle) = if cfg!(windows) {
        (format!("echo {observation}& ping -n 600 127.0.0.1 > nul"), "ping -n 600 127.0.0.1 > nul")
    } else {
        (format!("echo '{observation}'; sleep 600"), "sleep 600")
    };
    let mut cfg = Config::bare(&url, &dir);
    cfg.execs.push(vigia_coletor::config::ExecInput {
        name: "sonda".into(),
        command: produce,
        matches: Vec::new(),
        excludes: vec![],
        severity: "info".into(),
        source: "observability".into(),
        key: "lab-key".into(),
    });
    vigia.lock().unwrap().answers = vec![503; 200];
    let running = run::start(&cfg, http(&url), Arc::new(|_: &str| {})).unwrap();
    eventually("the receiver rejected delivery", || vigia.lock().unwrap().answers.len() < 200);
    running.stop();
    assert!(lines(&vigia, "/in/observability").is_empty());

    vigia.lock().unwrap().answers.clear();
    cfg.execs[0].command = idle.into();
    let running = run::start(&cfg, http(&url), Arc::new(|_: &str| {})).unwrap();
    eventually("the observation replayed after restart", || lines(&vigia, "/in/observability").len() == 1);
    let got = lines(&vigia, "/in/observability");
    assert!(got[0].contains(&format!("\"data\":{observation}")), "{}", got[0]);
    assert!(got[0].contains(r#""kind":"exec""#) && got[0].contains(r#""command":"sonda""#));
    running.stop();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn the_collector_is_told_what_to_do_from_afar() {
    use vigia_coletor::manage::Manager;
    let (url, vigia) = vigia();
    let dir = temp("managed");
    // Os padrões desligados no arquivo da máquina: sem isso, este coletor rodaria, junto do que
    // lhe dizem, o sinal de vida, as medidas e a descoberta da rede de quem roda o teste.
    let local = format!("vigia = {url}\nname = dc-sp\ndir = {}\ncollector.key = vgk_col\ncollector.every = 5\nheartbeat = no\nhost_metrics = no\nhost_inventory = no\ndiscovery = no\n", dir.display());
    let said = Arc::new(Mutex::new(Vec::<String>::new()));
    let start = |said: &Arc<Mutex<Vec<String>>>| {
        let (said, client) = (said.clone(), http(&url));
        Manager::start(&local, Box::new(|_| None), client.clone(), client, Arc::new(move |line: &str| said.lock().unwrap().push(line.to_string()))).unwrap()
    };
    let syslog = |manager: &Manager, text: &str| {
        let to = manager.running().unwrap().syslog_udp.unwrap();
        UdpSocket::bind("127.0.0.1:0").unwrap().send_to(format!("<27>Oct 11 22:14:15 host app: {text}").as_bytes(), to).unwrap();
    };
    let last = |v: &Arc<Mutex<Vigia>>| v.lock().unwrap().reports.last().cloned().unwrap_or_default();

    // Sobe sem entrada nenhuma. O vigia ainda não o conhece: fica como está, e diz por quê uma vez.
    let mut manager = start(&said);
    assert!(manager.running().unwrap().syslog_udp.is_none() && manager.applied() == 0);
    manager.sync();
    manager.sync();
    assert_eq!(said.lock().unwrap().iter().filter(|l| l.contains("could not report in") && l.contains("401")).count(), 1, "{:?}", said.lock().unwrap());

    // Dito o que fazer, passa a fazer, com a chave dele valendo para a entrada.
    vigia.lock().unwrap().told = Some((1, "# de longe\nsyslog.udp = 127.0.0.1:0\nsyslog.source = syslog\n".into()));
    manager.sync();
    assert_eq!((manager.applied(), manager.error()), (1, ""));
    assert!(last(&vigia).starts_with("/collectors/dc-sp/sync Bearer vgk_col {\"app_version\":\"") && last(&vigia).contains("\"applied\":0,"), "{}", last(&vigia));
    syslog(&manager, "first");
    eventually("the first message", || lines(&vigia, "/in/syslog").len() == 1);
    assert_eq!(vigia.lock().unwrap().got[0].1, "Bearer vgk_col");
    eventually("the message counted as sent", || manager.status().contains("\"sent\":1,"));
    manager.sync();
    assert!(last(&vigia).contains("\"applied\":1,\"received\":1,\"sent\":1,\"dropped\":0,\"queued_bytes\":0"), "{}", last(&vigia));

    // O que a máquina não deixa, o que não se lê e o que é dela são recusados: segue como estava.
    for (version, config, why) in [
        (2, "exec.1.command = id", "running commands is not allowed from afar"),
        (3, "file.1.path = /etc/passwd", "reading files is not allowed from afar"),
        (4, "syslog.udp = nowhere", "is not an address"),
        (5, "syslog.udp = 127.0.0.1:0\nvigia = http://elsewhere", "this machine's own file"),
        (6, "syslog.udp = 127.0.0.1:0\ncollector.allow = exec", "this machine's own file"),
    ] {
        vigia.lock().unwrap().told = Some((version, config.into()));
        manager.sync();
        assert!(manager.applied() == 1 && manager.error().starts_with(&format!("version {version}: ")) && manager.error().contains(why), "{}", manager.error());
        // Dito ao vigia na vez seguinte, e a versão que falhou não é tentada de novo.
        let logged = said.lock().unwrap().len();
        manager.sync();
        assert!(last(&vigia).contains("\"applied\":1,\"error\":\"version") && said.lock().unwrap().len() == logged, "{}", last(&vigia));
    }
    syslog(&manager, "second");
    eventually("still listening as before", || lines(&vigia, "/in/syslog").len() == 2);

    // Uma versão nova e boa troca o que roda, e a contagem não volta a zero.
    vigia.lock().unwrap().told = Some((7, "syslog.udp = 127.0.0.1:0\nsyslog.source = rede\n".into()));
    manager.sync();
    assert_eq!((manager.applied(), manager.error()), (7, ""));
    syslog(&manager, "third");
    eventually("the message at the new source", || lines(&vigia, "/in/rede").len() == 1);
    eventually("three counted", || manager.status().contains("\"received\":3,\"sent\":3,"));
    manager.stop();

    // Ao subir de novo, com o vigia fora, roda o que ouviu por último.
    vigia.lock().unwrap().told = None;
    let manager = start(&said);
    assert_eq!(manager.applied(), 7);
    assert_eq!(manager.config().syslog.as_ref().unwrap().source, "rede");
    syslog(&manager, "fourth");
    eventually("the message after the restart", || lines(&vigia, "/in/rede").len() == 2);
    manager.stop();

    // E um arquivo guardado que a máquina já não aceita é deixado de lado.
    std::fs::write(dir.join("remote.conf"), "# version 9\nexec.1.command = id\n").unwrap();
    let manager = start(&said);
    assert!(manager.applied() == 0 && manager.running().unwrap().syslog_udp.is_none());
    assert!(said.lock().unwrap().iter().any(|l| l.contains("version 9") && l.contains("is not used")));
    manager.stop();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn v3_informs_from_a_real_sender_are_answered() {
    let version = std::process::Command::new("snmpinform").arg("-V").output().map(|o| format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))).unwrap_or_default();
    if !version.contains("NET-SNMP") {
        eprintln!("skipped: no snmpinform of net-snmp on this machine");
        return;
    }
    use vigia_coletor::usm::{Auth, Privacy, User};
    let (url, vigia) = vigia();
    let dir = temp("real-inform");
    let mut cfg = config(&url, &dir);
    cfg.syslog = None;
    cfg.snmp_users = vec![
        User::new("cifrado", Some((Auth::Sha1, "authpass123")), Some((Privacy::Aes128, "privpass123"))).unwrap(),
        User::new("forte", Some((Auth::Sha256, "authpass123")), Some((Privacy::Aes128, "privpass123"))).unwrap(),
        User::new("antigo", Some((Auth::Md5, "authpass123")), Some((Privacy::Des, "privpass123"))).unwrap(),
        User::new("assinado", Some((Auth::Sha1, "authpass123")), None).unwrap(),
        User::new("aberto", None, None).unwrap(),
    ];
    let running = run::start(&cfg, http(&url), Arc::new(|_: &str| {})).unwrap();
    let to = running.snmp_udp.unwrap();
    // O snmpinform pergunta primeiro quem o coletor é, acerta o relógio, manda o INFORM e
    // espera a resposta: só termina bem se a recebeu e a aceitou.
    let inform = |args: &[&str]| {
        let all: Vec<String> = ["-r", "1", "-t", "3"].iter().chain(args).map(|a| a.to_string()).chain([format!("udp:{to}"), "42".into(), "1.3.6.1.6.3.1.1.5.3".into(), "1.3.6.1.2.1.2.2.1.1.7".into(), "i".into(), "7".into()]).collect();
        let out = std::process::Command::new("snmpinform").args(&all).output().unwrap();
        (out.status.success(), String::from_utf8_lossy(&out.stderr).to_string())
    };
    let sent = [
        ("SHA+AES", inform(&["-v", "3", "-u", "cifrado", "-a", "SHA", "-A", "authpass123", "-x", "AES", "-X", "privpass123", "-l", "authPriv"])),
        ("SHA-256+AES", inform(&["-v", "3", "-u", "forte", "-a", "SHA-256", "-A", "authpass123", "-x", "AES", "-X", "privpass123", "-l", "authPriv"])),
        ("MD5+DES", inform(&["-v", "3", "-u", "antigo", "-a", "MD5", "-A", "authpass123", "-x", "DES", "-X", "privpass123", "-l", "authPriv"])),
        ("SHA only", inform(&["-v", "3", "-u", "assinado", "-a", "SHA", "-A", "authpass123", "-l", "authNoPriv"])),
        ("open", inform(&["-v", "3", "-u", "aberto", "-l", "noAuthNoPriv"])),
    ];
    // Um net-snmp montado sem DES ou sem SHA-2 recusa a própria linha de comando: não é o coletor.
    let mut answered = 0;
    for (what, (ok, said)) in &sent {
        if said.contains("Invalid") || said.contains("nvalid authentication protocol") || said.contains("nvalid privacy protocol") {
            eprintln!("skipped {what}: this net-snmp does not have it: {said}");
            continue;
        }
        assert!(ok, "the INFORM with {what} was not answered: {said}");
        answered += 1;
    }
    assert!(answered >= 3, "too few combinations could be tried: {sent:?}");
    eventually("every INFORM as an event", || lines(&vigia, "/in/rede").len() == answered);
    assert!(lines(&vigia, "/in/rede").iter().all(|l| l.contains(r#""version":"3""#) && l.contains("linkDown")), "{:?}", lines(&vigia, "/in/rede"));
    // Quem pergunta quem o coletor é não conta como evento, nem como erro.
    assert_eq!((running.stats.received.load(Ordering::Relaxed), running.stats.malformed.load(Ordering::Relaxed)), (answered as u64, 0));
    // Com a senha errada não há resposta: o snmpinform desiste.
    let (ok, _) = inform(&["-v", "3", "-u", "cifrado", "-a", "SHA", "-A", "wrongpass123", "-x", "AES", "-X", "privpass123", "-l", "authPriv"]);
    assert!(!ok, "an INFORM with the wrong password was answered");
    assert_eq!(lines(&vigia, "/in/rede").len(), answered);
    running.stop();
    // O identificador fica guardado, e a contagem de subidas anda.
    let saved = std::fs::read_to_string(dir.join("snmp.engine")).unwrap();
    assert!(saved.starts_with("8000000005") && saved.trim_end().ends_with(" 1"), "{saved}");
    let again = run::start(&cfg, http(&url), Arc::new(|_: &str| {})).unwrap();
    again.stop();
    let after = std::fs::read_to_string(dir.join("snmp.engine")).unwrap();
    assert_eq!((&after[..26], after.trim_end().ends_with(" 2")), (&saved[..26], true), "{after}");
    std::fs::remove_dir_all(dir).unwrap();
}

#[cfg(feature = "tls")]
mod under_tls {
    use super::*;
    use rustls::pki_types::{CertificateDer, ServerName};

    const CERT: &str = include_str!("tls/cert.pem");
    const KEY: &str = include_str!("tls/key.pem");

    /// Um cliente TLS de verdade, que só confia no certificado de teste.
    fn client(stream: TcpStream) -> rustls::StreamOwned<rustls::ClientConnection, TcpStream> {
        let mut roots = rustls::RootCertStore::empty();
        for der in sink::certificates(CERT).unwrap() {
            roots.add(CertificateDer::from(der)).unwrap();
        }
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider)).with_safe_default_protocol_versions().unwrap().with_root_certificates(roots).with_no_client_auth();
        let session = rustls::ClientConnection::new(Arc::new(config), ServerName::try_from("localhost").unwrap()).unwrap();
        rustls::StreamOwned::new(session, stream)
    }

    fn secured(url: &str, dir: &PathBuf) -> Config {
        let any = "127.0.0.1:0".parse().ok();
        let mut c = Config::bare(url, dir);
        c.name = "teste".into();
        c.tls = Some(vigia_coletor::config::Tls { cert_pem: CERT.into(), key_pem: KEY.into(), client_ca_pem: None });
        c.syslog = Some(Input { udp: None, tcp: None, source: "syslog".into(), key: "vgk_sys".into() });
        c.syslog_tls = any;
        c.email = Some(Input { udp: None, tcp: any, source: "email".into(), key: "vgk_mail".into() });
        c
    }

    #[test]
    fn syslog_arrives_under_tls() {
        let (url, vigia) = vigia();
        let dir = temp("syslog-tls");
        let running = run::start(&secured(&url, &dir), http(&url), Arc::new(|_: &str| {})).unwrap();
        let to = running.syslog_tls.unwrap();
        let mut tls = client(TcpStream::connect(to).unwrap());
        // Como a RFC 5425 manda: cada mensagem com o tamanho à frente.
        let one = "<27>1 2026-12-04T10:00:00Z fw-01 ipsec - - - tunnel down under tls";
        tls.write_all(format!("{} {one}{} {one} again", one.len(), one.len() + 6).as_bytes()).unwrap();
        tls.flush().unwrap();
        eventually("both messages", || lines(&vigia, "/in/syslog").len() == 2);
        assert!(lines(&vigia, "/in/syslog")[1].contains("tunnel down under tls again"));
        tls.conn.send_close_notify();
        let _ = tls.flush();
        drop(tls);
        // Quem fala às claras na porta de TLS não é ouvido, e não derruba nada.
        let mut plain = TcpStream::connect(to).unwrap();
        plain.write_all(b"<27>Oct 11 22:14:15 host app: in the clear\n").unwrap();
        drop(plain);
        let mut tls = client(TcpStream::connect(to).unwrap());
        tls.write_all(b"<27>Oct 11 22:14:15 host app: third\n").unwrap();
        tls.flush().unwrap();
        eventually("the third message", || lines(&vigia, "/in/syslog").len() == 3);
        assert!(!lines(&vigia, "/in/syslog").iter().any(|l| l.contains("in the clear")));
        drop(tls);
        eventually("the connections closed", || running.stats.connections.load(Ordering::Relaxed) == 0);
        running.stop();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn with_client_authorities_only_who_shows_a_certificate_gets_in() {
        let (url, vigia) = vigia();
        let dir = temp("syslog-mtls");
        let mut cfg = secured(&url, &dir);
        // A autoridade dos clientes é o próprio certificado de teste: só ele mesmo entra.
        cfg.tls.as_mut().unwrap().client_ca_pem = Some(CERT.into());
        let running = run::start(&cfg, http(&url), Arc::new(|_: &str| {})).unwrap();
        let to = running.syslog_tls.unwrap();
        // Sem certificado, o aperto de mãos é recusado.
        let mut anonymous = client(TcpStream::connect(to).unwrap());
        let _ = anonymous.write_all(b"<27>Oct 11 22:14:15 host app: with no certificate\n").and_then(|_| anonymous.flush());
        let mut answer = [0u8; 16];
        let _ = anonymous.get_ref().set_read_timeout(Some(Duration::from_secs(5)));
        assert!(anonymous.read(&mut answer).is_err(), "a client with no certificate was let in");
        // Com o certificado que a autoridade conhece, a mensagem entra.
        let mut roots = rustls::RootCertStore::empty();
        for der in sink::certificates(CERT).unwrap() {
            roots.add(CertificateDer::from(der)).unwrap();
        }
        let certs: Vec<CertificateDer<'static>> = sink::certificates(CERT).unwrap().into_iter().map(CertificateDer::from).collect();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(vigia_coletor::tls::private_key(KEY).unwrap().1.into());
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider)).with_safe_default_protocol_versions().unwrap().with_root_certificates(roots).with_client_auth_cert(certs, key).unwrap();
        let mut known = rustls::StreamOwned::new(rustls::ClientConnection::new(Arc::new(config), ServerName::try_from("localhost").unwrap()).unwrap(), TcpStream::connect(to).unwrap());
        known.write_all(b"<27>Oct 11 22:14:15 host app: with a certificate\n").unwrap();
        known.flush().unwrap();
        eventually("the message of who showed a certificate", || lines(&vigia, "/in/syslog").len() == 1);
        assert!(lines(&vigia, "/in/syslog")[0].contains("with a certificate"));
        drop(known);
        running.stop();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn email_arrives_after_starttls() {
        let (url, vigia) = vigia();
        let dir = temp("smtp-tls");
        let running = run::start(&secured(&url, &dir), http(&url), Arc::new(|_: &str| {})).unwrap();
        let to = running.email_smtp.unwrap();
        let mut plain = BufReader::new(TcpStream::connect(to).unwrap());
        let mut line = String::new();
        let mut hear = |from: &mut dyn BufRead| {
            line.clear();
            from.read_line(&mut line).unwrap();
            line.trim_end().to_string()
        };
        assert_eq!(hear(&mut plain), "220 vigia-coletor");
        plain.get_mut().write_all(b"EHLO tool.local\r\n").unwrap();
        assert_eq!((hear(&mut plain), hear(&mut plain)), ("250-vigia-coletor".to_string(), "250 STARTTLS".to_string()));
        // O que é dito às claras antes do TLS não vale depois dele.
        plain.get_mut().write_all(b"MAIL FROM:<before@tool.local>\r\n").unwrap();
        assert_eq!(hear(&mut plain), "250 ok");
        plain.get_mut().write_all(b"STARTTLS\r\n").unwrap();
        assert_eq!(hear(&mut plain), "220 go ahead");
        let mut tls = BufReader::new(client(plain.into_inner()));
        tls.get_mut().write_all(b"EHLO tool.local\r\n").unwrap();
        // sob TLS, o STARTTLS não é oferecido de novo
        assert_eq!(hear(&mut tls), "250 vigia-coletor");
        tls.get_mut().write_all(b"RCPT TO:<noc@acme.com>\r\n").unwrap();
        assert_eq!(hear(&mut tls), "503 MAIL first");
        for (say, want) in [("MAIL FROM:<nagios@tool.local>", "250 ok"), ("RCPT TO:<noc@acme.com>", "250 ok"), ("DATA", "354 end with a dot on a line by itself"), ("Subject: PROBLEM: db-01 is DOWN\r\n\r\nunder tls\r\n.", "250 kept"), ("QUIT", "221 bye")] {
            tls.get_mut().write_all(format!("{say}\r\n").as_bytes()).unwrap();
            assert_eq!(hear(&mut tls), want, "{say}");
        }
        eventually("the message", || lines(&vigia, "/in/email").len() == 1);
        let got = &lines(&vigia, "/in/email")[0];
        assert!(got.contains("PROBLEM: db-01 is DOWN") && got.contains("nagios@tool.local") && !got.contains("before@tool.local"), "{got}");
        running.stop();
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn only_who_may_send_is_heard_and_not_more_than_allowed() {
    use vigia_coletor::guard::Allow;
    let (url, vigia) = vigia();
    let dir = temp("guard");
    let mut cfg = config(&url, &dir);
    cfg.syslog_rate = 5;
    cfg.syslog_drop = vec!["keepalive".into()];
    // A porta de traps só aceita de outra rede: daqui, nada entra.
    cfg.snmp_allow = Allow::parse("10.99.0.0/16").unwrap();
    let running = run::start(&cfg, http(&url), Arc::new(|_: &str| {})).unwrap();
    let from = UdpSocket::bind("127.0.0.1:0").unwrap();
    from.send_to(&link_down(), running.snmp_udp.unwrap()).unwrap();
    eventually("the trap refused at the door", || running.stats.denied.load(Ordering::Relaxed) == 1);
    // Uma rajada de quarenta: passam as cinco do teto, e a que tem a palavra a largar não segue.
    from.send_to(b"<27>Oct 11 22:14:15 fw-01 app: KeepAlive from the peer", running.syslog_udp.unwrap()).unwrap();
    for i in 0..40 {
        from.send_to(format!("<27>Oct 11 22:14:15 fw-01 app: burst {i}").as_bytes(), running.syslog_udp.unwrap()).unwrap();
    }
    eventually("the burst counted", || running.stats.received.load(Ordering::Relaxed) == 41);
    // O teto enche com o tempo: numa máquina lenta a rajada dura o bastante para passar mais
    // uma ou duas. O que se confere é que quase tudo foi largado, e que a conta fecha.
    // `received` sobe antes de o teto decidir: lê-se `limited` só quando a conta fecha.
    eventually("what passed, sent", || running.stats.sent.load(Ordering::Relaxed) + running.stats.limited.load(Ordering::Relaxed) == 40);
    let limited = running.stats.limited.load(Ordering::Relaxed);
    assert!((30..=36).contains(&limited), "limited {limited}");
    assert_eq!(running.stats.filtered.load(Ordering::Relaxed), 1);
    let got = lines(&vigia, "/in/syslog");
    assert_eq!(got.len() as u64, 40 - limited);
    assert!(got.iter().all(|l| l.contains("burst") && l.contains(r#","dup":""#)), "{got:?}");
    assert!(lines(&vigia, "/in/rede").is_empty());
    running.stop();

    // Dois coletores que recebem a mesma mensagem dão a ela o mesmo identificador.
    let other = temp("guard-2");
    let mut second = config(&url, &other);
    second.name = "outro".into();
    let (a, b) = (run::start(&config(&url, &dir), http(&url), Arc::new(|_: &str| {})).unwrap(), run::start(&second, http(&url), Arc::new(|_: &str| {})).unwrap());
    for to in [a.syslog_udp.unwrap(), b.syslog_udp.unwrap()] {
        from.send_to(b"<27>Oct 11 22:14:15 fw-01 app: to both", to).unwrap();
    }
    eventually("both copies", || lines(&vigia, "/in/syslog").iter().filter(|l| l.contains("to both")).count() == 2);
    let copies: Vec<String> = lines(&vigia, "/in/syslog").into_iter().filter(|l| l.contains("to both")).collect();
    let id = |l: &str| l.split(r#""dup":""#).nth(1).unwrap()[..24].to_string();
    assert_eq!(id(&copies[0]), id(&copies[1]));
    assert!(copies.iter().any(|l| l.contains(r#""collector":"outro""#)) && copies.iter().any(|l| l.contains(r#""collector":"teste""#)));
    a.stop();
    b.stop();
    std::fs::remove_dir_all(dir).unwrap();
    std::fs::remove_dir_all(other).unwrap();
}

/// A chave de lançamento de mentira dos testes: a privada fica aqui, a pública vai para o
/// `collector.update_key_file` da máquina.
#[cfg(unix)]
fn release_key(seed: u8) -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
}

#[cfg(unix)]
fn base64(bytes: &[u8]) -> String {
    const ABC: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk.iter().enumerate().fold(0u32, |n, (i, b)| n | (*b as u32) << (16 - 8 * i));
        for i in 0..4 {
            out.push(if i <= chunk.len() { ABC[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    out
}

#[cfg(unix)]
fn sign(seed: u8, bytes: &[u8]) -> Vec<u8> {
    use ed25519_dalek::Signer;
    release_key(seed).sign(bytes).to_bytes().to_vec()
}

/// Escreve a pública da chave de teste num arquivo, como a máquina a daria.
#[cfg(unix)]
fn public_key_file(dir: &std::path::Path, seed: u8) -> PathBuf {
    let path = dir.join("lancamento.pub");
    std::fs::write(&path, base64(&release_key(seed).verifying_key().to_bytes()) + "\n").unwrap();
    path
}

#[cfg(unix)]
#[test]
fn the_program_is_replaced_by_the_one_on_offer_when_the_machine_allows() {
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::PermissionsExt;
    use vigia_coletor::manage::Manager;
    let (url, vigia) = vigia();
    let dir = temp("update");
    std::fs::create_dir_all(&dir).unwrap();
    let key_file = public_key_file(&dir, 1);
    let exe = dir.join("vigia-coletor");
    let current = "#!/bin/sh\necho 'vigia-coletor 1.0.0'\n";
    let install = || {
        std::fs::write(&exe, current).unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
    };
    install();
    let sum = |bytes: &[u8]| Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect::<String>();
    // Assinado pela chave 1 (a da máquina), salvo quando o teste diz outra coisa.
    let offer_signed = |version: &str, body: &str, said: Option<&str>, signature: Option<Vec<u8>>| {
        let bytes = body.as_bytes().to_vec();
        let said = said.map(str::to_string).unwrap_or_else(|| sum(&bytes));
        let signature = signature.map(|s| base64(&s));
        vigia.lock().unwrap().program = Some((version.to_string(), bytes, said, signature));
    };
    let offer = |version: &str, body: &str, said: Option<&str>| offer_signed(version, body, said, Some(sign(1, body.as_bytes())));
    let start = |allow: &str| {
        // `heartbeat.off`: sem o padrão, que mediria e descobriria a rede de quem roda o teste.
        let local = format!("vigia = {url}\nname = dc-sp\ndir = {}\ncollector.key = vgk_col\ncollector.update_key_file = {}\nheartbeat.off = yes\n{allow}", dir.join("fila").display(), key_file.display());
        let client = http(&url);
        let mut m = Manager::start(&local, Box::new(|p| std::fs::read_to_string(p).ok()), client.clone(), client, Arc::new(|_: &str| {})).unwrap();
        m.updates(exe.clone(), "1.0.0");
        m
    };
    let fetched = |v: &Arc<Mutex<Vigia>>| v.lock().unwrap().reports.iter().filter(|r| r.contains("/program")).count();
    vigia.lock().unwrap().told = Some((1, "".into()));

    // Sem a máquina deixar, o programa oferecido não é nem buscado.
    offer("2.0.0", "#!/bin/sh\necho 'vigia-coletor 2.0.0'\n", None);
    let mut manager = start("");
    manager.sync();
    assert!(!manager.replaced() && fetched(&vigia) == 0 && std::fs::read_to_string(&exe).unwrap() == current);
    manager.stop();

    let mut manager = start("collector.allow = update\n");
    // O que não é assinado pela chave de lançamento (sem assinatura, de outra chave, ou de outros
    // bytes) é recusado antes de tudo; depois, o que chega diferente do que o vigia disse, o que
    // não roda e o que é outra versão também não tomam o lugar.
    let unsigned = "the program offered is not signed by the release key";
    let body = "#!/bin/sh\necho 'vigia-coletor 1.9.0'\n";
    for (version, signature, why) in [("1.9.0", None, unsigned), ("1.9.1", Some(sign(2, body.as_bytes())), unsigned), ("1.9.2", Some(sign(1, b"other bytes")), unsigned), ("1.9.3", Some(vec![0; 10]), unsigned)] {
        offer_signed(version, body, Some("00ff"), signature);
        manager.sync();
        assert!(!manager.replaced() && manager.status().contains(&format!("program {version}: {why}")), "{}", manager.status());
        assert_eq!(std::fs::read_to_string(&exe).unwrap(), current, "{version}");
    }
    for (version, body, said, why) in [
        ("2.0.0", "#!/bin/sh\necho 'vigia-coletor 2.0.0'\n", Some("00ff"), "is not what vigia said it sent"),
        ("2.0.1", "not a program at all", None, "does not"),
        ("2.0.2", "#!/bin/sh\necho 'vigia-coletor 9.9.9'\n", None, "does not say it is version 2.0.2"),
        ("2.0.3", "#!/bin/sh\nexit 3\n", None, "does not say it is version 2.0.3"),
    ] {
        offer(version, body, said);
        manager.sync();
        assert!(!manager.replaced() && manager.status().contains(&format!("program {version}: ")) && manager.status().contains(why), "{}", manager.status());
        assert_eq!(std::fs::read_to_string(&exe).unwrap(), current, "{version}");
        assert!(!exe.with_file_name("vigia-coletor.new").exists());
        // dita ao vigia, e não tentada de novo
        let before = fetched(&vigia);
        manager.sync();
        assert!(fetched(&vigia) == before && vigia.lock().unwrap().reports.iter().rev().find(|r| r.contains("/sync")).unwrap().contains(&format!("program {version}: ")));
    }
    // A versão que ele já roda não é buscada.
    offer("1.0.0", "whatever", None);
    let before = fetched(&vigia);
    manager.sync();
    assert_eq!(fetched(&vigia), before);
    // A boa toma o lugar, e o coletor pede para subir de novo.
    let good = "#!/bin/sh\necho 'vigia-coletor 2.1.0'\n";
    offer("2.1.0", good, None);
    manager.sync();
    assert!(manager.replaced() && !manager.status().contains("program "), "{}", manager.status());
    assert_eq!(std::fs::read_to_string(&exe).unwrap(), good);
    assert_eq!(std::fs::metadata(&exe).unwrap().permissions().mode() & 0o777, 0o755);
    assert!(!dir.join("fila").join("program").exists());
    assert!(vigia.lock().unwrap().reports.iter().any(|r| r.starts_with("/collectors/dc-sp/program?os=") && r.contains("&arch=") && r.ends_with("Bearer vgk_col")));
    manager.stop();
    std::fs::remove_dir_all(dir).unwrap();
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn a_program_that_cannot_be_written_is_updated_in_its_own_directory() {
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::PermissionsExt;
    use vigia_coletor::manage::Manager;
    let (url, vigia) = vigia();
    let dir = temp("update-elsewhere");
    std::fs::create_dir_all(&dir).unwrap();
    let key_file = public_key_file(&dir, 1);
    // O instalado, só para leitura, como o do pacote para o usuário do serviço.
    let exe = dir.join("vigia-coletor");
    let installed = "#!/bin/sh\necho 'vigia-coletor 1.0.0'\n";
    std::fs::write(&exe, installed).unwrap();
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o555)).unwrap();
    let queue = dir.join("fila");
    let programs = queue.join("program");
    // `heartbeat.off`: sem o padrão, que mediria e descobriria a rede de quem roda o teste.
    let local = format!("vigia = {url}\nname = dc-sp\ndir = {}\ncollector.key = vgk_col\ncollector.update_key_file = {}\ncollector.allow = update\nheartbeat.off = yes\n", queue.display(), key_file.display());
    vigia.lock().unwrap().told = Some((1, "".into()));
    let mut offers = 0;
    let mut update = |version: &str, exe: &std::path::Path, running: &str| {
        let body = format!("#!/bin/sh\necho 'vigia-coletor {version}'\n");
        let sum = Sha256::digest(body.as_bytes()).iter().map(|b| format!("{b:02x}")).collect::<String>();
        vigia.lock().unwrap().program = Some((version.to_string(), body.as_bytes().to_vec(), sum, Some(base64(&sign(1, body.as_bytes())))));
        let client = http(&url);
        let mut m = Manager::start(&local, Box::new(|p| std::fs::read_to_string(p).ok()), client.clone(), client, Arc::new(|_: &str| {})).unwrap();
        m.updates(exe.to_path_buf(), running);
        m.sync();
        offers += 1;
        let (replaced, status) = (m.replaced(), m.status());
        m.stop();
        (replaced, status, body)
    };
    let (replaced, status, body) = update("2.0.0", &exe, "1.0.0");
    assert!(replaced, "{status}");
    // O instalado fica como estava; o novo vai para program/, com a assinatura ao lado e current apontando para ele.
    assert_eq!(std::fs::read_to_string(&exe).unwrap(), installed);
    assert_eq!(std::fs::read_to_string(programs.join("vigia-coletor-2.0.0")).unwrap(), body);
    assert_eq!(std::fs::metadata(programs.join("vigia-coletor-2.0.0")).unwrap().permissions().mode() & 0o777, 0o755);
    assert_eq!(std::fs::read(programs.join("vigia-coletor-2.0.0.sig")).unwrap(), sign(1, body.as_bytes()));
    assert_eq!(std::fs::read_to_string(programs.join("current")).unwrap().trim(), "vigia-coletor-2.0.0");
    // A versão que já roda de program/ também se troca ali, e não no lugar; ficam as duas mais novas.
    let (replaced, status, _) = update("2.1.0", &programs.join("vigia-coletor-2.0.0"), "2.0.0");
    assert!(replaced, "{status}");
    assert_eq!(std::fs::read_to_string(programs.join("vigia-coletor-2.0.0")).unwrap(), body);
    let (replaced, status, _) = update("10.0.0", &programs.join("vigia-coletor-2.1.0"), "2.1.0");
    assert!(replaced, "{status}");
    let mut kept: Vec<String> = std::fs::read_dir(&programs).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    kept.sort();
    assert_eq!(kept, ["current", "vigia-coletor-10.0.0", "vigia-coletor-10.0.0.sig", "vigia-coletor-2.1.0", "vigia-coletor-2.1.0.sig"]);
    assert_eq!(std::fs::read_to_string(programs.join("current")).unwrap().trim(), "vigia-coletor-10.0.0");
    // Uma versão posta de lado por cair ao subir não é buscada de novo, e o vigia fica sabendo.
    std::fs::write(programs.join("failed"), "vigia-coletor-11.0.0\n").unwrap();
    let before = vigia.lock().unwrap().reports.iter().filter(|r| r.contains("/program")).count();
    let (replaced, status, _) = update("11.0.0", &exe, "1.0.0");
    assert!(!replaced && status.contains("program 11.0.0: it stopped with an error within 60 s of starting, twice in a row"), "{status}");
    assert_eq!(vigia.lock().unwrap().reports.iter().filter(|r| r.contains("/program")).count(), before);
    assert_eq!(offers, 4);
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

/// O programa instalado de verdade (o binário deste pacote) passando o bastão a "versões" de
/// mentira em `program/`: scripts que dizem a versão em `--version` e, rodando, anotam como
/// foram chamados e ficam no ar (ou caem, se o teste quer).
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn the_installed_program_hands_over_to_a_newer_signed_one_and_comes_back_from_one_that_fails() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::{Command, Stdio};
    let dir = temp("hand-over");
    let programs = dir.join("fila").join("program");
    std::fs::create_dir_all(&programs).unwrap();
    let key_file = public_key_file(&dir, 1);
    let conf = dir.join("coletor.conf");
    std::fs::write(&conf, format!("vigia = http://127.0.0.1:9\ndir = {}\ncollector.update_key_file = {}\nsyslog.udp = 127.0.0.1:0\nsyslog.key = k\n", dir.join("fila").display(), key_file.display())).unwrap();
    let fake = |version: &str, fails: bool, seed: u8| {
        let ran = dir.join(format!("ran-{version}"));
        let then = if fails { "exit 1".to_string() } else { "exec sleep 30".to_string() };
        let body = format!("#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'vigia-coletor {version}'; exit 0; fi\necho \"$$ $VIGIA_COLETOR_HANDED $*\" >> '{}'\n{then}\n", ran.display());
        let path = programs.join(format!("vigia-coletor-{version}"));
        std::fs::write(&path, &body).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(programs.join(format!("vigia-coletor-{version}.sig")), sign(seed, body.as_bytes())).unwrap();
        ran
    };
    let point = |version: &str| std::fs::write(programs.join("current"), format!("vigia-coletor-{version}\n")).unwrap();
    let start = || Command::new(env!("CARGO_BIN_EXE_vigia-coletor")).arg("--config").arg(&conf).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped()).spawn().unwrap();
    let ran = |path: &PathBuf| std::fs::read_to_string(path).unwrap_or_default();
    let alive = |pid: &str| Command::new("kill").args(["-0", pid]).stderr(Stdio::null()).status().unwrap().success();
    let stop = |child: &mut std::process::Child| {
        Command::new("kill").args(["-TERM", &child.id().to_string()]).status().unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                return status;
            }
            assert!(Instant::now() < deadline, "the installed program did not stop");
            std::thread::sleep(Duration::from_millis(20));
        }
    };

    // Uma versão mais nova, assinada: recebe o bastão, com os mesmos argumentos, e a parada chega a ela.
    let good = fake("90.0.0", false, 1);
    point("90.0.0");
    let mut installed = start();
    eventually("the hand-over", || !ran(&good).is_empty());
    let line = ran(&good);
    let (pid, rest) = line.trim().split_once(' ').unwrap();
    assert_eq!(rest, format!("1 --config {}", conf.display()));
    assert!(alive(pid));
    stop(&mut installed);
    eventually("the handed-over program stops with the installed one", || !alive(pid));

    // A que cai logo ao subir, duas vezes seguidas, é posta de lado: o bastão vai à anterior.
    let bad = fake("91.0.0", true, 1);
    point("91.0.0");
    std::fs::remove_file(&good).unwrap();
    let mut installed = start();
    eventually("the hand-over to the one before", || !ran(&good).is_empty());
    assert_eq!(ran(&bad).lines().count(), 2);
    assert_eq!(std::fs::read_to_string(programs.join("failed")).unwrap(), "vigia-coletor-91.0.0\n");
    stop(&mut installed);

    // Uma assinatura de outra chave, ou uma versão que não é mais nova: o instalado roda ele mesmo.
    for (version, seed) in [("92.0.0", 2), ("0.0.1", 1)] {
        std::fs::remove_file(programs.join("vigia-coletor-90.0.0")).unwrap();
        let other = fake(version, false, seed);
        point(version);
        let mut installed = start();
        let mut err = BufReader::new(installed.stderr.take().unwrap());
        let mut said = String::new();
        while !said.contains("sending to") {
            assert!(err.read_line(&mut said).unwrap() > 0, "{said}");
        }
        assert!(!said.contains("handing over") && ran(&other).is_empty(), "{said}");
        stop(&mut installed);
        fake("90.0.0", false, 2);
    }
    std::fs::remove_dir_all(dir).unwrap();
}

/// Como no contêiner do Kubernetes (packaging/kubernetes): o programa da imagem num lugar só
/// de leitura (`readOnlyRootFilesystem`), o arquivo da máquina montado só para ler, e o `dir` no
/// volume de estado. O vigia oferece uma versão; o coletor a baixa para o volume, sobe de novo
/// no mesmo processo (exec: o contêiner não reinicia nem conta uma volta) e passa o bastão a ela.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn in_a_container_the_program_updates_on_the_state_volume_and_hands_over_without_a_restart() {
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::PermissionsExt;
    use std::process::{Command, Stdio};
    let (url, vigia) = vigia();
    let dir = temp("container");
    let (image, etc, state) = (dir.join("image"), dir.join("etc"), dir.join("state"));
    for d in [&image, &etc, &state] {
        std::fs::create_dir_all(d).unwrap();
    }
    let key_file = public_key_file(&dir, 1);
    let exe = image.join("vigia-coletor");
    std::fs::copy(env!("CARGO_BIN_EXE_vigia-coletor"), &exe).unwrap();
    let conf = etc.join("vigia-coletor.conf");
    std::fs::write(&conf, format!("vigia = {url}\nname = k8s-lab-apm\ndir = {}\ncollector.key = vgk_col\ncollector.every = 5\ncollector.allow = update\ncollector.update_key_file = {}\nheartbeat.off = yes\nsyslog.udp = 127.0.0.1:0\nsyslog.key = k\n", state.display(), key_file.display())).unwrap();
    let read_only = |path: &std::path::Path, mode: u32| std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    for d in [&image, &etc] {
        read_only(d, 0o555);
    }
    let ran = dir.join("ran");
    let body = format!("#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'vigia-coletor 99.0.0'; exit 0; fi\necho \"$PPID $VIGIA_COLETOR_HANDED $*\" >> '{}'\nexec sleep 30\n", ran.display());
    let sum = Sha256::digest(body.as_bytes()).iter().map(|b| format!("{b:02x}")).collect::<String>();
    {
        let mut v = vigia.lock().unwrap();
        v.told = Some((1, "".into()));
        v.program = Some(("99.0.0".into(), body.as_bytes().to_vec(), sum, Some(base64(&sign(1, body.as_bytes())))));
    }
    let mut installed = Command::new(&exe).arg("--config").arg(&conf).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    eventually("the hand-over to the version downloaded", || std::fs::read_to_string(&ran).is_ok_and(|t| !t.is_empty()));
    // o pai do novo é o próprio processo da imagem: ninguém saiu, o contêiner não reiniciou
    let line = std::fs::read_to_string(&ran).unwrap();
    assert_eq!(line.trim(), format!("{} 1 --config {}", installed.id(), conf.display()));
    assert!(installed.try_wait().unwrap().is_none());
    // o novo está no volume, com a assinatura; a imagem ficou como estava
    let programs = state.join("program");
    assert_eq!(std::fs::read_to_string(programs.join("vigia-coletor-99.0.0")).unwrap(), body);
    assert!(programs.join("vigia-coletor-99.0.0.sig").exists());
    assert_eq!(std::fs::read_to_string(programs.join("current")).unwrap().trim(), "vigia-coletor-99.0.0");
    let mut in_image: Vec<String> = std::fs::read_dir(&image).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    in_image.sort();
    assert_eq!(in_image, ["vigia-coletor"]);
    Command::new("kill").args(["-TERM", &installed.id().to_string()]).status().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while installed.try_wait().unwrap().is_none() {
        assert!(Instant::now() < deadline, "the program of the image did not stop");
        std::thread::sleep(Duration::from_millis(20));
    }
    for d in [&image, &etc] {
        read_only(d, 0o755);
    }
    std::fs::remove_dir_all(dir).unwrap();
}

/// Uma API do Kubernetes de mentira: as listas de um cluster pequeno, e o log de um contêiner,
/// que devolve as mesmas linhas a cada conexão (o coletor tem de descartar as repetidas).
fn kubernetes_api() -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let asked = seen.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let asked = asked.clone();
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream);
                let mut first = String::new();
                let _ = reader.read_line(&mut first);
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                }
                let target = first.split(' ').nth(1).unwrap_or("").to_string();
                asked.lock().unwrap().push(target.clone());
                let mut out: TcpStream = reader.into_inner();
                let body = match target.split('?').next().unwrap_or("") {
                    "/api/v1/nodes" => r#"{"items":[{"metadata":{"name":"worker-1"},"status":{"capacity":{"cpu":"2","memory":"4Gi"},"conditions":[{"type":"MemoryPressure","status":"True"},{"type":"DiskPressure","status":"False"},{"type":"Ready","status":"True"}],"nodeInfo":{"kubeletVersion":"v1.31.0"}}}]}"#,
                    "/api/v1/pods" | "/api/v1/namespaces/shop/pods" => r#"{"items":[{"metadata":{"name":"web-5f6-abcde","namespace":"shop","creationTimestamp":"2026-12-05T09:00:00Z","labels":{"app":"web"},"ownerReferences":[{"kind":"ReplicaSet","name":"web-5f6","controller":true}]},
                        "spec":{"nodeName":"worker-1","containers":[{"name":"web","resources":{"limits":{"memory":"64Mi"}}}]},
                        "status":{"phase":"Running","conditions":[{"type":"Ready","status":"False"}],"containerStatuses":[{"name":"web","restartCount":4,"state":{"waiting":{"reason":"CrashLoopBackOff"}},"lastState":{"terminated":{"reason":"OOMKilled","finishedAt":"2026-12-05T09:58:00Z"}}}]}}]}"#,
                    "/apis/apps/v1/replicasets" | "/apis/apps/v1/namespaces/shop/replicasets" => r#"{"items":[{"metadata":{"name":"web-5f6","namespace":"shop","ownerReferences":[{"kind":"Deployment","name":"web","controller":true}]}}]}"#,
                    "/apis/apps/v1/deployments" => r#"{"items":[{"metadata":{"name":"web","namespace":"shop"},"spec":{"replicas":2},"status":{"replicas":2,"updatedReplicas":2,"readyReplicas":1,"availableReplicas":1}}]}"#,
                    "/apis/apps/v1/statefulsets" | "/apis/apps/v1/daemonsets" => r#"{"items":[]}"#,
                    "/api/v1/events" => r#"{"items":[{"metadata":{"uid":"e1","namespace":"shop"},"involvedObject":{"kind":"Pod","namespace":"shop","name":"web-5f6-abcde"},"reason":"BackOff","message":"Back-off restarting failed container","count":5,"type":"Warning","lastTimestamp":"2099-01-01T00:00:00Z"}]}"#,
                    "/api/v1/namespaces/shop/pods/web-5f6-abcde/log" => {
                        let lines = "2026-12-05T10:00:00.5Z ERROR payment refused\n2026-12-05T10:00:01Z GET /healthz error\n2026-12-05T10:00:02Z all good\n";
                        let _ = write!(out, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{lines}\r\n0\r\n\r\n", lines.len());
                        return;
                    }
                    _ => {
                        let _ = write!(out, "HTTP/1.1 404 X\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno");
                        return;
                    }
                };
                let _ = write!(out, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            });
        }
    });
    (url, seen)
}

#[test]
fn a_kubernetes_cluster_becomes_facts_and_its_pods_logs_become_events() {
    use vigia_coletor::config::{Kubernetes, PodLogs};
    let (url, vigia) = vigia();
    let (api, asked) = kubernetes_api();
    let dir = temp("kubernetes");
    let mut cfg = Config::bare(&url, &dir);
    cfg.name = "k8s-prd".into();
    let input = |source: &str, key: &str| Input { udp: None, tcp: None, source: source.into(), key: key.into() };
    cfg.kubernetes = Some(Kubernetes { every: 60, api, token_file: None, ca_file: None, namespaces: vec![], cluster: "prd".into(), input: input("observacao", "vgk_obs"),
        logs: vec![PodLogs { name: "kubernetes-logs-1".into(), namespace: "shop".into(), selector: "app=web".into(), container: None, matches: vec!["error".into()], excludes: vec!["healthz".into()], severity: "err".into(), input: input("kubernetes", "vgk_k8s") }] });
    let running = run::start(&cfg, http(&url), Arc::new(|_: &str| {})).unwrap();
    eventually("the facts of the cluster", || lines(&vigia, "/in/observacao").len() == 4);
    let facts = lines(&vigia, "/in/observacao");
    let fact = |kind: &str| facts.iter().find(|f| f.contains(&format!(r#""type":"{kind}""#))).unwrap_or_else(|| panic!("no {kind} in {facts:?}")).clone();
    assert!(fact("k8s.node").contains(r#""resource_id":"k8s:prd:node:worker-1""#) && fact("k8s.node").contains(r#""cluster":"prd","status":"warning","name":"worker-1","ready":true,"conditions":{"MemoryPressure":true,"DiskPressure":false}"#), "{}", fact("k8s.node"));
    let pod = fact("k8s.pod");
    assert!(pod.contains(r#""kind":"exec","collector":"k8s-prd","command":"vigia-kubernetes""#) && pod.contains(r#""data":{"type":"k8s.pod","#), "{pod}");
    assert!(pod.contains(r#""owner":"Deployment/web","workload":"web","workload_kind":"Deployment","node":"worker-1","phase":"Running","ready":false,"restarts":4,"oomkills":1,"waiting_reason":"CrashLoopBackOff","last_terminated_reason":"OOMKilled","last_terminated_at":"2026-12-05T09:58:00Z","last_restart_reason":"OOMKilled""#), "{pod}");
    assert!(fact("k8s.workload").contains(r#""desired":2,"ready":1,"available":1,"updated":2,"unavailable":1,"paused":false"#));
    assert!(fact("k8s.event").contains(r#""involved":"Pod/web-5f6-abcde","reason":"BackOff""#));
    assert_eq!(vigia.lock().unwrap().got.iter().find(|(p, _, _)| p == "/in/observacao").unwrap().1, "Bearer vgk_obs");
    // O log: a linha com a palavra vai, a de /healthz e a que não diz nada ficam; e o log que
    // cai e volta com as mesmas linhas não as repete.
    eventually("the log was asked again from where it stopped", || asked.lock().unwrap().iter().any(|p| p.contains("/log?") && p.contains("sinceTime=2026-12-05T10%3A00%3A02Z")));
    eventually("the log line", || lines(&vigia, "/in/kubernetes").len() == 1);
    std::thread::sleep(Duration::from_millis(1500));
    let got = lines(&vigia, "/in/kubernetes");
    assert_eq!(got, [r#"{"kind":"kubernetes","collector":"k8s-prd","cluster":"prd","namespace":"shop","pod":"web-5f6-abcde","owner":{"kind":"Deployment","name":"web"},"container":"web","severity":"err","match":"error","line":"ERROR payment refused","ts":"2026-12-05T10:00:00.5Z"}"#]);
    assert_eq!(vigia.lock().unwrap().got.iter().find(|(p, _, _)| p == "/in/kubernetes").unwrap().1, "Bearer vgk_k8s");
    assert!(asked.lock().unwrap().iter().any(|p| p == "/api/v1/namespaces/shop/pods?labelSelector=app%3Dweb&limit=250"));
    running.stop();
    std::fs::remove_dir_all(dir).unwrap();
}

/// A unidade do systemd roda `--check` com o programa instalado antes de subir. Depois de uma
/// troca, quem roda é a versão baixada (que recebe o bastão), e uma chave que só ela conhece não
/// pode deixar o serviço fora do ar: a conferência é dela; sem ela, a chave desconhecida é aviso.
#[cfg(unix)]
#[test]
fn check_is_judged_by_the_version_that_runs_and_an_unknown_key_is_a_warning() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;
    let dir = temp("check");
    let programs = dir.join("fila").join("program");
    std::fs::create_dir_all(&programs).unwrap();
    let key_file = public_key_file(&dir, 1);
    let conf = dir.join("coletor.conf");
    std::fs::write(&conf, format!("vigia = http://127.0.0.1:9\ndir = {}\ncollector.update_key_file = {}\nsyslog.udp = 127.0.0.1:0\nsyslog.key = k\nchave.do_futuro = sim\n", dir.join("fila").display(), key_file.display())).unwrap();
    let check = || Command::new(env!("CARGO_BIN_EXE_vigia-coletor")).arg("--config").arg(&conf).arg("--check").output().unwrap();
    // Sem versão baixada: este confere, e a chave que não conhece é aviso.
    let out = check();
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{said} {}", String::from_utf8_lossy(&out.stderr));
    assert!(said.contains("aviso: `chave.do_futuro` não é uma chave da versão") && said.contains("a configuração está certa"), "{said}");
    // Um erro de verdade continua erro.
    std::fs::write(&conf, std::fs::read_to_string(&conf).unwrap().replace("syslog.udp = 127.0.0.1:0", "syslog.udp = talvez")).unwrap();
    assert!(!check().status.success());
    // Com uma versão mais nova baixada, assinada: ela confere (e diz o que diz).
    let body = "#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'vigia-coletor 90.0.0'; exit 0; fi\necho \"conferido por 90 $VIGIA_COLETOR_HANDED $*\"\nexit 0\n";
    let path = programs.join("vigia-coletor-90.0.0");
    std::fs::write(&path, body).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(programs.join("vigia-coletor-90.0.0.sig"), sign(1, body.as_bytes())).unwrap();
    std::fs::write(programs.join("current"), "vigia-coletor-90.0.0\n").unwrap();
    let out = check();
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{said}");
    assert!(said.contains("conferida pela versão 90.0.0") && said.contains(&format!("conferido por 90 1 --config {} --check", conf.display())), "{said}");
    std::fs::remove_dir_all(dir).unwrap();
}
