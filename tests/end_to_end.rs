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
    Config {
        vigia: url.to_string(),
        name: "teste".into(),
        dir: dir.clone(),
        queue_bytes: 16 << 20,
        syslog: Some(Input { udp: any, tcp: any, source: "syslog".into(), key: "vgk_sys".into() }),
        syslog_min: 4,
        snmp: Some(Input { udp: any, tcp: None, source: "rede".into(), key: "vgk_snmp".into() }),
    }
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
    let running = run::start(&config(&url, &dir), Arc::new(sink::Http::new(&url)), Arc::new(move |l: &str| log.lock().unwrap().push(l.to_string()))).unwrap();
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
    let running = run::start(&cfg, Arc::new(sink::Http::new(&url)), Arc::new(move |l: &str| log.lock().unwrap().push(l.to_string()))).unwrap();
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
    let again = run::start(&cfg, Arc::new(sink::Http::new(&url)), Arc::new(|_: &str| {})).unwrap();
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
    let running = run::start(&cfg, Arc::new(sink::Http::new(&url)), Arc::new(|_: &str| {})).unwrap();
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
