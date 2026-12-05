//! Quem fala SNMP na rede: um único GET v2c de sysDescr.0 e sysName.0 a cada dispositivo
//! achado, com a comunidade que se disse (`public` por omissão). Quem responde ganha
//! `details.snmp`, e o console pode oferecer acompanhá-lo por SNMP; quem cala não ganha nada.

use crate::json::Object;
use crate::snmp::{self, Value};
use std::collections::BTreeMap;
use std::io;
use std::net::{SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const SYS_DESCR: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 1, 0];
const SYS_NAME: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 5, 0];
/// Quantas perguntas no ar ao mesmo tempo.
pub(super) const IN_FLIGHT: usize = 16;
/// Quanto se espera a resposta de cada um, sem repetir a pergunta.
pub(super) const TIMEOUT: Duration = Duration::from_secs(1);
/// Quanto a sondagem inteira pode durar: depois disso não se pergunta a mais ninguém, para
/// o ciclo não atrasar. Os que ficaram sem pergunta são perguntados no ciclo seguinte.
pub(super) const BUDGET: Duration = Duration::from_secs(5);
const MAX_TEXT: usize = 200;

/// O que um dispositivo disse de si.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(super) struct Answer {
    pub sysdescr: Option<String>,
    pub sysname: Option<String>,
}

impl Answer {
    /// O objeto que vai em `details.snmp`: a chave é exatamente `snmp`, que o inventário lê
    /// como "fala SNMP".
    pub fn details(&self, community: &str) -> String {
        let mut object = Object::new();
        object.str("community", community).opt("sysdescr", self.sysdescr.as_deref()).opt("sysname", self.sysname.as_deref());
        object.finish()
    }

    /// Um modelo, tirado da primeira linha de sysDescr, para quem não tinha outro.
    pub fn model(&self) -> Option<String> {
        self.sysdescr.as_deref().and_then(|text| text.lines().map(str::trim).find(|line| !line.is_empty())).map(String::from)
    }
}

fn text(value: &Value) -> Option<String> {
    let Value::Text(text) = value else { return None };
    let text: String = text.trim().chars().take(MAX_TEXT).collect();
    (!text.is_empty()).then_some(text)
}

fn ask(target: SocketAddrV4, community: &str, id: u32, timeout: Duration, stop: &AtomicBool) -> Option<Answer> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect(target).ok()?;
    socket.send(&snmp::poll_request(community, id, 0, &[SYS_DESCR, SYS_NAME])).ok()?;
    let deadline = Instant::now() + timeout;
    let mut packet = [0; 4096];
    loop {
        let left = deadline.checked_duration_since(Instant::now())?;
        if left.is_zero() || stop.load(Ordering::Relaxed) {
            return None;
        }
        socket.set_read_timeout(Some(left)).ok()?;
        match socket.recv(&mut packet) {
            Ok(size) => {
                // Só vale a resposta à pergunta feita; o resto é ignorado até o prazo.
                let Ok(values) = snmp::poll_response(&packet[..size], community, id) else { continue };
                let mut answer = Answer::default();
                for (oid, value) in &values {
                    match oid.as_str() {
                        "1.3.6.1.2.1.1.1.0" => answer.sysdescr = text(value),
                        "1.3.6.1.2.1.1.5.0" => answer.sysname = text(value),
                        _ => {}
                    }
                }
                return Some(answer);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            // Porta fechada (o ICMP volta como recusa), prazo vencido ou outro erro: não fala.
            Err(_) => return None,
        }
    }
}

/// Pergunta a cada alvo, na ordem dada, com no máximo `IN_FLIGHT` perguntas no ar e sem
/// passar de `budget` no todo. Devolve só quem respondeu.
pub(super) fn probe(targets: &[SocketAddrV4], community: &str, timeout: Duration, budget: Duration, stop: &AtomicBool) -> BTreeMap<SocketAddrV4, Answer> {
    let answers = Mutex::new(BTreeMap::new());
    let next = AtomicUsize::new(0);
    let end = Instant::now() + budget;
    let seed = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(1);
    std::thread::scope(|scope| {
        for _ in 0..IN_FLIGHT.min(targets.len()) {
            scope.spawn(|| loop {
                let index = next.fetch_add(1, Ordering::Relaxed);
                let Some(&target) = targets.get(index) else { break };
                let left = end.saturating_duration_since(Instant::now());
                if left.is_zero() || stop.load(Ordering::Relaxed) {
                    break;
                }
                let id = seed.wrapping_add(index as u32 * 7919) & 0x7fff_ffff;
                if let Some(answer) = ask(target, community, id, timeout.min(left), stop) {
                    answers.lock().unwrap_or_else(|e| e.into_inner()).insert(target, answer);
                }
            });
        }
    });
    answers.into_inner().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::snmp::tests::var;

    /// Um agente de mentira: lê a pergunta, tira dela a comunidade e o identificador, e
    /// responde com sysDescr e sysName. Devolve o endereço e o que ficou rodando.
    pub fn agent(descr: &'static str, name: &'static str) -> (SocketAddrV4, std::thread::JoinHandle<()>) {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = local(&socket);
        let handle = std::thread::spawn(move || {
            socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut packet = [0; 2048];
            let Ok((size, peer)) = socket.recv_from(&mut packet) else { return };
            let request = &packet[..size];
            // 30 L 02 01 01 04 n <comunidade> a0 L 02 m <identificador>: tudo curto aqui.
            let n = request[6] as usize;
            let community = std::str::from_utf8(&request[7..7 + n]).unwrap().to_string();
            assert_eq!(request[7 + n], 0xa0, "um GET");
            let at = 7 + n + 2;
            assert_eq!(request[at], 0x02);
            let id = request[at + 2..at + 2 + request[at + 1] as usize].iter().fold(0u32, |id, b| id << 8 | *b as u32);
            let vars = [var("1.3.6.1.2.1.1.1.0", 0x04, descr.as_bytes()), var("1.3.6.1.2.1.1.5.0", 0x04, name.as_bytes())].concat();
            socket.send_to(&snmp::poll_packet(&community, 0xa2, id, 0, &vars), peer).unwrap();
        });
        (address, handle)
    }

    fn local(socket: &UdpSocket) -> SocketAddrV4 {
        match socket.local_addr().unwrap() { std::net::SocketAddr::V4(a) => a, _ => unreachable!() }
    }

    #[test]
    fn who_answers_says_what_it_is() {
        let long = Box::leak(format!("RouterOS RB4011\n{}", "x".repeat(400)).into_boxed_str());
        let (address, agent) = agent(long, "borda-1");
        let answers = probe(&[address], "public", TIMEOUT, BUDGET, &AtomicBool::new(false));
        agent.join().unwrap();
        let answer = &answers[&address];
        assert_eq!(answer.sysname.as_deref(), Some("borda-1"));
        assert_eq!(answer.sysdescr.as_ref().unwrap().chars().count(), MAX_TEXT);
        assert_eq!(answer.model().as_deref(), Some("RouterOS RB4011"));
        let details = answer.details("public");
        assert!(details.starts_with(r#"{"community":"public","sysdescr":"RouterOS RB4011\n"#), "{details}");
        assert!(details.ends_with(r#","sysname":"borda-1"}"#), "{details}");
    }

    #[test]
    fn who_keeps_quiet_gets_nothing_and_does_not_hold_the_cycle() {
        // Uma porta aberta que nunca responde, e uma fechada, que devolve a recusa.
        let quiet = UdpSocket::bind("127.0.0.1:0").unwrap();
        let closed = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (quiet_at, closed_at) = (local(&quiet), local(&closed));
        drop(closed);
        let (talks_at, agent) = agent("Linux impressora", "hp-recepcao");
        let started = Instant::now();
        let answers = probe(&[quiet_at, closed_at, talks_at], "public", TIMEOUT, BUDGET, &AtomicBool::new(false));
        assert!(started.elapsed() < TIMEOUT + Duration::from_millis(500), "{:?}", started.elapsed());
        agent.join().unwrap();
        assert_eq!(answers.keys().copied().collect::<Vec<_>>(), vec![talks_at]);
        // Sem alvos, nada; e o prazo do todo vale também para quem nem foi perguntado.
        assert!(probe(&[], "public", TIMEOUT, BUDGET, &AtomicBool::new(false)).is_empty());
        let many: Vec<_> = (0..40).map(|_| quiet_at).collect();
        let started = Instant::now();
        assert!(probe(&many, "public", TIMEOUT, Duration::from_millis(1500), &AtomicBool::new(false)).is_empty());
        assert!(started.elapsed() < Duration::from_millis(2500), "{:?}", started.elapsed());
    }
}
