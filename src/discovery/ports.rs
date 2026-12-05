//! Que portas TCP conhecidas cada dispositivo achado tem abertas: uma tentativa de conexão
//! por porta, sem mandar nada, fechada logo em seguida. Quem aceita ganha em `details` a
//! chave do que fala (`ssh`, `http`, `https`, `smb`, `rdp`, `ipp`, `jetdirect`), que o
//! inventário lê como "fala isso" e de que tira como acompanhá-lo.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// As portas batidas, com o nome que o inventário entende.
pub(super) const PORTS: &[(&str, u16)] = &[
    ("ssh", 22), ("http", 80), ("https", 443), ("smb", 445), ("rdp", 3389), ("ipp", 631), ("jetdirect", 9100),
];
/// Quantas tentativas no ar ao mesmo tempo.
pub(super) const IN_FLIGHT: usize = 32;
/// Quanto se espera cada conexão, sem repetir.
pub(super) const TIMEOUT: Duration = Duration::from_millis(500);
/// Quanto a sondagem inteira pode durar, como a de SNMP: depois disso não se bate em mais
/// nenhuma porta, e as que ficaram são batidas no ciclo seguinte.
pub(super) const BUDGET: Duration = Duration::from_secs(5);

/// O que cada endereço tem aberto, pelo nome, e quantas tentativas se fizeram de fato.
pub(super) struct Found {
    pub open: BTreeMap<Ipv4Addr, BTreeMap<&'static str, u16>>,
    pub tried: usize,
}

/// Bate em cada alvo, na ordem dada, com no máximo `IN_FLIGHT` tentativas no ar e sem passar
/// de `budget` no todo.
pub(super) fn probe(targets: &[(SocketAddrV4, &'static str)], timeout: Duration, budget: Duration, stop: &AtomicBool) -> Found {
    let open = Mutex::new(BTreeMap::<Ipv4Addr, BTreeMap<&'static str, u16>>::new());
    let next = AtomicUsize::new(0);
    let tried = AtomicUsize::new(0);
    let end = Instant::now() + budget;
    std::thread::scope(|scope| {
        for _ in 0..IN_FLIGHT.min(targets.len()) {
            scope.spawn(|| loop {
                let index = next.fetch_add(1, Ordering::Relaxed);
                let Some(&(target, name)) = targets.get(index) else { break };
                let left = end.saturating_duration_since(Instant::now());
                if left.is_zero() || stop.load(Ordering::Relaxed) {
                    break;
                }
                tried.fetch_add(1, Ordering::Relaxed);
                // Conectar basta: nada se manda, e a conexão se fecha ao sair do escopo.
                if TcpStream::connect_timeout(&SocketAddr::V4(target), timeout.min(left)).is_ok() {
                    open.lock().unwrap_or_else(|e| e.into_inner()).entry(*target.ip()).or_default().insert(name, target.port());
                }
            });
        }
    });
    Found { open: open.into_inner().unwrap_or_else(|e| e.into_inner()), tried: tried.into_inner() }
}

/// A categoria refinada pelo que se achou aberto, com cuidado: só quem não se sabia o que era
/// (`unknown`) vira computador, por RDP ou SMB, ou por SSH sozinho; quem fala jetdirect vira
/// impressora, a não ser o gateway. Nada mais muda. Devolve `None` quando fica como estava.
pub(super) fn refine(category: &str, talks: &BTreeSet<&str>) -> Option<&'static str> {
    if talks.contains("jetdirect") && !matches!(category, "printer" | "gateway") {
        Some("printer")
    } else if category == "unknown" && (talks.contains("rdp") || talks.contains("smb")) {
        Some("computer_or_server")
    } else if category == "unknown" && talks.len() == 1 && talks.contains("ssh") {
        Some("computer_or_server")
    } else {
        None
    }
}

/// O objeto que vai em `details.<nome>`.
pub(super) fn details(port: u16) -> String {
    format!(r#"{{"port":{port}}}"#)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn local(port: u16) -> SocketAddrV4 {
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)
    }

    #[test]
    fn an_open_port_is_found_and_a_closed_one_is_not() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let open_port = listener.local_addr().unwrap().port();
        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);
        let started = Instant::now();
        let found = probe(&[(local(open_port), "ssh"), (local(closed_port), "rdp")], TIMEOUT, BUDGET, &AtomicBool::new(false));
        assert!(started.elapsed() < TIMEOUT + Duration::from_millis(500), "{:?}", started.elapsed());
        assert_eq!(found.tried, 2);
        let names = &found.open[&Ipv4Addr::LOCALHOST];
        assert_eq!(names.iter().map(|(n, p)| (*n, *p)).collect::<Vec<_>>(), vec![("ssh", open_port)]);
        assert_eq!(details(open_port), format!(r#"{{"port":{open_port}}}"#));
        // Sem alvos, nada; e com o prazo do todo vencido não se tenta mais nada.
        assert!(probe(&[], TIMEOUT, BUDGET, &AtomicBool::new(false)).open.is_empty());
        let none = probe(&[(local(open_port), "ssh")], TIMEOUT, Duration::ZERO, &AtomicBool::new(false));
        assert!(none.open.is_empty() && none.tried == 0);
    }

    #[test]
    fn the_category_changes_only_where_the_ports_leave_no_doubt() {
        let talks = |names: &[&'static str]| names.iter().copied().collect::<BTreeSet<_>>();
        assert_eq!(refine("unknown", &talks(&["rdp"])), Some("computer_or_server"));
        assert_eq!(refine("unknown", &talks(&["smb", "http"])), Some("computer_or_server"));
        assert_eq!(refine("unknown", &talks(&["ssh"])), Some("computer_or_server"));
        assert_eq!(refine("unknown", &talks(&["jetdirect", "http"])), Some("printer"));
        assert_eq!(refine("computer_or_server", &talks(&["jetdirect"])), Some("printer"));
        // SSH com mais coisa pode ser um aparelho qualquer; o resto não muda nada.
        assert_eq!(refine("unknown", &talks(&["ssh", "http"])), None);
        assert_eq!(refine("unknown", &talks(&["http", "https"])), None);
        assert_eq!(refine("unknown", &talks(&[])), None);
        assert_eq!(refine("gateway", &talks(&["ssh", "jetdirect"])), None);
        assert_eq!(refine("printer", &talks(&["jetdirect", "ssh"])), None);
        assert_eq!(refine("media_device", &talks(&["smb", "rdp"])), None);
        assert_eq!(refine("gateway", &talks(&["ssh"])), None);
    }
}
