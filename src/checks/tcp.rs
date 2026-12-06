//! A porta TCP: abre (a do ERP, do banco, da impressora)? E, se pedido, a saudação do
//! servidor tem o trecho esperado (`expect_banner`)?

use super::{elapsed_ms, Outcome, State};
use crate::config::Check;
use std::io::{ErrorKind, Read};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

/// O tamanho máximo da saudação guardada no fato.
pub(crate) const BANNER_CHARS: usize = 200;

/// O motivo curto de um erro de rede.
pub(crate) fn reason_of(e: &std::io::Error) -> String {
    match e.kind() {
        ErrorKind::TimedOut | ErrorKind::WouldBlock => "timeout".into(),
        ErrorKind::ConnectionRefused => "conexão recusada".into(),
        ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted => "conexão derrubada".into(),
        _ => {
            let text = e.to_string();
            if text.contains("unreachable") { "rede inalcançável".into() } else { format!("erro de rede: {}", text.chars().take(80).collect::<String>()) }
        }
    }
}

/// Conecta a `host:porta` dentro do prazo: tenta cada endereço que o nome dá, com o que sobra
/// do prazo. Devolve a conexão, já com o prazo de leitura e escrita, ou o motivo.
pub(crate) fn connect(target: &str, deadline: Instant) -> Result<TcpStream, String> {
    let addrs = resolve(target, deadline)?;
    let mut last = String::from("dns não resolveu");
    for addr in addrs {
        let Some(left) = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) else {
            return Err("timeout".into());
        };
        match TcpStream::connect_timeout(&addr, left) {
            Ok(stream) => {
                let left = deadline.checked_duration_since(Instant::now()).unwrap_or(Duration::from_millis(1)).max(Duration::from_millis(1));
                let _ = stream.set_read_timeout(Some(left));
                let _ = stream.set_write_timeout(Some(left));
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Err(e) => last = reason_of(&e),
        }
    }
    Err(last)
}

/// Os endereços de `host:porta`, pelo resolvedor do sistema, dentro do prazo. O resolvedor não
/// tem prazo próprio: pergunta num fio à parte, que é largado se demora.
pub(crate) fn resolve(target: &str, deadline: Instant) -> Result<Vec<std::net::SocketAddr>, String> {
    lookup(target, deadline).map_err(|(_, reason)| reason)
}

/// O erro do sistema que diz que o resolvedor não foi alcançado (e não que o nome não existe).
fn resolver_unreachable(e: &std::io::Error) -> bool {
    let text = e.to_string().to_lowercase();
    ["temporary failure in name resolution", "no servers could be reached", "no resolver", "resolv.conf"].iter().any(|m| text.contains(m))
}

/// Como `resolve`, dizendo também o estado: `Unknown` quando o resolvedor não foi alcançado
/// (problema desta máquina), `Critical` quando o nome não resolve ou passou do prazo.
pub(crate) fn lookup(target: &str, deadline: Instant) -> Result<Vec<std::net::SocketAddr>, (super::State, String)> {
    use super::State;
    if let Ok(addr) = target.parse::<std::net::SocketAddr>() {
        return Ok(vec![addr]);
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let name = target.to_string();
    std::thread::spawn(move || {
        let _ = tx.send(name.to_socket_addrs().map(|a| a.collect::<Vec<_>>()).map_err(|e| resolver_unreachable(&e)));
    });
    let left = deadline.checked_duration_since(Instant::now()).unwrap_or_default();
    match rx.recv_timeout(left) {
        Ok(Ok(addrs)) if !addrs.is_empty() => Ok(addrs),
        Ok(Err(true)) => Err((State::Unknown, format!("{}: sem resolvedor de DNS alcançável nesta máquina", super::UNMEASURED))),
        Ok(_) => Err((State::Critical, "dns não resolveu".into())),
        Err(_) => Err((State::Critical, "timeout".into())),
    }
}

/// A primeira linha que o servidor manda, sem o fim de linha, até 200 caracteres.
pub(crate) fn first_line(stream: &mut dyn Read) -> Result<String, String> {
    let mut bytes = Vec::new();
    let mut buf = [0u8; 512];
    while !bytes.contains(&b'\n') && bytes.len() < 1024 {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => bytes.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if bytes.is_empty() => return Err(match reason_of(&e).as_str() { "timeout" => "sem saudação (timeout)".into(), other => other.into() }),
            Err(_) => break,
        }
    }
    if bytes.is_empty() {
        return Err("o servidor fechou sem saudação".into());
    }
    let text = String::from_utf8_lossy(&bytes);
    let line = text.lines().next().unwrap_or("").trim_end();
    Ok(line.chars().take(BANNER_CHARS).collect())
}

pub(crate) fn check(check: &Check) -> Outcome {
    let started = Instant::now();
    let deadline = started + Duration::from_secs(check.timeout);
    let mut stream = match connect(&check.target, deadline) {
        Ok(s) => s,
        Err(reason) => return Outcome::critical(reason),
    };
    let mut out = Outcome::ok();
    out.response_ms = Some(elapsed_ms(started));
    // Sem trecho esperado, abrir basta: muitos serviços (HTTP, bancos) não falam primeiro.
    if let Some(expected) = &check.expect_banner {
        match first_line(&mut stream) {
            Ok(banner) => {
                if !banner.contains(expected.as_str()) {
                    out.fail(State::Critical, "saudação não confere");
                }
                out.str("banner", &banner);
            }
            Err(reason) => out.fail(State::Critical, reason),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::CheckKind;
    use std::io::Write;
    use std::net::TcpListener;

    #[test]
    fn an_open_port_is_ok_and_a_closed_one_is_refused() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let out = check(&Check::new("erp", CheckKind::Tcp, &format!("127.0.0.1:{port}")));
        assert_eq!(out.state, State::Ok, "{out:?}");
        assert!(out.response_ms.is_some());
        drop(listener);
        let out = crate::checks::probe_closed_port(
            |port| check(&Check::new("erp", CheckKind::Tcp, &format!("127.0.0.1:{port}"))),
            |o| o.reason == "conexão recusada",
        );
        assert_eq!((out.state, out.reason.as_str()), (State::Critical, "conexão recusada"));
        let mut c = Check::new("erp", CheckKind::Tcp, "nao-existe.invalid:1433");
        c.timeout = 5;
        assert_eq!(check(&c).state, State::Critical);
    }

    #[test]
    fn the_banner_is_read_and_compared() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut s, _) = listener.accept().unwrap();
                s.write_all(b"SSH-2.0-OpenSSH_9.6\r\nmais\r\n").unwrap();
            }
        });
        let mut c = Check::new("ssh", CheckKind::Tcp, &format!("127.0.0.1:{port}"));
        c.expect_banner = Some("OpenSSH".into());
        let out = check(&c);
        assert_eq!(out.state, State::Ok, "{out:?}");
        assert_eq!(out.field("banner"), Some("\"SSH-2.0-OpenSSH_9.6\""));
        c.expect_banner = Some("Dropbear".into());
        let out = check(&c);
        assert_eq!((out.state, out.reason.as_str()), (State::Critical, "saudação não confere"));
    }

    #[test]
    fn a_silent_server_is_a_missing_banner() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut c = Check::new("mudo", CheckKind::Tcp, &format!("127.0.0.1:{port}"));
        c.timeout = 1;
        c.expect_banner = Some("x".into());
        let out = check(&c);
        assert_eq!(out.state, State::Critical);
        assert!(out.reason.contains("timeout"), "{}", out.reason);
        drop(listener);
    }
}
