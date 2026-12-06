//! Os servidores de e-mail: SMTP, IMAP e POP3 respondem com a saudação certa (`220`, `* OK`,
//! `+OK`)? E, se pedido, com o trecho esperado (`expect_banner`)? Nas portas de TLS direto
//! (465, 993, 995) a conversa é sob TLS, e o certificado é conferido como no tipo tls.

use super::{elapsed_ms, Outcome, State};
use crate::config::{Check, CheckKind};
use std::io::{Read, Write};
use std::time::{Duration, Instant};

/// O começo da saudação de quem está pronto.
fn ready(kind: CheckKind) -> &'static str {
    match kind {
        CheckKind::Smtp => "220",
        CheckKind::Imap => "* OK",
        _ => "+OK",
    }
}

/// A despedida educada, para o servidor não registrar um corte.
fn bye(kind: CheckKind) -> &'static [u8] {
    match kind {
        CheckKind::Imap => b"a1 LOGOUT\r\n",
        _ => b"QUIT\r\n",
    }
}

/// As portas em que a conversa começa já sob TLS.
pub(crate) fn implicit_tls(target: &str) -> bool {
    crate::config::split_host_port(target).and_then(|(_, p)| p).is_some_and(|p| matches!(p, 465 | 993 | 995))
}

/// Confere a saudação: o começo do protocolo e o trecho pedido.
pub(crate) fn judge(kind: CheckKind, banner: &str, expected: Option<&str>) -> Option<String> {
    if !banner.starts_with(ready(kind)) {
        let shown: String = banner.chars().take(60).collect();
        return Some(format!("resposta inesperada: {shown}"));
    }
    if expected.is_some_and(|e| !banner.contains(e)) {
        return Some("saudação não confere".into());
    }
    None
}

fn converse(check: &Check, stream: &mut (impl Read + Write), out: &mut Outcome) {
    match super::tcp::first_line(stream) {
        Ok(banner) => {
            if let Some(reason) = judge(check.kind, &banner, check.expect_banner.as_deref()) {
                out.fail(State::Critical, reason);
            }
            out.str("banner", &banner);
            let _ = stream.write_all(bye(check.kind));
            let _ = stream.flush();
        }
        Err(reason) => out.fail(State::Critical, reason),
    }
}

pub(crate) fn check(check: &Check) -> Outcome {
    let started = Instant::now();
    let deadline = started + Duration::from_secs(check.timeout);
    let mut out = Outcome::ok();
    if implicit_tls(&check.target) {
        #[cfg(not(feature = "tls"))]
        return Outcome::critical(super::tls::NO_TLS);
        #[cfg(feature = "tls")]
        {
            let (mut stream, seen) = match super::tls::connect(check, deadline, super::tls::Mode::Record) {
                Ok(s) => s,
                Err(reason) => return Outcome::critical(reason),
            };
            converse(check, &mut stream, &mut out);
            out.response_ms = Some(elapsed_ms(started));
            stream.conn.send_close_notify();
            let _ = stream.conn.complete_io(&mut stream.sock);
            let seen = seen.lock().unwrap_or_else(|e| e.into_inner());
            super::tls::report(&mut out, &seen, check, true, true);
            return out;
        }
    }
    let mut stream = match super::tcp::connect(&check.target, deadline) {
        Ok(s) => s,
        Err(reason) => return Outcome::critical(reason),
    };
    converse(check, &mut stream, &mut out);
    out.response_ms = Some(elapsed_ms(started));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    /// Um servidor de e-mail falso: manda a saudação e lê a despedida.
    fn fake(greeting: &'static [u8], times: usize) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for _ in 0..times {
                let Ok((mut s, _)) = listener.accept() else { return };
                let _ = s.write_all(greeting);
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 64];
                let _ = s.read(&mut buf);
            }
        });
        port
    }

    #[test]
    fn an_smtp_banner_is_read_and_compared() {
        let port = fake(b"220-mail.filial.exemplo ESMTP Postfix\r\n220 pronto\r\n", 3);
        let mut c = Check::new("smtp", CheckKind::Smtp, &format!("127.0.0.1:{port}"));
        c.timeout = 3;
        let out = check(&c);
        assert_eq!(out.state, State::Ok, "{out:?}");
        assert_eq!(out.field("banner"), Some("\"220-mail.filial.exemplo ESMTP Postfix\""));
        c.expect_banner = Some("Postfix".into());
        assert_eq!(check(&c).state, State::Ok);
        c.expect_banner = Some("Exchange".into());
        assert_eq!(check(&c).reason, "saudação não confere");
    }

    #[test]
    fn a_busy_server_is_an_unexpected_answer() {
        let port = fake(b"554 too busy\r\n", 1);
        let mut c = Check::new("smtp", CheckKind::Smtp, &format!("127.0.0.1:{port}"));
        c.timeout = 3;
        let out = check(&c);
        assert_eq!((out.state, out.reason.as_str()), (State::Critical, "resposta inesperada: 554 too busy"));
    }

    #[test]
    fn imap_and_pop3_greetings() {
        assert_eq!(judge(CheckKind::Imap, "* OK Dovecot ready.", None), None);
        assert_eq!(judge(CheckKind::Pop3, "+OK POP3 ready", Some("POP3")), None);
        assert!(judge(CheckKind::Pop3, "-ERR", None).is_some());
        let port = fake(b"* OK [CAPABILITY IMAP4rev1] Dovecot ready.\r\n", 1);
        let mut c = Check::new("imap", CheckKind::Imap, &format!("127.0.0.1:{port}"));
        c.timeout = 3;
        assert_eq!(check(&c).state, State::Ok);
        assert!(implicit_tls("mail.exemplo:993") && implicit_tls("mail.exemplo:465") && !implicit_tls("mail.exemplo:25"));
    }
}
