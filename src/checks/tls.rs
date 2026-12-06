//! O certificado de um servidor TLS: quantos dias faltam, se a cadeia vale, se o nome confere,
//! quem emitiu, para quais nomes, e a versão do TLS.
//!
//! A leitura do certificado (DER) é daqui, pequena: a validade, o emissor, o titular e os nomes
//! alternativos; não há biblioteca de X.509 a mais no coletor. A conferência da cadeia e do
//! nome é a do próprio rustls (webpki), com as autoridades públicas e as da casa.

use super::{Outcome, State};
use crate::config::Check;
use std::time::SystemTime;

/// O que se lê de um certificado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Certificate {
    /// O fim da validade, em segundos desde 1970.
    pub not_after: i64,
    pub issuer: String,
    pub subject: String,
    /// Os nomes alternativos: DNS e IPs.
    pub names: Vec<String>,
}

/// O que a conferência do rustls disse do certificado.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(feature = "tls"), allow(dead_code))]
pub(crate) enum Verdict {
    Ok,
    /// A cadeia vale, mas o nome não está no certificado.
    Name,
    /// Não chega a uma autoridade aceita (autoassinado, intermediário faltando, ...).
    Chain,
    Expired,
    NotYet,
}

/// O que se viu no aperto de mão: o certificado do servidor e o veredito.
#[derive(Debug, Default)]
#[cfg_attr(not(feature = "tls"), allow(dead_code))]
pub(crate) struct Seen {
    pub end_entity: Option<Vec<u8>>,
    pub verdict: Option<Verdict>,
    pub version: Option<&'static str>,
}

// ---- DER: só o necessário ----

/// Um elemento DER: a etiqueta, o conteúdo e o que vem depois.
fn tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = data.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (first as usize, rest)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        (rest[..n].iter().fold(0usize, |acc, b| acc << 8 | *b as usize), &rest[n..])
    };
    (rest.len() >= len).then(|| (tag, &rest[..len], &rest[len..]))
}

/// Os elementos de dentro de uma sequência ou conjunto.
fn items(mut data: &[u8]) -> Vec<(u8, &[u8])> {
    let mut out = Vec::new();
    while let Some((tag, content, rest)) = tlv(data) {
        out.push((tag, content));
        data = rest;
    }
    out
}

/// Dias desde 1970 de uma data civil (o inverso do algoritmo de Howard Hinnant).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// UTCTime (`AAMMDDhhmmssZ`) ou GeneralizedTime (`AAAAMMDDhhmmssZ`), em segundos desde 1970.
fn time(tag: u8, content: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(content).ok()?.strip_suffix('Z')?;
    let (year, rest) = match tag {
        0x17 if text.len() == 12 => {
            let yy: i64 = text[..2].parse().ok()?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &text[2..])
        }
        0x18 if text.len() == 14 => (text[..4].parse().ok()?, &text[4..]),
        _ => return None,
    };
    if !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n = |i: usize| rest[i..i + 2].parse::<i64>().unwrap_or(0);
    let (month, day, h, m, s) = (n(0), n(2), n(4), n(6), n(8));
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86_400 + h * 3600 + m * 60 + s)
}

/// Um nome (emissor, titular) na forma curta: `CN=..., O=...`, com os atributos de costume.
fn name(content: &[u8]) -> String {
    let mut parts = Vec::new();
    for (_, set) in items(content) {
        for (_, pair) in items(set) {
            let pair = items(pair);
            let (Some((0x06, oid)), Some((_, value))) = (pair.first(), pair.get(1)) else { continue };
            let label = match oid {
                [0x55, 0x04, 0x03] => "CN",
                [0x55, 0x04, 0x0a] => "O",
                [0x55, 0x04, 0x0b] => "OU",
                [0x55, 0x04, 0x06] => "C",
                _ => continue,
            };
            parts.push(format!("{label}={}", String::from_utf8_lossy(value)));
        }
    }
    parts.join(", ")
}

/// Lê um certificado X.509 em DER.
pub(crate) fn parse_certificate(der: &[u8]) -> Option<Certificate> {
    let (0x30, cert, _) = tlv(der)? else { return None };
    let (0x30, tbs, _) = tlv(cert)? else { return None };
    let mut fields = items(tbs).into_iter().peekable();
    // A versão é opcional ([0]).
    if fields.peek().is_some_and(|(tag, _)| *tag == 0xa0) {
        fields.next();
    }
    let _serial = fields.next()?;
    let _algorithm = fields.next()?;
    let (0x30, issuer) = fields.next()? else { return None };
    let (0x30, validity) = fields.next()? else { return None };
    let (0x30, subject) = fields.next()? else { return None };
    let validity = items(validity);
    let (tag, content) = *validity.get(1)?;
    let not_after = time(tag, content)?;
    let mut names = Vec::new();
    for (tag, content) in fields {
        if tag != 0xa3 {
            continue;
        }
        let Some((0x30, extensions, _)) = tlv(content) else { continue };
        for (_, extension) in items(extensions) {
            let parts = items(extension);
            if parts.first() != Some(&(0x06, &[0x55, 0x1d, 0x11][..])) {
                continue;
            }
            // O valor é o último: um OCTET STRING com a sequência de nomes.
            let Some(&(0x04, value)) = parts.last() else { continue };
            let Some((0x30, list, _)) = tlv(value) else { continue };
            for (tag, n) in items(list) {
                match (tag, n.len()) {
                    (0x82, _) => names.push(String::from_utf8_lossy(n).into_owned()),
                    (0x87, 4) => names.push(std::net::Ipv4Addr::new(n[0], n[1], n[2], n[3]).to_string()),
                    (0x87, 16) => names.push(std::net::Ipv6Addr::from(<[u8; 16]>::try_from(n).ok()?).to_string()),
                    _ => {}
                }
            }
        }
    }
    Some(Certificate { not_after, issuer: name(issuer), subject: name(subject), names })
}

/// Os dias inteiros que faltam até `not_after`; negativo quando já venceu.
pub(crate) fn days_left(not_after: i64, now: i64) -> i64 {
    (not_after - now).div_euclid(86_400)
}

/// O estado pelos dias que faltam.
pub(crate) fn judge_days(days: i64, warn: i64, crit: i64) -> (State, String) {
    let plural = |n: i64| if n == 1 { "dia" } else { "dias" };
    if days < 0 {
        (State::Critical, format!("certificado vencido há {} {}", -days, plural(-days)))
    } else if days <= crit {
        (State::Critical, format!("certificado vence em {days} {}", plural(days)))
    } else if days <= warn {
        (State::Warning, format!("certificado vence em {days} {}", plural(days)))
    } else {
        (State::Ok, String::new())
    }
}

fn unix_now() -> i64 {
    SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// Um instante em RFC 3339, de segundos desde 1970.
fn rfc3339(secs: i64) -> String {
    let at = if secs >= 0 { SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(secs as u64) } else { SystemTime::UNIX_EPOCH };
    crate::event::rfc3339(at).replace(".000Z", "Z")
}

/// Põe no resultado o que se viu do certificado. `full`: todos os campos (tls, e-mail); senão,
/// só a validade (http). `judge`: a cadeia, o nome e os dias decidem o estado.
#[cfg_attr(not(feature = "tls"), allow(dead_code))]
pub(crate) fn report(out: &mut Outcome, seen: &Seen, check: &Check, full: bool, judge: bool) {
    let Some(cert) = seen.end_entity.as_deref().and_then(parse_certificate) else {
        if full {
            out.fail(State::Critical, "certificado ilegível");
        }
        return;
    };
    let days = days_left(cert.not_after, unix_now());
    out.int("days_left", days);
    out.str("not_after", &rfc3339(cert.not_after));
    let chain_ok = matches!(seen.verdict, Some(Verdict::Ok | Verdict::Name));
    if full {
        out.str("issuer", &cert.issuer);
        out.str("subject", &cert.subject);
        out.list("names", &cert.names);
        if let Some(v) = seen.version {
            out.str("tls_version", v);
        }
        out.bool("chain_ok", chain_ok);
    }
    if judge {
        if days < 0 || seen.verdict == Some(Verdict::Expired) {
            out.fail(State::Critical, judge_days(days.min(-1), check.warn_days, check.crit_days).1);
        }
        match seen.verdict {
            Some(Verdict::Chain) => out.fail(State::Critical, "cadeia inválida"),
            Some(Verdict::Name) => out.fail(State::Critical, "nome não confere"),
            Some(Verdict::NotYet) => out.fail(State::Critical, "certificado ainda não vale"),
            _ => {}
        }
        let (state, reason) = judge_days(days, check.warn_days, check.crit_days);
        out.fail(state, reason);
    }
}

/// Sem TLS nesta compilação: o que pede TLS é dito, e não tentado.
#[cfg(not(feature = "tls"))]
pub(crate) const NO_TLS: &str = "TLS indisponível nesta compilação";

#[cfg(not(feature = "tls"))]
pub(crate) fn check(_: &Check) -> Outcome {
    Outcome::critical(NO_TLS)
}

#[cfg(feature = "tls")]
pub(crate) use with_tls::*;

#[cfg(feature = "tls")]
mod with_tls {
    use super::*;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::client::WebPkiServerVerifier;
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct, Error, SignatureScheme, StreamOwned};
    use std::net::TcpStream;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    /// Recusar o que não vale (o http, sem `insecure`), ou só anotar e seguir (a verificação
    /// tls, que quer ver o certificado mesmo inválido para dizer por quê).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Mode {
        Enforce,
        Record,
    }

    /// O conferente do rustls, que anota o que viu.
    #[derive(Debug)]
    struct Recorder {
        inner: Arc<WebPkiServerVerifier>,
        /// O nome a conferir, quando não é o do endereço (`expect_name`).
        name: Option<ServerName<'static>>,
        mode: Mode,
        seen: Arc<Mutex<Seen>>,
    }

    fn verdict_of(result: &Result<ServerCertVerified, Error>) -> Verdict {
        match result {
            Ok(_) => Verdict::Ok,
            Err(Error::InvalidCertificate(e)) => match e {
                CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => Verdict::Name,
                CertificateError::Expired | CertificateError::ExpiredContext { .. } => Verdict::Expired,
                CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => Verdict::NotYet,
                _ => Verdict::Chain,
            },
            Err(_) => Verdict::Chain,
        }
    }

    impl ServerCertVerifier for Recorder {
        fn verify_server_cert(&self, end_entity: &CertificateDer<'_>, intermediates: &[CertificateDer<'_>], server_name: &ServerName<'_>, ocsp: &[u8], now: UnixTime)
            -> Result<ServerCertVerified, Error> {
            let result = self.inner.verify_server_cert(end_entity, intermediates, self.name.as_ref().unwrap_or(server_name), ocsp, now);
            let verdict = verdict_of(&result);
            {
                let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
                // O primeiro certificado é o do alvo (depois de um redirecionamento, o de outro).
                if seen.end_entity.is_none() {
                    seen.end_entity = Some(end_entity.as_ref().to_vec());
                }
                if seen.verdict.is_none_or(|v| v == Verdict::Ok) {
                    seen.verdict = Some(verdict);
                }
            }
            match self.mode {
                Mode::Record => Ok(ServerCertVerified::assertion()),
                Mode::Enforce => result,
            }
        }

        fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
            self.inner.verify_tls12_signature(message, cert, dss)
        }

        fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
            self.inner.verify_tls13_signature(message, cert, dss)
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.inner.supported_verify_schemes()
        }
    }

    /// A configuração do cliente TLS que anota em `seen`: as autoridades públicas e as da casa
    /// (`ca_pem`), e o nome a conferir quando é outro (`expect_name`).
    pub(crate) fn client_config(seen: Arc<Mutex<Seen>>, ca_pem: Option<&str>, expect_name: Option<&str>, mode: Mode) -> Result<Arc<ClientConfig>, String> {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if let Some(pem) = ca_pem {
            for der in crate::sink::certificates(pem)? {
                roots.add(CertificateDer::from(der)).map_err(|e| format!("a certificate of ca_file is not accepted: {e}"))?;
            }
        }
        // O mesmo provedor do cliente HTTP do coletor (ver `sink::with_authorities`).
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build().map_err(|e| e.to_string())?;
        let name = match expect_name {
            Some(n) => Some(ServerName::try_from(n.to_string()).map_err(|_| format!("{n:?} is not a host name"))?),
            None => None,
        };
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Recorder { inner, name, mode, seen }))
            .with_no_client_auth();
        Ok(Arc::new(config))
    }

    /// O motivo de quando o aperto de mão não fecha.
    fn handshake_reason(e: &std::io::Error) -> String {
        match e.kind() {
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => "timeout".into(),
            std::io::ErrorKind::InvalidData => format!("falha no TLS: {}", e.to_string().chars().take(80).collect::<String>()),
            _ => super::super::tcp::reason_of(e),
        }
    }

    /// Conecta e fecha o aperto de mão com `target` (`host:porta`), anotando o certificado.
    pub(crate) fn connect(check: &Check, deadline: Instant, mode: Mode) -> Result<(StreamOwned<ClientConnection, TcpStream>, Arc<Mutex<Seen>>), String> {
        let (host, _) = crate::config::split_host_port(&check.target).ok_or("alvo inválido")?;
        let seen = Arc::new(Mutex::new(Seen::default()));
        let expect = check.expect_name.as_deref().unwrap_or(&host);
        let config = client_config(seen.clone(), check.ca_pem.as_deref(), Some(expect), mode)?;
        let server = ServerName::try_from(host.clone()).map_err(|_| format!("{host:?} não é um nome de host"))?;
        let mut stream = super::super::tcp::connect(&check.target, deadline)?;
        let mut conn = ClientConnection::new(config, server).map_err(|e| format!("falha no TLS: {e}"))?;
        while conn.is_handshaking() {
            if let Err(e) = conn.complete_io(&mut stream) {
                return Err(handshake_reason(&e));
            }
        }
        let version = match conn.protocol_version() {
            Some(rustls::ProtocolVersion::TLSv1_3) => "TLSv1.3",
            Some(rustls::ProtocolVersion::TLSv1_2) => "TLSv1.2",
            _ => "?",
        };
        seen.lock().unwrap_or_else(|e| e.into_inner()).version = Some(version);
        Ok((StreamOwned::new(conn, stream), seen))
    }

    pub(crate) fn check(check: &Check) -> Outcome {
        let started = Instant::now();
        let deadline = started + Duration::from_secs(check.timeout);
        let (mut stream, seen) = match connect(check, deadline, Mode::Record) {
            Ok(s) => s,
            Err(reason) => return Outcome::critical(reason),
        };
        let mut out = Outcome::ok();
        out.response_ms = Some(super::super::elapsed_ms(started));
        // Despede-se: um servidor de TLS não precisa ver um corte seco a cada minuto.
        stream.conn.send_close_notify();
        let _ = stream.conn.complete_io(&mut stream.sock);
        let seen = seen.lock().unwrap_or_else(|e| e.into_inner());
        report(&mut out, &seen, check, true, true);
        out
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const CERT: &str = include_str!("../../tests/tls/cert.pem");

    fn der() -> Vec<u8> {
        crate::sink::certificates(CERT).unwrap().remove(0)
    }

    #[test]
    fn the_certificate_is_read_from_der() {
        let cert = parse_certificate(&der()).unwrap();
        // notAfter = Nov 10 13:08:40 2126 GMT
        assert_eq!(rfc3339(cert.not_after), "2126-11-10T13:08:40Z");
        assert_eq!(cert.subject, "CN=vigia-coletor test");
        assert_eq!(cert.issuer, "CN=vigia-coletor test");
        assert_eq!(cert.names, ["localhost", "127.0.0.1"]);
        assert_eq!(parse_certificate(b"\x30\x03\x02\x01\x01"), None);
        assert_eq!(parse_certificate(&[]), None);
    }

    #[test]
    fn days_left_decide_warning_and_critical() {
        let not_after = parse_certificate(&der()).unwrap().not_after;
        // cinco dias e um pouco antes do fim: 5 dias, crítico com crit_days = 7
        let now = not_after - 5 * 86_400 - 3600;
        assert_eq!(days_left(not_after, now), 5);
        assert_eq!(judge_days(5, 21, 7), (State::Critical, "certificado vence em 5 dias".into()));
        assert_eq!(judge_days(1, 21, 7), (State::Critical, "certificado vence em 1 dia".into()));
        assert_eq!(judge_days(15, 21, 7), (State::Warning, "certificado vence em 15 dias".into()));
        assert_eq!(judge_days(22, 21, 7).0, State::Ok);
        // vencido há um segundo já é -1
        assert_eq!(days_left(not_after, not_after + 1), -1);
        assert_eq!(judge_days(-3, 21, 7), (State::Critical, "certificado vencido há 3 dias".into()));
    }

    #[test]
    fn times_in_both_forms() {
        assert_eq!(time(0x17, b"700101000000Z"), Some(0));
        assert_eq!(time(0x17, b"491231235959Z"), Some(days_from_civil(2049, 12, 31) * 86_400 + 86_399));
        assert_eq!(time(0x18, b"20000301000000Z"), Some(951_868_800));
        assert_eq!(time(0x18, b"2000030100000Z"), None);
        assert_eq!(time(0x17, b"701301000000Z"), None);
    }

    #[cfg(feature = "tls")]
    pub(crate) mod server {
        //! Um servidor TLS de teste, com o certificado de `tests/tls`.
        use std::io::{Read, Write};
        use std::net::TcpListener;

        /// Sobe um servidor que aceita `n` conexões e, em cada uma, escreve `greeting` (se há)
        /// e responde o que `answer` disser a cada pedido lido.
        pub(crate) fn start(n: usize, greeting: Option<&'static [u8]>, answer: fn(&[u8]) -> Vec<u8>) -> u16 {
            let acceptor = crate::tls::Acceptor::new(include_str!("../../tests/tls/cert.pem"), include_str!("../../tests/tls/key.pem"), None).unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            std::thread::spawn(move || {
                for _ in 0..n {
                    let Ok((s, _)) = listener.accept() else { return };
                    let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                    let Ok(mut conn) = acceptor.accept(s) else { continue };
                    if let Some(g) = greeting {
                        let _ = conn.write_all(g);
                        let _ = conn.flush();
                    }
                    let mut buf = [0u8; 4096];
                    while let Ok(k) = conn.read(&mut buf) {
                        if k == 0 {
                            break;
                        }
                        let reply = answer(&buf[..k]);
                        if reply.is_empty() {
                            break;
                        }
                        let _ = conn.write_all(&reply);
                        let _ = conn.flush();
                    }
                }
            });
            port
        }
    }

    #[cfg(feature = "tls")]
    #[test]
    fn a_tls_server_is_checked_against_its_own_authority() {
        use crate::config::CheckKind;
        let port = server::start(4, None, |_| Vec::new());
        let mut c = Check::new("cert", CheckKind::Tls, &format!("localhost:{port}"));
        c.timeout = 5;
        // contra a autoridade dele mesmo: vale, e faltam uns cem anos
        c.ca_pem = Some(CERT.into());
        let out = check(&c);
        assert_eq!(out.state, State::Ok, "{out:?}");
        assert_eq!(out.field("chain_ok"), Some("true"));
        assert_eq!(out.field("names"), Some(r#"["localhost","127.0.0.1"]"#));
        assert_eq!(out.field("subject"), Some(r#""CN=vigia-coletor test""#));
        assert_eq!(out.field("not_after"), Some(r#""2126-11-10T13:08:40Z""#));
        assert!(matches!(out.field("tls_version"), Some(r#""TLSv1.3""#) | Some(r#""TLSv1.2""#)));
        assert!(out.field("days_left").unwrap().parse::<i64>().unwrap() > 30_000);
        // outro nome: não confere
        c.expect_name = Some("erp.filial.exemplo".into());
        let out = check(&c);
        assert_eq!((out.state, out.reason.as_str()), (State::Critical, "nome não confere"));
        // sem a autoridade dele: a cadeia não vale
        c.expect_name = None;
        c.ca_pem = None;
        let out = check(&c);
        assert_eq!((out.state, out.reason.as_str()), (State::Critical, "cadeia inválida"), "{out:?}");
        assert_eq!(out.field("chain_ok"), Some("false"));
    }

    #[cfg(feature = "tls")]
    #[test]
    fn a_closed_tls_port_is_refused() {
        use crate::config::CheckKind;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let out = check(&Check::new("cert", CheckKind::Tls, &format!("127.0.0.1:{port}")));
        assert_eq!((out.state, out.reason.as_str()), (State::Critical, "conexão recusada"));
    }
}
