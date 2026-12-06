//! Um site ou uma API: o status, um texto que tem de estar (e um que não pode), os
//! redirecionamentos, o tempo, e, em https, o certificado — uma verificação cobre os dois.

use super::{elapsed_ms, Outcome, State};
use crate::config::Check;
use std::io::Read;
use std::time::{Duration, Instant};

/// Quanto do corpo se lê para procurar os textos.
const MAX_BODY: u64 = 1 << 20;
/// Quantos redirecionamentos se seguem, no máximo.
const MAX_REDIRECTS: u32 = 10;

/// Base64 (RFC 4648), para a autenticação básica.
pub(crate) fn base64(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = u32::from(b[0]) << 16 | u32::from(b[1]) << 8 | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// `esquema://host:porta` de uma URL, em minúsculas: a senha só vai a este mesmo lugar.
pub(crate) fn origin(url: &str) -> String {
    let (scheme, rest) = url.split_once("://").unwrap_or(("http", url));
    let host = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let host = host.rsplit_once('@').map(|(_, h)| h).unwrap_or(host).to_ascii_lowercase();
    let scheme = scheme.to_ascii_lowercase();
    let has_port = host.rsplit_once(':').is_some_and(|(_, p)| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    if has_port { format!("{scheme}://{host}") } else { format!("{scheme}://{host}:{}", if scheme == "https" { 443 } else { 80 }) }
}

/// Para onde um `Location` leva, a partir de `base`.
pub(crate) fn join(base: &str, location: &str) -> String {
    let location = location.trim();
    if location.contains("://") {
        return location.to_string();
    }
    let (scheme, rest) = base.split_once("://").unwrap_or(("http", base));
    if let Some(net) = location.strip_prefix("//") {
        return format!("{scheme}://{net}");
    }
    let host = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    if location.starts_with('/') {
        return format!("{scheme}://{host}{location}");
    }
    // Relativo ao diretório do caminho de agora.
    let path = rest[host.len()..].split(['?', '#']).next().unwrap_or("");
    let dir = path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
    format!("{scheme}://{host}{dir}/{location}")
}

/// O motivo curto de uma falha de transporte do cliente HTTP.
fn transport_reason(t: &ureq::Transport) -> String {
    use std::error::Error;
    let io = t.source().and_then(|s| s.downcast_ref::<std::io::Error>());
    match (t.kind(), io) {
        (ureq::ErrorKind::Dns, _) => "dns não resolveu".into(),
        (_, Some(e)) if matches!(e.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock) => "timeout".into(),
        (_, Some(e)) => super::tcp::reason_of(e),
        _ => {
            let text = t.to_string();
            if text.contains("timed out") || text.contains("timeout") {
                "timeout".into()
            } else if text.contains("refused") {
                "conexão recusada".into()
            } else {
                format!("falha: {}", text.chars().take(80).collect::<String>())
            }
        }
    }
}

pub(crate) fn check(check: &Check) -> Outcome {
    let started = Instant::now();
    let deadline = started + Duration::from_secs(check.timeout);
    let https = check.target.to_ascii_lowercase().starts_with("https://");
    #[cfg(not(feature = "tls"))]
    if https {
        return Outcome::unknown(super::tls::NO_TLS);
    }
    let seen = std::sync::Arc::new(std::sync::Mutex::new(super::tls::Seen::default()));
    // Direto, sem o proxy do coletor: a verificação é do caminho da filial até o alvo.
    let builder = ureq::AgentBuilder::new().redirects(0).timeout_connect(Duration::from_secs(check.timeout))
        .user_agent(concat!("vigia-coletor/", env!("CARGO_PKG_VERSION"), " (verificacao)"));
    #[cfg(feature = "tls")]
    let builder = {
        let mode = if check.insecure { super::tls::Mode::Record } else { super::tls::Mode::Enforce };
        match super::tls::client_config(seen.clone(), check.ca_pem.as_deref(), check.expect_name.as_deref(), mode) {
            Ok(config) => builder.tls_config(config),
            Err(e) => return Outcome::unknown(format!("falha na configuração do TLS: {e}")),
        }
    };
    let agent = builder.build();
    let first = origin(&check.target);
    let (mut url, mut method, mut redirects) = (check.target.clone(), check.method.clone(), 0u32);
    let response = loop {
        let Some(left) = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) else {
            return Outcome::critical("timeout");
        };
        let mut request = agent.request(&method, &url).timeout(left);
        for (k, v) in &check.headers {
            request = request.set(k, v);
        }
        if let (Some(user), Some(password)) = (&check.user, &check.password) {
            if origin(&url) == first {
                request = request.set("Authorization", &format!("Basic {}", base64(format!("{user}:{password}").as_bytes())));
            }
        }
        let result = if method == "POST" { request.send_bytes(&[]) } else { request.call() };
        let response = match result {
            Ok(r) | Err(ureq::Error::Status(_, r)) => r,
            Err(ureq::Error::Transport(t)) => {
                // Um certificado recusado diz o porquê pelo que o conferente anotou.
                let seen = seen.lock().unwrap_or_else(|e| e.into_inner());
                let mut out = Outcome::critical(match seen.verdict {
                    Some(super::tls::Verdict::Chain) => "cadeia inválida".to_string(),
                    Some(super::tls::Verdict::Name) => "nome não confere".to_string(),
                    Some(super::tls::Verdict::Expired) => "certificado vencido".to_string(),
                    Some(super::tls::Verdict::NotYet) => "certificado ainda não vale".to_string(),
                    _ => transport_reason(&t),
                });
                if https {
                    super::tls::report(&mut out, &seen, check, false, false);
                }
                return out;
            }
        };
        let status = response.status();
        let location = response.header("location").map(str::to_string);
        match location {
            Some(location) if check.follow && (300..400).contains(&status) && status != 304 => {
                redirects += 1;
                if redirects > MAX_REDIRECTS {
                    return Outcome::critical("redirecionamentos demais");
                }
                url = join(&url, &location);
                // Depois de um 303 (e de um 301/302 a um POST, como os navegadores), é GET.
                if status == 303 || (matches!(status, 301 | 302) && method == "POST") {
                    method = "GET".into();
                }
            }
            _ => break response,
        }
    };
    let status = response.status();
    let length: Option<u64> = response.header("content-length").and_then(|v| v.trim().parse().ok());
    let final_url = response.get_url().to_string();
    let mut body = Vec::new();
    let read = response.into_reader().take(MAX_BODY).read_to_end(&mut body);
    let mut out = Outcome::ok();
    out.response_ms = Some(elapsed_ms(started));
    out.int("status", i64::from(status));
    out.int("size_bytes", length.unwrap_or(body.len() as u64) as i64);
    out.int("redirects", i64::from(redirects));
    out.str("final_url", &final_url);
    if let Err(e) = read {
        out.fail(State::Critical, if super::tcp::reason_of(&e) == "timeout" { "timeout".to_string() } else { "corpo interrompido".to_string() });
    }
    let (low, high) = check.expect_status;
    if !(low..=high).contains(&status) {
        out.fail(State::Critical, format!("status {status}"));
    }
    let text = String::from_utf8_lossy(&body);
    if check.expect_text.as_deref().is_some_and(|t| !text.contains(t)) {
        out.fail(State::Critical, "texto esperado ausente");
    }
    if check.not_text.as_deref().is_some_and(|t| text.contains(t)) {
        out.fail(State::Critical, "texto proibido presente");
    }
    // Em https, a validade do certificado; os dias decidem, salvo com `insecure`.
    if https {
        let seen = seen.lock().unwrap_or_else(|e| e.into_inner());
        super::tls::report(&mut out, &seen, check, false, !check.insecure);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::CheckKind;
    use std::io::Write;
    use std::net::TcpListener;

    /// Um servidor HTTP de teste: cada conexão recebe o que `answer` dá ao pedido.
    fn server(answer: fn(&str) -> Option<Vec<u8>>) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { return };
                std::thread::spawn(move || {
                    let mut buf = [0u8; 8192];
                    let mut got = Vec::new();
                    while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                        match s.read(&mut buf) {
                            Ok(0) | Err(_) => return,
                            Ok(n) => got.extend_from_slice(&buf[..n]),
                        }
                    }
                    if let Some(reply) = answer(&String::from_utf8_lossy(&got)) {
                        let _ = s.write_all(&reply);
                    }
                });
            }
        });
        port
    }

    fn reply(status: &str, headers: &str, body: &str) -> Option<Vec<u8>> {
        Some(format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n{headers}\r\n{body}", body.len()).into_bytes())
    }

    fn site(request: &str) -> Option<Vec<u8>> {
        let path = request.split_whitespace().nth(1).unwrap_or("");
        match path {
            "/" => reply("200 OK", "", "<html>Bem-vindo ao ERP</html>"),
            "/fora" => reply("503 Service Unavailable", "", "manutencao"),
            "/lento" => {
                std::thread::sleep(Duration::from_secs(3));
                reply("200 OK", "", "tarde")
            }
            "/velho" => reply("301 Moved Permanently", "Location: /meio\r\n", ""),
            // o segundo salto volta ao mesmo servidor, por caminho relativo
            "/meio" => Some(b"HTTP/1.1 302 Found\r\nLocation: novo\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()),
            "/novo" => reply("200 OK", "", "chegou"),
            "/privado" => {
                // vigia:segredo
                if request.contains("Authorization: Basic dmlnaWE6c2VncmVkbw==") && request.contains("X-Filial: 42") {
                    reply("200 OK", "", "dentro")
                } else {
                    reply("401 Unauthorized", "", "")
                }
            }
            _ => reply("404 Not Found", "", ""),
        }
    }

    fn http(port: u16, path: &str) -> Check {
        let mut c = Check::new("site", CheckKind::Http, &format!("http://127.0.0.1:{port}{path}"));
        c.timeout = 2;
        c
    }

    #[test]
    fn a_page_with_the_text_is_ok() {
        let port = server(site);
        let mut c = http(port, "/");
        c.expect_text = Some("Bem-vindo".into());
        let out = check(&c);
        assert_eq!(out.state, State::Ok, "{out:?}");
        assert_eq!((out.field("status"), out.field("size_bytes"), out.field("redirects")), (Some("200"), Some("29"), Some("0")));
        assert!(out.response_ms.is_some());
        // o texto que falta, e o que não pode estar
        c.expect_text = Some("Fatura".into());
        assert_eq!(check(&c).reason, "texto esperado ausente");
        c.expect_text = None;
        c.not_text = Some("ERP".into());
        assert_eq!(check(&c).reason, "texto proibido presente");
        // HEAD e POST também
        let mut c = http(port, "/");
        c.method = "HEAD".into();
        assert_eq!(check(&c).state, State::Ok);
        c.method = "POST".into();
        assert_eq!(check(&c).state, State::Ok);
    }

    #[test]
    fn a_503_is_critical_unless_expected() {
        let port = server(site);
        let out = check(&http(port, "/fora"));
        assert_eq!((out.state, out.reason.as_str(), out.field("status")), (State::Critical, "status 503", Some("503")));
        let mut c = http(port, "/fora");
        c.expect_status = (503, 503);
        assert_eq!(check(&c).state, State::Ok);
        assert_eq!(check(&http(port, "/nada")).reason, "status 404");
    }

    #[test]
    fn a_slow_site_is_a_timeout() {
        let port = server(site);
        let mut c = http(port, "/lento");
        c.timeout = 1;
        let started = Instant::now();
        let out = check(&c);
        assert_eq!((out.state, out.reason.as_str()), (State::Critical, "timeout"), "{out:?}");
        assert!(started.elapsed() < Duration::from_millis(2500));
    }

    #[test]
    fn redirects_are_followed_and_counted() {
        let port = server(site);
        let out = check(&http(port, "/velho"));
        assert_eq!(out.state, State::Ok, "{out:?}");
        assert_eq!(out.field("redirects"), Some("2"));
        assert_eq!(out.field("final_url"), Some(format!("\"http://127.0.0.1:{port}/novo\"").as_str()));
        // sem seguir, o 301 é a resposta, e está na faixa de costume (200-399)
        let mut c = http(port, "/velho");
        c.follow = false;
        let out = check(&c);
        assert_eq!((out.state, out.field("status"), out.field("redirects")), (State::Ok, Some("301"), Some("0")));
    }

    #[test]
    fn basic_auth_and_headers_are_sent() {
        let port = server(site);
        let mut c = http(port, "/privado");
        assert_eq!(check(&c).reason, "status 401");
        c.user = Some("vigia".into());
        c.password = Some("segredo".into());
        c.headers.push(("X-Filial".into(), "42".into()));
        assert_eq!(check(&c).state, State::Ok);
    }

    #[test]
    fn a_closed_port_and_a_bad_name_are_critical() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let out = check(&http(port, "/"));
        assert_eq!(out.state, State::Critical, "{out:?}");
        if cfg!(windows) {
            // O Windows repete o SYN contra porta fechada por ~2 s antes de
            // devolver a recusa; com o prazo curto do teste, "timeout" é a
            // resposta verdadeira e igualmente crítica.
            assert!(matches!(out.reason.as_str(), "conexão recusada" | "timeout"), "{out:?}");
        } else {
            assert_eq!(out.reason, "conexão recusada");
        }
        // `.invalid` é reservado (RFC 6761): nunca resolve, em nenhuma plataforma.
        let mut c = Check::new("site", CheckKind::Http, "http://nao-existe.invalid/");
        c.timeout = 5;
        assert_eq!(check(&c).state, State::Critical);
    }

    #[test]
    fn helpers_encode_and_join() {
        assert_eq!(base64(b"vigia:segredo"), "dmlnaWE6c2VncmVkbw==");
        assert_eq!(base64(b"ab"), "YWI=");
        assert_eq!(base64(b""), "");
        assert_eq!(join("http://h:8/a/b?x", "/c"), "http://h:8/c");
        assert_eq!(join("http://h:8/a/b", "c"), "http://h:8/a/c");
        assert_eq!(join("https://h/a", "//o/p"), "https://o/p");
        assert_eq!(join("https://h/a", "http://o/p"), "http://o/p");
        assert_eq!(origin("https://Site.Exemplo/x"), "https://site.exemplo:443");
        assert_eq!(origin("http://h:8080/x"), "http://h:8080");
        assert_ne!(origin("https://a/"), origin("https://b/"));
    }

    #[cfg(feature = "tls")]
    #[test]
    fn https_carries_the_certificate_and_refuses_an_unknown_one() {
        let port = super::super::tls::tests::server::start(3, None, |_| b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec());
        let mut c = Check::new("seguro", CheckKind::Http, &format!("https://localhost:{port}/"));
        c.timeout = 5;
        // autoassinado, sem a autoridade dele: recusado, sem mandar o pedido
        let out = check(&c);
        assert_eq!((out.state, out.reason.as_str()), (State::Critical, "cadeia inválida"), "{out:?}");
        // com a autoridade: ok, com os dias do certificado
        c.ca_pem = Some(include_str!("../../tests/tls/cert.pem").into());
        let out = check(&c);
        assert_eq!(out.state, State::Ok, "{out:?}");
        assert!(out.field("days_left").unwrap().parse::<i64>().unwrap() > 30_000);
        // insecure: aceita mesmo sem a autoridade
        c.ca_pem = None;
        c.insecure = true;
        assert_eq!(check(&c).state, State::Ok);
    }
}
