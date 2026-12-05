use crate::json::{self, Object};
use std::collections::BTreeMap;
use std::io::Read;
use std::net::Ipv4Addr;
use std::time::Duration;

const FIELDS: &[&str] = &[
    "printer-name",
    "printer-make-and-model",
    "printer-state",
    "printer-state-reasons",
    "printer-is-accepting-jobs",
    "queued-job-count",
];
const RESPONSE_LIMIT: usize = 65_536;

pub(super) struct Status {
    pub status: &'static str,
    pub attributes: Option<String>,
    pub model: Option<String>,
    pub state_supported: bool,
    pub code: Option<u16>,
}

impl Status {
    fn new(status: &'static str) -> Self {
        Self { status, attributes: None, model: None, state_supported: false, code: None }
    }
}

pub(super) fn resource_path(advertised: &str) -> Option<String> {
    let path = advertised.strip_prefix('/').unwrap_or(advertised);
    if path.is_empty() || path.len() > 200 || !path.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"/._-".contains(&byte))
        || path.split('/').any(|component| matches!(component, "" | "." | "..")) {
        return None;
    }
    Some(format!("/{path}"))
}

pub(crate) fn attribute(packet: &mut Vec<u8>, tag: u8, name: &str, value: &[u8]) {
    packet.push(tag);
    packet.extend((name.len() as u16).to_be_bytes());
    packet.extend(name.as_bytes());
    packet.extend((value.len() as u16).to_be_bytes());
    packet.extend(value);
}

fn request(ip: Ipv4Addr, port: u16, path: &str) -> Vec<u8> {
    let mut packet = vec![1, 1, 0, 0x0b, 0, 0, 0, 1, 1];
    attribute(&mut packet, 0x47, "attributes-charset", b"utf-8");
    attribute(&mut packet, 0x48, "attributes-natural-language", b"en");
    attribute(&mut packet, 0x45, "printer-uri", format!("ipp://{ip}:{port}{path}").as_bytes());
    for (index, field) in FIELDS.iter().enumerate() {
        attribute(&mut packet, 0x44, if index == 0 { "requested-attributes" } else { "" }, field.as_bytes());
    }
    packet.push(3);
    packet
}

fn sized<'a>(packet: &mut &'a [u8]) -> Option<&'a [u8]> {
    let size = u16::from_be_bytes(packet.get(..2)?.try_into().ok()?) as usize;
    let value = packet.get(2..2 + size)?;
    *packet = &packet[2 + size..];
    Some(value)
}

fn parse(packet: &[u8]) -> Option<Status> {
    if !matches!(*packet.first()?, 1 | 2) || packet.get(4..8)? != [0, 0, 0, 1] {
        return None;
    }
    let code = u16::from_be_bytes(packet.get(2..4)?.try_into().ok()?);
    if code > 0xff {
        return Some(Status { code: Some(code), ..Status::new("ipp_error") });
    }
    let mut tail = &packet[8..];
    let mut current = "";
    let mut group = 0;
    let mut data = BTreeMap::<&str, String>::new();
    let mut reasons = Vec::new();
    let mut model = None;
    while let Some((&tag, rest)) = tail.split_first() {
        tail = rest;
        if tag == 3 {
            let mut attributes = Object::new();
            let state_supported = data.contains_key("printer-state");
            for (key, value) in data {
                attributes.raw(key, &value);
            }
            if !reasons.is_empty() {
                attributes.raw("printer-state-reasons", &format!("[{}]", reasons.join(",")));
            }
            return Some(Status { attributes: Some(attributes.finish()), model, state_supported, ..Status::new("ok") });
        }
        if tag <= 0x0f {
            group = tag;
            current = "";
            continue;
        }
        let name = sized(&mut tail)?;
        let value = sized(&mut tail)?;
        if !name.is_empty() {
            current = std::str::from_utf8(name).unwrap_or("");
        }
        if group != 4 || !FIELDS.contains(&current) {
            continue;
        }
        let decoded = match (current, tag, value) {
            ("queued-job-count", 0x21, _) | ("printer-state", 0x23, _) if value.len() == 4 => {
                let number = i32::from_be_bytes(value.try_into().ok()?);
                if number < 0 { continue }
                number.to_string()
            }
            ("printer-is-accepting-jobs", 0x22, [0]) => "false".into(),
            ("printer-is-accepting-jobs", 0x22, [1]) => "true".into(),
            ("printer-name" | "printer-make-and-model" | "printer-state-reasons", 0x41 | 0x42 | 0x44, _) => {
                let text = String::from_utf8_lossy(value).chars().take(160).collect::<String>();
                if current == "printer-make-and-model" {
                    model = Some(text.clone());
                }
                let mut encoded = String::new();
                json::text(&mut encoded, &text);
                encoded
            }
            _ => continue,
        };
        if current == "printer-state-reasons" {
            if reasons.len() < 16 {
                reasons.push(decoded);
            }
        } else {
            data.insert(current, decoded);
        }
    }
    None
}

pub(crate) fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new().try_proxy_from_env(false).redirects(0)
        .timeout(Duration::from_secs(2)).timeout_connect(Duration::from_millis(800)).build()
}

pub(super) fn query(agent: &ureq::Agent, ip: Ipv4Addr, path: &str) -> Status {
    query_at(agent, ip, 631, path)
}

fn query_at(agent: &ureq::Agent, ip: Ipv4Addr, port: u16, path: &str) -> Status {
    let reply = agent.post(&format!("http://{ip}:{port}{path}"))
        .set("Content-Type", "application/ipp").set("Connection", "close")
        .send_bytes(&request(ip, port, path));
    let response = match reply {
        Ok(response) => response,
        Err(ureq::Error::Status(code, _)) => return Status { code: Some(code), ..Status::new("http_error") },
        Err(_) => return Status::new("unreachable_or_invalid"),
    };
    if response.status() != 200 {
        return Status { code: Some(response.status()), ..Status::new("http_error") };
    }
    if !response.header("Content-Type").is_some_and(|value| value.split(';').next()
        .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("application/ipp"))) {
        return Status::new("unexpected_content_type");
    }
    let mut packet = Vec::new();
    if response.into_reader().take((RESPONSE_LIMIT + 1) as u64).read_to_end(&mut packet).is_err() {
        return Status::new("unreachable_or_invalid");
    }
    if packet.len() > RESPONSE_LIMIT {
        return Status::new("response_limit");
    }
    parse(&packet).unwrap_or_else(|| Status::new("invalid_ipp_response"))
}

/// Um valor de atributo IPP, do jeito que as filas do CUPS os dão.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Value {
    Int(i32),
    Bool(bool),
    Text(String),
}

/// Os atributos de uma impressora, cada um com todos os seus valores (os `1setOf` inteiros).
pub(crate) type Attributes = BTreeMap<String, Vec<Value>>;

/// Um pedido IPP qualquer: a operação, o printer-uri (nenhum quando vazio) e os atributos que se quer de volta.
pub(crate) fn operation(code: u16, uri: &str, requested: &[&str]) -> Vec<u8> {
    let mut packet = vec![1, 1];
    packet.extend(code.to_be_bytes());
    packet.extend([0, 0, 0, 1, 1]);
    attribute(&mut packet, 0x47, "attributes-charset", b"utf-8");
    attribute(&mut packet, 0x48, "attributes-natural-language", b"en");
    if !uri.is_empty() {
        attribute(&mut packet, 0x45, "printer-uri", uri.as_bytes());
    }
    for (index, field) in requested.iter().enumerate() {
        attribute(&mut packet, 0x44, if index == 0 { "requested-attributes" } else { "" }, field.as_bytes());
    }
    packet.push(3);
    packet
}

/// Os grupos de impressora (etiqueta 4) de uma resposta de sucesso, na ordem: um por fila
/// quando é CUPS-Get-Printers. Até 64 grupos, 64 valores por atributo, textos até 160.
pub(crate) fn printers(packet: &[u8]) -> Option<Vec<Attributes>> {
    if !matches!(*packet.first()?, 1 | 2) || u16::from_be_bytes(packet.get(2..4)?.try_into().ok()?) > 0xff {
        return None;
    }
    let mut tail = packet.get(8..)?;
    let mut groups = Vec::new();
    let mut group = 0;
    let mut current = String::new();
    while let Some((&tag, rest)) = tail.split_first() {
        tail = rest;
        if tag == 3 {
            return Some(groups);
        }
        if tag <= 0x0f {
            group = tag;
            current.clear();
            if tag == 4 {
                if groups.len() == 64 { return Some(groups) }
                groups.push(Attributes::new());
            }
            continue;
        }
        let name = sized(&mut tail)?;
        let value = sized(&mut tail)?;
        if !name.is_empty() {
            current = String::from_utf8_lossy(name).into_owned();
        }
        let Some(attributes) = groups.last_mut().filter(|_| group == 4) else { continue };
        let decoded = match tag {
            0x21 | 0x23 if value.len() == 4 => Value::Int(i32::from_be_bytes(value.try_into().ok()?)),
            0x22 if value.len() == 1 => Value::Bool(value[0] != 0),
            0x30..=0x4f => Value::Text(String::from_utf8_lossy(value).chars().take(160).collect()),
            _ => continue,
        };
        let values = attributes.entry(current.clone()).or_default();
        if values.len() < 64 {
            values.push(decoded);
        }
    }
    None
}

/// Manda um pedido IPP por HTTP e devolve a resposta, quando ela é IPP e cabe no limite.
pub(crate) fn post(agent: &ureq::Agent, url: &str, body: &[u8]) -> Option<Vec<u8>> {
    let response = agent.post(url).set("Content-Type", "application/ipp").set("Connection", "close").send_bytes(body).ok()?;
    if response.status() != 200 || !response.header("Content-Type").is_some_and(|value| value.split(';').next()
        .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("application/ipp"))) {
        return None;
    }
    let mut packet = Vec::new();
    response.into_reader().take((RESPONSE_LIMIT + 1) as u64).read_to_end(&mut packet).ok()?;
    (packet.len() <= RESPONSE_LIMIT).then_some(packet)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;

    fn fixture() -> Vec<u8> {
        let mut response = vec![1, 1, 0, 0, 0, 0, 0, 1, 4];
        attribute(&mut response, 0x42, "printer-make-and-model", b"Lab printer");
        attribute(&mut response, 0x23, "printer-state", &3u32.to_be_bytes());
        attribute(&mut response, 0x44, "printer-state-reasons", b"media-empty-warning");
        attribute(&mut response, 0x44, "", b"door-open");
        response.push(3);
        response
    }

    #[test]
    fn rejects_malformed_packet_and_unsafe_path() {
        let response = fixture();
        assert!(parse(&response[..response.len() - 1]).is_none());
        for path in ["//printer", "../print", "ipp/../print", "ipp?secret=yes", "http://server/ipp"] {
            assert!(resource_path(path).is_none(), "{path}");
        }
        assert_eq!(resource_path("ipp/print").as_deref(), Some("/ipp/print"));
    }

    #[test]
    fn requests_attributes_over_http_and_reads_printer_status() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut stream = BufReader::new(stream);
            let mut header = String::new();
            stream.read_line(&mut header).unwrap();
            assert_eq!(header, "POST /ipp/print HTTP/1.1\r\n");
            let mut size = None;
            loop {
                let mut line = String::new();
                assert_ne!(stream.read_line(&mut line).unwrap(), 0);
                if line == "\r\n" { break }
                if let Some(length) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    size = Some(length.trim().parse().unwrap());
                }
            }
            let mut body = vec![0; size.unwrap()];
            stream.read_exact(&mut body).unwrap();
            assert_eq!(&body[..8], &[1, 1, 0, 0x0b, 0, 0, 0, 1]);
            let response = fixture();
            let mut stream = stream.into_inner();
            write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/ipp\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", response.len()).unwrap();
            stream.write_all(&response).unwrap();
        });
        let status = query_at(&agent(), Ipv4Addr::LOCALHOST, port, "/ipp/print");
        server.join().unwrap();
        assert_eq!(status.status, "ok");
        assert_eq!(status.model.as_deref(), Some("Lab printer"));
        assert!(status.state_supported);
        assert!(status.attributes.unwrap().contains(r#"["media-empty-warning","door-open"]"#));
    }
}
