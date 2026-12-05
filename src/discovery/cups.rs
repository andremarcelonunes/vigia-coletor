//! As impressoras da própria máquina: as filas do CUPS, ligadas por USB ou pela rede,
//! perguntadas ao cupsd local por IPP, só leitura, no mesmo fato `printer.status` das
//! impressoras de rede. Sem CUPS, ou com a porta fechada, nada: não há o que dizer.

use super::ipp::{self, Attributes, Value};
use crate::event::rfc3339;
use crate::json::{self, Object};
use crate::snmp_poll::printer::{colour, level};
use std::time::SystemTime;

const CUPS_GET_PRINTERS: u16 = 0x4002;
const GET_PRINTER_ATTRIBUTES: u16 = 0x000b;
const MAX_QUEUES: usize = 32;
const ATTRIBUTES: &[&str] = &[
    "printer-name", "printer-state", "printer-state-reasons", "printer-make-and-model", "device-uri",
    "queued-job-count", "printer-is-accepting-jobs", "marker-names", "marker-colors", "marker-levels", "marker-types",
];

/// Lê as filas do CUPS desta máquina e manda um `printer.status` por fila.
pub(crate) fn cycle(every: u64, emit: &mut dyn FnMut(String)) {
    let agent = ipp::agent();
    let host = crate::host_metrics::hostname();
    observe_at(&agent, "localhost:631", &host, (every * 3).max(180), emit);
}

fn observe_at(agent: &ureq::Agent, server: &str, host: &str, ttl: u64, emit: &mut dyn FnMut(String)) {
    // As filas, pelo nome: CUPS-Get-Printers, só com printer-name.
    let Some(list) = ipp::post(agent, &format!("http://{server}/"), &ipp::operation(CUPS_GET_PRINTERS, "", &["printer-name"])) else { return };
    let queues: Vec<String> = ipp::printers(&list).unwrap_or_default().iter()
        .filter_map(|printer| text(printer, "printer-name").map(str::to_string)).take(MAX_QUEUES).collect();
    for queue in queues {
        let path = format!("/printers/{}", escape(&queue));
        let request = ipp::operation(GET_PRINTER_ATTRIBUTES, &format!("ipp://localhost:631{path}"), ATTRIBUTES);
        let Some(attributes) = ipp::post(agent, &format!("http://{server}{path}"), &request)
            .and_then(|reply| ipp::printers(&reply)).and_then(|groups| groups.into_iter().next()) else { continue };
        emit(fact(&attributes, &queue, host, &rfc3339(SystemTime::now()), ttl));
    }
}

/// O nome da fila no caminho: o que não é letra, dígito ou `-._~` vai em %XX.
fn escape(queue: &str) -> String {
    queue.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

fn texts<'a>(attributes: &'a Attributes, name: &str) -> Vec<&'a str> {
    attributes.get(name).into_iter().flatten().filter_map(|value| match value { Value::Text(text) => Some(text.as_str()), _ => None }).collect()
}

fn text<'a>(attributes: &'a Attributes, name: &str) -> Option<&'a str> {
    texts(attributes, name).into_iter().next().filter(|text| !text.trim().is_empty())
}

fn numbers(attributes: &Attributes, name: &str) -> Vec<i32> {
    attributes.get(name).into_iter().flatten().filter_map(|value| match value { Value::Int(n) => Some(*n), _ => None }).collect()
}

/// Por onde a fila chega à impressora, pelo device-uri: `usb`, `network` ou `other`.
fn connection(uri: Option<&str>) -> &'static str {
    let Some(uri) = uri else { return "other" };
    let scheme = uri.split(':').next().unwrap_or("").to_ascii_lowercase();
    match scheme.as_str() {
        "usb" | "ippusb" => "usb",
        // O dnssd do macOS carrega o ippusb no nome do serviço (impressora USB anunciada por IPP).
        "dnssd" if uri.to_ascii_lowercase().contains("ippusb") => "usb",
        "ipp" | "ipps" | "http" | "https" | "socket" | "lpd" | "dnssd" | "smb" | "beh" => "network",
        // O HPLIP diz por onde no caminho: hp:/usb/... ou hp:/net/...
        "hp" | "hpfax" if uri.contains("/usb/") => "usb",
        "hp" | "hpfax" if uri.contains("/net/") => "network",
        _ => "other",
    }
}

/// Os motivos do estado (printer-state-reasons) nos mesmos nomes dos erros do SNMP. O
/// sufixo de gravidade sai; um `-error` que não tem nome próprio pede alguém.
pub(crate) fn errors(reasons: &[&str]) -> Vec<&'static str> {
    let mut out = Vec::new();
    for reason in reasons {
        let (base, error) = match reason.strip_suffix("-error") {
            Some(base) => (base, true),
            None => (reason.strip_suffix("-warning").or_else(|| reason.strip_suffix("-report")).unwrap_or(reason), false),
        };
        let named = match base {
            "media-empty" | "media-needed" => "no_paper",
            "media-low" => "low_paper",
            "toner-low" | "marker-supply-low" => "low_toner",
            "toner-empty" | "marker-supply-empty" => "no_toner",
            "media-jam" => "jammed",
            "door-open" | "cover-open" => "door_open",
            "offline" | "paused" => "offline",
            _ if error => "service_requested",
            _ => continue,
        };
        if !out.contains(&named) {
            out.push(named);
        }
    }
    out
}

/// marker-types, nos mesmos tipos dos suprimentos do SNMP.
fn supply_type(kind: &str) -> &'static str {
    match kind {
        "toner" | "toner-cartridge" => "toner",
        "ink" | "ink-cartridge" | "ink-ribbon" => "ink",
        "opc" | "photo-conductor" => "drum",
        "waste-toner" => "waste_toner",
        "fuser" => "fuser",
        _ => "other",
    }
}

/// marker-colors é um #RRGGBB: os quatro do processo têm nome; os outros, o nome do suprimento diz.
fn named_colour(rgb: &str) -> Option<&'static str> {
    match rgb.to_ascii_lowercase().as_str() {
        "#000000" => Some("black"),
        "#00ffff" => Some("cyan"),
        "#ff00ff" => Some("magenta"),
        "#ffff00" => Some("yellow"),
        _ => None,
    }
}

fn quoted<'a>(values: impl IntoIterator<Item = &'a str>) -> String {
    let mut out = String::from("[");
    for (index, value) in values.into_iter().enumerate() {
        if index != 0 { out.push(',') }
        json::text(&mut out, value);
    }
    out.push(']');
    out
}

fn fact(attributes: &Attributes, queue: &str, host: &str, observed: &str, ttl: u64) -> String {
    let mut event = Object::new();
    event.str("type", "printer.status").uint("schema_version", 1).str("resource_id", &format!("printer:{host}:{queue}"))
        .str("observed_at", observed).uint("ttl_seconds", ttl).str("device", queue).str("host", host).str("method", "ipp")
        .str("connection", connection(text(attributes, "device-uri"))).opt("model", text(attributes, "printer-make-and-model"));
    // printer-state: 3 parada à espera, 4 imprimindo, 5 parada.
    event.str("status", match numbers(attributes, "printer-state").first() { Some(3) => "idle", Some(4) => "printing", Some(5) => "stopped", _ => "unknown" });
    let reasons: Vec<&str> = texts(attributes, "printer-state-reasons").into_iter().filter(|r| *r != "none").collect();
    event.raw("errors", &quoted(errors(&reasons))).raw("reasons", &quoted(reasons.iter().copied()));
    let (names, colors, levels, kinds) = (texts(attributes, "marker-names"), texts(attributes, "marker-colors"), numbers(attributes, "marker-levels"), texts(attributes, "marker-types"));
    let mut supplies = Vec::new();
    for (index, name) in names.iter().enumerate() {
        // marker-levels vai de 0 a 100; -1, -2 e -3 não dizem quanto.
        let (percent, state) = match levels.get(index) {
            Some(&n) if n >= 0 => level(Some(n.into()), Some(100)),
            _ => (None, "unknown"),
        };
        let named = colors.get(index).and_then(|rgb| named_colour(rgb));
        let mut supply = Object::new();
        supply.str("name", name).str("type", supply_type(kinds.get(index).copied().unwrap_or("")))
            .opt("color", colour(named, name).as_deref());
        if let Some(percent) = percent { supply.uint("level_percent", percent); }
        supply.str("state", state);
        supplies.push(supply.finish());
    }
    event.raw("supplies", &format!("[{}]", supplies.join(",")));
    if let Some(jobs) = numbers(attributes, "queued-job-count").first().and_then(|n| u64::try_from(*n).ok()) {
        event.uint("jobs", jobs);
    }
    if let Some(Value::Bool(accepting)) = attributes.get("printer-is-accepting-jobs").and_then(|v| v.first()) {
        event.raw("accepting_jobs", if *accepting { "true" } else { "false" });
    }
    event.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::time::Duration;

    fn response(groups: &[Vec<(u8, &str, Vec<u8>)>]) -> Vec<u8> {
        let mut packet = vec![2, 0, 0, 0, 0, 0, 0, 1, 1];
        ipp::attribute(&mut packet, 0x47, "attributes-charset", b"utf-8");
        for group in groups {
            packet.push(4);
            for (tag, name, value) in group {
                ipp::attribute(&mut packet, *tag, name, value);
            }
        }
        packet.push(3);
        packet
    }

    /// O que o cupsd responde de uma HP LaserJet colorida ligada por USB, com o ciano baixo.
    fn usb_hp() -> Vec<(u8, &'static str, Vec<u8>)> {
        let int = |n: i32| n.to_be_bytes().to_vec();
        vec![
            (0x42, "printer-name", b"HP_Color_LaserJet_M255".to_vec()),
            (0x23, "printer-state", int(3)),
            (0x44, "printer-state-reasons", b"toner-low-report".to_vec()),
            (0x44, "", b"media-empty-warning".to_vec()),
            (0x41, "printer-make-and-model", b"HP Color LaserJet Pro M255dw, hpcups 3.22.10".to_vec()),
            (0x45, "device-uri", b"usb://HP/Color%20LaserJet%20Pro%20M255dw?serial=VNB3K00000".to_vec()),
            (0x21, "queued-job-count", int(2)),
            (0x22, "printer-is-accepting-jobs", vec![1]),
            (0x42, "marker-names", b"Black Cartridge HP 206A".to_vec()),
            (0x42, "", b"Cyan Cartridge HP 206A".to_vec()),
            (0x42, "", b"Magenta Cartridge HP 206A".to_vec()),
            (0x42, "", b"Yellow Cartridge HP 206A".to_vec()),
            (0x42, "", b"Imaging Drum".to_vec()),
            (0x42, "marker-colors", b"#000000".to_vec()),
            (0x42, "", b"#00FFFF".to_vec()),
            (0x42, "", b"#FF00FF".to_vec()),
            (0x42, "", b"#FFFF00".to_vec()),
            (0x42, "", b"none".to_vec()),
            (0x21, "marker-levels", int(64)),
            (0x21, "", int(9)),
            (0x21, "", int(0)),
            (0x21, "", int(-3)),
            (0x21, "", int(-1)),
            (0x44, "marker-types", b"toner-cartridge".to_vec()),
            (0x44, "", b"toner-cartridge".to_vec()),
            (0x44, "", b"toner-cartridge".to_vec()),
            (0x44, "", b"toner-cartridge".to_vec()),
            (0x44, "", b"opc".to_vec()),
        ]
    }

    const USB_HP_FACT: &str = concat!(
        r#""device":"HP_Color_LaserJet_M255","host":"caixa-1","method":"ipp","connection":"usb","#,
        r#""model":"HP Color LaserJet Pro M255dw, hpcups 3.22.10","status":"idle","errors":["low_toner","no_paper"],"#,
        r#""reasons":["toner-low-report","media-empty-warning"],"#,
        r#""supplies":[{"name":"Black Cartridge HP 206A","type":"toner","color":"black","level_percent":64,"state":"ok"},"#,
        r#"{"name":"Cyan Cartridge HP 206A","type":"toner","color":"cyan","level_percent":9,"state":"low"},"#,
        r#"{"name":"Magenta Cartridge HP 206A","type":"toner","color":"magenta","level_percent":0,"state":"empty"},"#,
        r#"{"name":"Yellow Cartridge HP 206A","type":"toner","color":"yellow","state":"unknown"},"#,
        r#"{"name":"Imaging Drum","type":"drum","state":"unknown"}],"#,
        r#""jobs":2,"accepting_jobs":true}"#);

    #[test]
    fn a_usb_queue_says_its_levels_in_the_same_fact() {
        let groups = ipp::printers(&response(&[usb_hp()])).unwrap();
        let fact = fact(&groups[0], "HP_Color_LaserJet_M255", "caixa-1", "2026-12-05T10:00:00Z", 180);
        assert_eq!(fact, format!("{}{USB_HP_FACT}", concat!(r#"{"type":"printer.status","schema_version":1,"resource_id":"printer:caixa-1:HP_Color_LaserJet_M255","#,
            r#""observed_at":"2026-12-05T10:00:00Z","ttl_seconds":180,"#)));
    }

    /// Um cupsd de mentira: atende `answers.len()` conexões, uma resposta IPP cada, e devolve
    /// o que lhe pediram (a linha do POST e a operação).
    fn cupsd(answers: Vec<Vec<u8>>) -> (String, std::thread::JoinHandle<Vec<(String, u16)>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = listener.local_addr().unwrap().to_string();
        let handle = std::thread::spawn(move || {
            let mut asked = Vec::new();
            for answer in answers {
                let (stream, _) = listener.accept().unwrap();
                stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                let mut stream = BufReader::new(stream);
                let mut line = String::new();
                stream.read_line(&mut line).unwrap();
                let mut size = 0;
                loop {
                    let mut header = String::new();
                    stream.read_line(&mut header).unwrap();
                    if header == "\r\n" { break }
                    if let Some(length) = header.to_ascii_lowercase().strip_prefix("content-length:") {
                        size = length.trim().parse().unwrap();
                    }
                }
                let mut body = vec![0; size];
                stream.read_exact(&mut body).unwrap();
                asked.push((line.trim_end().to_string(), u16::from_be_bytes([body[2], body[3]])));
                let mut stream = stream.into_inner();
                write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/ipp\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", answer.len()).unwrap();
                stream.write_all(&answer).unwrap();
            }
            asked
        });
        (server, handle)
    }

    #[test]
    fn each_queue_of_cups_is_asked_by_its_own_path() {
        let list = response(&[vec![(0x42, "printer-name", b"HP_Color_LaserJet_M255".to_vec())], vec![(0x42, "printer-name", b"Fila da recepcao".to_vec())]]);
        let recepcao = response(&[vec![(0x23, "printer-state", 5i32.to_be_bytes().to_vec()), (0x44, "printer-state-reasons", b"paused".to_vec()),
                                       (0x45, "device-uri", b"ipp://192.168.0.40/ipp/print".to_vec())]]);
        let (server, cupsd) = cupsd(vec![list, response(&[usb_hp()]), recepcao]);
        let mut facts = Vec::new();
        observe_at(&ipp::agent(), &server, "caixa-1", 180, &mut |fact| facts.push(fact));
        let asked = cupsd.join().unwrap();
        assert_eq!(asked, [("POST / HTTP/1.1".to_string(), CUPS_GET_PRINTERS), ("POST /printers/HP_Color_LaserJet_M255 HTTP/1.1".to_string(), GET_PRINTER_ATTRIBUTES),
                           ("POST /printers/Fila%20da%20recepcao HTTP/1.1".to_string(), GET_PRINTER_ATTRIBUTES)]);
        assert_eq!(facts.len(), 2);
        assert!(facts[0].ends_with(&format!(",{USB_HP_FACT}")), "{}", facts[0]);
        assert!(facts[1].contains(r#""resource_id":"printer:caixa-1:Fila da recepcao","#), "{}", facts[1]);
        assert!(facts[1].ends_with(r#""device":"Fila da recepcao","host":"caixa-1","method":"ipp","connection":"network","status":"stopped","errors":["offline"],"reasons":["paused"],"supplies":[]}"#), "{}", facts[1]);
    }

    #[test]
    fn without_cups_there_is_nothing_to_say() {
        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = closed.local_addr().unwrap().to_string();
        drop(closed);
        let mut facts = Vec::new();
        observe_at(&ipp::agent(), &server, "caixa-1", 180, &mut |fact| facts.push(fact));
        assert!(facts.is_empty());
    }

    #[test]
    fn the_reasons_become_the_same_errors_as_snmp() {
        assert_eq!(errors(&["media-empty-error", "media-needed", "media-low-warning"]), ["no_paper", "low_paper"]);
        assert_eq!(errors(&["toner-low-report", "marker-supply-low-warning"]), ["low_toner"]);
        assert_eq!(errors(&["toner-empty-error", "marker-supply-empty-warning"]), ["no_toner"]);
        assert_eq!(errors(&["media-jam-error", "door-open-error", "cover-open-report"]), ["jammed", "door_open"]);
        assert_eq!(errors(&["offline-report", "paused"]), ["offline"]);
        assert_eq!(errors(&["fuser-over-temp-error", "interpreter-resource-unavailable-error"]), ["service_requested"]);
        // Um aviso sem nome não é erro.
        assert_eq!(errors(&["cups-waiting-for-job-completed", "other-warning", "none"]), Vec::<&str>::new());
    }

    #[test]
    fn the_device_uri_says_how_the_printer_is_attached() {
        assert_eq!(connection(Some("usb://Brother/HL-L2350DW?serial=E78")), "usb");
        assert_eq!(connection(Some("hp:/usb/HP_LaserJet_M15w?serial=VNC")), "usb");
        assert_eq!(connection(Some("hp:/net/HP_LaserJet?ip=10.0.0.9")), "network");
        assert_eq!(connection(Some("ippusb://HP%20LaserJet/ipp/print")), "usb");
        assert_eq!(connection(Some("hpfax:/usb/HP_Fax?serial=VNC")), "usb");
        assert_eq!(connection(Some("dnssd://HP._ippusb._tcp.local/")), "usb");
        assert_eq!(connection(Some("ipps://10.0.0.9/ipp/print")), "network");
        assert_eq!(connection(Some("parallel:/dev/lp0")), "other");
        for uri in ["ipp://10.0.0.9/ipp/print", "socket://10.0.0.9:9100", "dnssd://HP._ipp._tcp.local/", "lpd://10.0.0.9/queue"] {
            assert_eq!(connection(Some(uri)), "network", "{uri}");
        }
        assert_eq!(connection(Some("cups-pdf:/")), "other");
        assert_eq!(connection(None), "other");
    }
}
