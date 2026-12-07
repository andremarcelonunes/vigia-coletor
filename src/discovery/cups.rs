//! As impressoras da própria máquina: as filas do CUPS, ligadas por USB ou pela rede,
//! perguntadas ao cupsd local por IPP, só leitura, no mesmo fato `printer.status` das
//! impressoras de rede. Sem CUPS, ou com a porta fechada, nada: não há o que dizer.

use super::ipp::{self, Attributes, Value};
use crate::event::rfc3339;
use crate::host_usb::Device;
use crate::json::{self, Object};
use crate::snmp_poll::printer::{colour, level, marker_errors, supply_kind};
use std::time::SystemTime;

const CUPS_GET_PRINTERS: u16 = 0x4002;
const GET_PRINTER_ATTRIBUTES: u16 = 0x000b;
const MAX_QUEUES: usize = 32;
const ATTRIBUTES: &[&str] = &[
    "printer-name", "printer-state", "printer-state-reasons", "printer-make-and-model", "device-uri",
    "queued-job-count", "printer-is-accepting-jobs", "marker-names", "marker-colors", "marker-levels", "marker-types",
    "printer-uuid",
];

/// A porta para os dispositivos USB desta máquina: o CUPS deixa a fila de uma impressora USB
/// desligada parada à espera (`idle`), como se nada fosse; quem diz se o cabo está lá é o
/// barramento. `None` quando não se lê.
pub(crate) trait UsbInventory {
    fn devices(&self) -> Option<Vec<Device>>;
}

/// O inventário USB de verdade, o mesmo do fato `host.usb`.
struct HostUsb;

impl UsbInventory for HostUsb {
    fn devices(&self) -> Option<Vec<Device>> {
        crate::host_usb::read()
    }
}

/// Lê as filas do CUPS desta máquina e manda um `printer.status` por impressora (as filas da
/// mesma impressora juntas).
pub(crate) fn cycle(every: u64, emit: &mut dyn FnMut(String)) {
    let agent = ipp::agent();
    let host = crate::host_metrics::hostname();
    observe_at(&agent, "localhost:631", &host, (every * 3).max(180), &HostUsb, emit);
}

fn observe_at(agent: &ureq::Agent, server: &str, host: &str, ttl: u64, usb: &dyn UsbInventory, emit: &mut dyn FnMut(String)) {
    // As filas, pelo nome: CUPS-Get-Printers, só com printer-name.
    let Some(list) = ipp::post(agent, &format!("http://{server}/"), &ipp::operation(CUPS_GET_PRINTERS, "", &["printer-name"])) else { return };
    let queues: Vec<String> = ipp::printers(&list).unwrap_or_default().iter()
        .filter_map(|printer| text(printer, "printer-name").map(str::to_string)).take(MAX_QUEUES).collect();
    let mut answered = Vec::new();
    for queue in queues {
        let path = format!("/printers/{}", escape(&queue));
        let request = ipp::operation(GET_PRINTER_ATTRIBUTES, &format!("ipp://localhost:631{path}"), ATTRIBUTES);
        let Some(attributes) = ipp::post(agent, &format!("http://{server}{path}"), &request)
            .and_then(|reply| ipp::printers(&reply)).and_then(|groups| groups.into_iter().next()) else { continue };
        answered.push((queue, attributes));
    }
    let observed = rfc3339(SystemTime::now());
    // O barramento só é lido quando há fila USB: no macOS é um system_profiler.
    let devices = answered.iter().any(|(_, a)| connection(text(a, "device-uri")) == "usb").then(|| usb.devices()).flatten();
    for printer in group(&answered) {
        emit(fact(&printer, host, &observed, ttl, devices.as_deref()));
    }
}

/// Se a impressora de uma fila USB está no barramento.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Presence { Present, Absent, Unknown }

/// O fabricante, para comparar: a primeira palavra, em minúsculas (`Hewlett-Packard` é `hp`).
fn maker(name: &str) -> Option<String> {
    let first = name.split(|c: char| c.is_whitespace() || c == ',' || c == '/').find(|w| !w.is_empty())?.to_ascii_lowercase();
    Some(if first == "hewlett-packard" || first == "hewlett" { "hp".to_string() } else { first })
}

/// Se a impressora de uma fila USB está entre os dispositivos. O `serial=` do device-uri
/// decide sozinho (usb://HP/DeskJet?serial=...). O uuid (`uuid=` do device-uri ou o
/// printer-uuid) acha a impressora pelo serial ou pelo `UUID:` do 1284 Device ID; quando não
/// acha (a maior parte não o diz pelo USB), vale o fabricante: nenhum dispositivo dele no
/// barramento é impressora desligada; um, a gente a dá por ligada. Sem nada disso, não se sabe.
fn presence(attributes: &Attributes, devices: &[Device]) -> Presence {
    let uri = text(attributes, "device-uri").unwrap_or("");
    if connection(Some(uri)) != "usb" {
        return Presence::Unknown;
    }
    let found = |yes: bool| if yes { Presence::Present } else { Presence::Absent };
    if let Some(serial) = query(uri, "serial") {
        return found(devices.iter().any(|d| d.serial.as_deref().is_some_and(|s| s.eq_ignore_ascii_case(serial))));
    }
    let uuids: Vec<String> = query(uri, "uuid").map(bare_uuid).into_iter().chain(text(attributes, "printer-uuid").map(bare_uuid)).collect();
    if devices.iter().any(|d| uuids.iter().any(|u| d.printer_uuid.as_deref() == Some(u.as_str())
        || d.serial.as_deref().is_some_and(|s| s.eq_ignore_ascii_case(u)))) {
        return Presence::Present;
    }
    // O fabricante: do modelo, senão do usb://FABRICANTE/... do device-uri.
    let from_uri = uri.split_once("://").filter(|(scheme, _)| scheme.eq_ignore_ascii_case("usb")).and_then(|(_, rest)| maker(rest));
    let Some(wanted) = text(attributes, "printer-make-and-model").and_then(maker).or(from_uri) else { return Presence::Unknown };
    found(devices.iter().any(|d| [d.vendor.as_deref(), d.product.as_deref()].into_iter().flatten().any(|n| maker(n).as_deref() == Some(wanted.as_str()))))
}

/// A presença de uma impressora, das filas dela: ligada se uma fila a acha; desligada se
/// alguma diz que não e nenhuma a acha; sem inventário, não se sabe.
fn printer_presence(queues: &[&(String, Attributes)], devices: Option<&[Device]>) -> Presence {
    let Some(devices) = devices else { return Presence::Unknown };
    let each: Vec<Presence> = queues.iter().map(|(_, a)| presence(a, devices)).collect();
    if each.contains(&Presence::Present) { Presence::Present } else if each.contains(&Presence::Absent) { Presence::Absent } else { Presence::Unknown }
}

/// O valor de um parâmetro na consulta do device-uri (`?serial=...&uuid=...`), sem os %XX.
fn query<'a>(uri: &'a str, key: &str) -> Option<&'a str> {
    uri.split_once('?')?.1.split('&').find_map(|pair| pair.strip_prefix(key)?.strip_prefix('=')).filter(|v| !v.is_empty())
}

/// Um uuid nu e em minúsculas: sem o `urn:uuid:` do printer-uuid.
fn bare_uuid(uuid: &str) -> String {
    uuid.trim().trim_start_matches("urn:uuid:").to_ascii_lowercase()
}

/// O que diz quem é a impressora por trás de uma fila: o uuid do aparelho no device-uri
/// (`uuid=`), o printer-uuid, e o modelo com o serial. Duas filas com um destes em comum são a
/// mesma impressora (a mesma HP por ippusb:// duas vezes e por dnssd://).
fn identities(attributes: &Attributes) -> Vec<String> {
    let uri = text(attributes, "device-uri").unwrap_or("");
    let mut out: Vec<String> = query(uri, "uuid").map(bare_uuid).into_iter()
        .chain(text(attributes, "printer-uuid").map(bare_uuid)).map(|u| format!("uuid:{u}")).collect();
    if let Some(serial) = query(uri, "serial") {
        // O modelo, sem o driver (`HP Deskjet 3510, hpcups 3.22` e `HP Deskjet 3510` são o mesmo).
        let model = text(attributes, "printer-make-and-model").and_then(|m| m.split(',').next()).unwrap_or("").trim().to_ascii_lowercase();
        out.push(format!("serial:{model}:{serial}"));
    }
    out
}

/// O id da impressora no resource_id: o uuid do aparelho (no device-uri), senão o menor
/// printer-uuid, senão o serial, senão o nome da fila (uma fila que não diz quem é).
fn printer_id(queues: &[&(String, Attributes)]) -> String {
    let uris = || queues.iter().filter_map(|(_, a)| text(a, "device-uri"));
    uris().filter_map(|u| query(u, "uuid")).map(bare_uuid).min()
        .or_else(|| queues.iter().filter_map(|(_, a)| text(a, "printer-uuid")).map(bare_uuid).min())
        .or_else(|| uris().filter_map(|u| query(u, "serial")).min().map(String::from))
        .unwrap_or_else(|| queues[0].0.clone())
}

/// Uma fila `_2`, `_3`: a cópia que o CUPS fez da mesma impressora.
fn numbered(queue: &str) -> bool {
    queue.rsplit_once('_').is_some_and(|(_, n)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Quanto uma fila diz: os suprimentos, os motivos, o estado e o modelo.
fn told(attributes: &Attributes) -> (usize, usize, bool, bool) {
    (texts(attributes, "marker-names").len(), texts(attributes, "printer-state-reasons").into_iter().filter(|r| *r != "none").count(),
     !numbers(attributes, "printer-state").is_empty(), text(attributes, "printer-make-and-model").is_some())
}

/// As filas juntas por impressora: as que dividem uma identidade (de uma em uma, pela
/// transitividade). A ordem é a da primeira fila de cada uma.
fn group(queues: &[(String, Attributes)]) -> Vec<Vec<&(String, Attributes)>> {
    let ids: Vec<Vec<String>> = queues.iter().map(|(_, a)| identities(a)).collect();
    let mut owner: Vec<usize> = (0..queues.len()).collect();
    fn root(owner: &mut [usize], mut i: usize) -> usize {
        while owner[i] != i { owner[i] = owner[owner[i]]; i = owner[i]; }
        i
    }
    for a in 0..queues.len() {
        for b in a + 1..queues.len() {
            if ids[a].iter().any(|id| ids[b].contains(id)) {
                let (ra, rb) = (root(&mut owner, a), root(&mut owner, b));
                owner[rb.max(ra)] = ra.min(rb);
            }
        }
    }
    let mut groups: Vec<(usize, Vec<&(String, Attributes)>)> = Vec::new();
    for (i, queue) in queues.iter().enumerate() {
        let r = root(&mut owner, i);
        match groups.iter_mut().find(|(g, _)| *g == r) {
            Some((_, members)) => members.push(queue),
            None => groups.push((r, vec![queue])),
        }
    }
    groups.into_iter().map(|(_, members)| members).collect()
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

/// marker-types, nos mesmos tipos dos suprimentos do SNMP. O cupsd passa adiante o que a
/// impressora diz, às vezes no nome do Printer-MIB (`inkCartridge`, `tonerCartridge`) e não
/// no do IPP (`ink-cartridge`): as duas grafias valem.
fn supply_type(kind: &str) -> &'static str {
    let kind: String = kind.chars().filter(|c| *c != '-' && *c != '_').map(|c| c.to_ascii_lowercase()).collect();
    match kind.as_str() {
        "toner" | "tonercartridge" | "mattetoner" => "toner",
        "ink" | "inkcartridge" | "inkribbon" | "matteink" => "ink",
        "opc" | "photoconductor" => "drum",
        "wastetoner" => "waste_toner",
        "fuser" => "fuser",
        _ => "other",
    }
}

/// printer-state, nos valores do `printer_state` das impressoras de rede: 3 parada à espera,
/// 4 imprimindo, 5 parada.
fn printer_state(attributes: &Attributes) -> &'static str {
    match numbers(attributes, "printer-state").first() { Some(3) => "idle", Some(4) => "printing", Some(5) => "stopped", _ => "unknown" }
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

/// O `printer.status` de uma impressora, das filas dela: o nome (`device`) é o da fila sem
/// `_2`/`_3`, a de nome mais curto; o estado, os erros e os suprimentos, da fila que mais diz;
/// a ligação é USB se alguma fila é; os trabalhos, a soma.
///
/// Com o inventário USB: a impressora USB fora do barramento sai `status = offline`,
/// `printer_state = disconnected` e os erros `offline` e `disconnected`, além dos que houver;
/// a que está nele, parada à espera ou imprimindo, não é `offline` só pelo `offline-report`
/// que o CUPS deixa na fila.
fn fact(queues: &[&(String, Attributes)], host: &str, observed: &str, ttl: u64, usb: Option<&[Device]>) -> String {
    let device = queues.iter().map(|(name, _)| name).min_by_key(|name| (numbered(name), name.len(), name.as_str())).expect("a printer has a queue");
    let (_, attributes) = queues.iter().max_by_key(|(name, attributes)| (told(attributes), name == device)).expect("a printer has a queue");
    let connections: Vec<&str> = queues.iter().map(|(_, a)| connection(text(a, "device-uri"))).collect();
    let attached = if connections.contains(&"usb") { "usb" } else { connection(text(attributes, "device-uri")) };
    let model = text(attributes, "printer-make-and-model").or_else(|| queues.iter().find_map(|(_, a)| text(a, "printer-make-and-model")));
    let receipt = queues.iter().any(|(_, a)| {
        let uri = text(a, "device-uri").unwrap_or("");
        // A porta, para o `Generic / Text Only`: usb:// ou serial:/ fazem as vezes da USB001 e da COM1.
        let port = match uri.split(':').next().unwrap_or("") { "usb" => "USB", "serial" => "COM", _ => "" };
        crate::host_windows::receipt(text(a, "printer-make-and-model"), &format!("{port} {uri}"))
    });
    let mut names: Vec<&str> = queues.iter().map(|(name, _)| name.as_str()).collect();
    names.sort();
    let mut event = Object::new();
    event.str("type", "printer.status").uint("schema_version", 1).str("resource_id", &format!("printer:{host}:{}", printer_id(queues)))
        .str("observed_at", observed).uint("ttl_seconds", ttl).str("device", device).raw("queues", &quoted(names)).str("host", host).str("method", "ipp")
        .str("connection", attached).opt("model", model).opt("kind", receipt.then_some("receipt"));
    // O status é o printer_state das impressoras de rede, com o nome de sempre aqui; os dois vão.
    // Desligada do USB, o status é `offline` (o que as regras já entendem) e o printer_state
    // diz o porquê, `disconnected`.
    let presence = if attached == "usb" { printer_presence(queues, usb) } else { Presence::Unknown };
    let state = if presence == Presence::Absent { "disconnected" } else { printer_state(attributes) };
    event.str("status", if presence == Presence::Absent { "offline" } else { state }).str("printer_state", state);
    let (names, colors, levels, types) = (texts(attributes, "marker-names"), texts(attributes, "marker-colors"), numbers(attributes, "marker-levels"), texts(attributes, "marker-types"));
    let (mut supplies, mut kinds) = (Vec::new(), Vec::new());
    for (index, name) in names.iter().enumerate() {
        // marker-levels vai de 0 a 100; -1, -2 e -3 não dizem quanto: sem level_percent.
        let (percent, state) = match levels.get(index) {
            Some(&n) if n >= 0 => level(Some(n.into()), Some(100)),
            _ => (None, "unknown"),
        };
        let named = colors.get(index).and_then(|rgb| named_colour(rgb));
        let kind = supply_type(types.get(index).copied().unwrap_or(""));
        let marker = supply_kind(kind, name);
        let mut supply = Object::new();
        supply.str("name", name).str("type", kind).opt("kind", marker).opt("color", colour(named, name).as_deref());
        if let Some(percent) = percent { supply.uint("level_percent", percent); }
        supply.str("state", state);
        supplies.push(supply.finish());
        kinds.push((marker, state));
    }
    let reasons: Vec<&str> = texts(attributes, "printer-state-reasons").into_iter().filter(|r| *r != "none").collect();
    // Ligada e respondendo, o offline que ficou na fila não vale.
    let current: Vec<&str> = reasons.iter().copied()
        .filter(|r| !(presence == Presence::Present && matches!(state, "idle" | "printing") && r.starts_with("offline"))).collect();
    let mut found = errors(&current);
    if receipt {
        // A térmica não tem toner.
        found.retain(|e| !matches!(*e, "low_toner" | "no_toner"));
    }
    // Tinta ou toner, pelo que os suprimentos dizem.
    let mut found = marker_errors(found, &kinds);
    if presence == Presence::Absent {
        for error in ["offline", "disconnected"] {
            if !found.contains(&error) { found.push(error); }
        }
    }
    event.raw("errors", &quoted(found)).raw("reasons", &quoted(reasons.iter().copied()));
    event.raw("supplies", &format!("[{}]", supplies.join(",")));
    let jobs: Vec<u64> = queues.iter().filter_map(|(_, a)| numbers(a, "queued-job-count").first().and_then(|n| u64::try_from(*n).ok())).collect();
    if !jobs.is_empty() {
        event.uint("jobs", jobs.iter().sum());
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
        r#""device":"HP_Color_LaserJet_M255","queues":["HP_Color_LaserJet_M255"],"host":"caixa-1","method":"ipp","connection":"usb","#,
        r#""model":"HP Color LaserJet Pro M255dw, hpcups 3.22.10","status":"idle","printer_state":"idle","errors":["low_toner","no_paper"],"#,
        r#""reasons":["toner-low-report","media-empty-warning"],"#,
        r#""supplies":[{"name":"Black Cartridge HP 206A","type":"toner","kind":"toner","color":"black","level_percent":64,"state":"ok"},"#,
        r#"{"name":"Cyan Cartridge HP 206A","type":"toner","kind":"toner","color":"cyan","level_percent":9,"state":"low"},"#,
        r#"{"name":"Magenta Cartridge HP 206A","type":"toner","kind":"toner","color":"magenta","level_percent":0,"state":"empty"},"#,
        r#"{"name":"Yellow Cartridge HP 206A","type":"toner","kind":"toner","color":"yellow","state":"unknown"},"#,
        r#"{"name":"Imaging Drum","type":"drum","state":"unknown"}],"#,
        r#""jobs":2,"accepting_jobs":true}"#);

    #[test]
    fn a_usb_queue_says_its_levels_in_the_same_fact() {
        let groups = ipp::printers(&response(&[usb_hp()])).unwrap();
        let queue = ("HP_Color_LaserJet_M255".to_string(), groups[0].clone());
        let fact = fact(&[&queue], "caixa-1", "2026-12-05T10:00:00Z", 180, None);
        // Sem uuid, a impressora é o serial do device-uri.
        assert_eq!(fact, format!("{}{USB_HP_FACT}", concat!(r#"{"type":"printer.status","schema_version":1,"resource_id":"printer:caixa-1:VNB3K00000","#,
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
        observe_at(&ipp::agent(), &server, "caixa-1", 180, &NoUsb, &mut |fact| facts.push(fact));
        let asked = cupsd.join().unwrap();
        assert_eq!(asked, [("POST / HTTP/1.1".to_string(), CUPS_GET_PRINTERS), ("POST /printers/HP_Color_LaserJet_M255 HTTP/1.1".to_string(), GET_PRINTER_ATTRIBUTES),
                           ("POST /printers/Fila%20da%20recepcao HTTP/1.1".to_string(), GET_PRINTER_ATTRIBUTES)]);
        assert_eq!(facts.len(), 2);
        assert!(facts[0].ends_with(&format!(",{USB_HP_FACT}")), "{}", facts[0]);
        assert!(facts[1].contains(r#""resource_id":"printer:caixa-1:Fila da recepcao","#), "{}", facts[1]);
        assert!(facts[1].ends_with(r#""device":"Fila da recepcao","queues":["Fila da recepcao"],"host":"caixa-1","method":"ipp","connection":"network","status":"stopped","printer_state":"stopped","errors":["offline"],"reasons":["paused"],"supplies":[]}"#), "{}", facts[1]);
    }

    /// Uma fila da HP Deskjet 3510 do laboratório: o mesmo uuid no device-uri e no printer-uuid.
    fn deskjet(name: &str, uri: &str, reasons: &[&str], markers: bool, jobs: i32) -> (String, Attributes) {
        let int = |n: i32| n.to_be_bytes().to_vec();
        let mut group = vec![
            (0x42, "printer-name", name.as_bytes().to_vec()),
            (0x23, "printer-state", int(3)),
            (0x41, "printer-make-and-model", b"HP DeskJet 3510 series".to_vec()),
            (0x45, "device-uri", uri.as_bytes().to_vec()),
            (0x45, "printer-uuid", b"urn:uuid:1c852a4d-b800-1f08-abcd-9cb654a1b2c3".to_vec()),
            (0x21, "queued-job-count", int(jobs)),
        ];
        for (index, reason) in reasons.iter().enumerate() {
            group.push((0x44, if index == 0 { "printer-state-reasons" } else { "" }, reason.as_bytes().to_vec()));
        }
        if markers {
            group.extend([(0x42, "marker-names", b"Black Ink".to_vec()), (0x42, "", b"Tri-color Ink".to_vec()),
                          (0x42, "marker-colors", b"#000000".to_vec()), (0x42, "", b"#00FFFF#FF00FF#FFFF00".to_vec()),
                          (0x21, "marker-levels", int(40)), (0x21, "", int(10)),
                          (0x44, "marker-types", b"ink-cartridge".to_vec()), (0x44, "", b"ink-cartridge".to_vec())]);
        }
        let groups = ipp::printers(&response(&[group])).unwrap();
        (name.to_string(), groups[0].clone())
    }

    #[test]
    fn the_queues_of_one_printer_make_one_fact() {
        let uuid = "1c852a4d-b800-1f08-abcd-9cb654a1b2c3";
        let queues = vec![
            deskjet("HP_DeskJet_3510_series_2", &format!("ippusb://HP%20DeskJet%203510%20series._ipp._tcp.local/?uuid={uuid}"), &["none"], false, 1),
            deskjet("HP_DeskJet_3510_series", &format!("ippusb://HP%20DeskJet%203510%20series._ipp._tcp.local/?uuid={uuid}"), &["none"], false, 0),
            deskjet("HP_DeskJet_3510_series_3", &format!("dnssd://HP%20DeskJet%203510%20series._ipp._tcp.local/?uuid={uuid}"), &["marker-supply-low-warning"], true, 2),
        ];
        let printers = group(&queues);
        assert_eq!(printers.len(), 1);
        let fact = fact(&printers[0], "mac-lab", "2026-12-05T10:00:00Z", 180, None);
        assert!(fact.contains(&format!(r#""resource_id":"printer:mac-lab:{uuid}","#)), "{fact}");
        assert!(fact.contains(r#""device":"HP_DeskJet_3510_series","queues":["HP_DeskJet_3510_series","HP_DeskJet_3510_series_2","HP_DeskJet_3510_series_3"],"#), "{fact}");
        // USB porque duas filas são; o estado e os suprimentos da que mais disse (a dnssd); os trabalhos somados.
        assert!(fact.contains(r#""connection":"usb","model":"HP DeskJet 3510 series","status":"idle","printer_state":"idle","errors":["low_ink"],"reasons":["marker-supply-low-warning"]"#), "{fact}");
        assert!(fact.contains(r#""name":"Tri-color Ink","type":"ink","kind":"ink","#) && fact.contains(r#""level_percent":10,"state":"low"}]"#), "{fact}");
        assert!(fact.ends_with(r#""jobs":3}"#), "{fact}");
    }

    #[test]
    fn two_printers_stay_two() {
        let queues = vec![
            deskjet("HP_DeskJet_3510_series", "ippusb://HP%20DeskJet%203510%20series._ipp._tcp.local/?uuid=1c852a4d-b800-1f08-abcd-9cb654a1b2c3", &["none"], false, 0),
            ("Recepcao".to_string(), ipp::printers(&response(&[vec![(0x45, "device-uri", b"ipp://192.168.0.40/ipp/print".to_vec()),
                (0x45, "printer-uuid", b"urn:uuid:aaaa0000-0000-0000-0000-000000000040".to_vec())]])).unwrap()[0].clone()),
            // Duas filas usb:// do mesmo aparelho, sem uuid: o modelo (sem o driver) e o serial as juntam.
            ("Brother".to_string(), ipp::printers(&response(&[vec![(0x45, "device-uri", b"usb://Brother/HL-L2350DW?serial=E78123".to_vec()),
                (0x41, "printer-make-and-model", b"Brother HL-L2350DW, using brlaser v6".to_vec())]])).unwrap()[0].clone()),
            ("Brother_2".to_string(), ipp::printers(&response(&[vec![(0x45, "device-uri", b"usb://Brother/HL-L2350DW?serial=E78123".to_vec()),
                (0x41, "printer-make-and-model", b"Brother HL-L2350DW".to_vec())]])).unwrap()[0].clone()),
        ];
        let printers = group(&queues);
        let names: Vec<Vec<&str>> = printers.iter().map(|p| p.iter().map(|(n, _)| n.as_str()).collect()).collect();
        assert_eq!(names, [vec!["HP_DeskJet_3510_series"], vec!["Recepcao"], vec!["Brother", "Brother_2"]]);
        assert!(fact(&printers[1], "h", "t", 180, None).contains(r#""resource_id":"printer:h:aaaa0000-0000-0000-0000-000000000040","#));
        let brother = fact(&printers[2], "h", "t", 180, None);
        assert!(brother.contains(r#""resource_id":"printer:h:E78123","#) && brother.contains(r#""device":"Brother","queues":["Brother","Brother_2"],"#), "{brother}");
    }

    #[test]
    fn a_receipt_printer_says_so_and_has_no_toner() {
        let epson = ("EPSON_TM-T20".to_string(), ipp::printers(&response(&[vec![(0x45, "device-uri", b"usb://EPSON/TM-T20?serial=J6HF012345".to_vec()),
            (0x41, "printer-make-and-model", b"EPSON TM-T20".to_vec()), (0x44, "printer-state-reasons", b"media-empty-error".to_vec()),
            (0x44, "", b"toner-empty-warning".to_vec())]])).unwrap()[0].clone());
        let fact = fact(&[&epson], "caixa-1", "t", 180, None);
        assert!(fact.contains(r#""model":"EPSON TM-T20","kind":"receipt","status":"unknown","printer_state":"unknown","errors":["no_paper"],"#), "{fact}");
        let text = ("Cupom".to_string(), ipp::printers(&response(&[vec![(0x45, "device-uri", b"serial:/dev/ttyS0?baud=9600".to_vec()),
            (0x41, "printer-make-and-model", b"Generic Text-Only Printer".to_vec())]])).unwrap()[0].clone());
        assert!(super::fact(&[&text], "caixa-1", "t", 180, None).contains(r#""kind":"receipt""#));
        let hp = ("HP".to_string(), ipp::printers(&response(&[usb_hp()])).unwrap()[0].clone());
        // A HP não é de cupom: o kind dela é o dos suprimentos, não o da impressora.
        assert!(!super::fact(&[&hp], "caixa-1", "t", 180, None).contains(r#""kind":"receipt""#));
    }

    /// Uma jato de tinta USB como o cupsd do macOS a dá: marker-types no nome do Printer-MIB
    /// (`inkCartridge`), os nomes em minúsculas, o preto vazio e nenhum nível negativo.
    #[test]
    fn an_inkjet_through_cups_says_ink() {
        let int = |n: i32| n.to_be_bytes().to_vec();
        let group = vec![
            (0x23, "printer-state", int(4)),
            (0x44, "printer-state-reasons", b"marker-supply-low-warning".to_vec()), (0x44, "", b"offline-report".to_vec()),
            (0x44, "", b"media-needed".to_vec()), (0x44, "", b"toner-empty-error".to_vec()),
            (0x45, "device-uri", b"usb://HP/Deskjet%203510%20series?serial=XX0000000000".to_vec()),
            (0x42, "marker-names", b"tri-color ink".to_vec()), (0x42, "", b"black ink".to_vec()), (0x42, "", b"maintenance".to_vec()),
            (0x42, "marker-colors", b"#00FFFF#FF00FF#FFFF00".to_vec()), (0x42, "", b"#000000".to_vec()), (0x42, "", b"none".to_vec()),
            (0x21, "marker-levels", int(20)), (0x21, "", int(0)), (0x21, "", int(-2)),
            (0x44, "marker-types", b"inkCartridge".to_vec()), (0x44, "", b"inkCartridge".to_vec()), (0x44, "", b"other".to_vec()),
        ];
        let queue = ("Deskjet".to_string(), ipp::printers(&response(&[group])).unwrap()[0].clone());
        let fact = fact(&[&queue], "mac-1", "t", 180, None);
        assert!(fact.contains(r#""status":"printing","printer_state":"printing","errors":["low_ink","offline","no_paper","no_ink"],"#), "{fact}");
        assert!(fact.contains(concat!(r#""supplies":[{"name":"tri-color ink","type":"ink","kind":"ink","level_percent":20,"state":"ok"},"#,
            r#"{"name":"black ink","type":"ink","kind":"ink","color":"black","level_percent":0,"state":"empty"},"#,
            r#"{"name":"maintenance","type":"other","state":"unknown"}]"#)), "{fact}");
    }

    #[test]
    fn marker_types_in_both_spellings() {
        for (said, kind) in [("ink-cartridge", "ink"), ("inkCartridge", "ink"), ("ink", "ink"), ("ink-ribbon", "ink"), ("toner", "toner"),
                             ("toner-cartridge", "toner"), ("tonerCartridge", "toner"), ("opc", "drum"), ("photo-conductor", "drum"),
                             ("waste-toner", "waste_toner"), ("wasteToner", "waste_toner"), ("fuser", "fuser"), ("other", "other"), ("", "other")] {
            assert_eq!(supply_type(said), kind, "{said}");
        }
    }

    /// O inventário USB de mentira: `None` é o que não se leu.
    struct FakeUsb(Option<Vec<Device>>, std::cell::Cell<usize>);

    impl UsbInventory for FakeUsb {
        fn devices(&self) -> Option<Vec<Device>> {
            self.1.set(self.1.get() + 1);
            self.0.clone()
        }
    }

    struct NoUsb;

    impl UsbInventory for NoUsb {
        fn devices(&self) -> Option<Vec<Device>> { None }
    }

    fn usb(vendor: &str, product: &str, serial: Option<&str>, uuid: Option<&str>) -> Device {
        Device { id: format!("03f0:0000:{}", serial.unwrap_or("x")), vendor_id: "03f0".into(), product_id: "0000".into(),
                 vendor: Some(vendor.into()), product: Some(product.into()), class: "printer", serial: serial.map(String::from),
                 status: "ok", printer_uuid: uuid.map(String::from) }
    }

    const UUID: &str = "1c852a4d-b800-1f08-abcd-9cb654a1b2c3";

    fn ippusb(reasons: &[&str]) -> (String, Attributes) {
        deskjet("HP_DeskJet_3510_series", &format!("ippusb://HP%20DeskJet%203510%20series._ipp._tcp.local/?uuid={UUID}"), reasons, false, 0)
    }

    #[test]
    fn an_unplugged_usb_printer_is_disconnected_and_offline() {
        let queue = ippusb(&["offline-report", "media-needed"]);
        // Só um mouse no barramento: nenhuma HP.
        let mouse = [Device { vendor: Some("Logitech".into()), product: Some("USB Receiver".into()), class: "hid", ..usb("x", "x", None, None) }];
        let fact = fact(&[&queue], "mac-1", "t", 180, Some(&mouse));
        assert!(fact.contains(r#""status":"offline","printer_state":"disconnected","errors":["offline","no_paper","disconnected"],"reasons":["offline-report","media-needed"]"#), "{fact}");
        // Nada no barramento, nem o offline-report: os dois erros, do mesmo jeito.
        let fact = super::fact(&[&ippusb(&["none"])], "mac-1", "t", 180, Some(&[]));
        assert!(fact.contains(r#""status":"offline","printer_state":"disconnected","errors":["offline","disconnected"],"#), "{fact}");
    }

    #[test]
    fn a_plugged_usb_printer_is_not_offline_for_an_offline_report() {
        let queue = ippusb(&["offline-report", "media-needed"]);
        // Achada pelo fabricante: a Deskjet não diz o uuid pelo USB.
        let hp = [usb("HP", "Deskjet 3510 series", Some("XX0000000000"), None)];
        let fact = fact(&[&queue], "mac-1", "t", 180, Some(&hp));
        assert!(fact.contains(r#""status":"idle","printer_state":"idle","errors":["no_paper"],"reasons":["offline-report","media-needed"]"#), "{fact}");
        // Parada (printer-state 5), o offline fica: é a fila que diz.
        let mut stopped = ippusb(&["offline-report"]);
        stopped.1.insert("printer-state".into(), vec![Value::Int(5)]);
        assert!(super::fact(&[&stopped], "mac-1", "t", 180, Some(&hp)).contains(r#""status":"stopped","printer_state":"stopped","errors":["offline"],"#));
    }

    #[test]
    fn without_the_usb_inventory_nothing_changes() {
        let queue = ippusb(&["offline-report"]);
        let fact = fact(&[&queue], "mac-1", "t", 180, None);
        assert!(fact.contains(r#""status":"idle","printer_state":"idle","errors":["offline"],"#), "{fact}");
        // Uma impressora de rede não se procura no barramento.
        let network = deskjet("Rede", "ipp://printer.example/ipp/print", &["offline-report"], false, 0);
        assert!(super::fact(&[&network], "mac-1", "t", 180, Some(&[])).contains(r#""status":"idle","printer_state":"idle","errors":["offline"],"#));
    }

    #[test]
    fn the_usb_printer_is_found_by_serial_or_by_uuid() {
        let queue = ("HP_Color_LaserJet_M255".to_string(), ipp::printers(&response(&[usb_hp()])).unwrap()[0].clone());
        let attributes = &queue.1;
        // O serial= decide sozinho: outra HP no barramento não é esta.
        assert_eq!(presence(attributes, &[usb("HP", "Color LaserJet Pro M255dw", Some("vnb3k00000"), None)]), Presence::Present);
        assert_eq!(presence(attributes, &[usb("HP", "Color LaserJet Pro M255dw", Some("OTHER00000"), None)]), Presence::Absent);
        let fact = fact(&[&queue], "caixa-1", "t", 180, Some(&[usb("HP", "LaserJet", Some("OTHER00000"), None)]));
        assert!(fact.contains(r#""status":"offline","printer_state":"disconnected","errors":["low_toner","no_paper","offline","disconnected"],"#), "{fact}");
        // O uuid: pelo UUID: do 1284 Device ID ou pelo serial, mesmo de outro fabricante.
        let (_, by_uuid) = ippusb(&["none"]);
        assert_eq!(presence(&by_uuid, &[usb("Acme", "Printer", None, Some(UUID))]), Presence::Present);
        assert_eq!(presence(&by_uuid, &[usb("Acme", "Printer", Some(&UUID.to_uppercase()), None)]), Presence::Present);
        assert_eq!(presence(&by_uuid, &[usb("Acme", "Printer", Some("ABC"), None)]), Presence::Absent);
        assert_eq!(presence(&by_uuid, &[usb("Hewlett-Packard", "Deskjet", None, None)]), Presence::Present);
        // Sem modelo nem serial, não se sabe.
        let bare = deskjet("x", "usb://", &["none"], false, 0).1;
        let mut bare = bare;
        bare.remove("printer-make-and-model");
        bare.remove("printer-uuid");
        assert_eq!(presence(&bare, &[]), Presence::Unknown);
        assert_eq!(maker("Hewlett-Packard HP LaserJet").as_deref(), Some("hp"));
        assert_eq!(maker("  ").as_deref(), None);
    }

    #[test]
    fn the_usb_inventory_is_read_only_when_a_queue_is_usb() {
        let list = response(&[vec![(0x42, "printer-name", b"HP_Color_LaserJet_M255".to_vec())]]);
        let (server, answered) = cupsd(vec![list, response(&[usb_hp()])]);
        let inventory = FakeUsb(Some(Vec::new()), Default::default());
        let mut facts = Vec::new();
        observe_at(&ipp::agent(), &server, "caixa-1", 180, &inventory, &mut |fact| facts.push(fact));
        answered.join().unwrap();
        assert_eq!(inventory.1.get(), 1);
        assert!(facts[0].contains(r#""printer_state":"disconnected""#), "{}", facts[0]);

        let list = response(&[vec![(0x42, "printer-name", b"Rede".to_vec())]]);
        let rede = response(&[vec![(0x23, "printer-state", 3i32.to_be_bytes().to_vec()), (0x45, "device-uri", b"ipp://printer.example/ipp/print".to_vec())]]);
        let (server, answered) = cupsd(vec![list, rede]);
        let inventory = FakeUsb(Some(Vec::new()), Default::default());
        observe_at(&ipp::agent(), &server, "caixa-1", 180, &inventory, &mut |fact| facts.push(fact));
        answered.join().unwrap();
        assert_eq!(inventory.1.get(), 0);
    }

    #[test]
    fn without_cups_there_is_nothing_to_say() {
        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = closed.local_addr().unwrap().to_string();
        drop(closed);
        let mut facts = Vec::new();
        observe_at(&ipp::agent(), &server, "caixa-1", 180, &NoUsb, &mut |fact| facts.push(fact));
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
