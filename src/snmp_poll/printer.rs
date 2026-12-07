//! Impressoras de rede por SNMP v2c, só leitura: o Printer-MIB (RFC 3805) e o
//! Host-Resources-MIB (RFC 2790) dizem o estado, os erros, os suprimentos, as bandejas, os
//! alertas e o contador de páginas, no fato `printer.status`.
//!
//! Tudo é o que der: uma impressora sem Printer-MIB ainda diz o estado e os erros pelo
//! Host-Resources; o que ela não diz fica de fora, sem derrubar o fato.

use crate::config::SnmpPoll;
use crate::event::rfc3339;
use crate::json::{self, Object};
use crate::snmp::{self, Value};
use std::collections::BTreeMap;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const REPLY_TIMEOUT: Duration = Duration::from_millis(750);
/// Quanto uma impressora pode tomar, do primeiro GET à última coluna.
pub(crate) const BUDGET: Duration = Duration::from_secs(10);
/// Linhas de uma tabela, no máximo: uma impressora tem poucos suprimentos e poucas bandejas.
const MAX_ROWS: usize = 64;
const MAX_TEXT: usize = 160;

const SYS_UPTIME: &str = "1.3.6.1.2.1.1.3.0";
const SYS_NAME: &str = "1.3.6.1.2.1.1.5.0";
const HR_DEVICE_DESCR: &str = "1.3.6.1.2.1.25.3.2.1.3";
const HR_PRINTER_STATUS: &str = "1.3.6.1.2.1.25.3.5.1.1";
const HR_PRINTER_ERRORS: &str = "1.3.6.1.2.1.25.3.5.1.2";
const PRT_SERIAL: &str = "1.3.6.1.2.1.43.5.1.1.17";
const PRT_LIFE_COUNT: &str = "1.3.6.1.2.1.43.10.2.1.4";
const PRT_COLORANT_VALUE: &str = "1.3.6.1.2.1.43.12.1.1.4";
const PRT_CONSOLE_TEXT: &str = "1.3.6.1.2.1.43.16.5.1.2";
const SUPPLIES: &[(&str, &str)] = &[
    ("colorant", "1.3.6.1.2.1.43.11.1.1.3"),
    ("type", "1.3.6.1.2.1.43.11.1.1.5"),
    ("description", "1.3.6.1.2.1.43.11.1.1.6"),
    ("max", "1.3.6.1.2.1.43.11.1.1.8"),
    ("level", "1.3.6.1.2.1.43.11.1.1.9"),
];
const INPUTS: &[(&str, &str)] = &[
    ("max", "1.3.6.1.2.1.43.8.2.1.9"),
    ("level", "1.3.6.1.2.1.43.8.2.1.10"),
    ("media", "1.3.6.1.2.1.43.8.2.1.12"),
    ("name", "1.3.6.1.2.1.43.8.2.1.13"),
    ("description", "1.3.6.1.2.1.43.8.2.1.18"),
];
const ALERTS: &[(&str, &str)] = &[
    ("severity", "1.3.6.1.2.1.43.18.1.1.2"),
    ("code", "1.3.6.1.2.1.43.18.1.1.7"),
    ("description", "1.3.6.1.2.1.43.18.1.1.8"),
];

/// hrPrinterDetectedErrorState, bit a bit: o bit 0 é o mais alto do primeiro octeto (RFC 2790,
/// estendido pela RFC 3805 até o 15º).
const ERRORS: [&str; 15] = [
    "low_paper", "no_paper", "low_toner", "no_toner", "door_open", "jammed", "offline", "service_requested",
    "input_tray_missing", "output_tray_missing", "marker_supply_missing", "output_near_full", "output_full",
    "input_tray_empty", "overdue_prevent_maint",
];

type Row = BTreeMap<&'static str, Value>;
type Table = BTreeMap<Vec<u32>, Row>;

fn path(oid: &str) -> Option<Vec<u32>> {
    oid.split('.').map(|part| part.parse().ok()).collect()
}

struct Session {
    socket: UdpSocket,
    id: u32,
    community: String,
    deadline: Instant,
}

impl Session {
    fn connect(destination: SocketAddr, community: &str, budget: Duration) -> Option<Self> {
        let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
        socket.connect(destination).ok()?;
        let seed = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.subsec_nanos();
        Some(Self { socket, id: seed, community: community.to_string(), deadline: Instant::now() + budget })
    }

    fn ask(&mut self, bulk: u8, oids: &[&[u32]], stop: &AtomicBool) -> Option<Vec<(String, Value)>> {
        if stop.load(Ordering::Relaxed) || Instant::now() >= self.deadline {
            return None;
        }
        self.id = self.id.wrapping_add(1) & 0x7fff_ffff;
        self.socket.send(&snmp::poll_request(&self.community, self.id, bulk, oids)).ok()?;
        let deadline = (Instant::now() + REPLY_TIMEOUT).min(self.deadline);
        let mut response = [0; 16 * 1024];
        loop {
            let left = deadline.checked_duration_since(Instant::now())?;
            if left.is_zero() || stop.load(Ordering::Relaxed) {
                return None;
            }
            self.socket.set_read_timeout(Some(left)).ok()?;
            let size = self.socket.recv(&mut response).ok()?;
            if let Ok(values) = snmp::poll_response(&response[..size], &self.community, self.id) {
                return Some(values);
            }
        }
    }

    /// Uma coluna inteira por GETBULK: cada linha pelo índice depois da base, em ordem.
    /// Para no fim da coluna, no fim da MIB, num OID que não avança, ou no limite de linhas.
    fn column(&mut self, base: &str, stop: &AtomicBool) -> Vec<(Vec<u32>, Value)> {
        let mut out = Vec::new();
        let Some(mut next) = path(base) else { return out };
        let prefix = format!("{base}.");
        while out.len() < MAX_ROWS {
            let Some(values) = self.ask(16, &[&next], stop) else { return out };
            if values.is_empty() {
                return out;
            }
            for (oid, value) in values {
                let (Some(index), Some(full)) = (oid.strip_prefix(&prefix).and_then(path), path(&oid)) else { return out };
                if value == Value::Null || full <= next {
                    return out;
                }
                next = full;
                out.push((index, value));
                if out.len() == MAX_ROWS {
                    return out;
                }
            }
        }
        out
    }

    /// Várias colunas de uma tabela, juntas pelo índice.
    fn table(&mut self, columns: &[(&'static str, &str)], stop: &AtomicBool) -> Table {
        let mut table = Table::new();
        for (key, base) in columns {
            for (index, value) in self.column(base, stop) {
                if table.len() < MAX_ROWS || table.contains_key(&index) {
                    table.entry(index).or_default().insert(key, value);
                }
            }
        }
        table
    }
}

fn hex_bytes(hex: &str) -> Vec<u8> {
    (0..hex.len() / 2).filter_map(|i| u8::from_str_radix(hex.get(2 * i..2 * i + 2)?, 16).ok()).collect()
}

/// Os octetos de um OCTET STRING, como chegaram: o texto volta aos seus bytes.
fn octets(value: &Value) -> Vec<u8> {
    match value {
        Value::Text(text) => text.as_bytes().to_vec(),
        Value::Bytes(hex) => hex_bytes(hex),
        _ => Vec::new(),
    }
}

/// Um texto para gente: o que não é UTF-8 se lê como Latin-1 (há impressoras que falam
/// assim), os NUL do fim saem, os caracteres de controle viram espaço.
fn text(value: &Value) -> Option<String> {
    let raw = match value {
        Value::Text(text) => text.clone(),
        Value::Bytes(hex) => {
            let mut bytes = hex_bytes(hex);
            while bytes.last() == Some(&0) {
                bytes.pop();
            }
            String::from_utf8(bytes.clone()).unwrap_or_else(|_| bytes.iter().map(|&b| b as char).collect())
        }
        _ => return None,
    };
    let clean: String = raw.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let clean = clean.trim();
    (!clean.is_empty()).then(|| clean.chars().take(MAX_TEXT).collect())
}

fn number(value: Option<&Value>) -> Option<i64> {
    match value? {
        Value::Int(n) => Some(*n),
        Value::Uint(n) => i64::try_from(*n).ok(),
        _ => None,
    }
}

/// Os erros que hrPrinterDetectedErrorState liga: o bit 0 é o mais alto do primeiro octeto.
pub(crate) fn errors(octets: &[u8]) -> Vec<&'static str> {
    ERRORS.iter().enumerate()
        .filter(|(bit, _)| octets.get(bit / 8).is_some_and(|byte| byte & (0x80 >> (bit % 8)) != 0))
        .map(|(_, name)| *name).collect()
}

/// hrPrinterStatus, como se lê.
fn status(code: Option<i64>) -> &'static str {
    match code {
        Some(1) => "other",
        Some(3) => "idle",
        Some(4) => "printing",
        Some(5) => "warmup",
        _ => "unknown",
    }
}

/// prtMarkerSuppliesType, no que importa a quem troca: o resto é `other`.
fn supply_type(code: Option<i64>) -> &'static str {
    match code {
        Some(3 | 21) => "toner",
        Some(5..=7) => "ink",
        Some(9) => "drum",
        Some(4) => "waste_toner",
        Some(15) => "fuser",
        _ => "other",
    }
}

/// Se o suprimento é tinta (`ink`) ou toner (`toner`), para quem prevê quando acaba: pelo tipo
/// (já nos nomes de `supply_type`); quando o tipo não diz (`other`), pelo nome ("ink", "tinta",
/// "toner"). O que é resíduo, cilindro ou fusor não é nenhum dos dois; sem saber, nada.
pub(crate) fn supply_kind(kind: &str, name: &str) -> Option<&'static str> {
    match kind {
        "ink" => return Some("ink"),
        "toner" => return Some("toner"),
        "other" => {}
        _ => return None,
    }
    let name = name.to_lowercase();
    let words: Vec<&str> = name.split(|c: char| !c.is_alphanumeric()).collect();
    if ["waste", "resíduo", "residuo", "drum", "cilindro", "fuser", "fusor"].iter().any(|w| name.contains(w)) {
        None
    } else if name.contains("toner") {
        Some("toner")
    } else if words.contains(&"ink") || name.contains("tinta") {
        Some("ink")
    } else {
        None
    }
}

/// Os erros de suprimento no nome do que acaba: `low_toner`/`no_toner` viram `low_ink`/`no_ink`
/// quando quem está baixo ou vazio é tinta (ou, se nenhum diz, quando todos os que dizem são
/// tinta). Toner, misto ou sem saber, fica `toner`, como sempre foi.
pub(crate) fn marker_errors(errors: Vec<&'static str>, supplies: &[(Option<&'static str>, &'static str)]) -> Vec<&'static str> {
    let known = |only_spent: bool| supplies.iter()
        .filter(move |(kind, state)| kind.is_some() && (!only_spent || matches!(*state, "low" | "empty"))).map(|(kind, _)| *kind);
    let spent: Vec<_> = known(true).collect();
    let said: Vec<_> = if spent.is_empty() { known(false).collect() } else { spent };
    let ink = !said.is_empty() && said.iter().all(|kind| *kind == Some("ink"));
    let mut out = Vec::new();
    for error in errors {
        let named = match error {
            "low_toner" if ink => "low_ink",
            "no_toner" if ink => "no_ink",
            other => other,
        };
        if !out.contains(&named) {
            out.push(named);
        }
    }
    out
}

/// Quanto resta: a porcentagem quando a capacidade é conhecida, e o estado. -3 é "resta
/// algum" (ok, sem número), -2 é "não se sabe"; capacidade -1 (sem limite) ou -2 não dá
/// porcentagem, mas um nível positivo ainda é ok e zero ainda é vazio.
pub(crate) fn level(level: Option<i64>, max: Option<i64>) -> (Option<u64>, &'static str) {
    match (level, max) {
        (Some(-3), _) => (None, "ok"),
        (Some(0), Some(max)) if max > 0 => (Some(0), "empty"),
        (Some(0), _) => (None, "empty"),
        (Some(level), Some(max)) if level > 0 && max > 0 => {
            let percent = ((level as f64 / max as f64 * 100.0).round() as u64).min(100);
            (Some(percent), if percent <= 15 { "low" } else { "ok" })
        }
        (Some(level), _) if level > 0 => (None, "ok"),
        _ => (None, "unknown"),
    }
}

/// A cor de um suprimento: prtMarkerColorantValue quando ele diz uma, ou o que o nome diz.
pub(crate) fn colour(colorant: Option<&str>, name: &str) -> Option<String> {
    if let Some(value) = colorant.map(|c| c.trim().to_lowercase()).filter(|c| !matches!(c.as_str(), "" | "unknown" | "none" | "other")) {
        return Some(value);
    }
    let name = name.to_lowercase();
    let words: Vec<&str> = name.split(|c: char| !c.is_alphanumeric()).collect();
    [("black", &["black", "preto", "negro", "bk", "k"][..]), ("cyan", &["cyan", "ciano", "c"][..]),
     ("magenta", &["magenta", "m"][..]), ("yellow", &["yellow", "amarelo", "y"][..])]
        .iter().find(|(_, said)| said.iter().any(|w| words.contains(w))).map(|(color, _)| color.to_string())
}

fn list(values: &[String]) -> String {
    format!("[{}]", values.join(","))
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

/// O primeiro valor de uma coluna que pertence ao dispositivo, ou o primeiro de todos.
fn first_of(rows: &[(Vec<u32>, Value)], device: Option<u32>) -> Option<&Value> {
    rows.iter().find(|(index, _)| device.is_none() || index.first() == device.as_ref()).or(rows.first()).map(|(_, value)| value)
}

/// Lê a impressora e escreve o seu `printer.status`; nada, quando ela não responde a nada.
pub(crate) fn observe(destination: SocketAddr, community: &str, device: Option<&str>, ttl: u64, budget: Duration, stop: &AtomicBool) -> Option<String> {
    let observed = rfc3339(SystemTime::now());
    let mut session = Session::connect(destination, community, budget)?;
    let oids = [path(SYS_UPTIME)?, path(SYS_NAME)?];
    let oids: Vec<&[u32]> = oids.iter().map(Vec::as_slice).collect();
    let answer = session.ask(0, &oids, stop).or_else(|| session.ask(0, &oids, stop))?;
    let get = |oid: &str| answer.iter().find(|(name, _)| name == oid).map(|(_, value)| value);
    let ip = destination.ip().to_string();
    let name = device.map(str::to_string).or_else(|| get(SYS_NAME).and_then(text)).unwrap_or_else(|| ip.clone());
    let mut event = header(&observed, ttl, &ip, &name);

    // O Host-Resources: o estado e os erros, e o índice do dispositivo que é a impressora.
    let states = session.column(HR_PRINTER_STATUS, stop);
    let index = states.first().and_then(|(index, _)| index.first().copied());
    let model = index.and_then(|index| {
        let oid = path(&format!("{HR_DEVICE_DESCR}.{index}"))?;
        session.ask(0, &[&oid], stop)?.into_iter().next().and_then(|(_, value)| text(&value))
    });
    let detected = session.column(HR_PRINTER_ERRORS, stop);
    let serial = session.column(PRT_SERIAL, stop);
    let found = first_of(&detected, index).map(octets).map(|o| errors(&o)).unwrap_or_default();

    // Os suprimentos, com a cor pela tabela de corantes quando ela diz.
    let colorants: BTreeMap<Vec<u32>, String> = session.column(PRT_COLORANT_VALUE, stop).into_iter()
        .filter_map(|(index, value)| Some((index, text(&value)?))).collect();
    let (mut supplies, mut kinds) = (Vec::new(), Vec::new());
    for (index, row) in session.table(SUPPLIES, stop) {
        let name = row.get("description").and_then(text).unwrap_or_else(|| format!("supply {}", index.last().unwrap_or(&0)));
        let colorant = number(row.get("colorant")).filter(|c| *c > 0)
            .and_then(|c| colorants.get(&vec![*index.first().unwrap_or(&1), c as u32]));
        let (percent, state) = level(number(row.get("level")), number(row.get("max")));
        let kind = supply_type(number(row.get("type")));
        let marker = supply_kind(kind, &name);
        let mut supply = Object::new();
        supply.str("name", &name).str("type", kind).opt("kind", marker)
            .opt("color", colour(colorant.map(String::as_str), &name).as_deref());
        if let Some(percent) = percent { supply.uint("level_percent", percent); }
        supply.str("state", state);
        supplies.push(supply.finish());
        kinds.push((marker, state));
    }
    // Os erros só depois dos suprimentos: eles dizem se o que acaba é tinta ou toner.
    event.opt("model", model.as_deref()).opt("serial", first_of(&serial, index).and_then(text).as_deref())
        .str("status", status(number(first_of(&states, index))))
        .raw("errors", &quoted(marker_errors(found, &kinds)))
        .raw("supplies", &list(&supplies));

    let mut trays = Vec::new();
    for (index, row) in session.table(INPUTS, stop) {
        let name = row.get("name").and_then(text).or_else(|| row.get("description").and_then(text))
            .unwrap_or_else(|| format!("tray {}", index.last().unwrap_or(&0)));
        let (percent, state) = level(number(row.get("level")), number(row.get("max")));
        let mut tray = Object::new();
        tray.str("name", &name);
        if let Some(percent) = percent { tray.uint("level_percent", percent); }
        tray.str("state", state).opt("media", row.get("media").and_then(text).as_deref());
        trays.push(tray.finish());
    }
    event.raw("trays", &list(&trays));

    let count = session.column(PRT_LIFE_COUNT, stop);
    if let Some(pages) = number(first_of(&count, index)).and_then(|n| u64::try_from(n).ok()) {
        event.uint("pages_total", pages);
    }

    // Os alertas que pedem alguém: os críticos (3) e os avisos (4, e 5, o aviso que some sozinho).
    let mut alerts = Vec::new();
    for row in session.table(ALERTS, stop).values() {
        let severity = match number(row.get("severity")) { Some(3) => "critical", Some(4 | 5) => "warning", _ => continue };
        let mut alert = Object::new();
        alert.str("severity", severity).str("text", &row.get("description").and_then(text).unwrap_or_default());
        if let Some(code) = number(row.get("code")) { alert.int("code", code); }
        alerts.push(alert.finish());
    }
    event.raw("alerts", &list(&alerts));
    if let Some(Value::Uint(ticks)) = get(SYS_UPTIME) { event.uint("uptime_seconds", ticks / 100); }
    let console: Vec<String> = session.column(PRT_CONSOLE_TEXT, stop).iter().filter_map(|(_, value)| text(value)).collect();
    if !console.is_empty() { event.str("console_text", &console.join(" | ")); }
    Some(event.finish())
}

fn header(observed: &str, ttl: u64, ip: &str, name: &str) -> Object {
    let mut event = Object::new();
    event.str("type", "printer.status").uint("schema_version", 1).str("resource_id", &format!("printer:{ip}"))
        .str("observed_at", observed).uint("ttl_seconds", ttl).str("device", name).str("ip", ip).str("method", "snmp")
        .str("connection", "network").str("host", "");
    event
}

/// Uma impressora dita na configuração (`printer_poll.N.*`): o fato a cada volta, e, quando
/// ela não responde, um com `status = unreachable`, porque alguém disse que ela existe.
pub(crate) fn cycle(config: &SnmpPoll, stop: &AtomicBool, mut emit: impl FnMut(String)) {
    let ttl = (config.every * 3).max(180);
    match observe(config.destination, &config.community, None, ttl, BUDGET, stop) {
        Some(fact) => emit(fact),
        None if !stop.load(Ordering::Relaxed) => {
            let ip = config.destination.ip().to_string();
            let mut event = header(&rfc3339(SystemTime::now()), ttl, &ip, &ip);
            event.str("status", "unreachable");
            emit(event.finish());
        }
        None => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snmp::tests::{oid_bytes, tlv, var};

    /// Lê um elemento BER: a etiqueta, o conteúdo e o que sobra.
    fn element(data: &[u8]) -> (u8, &[u8], &[u8]) {
        let (tag, first) = (data[0], data[1]);
        let (length, start) = match first {
            n if n < 0x80 => (n as usize, 2),
            0x81 => (data[2] as usize, 3),
            _ => (((data[2] as usize) << 8) | data[3] as usize, 4),
        };
        (tag, &data[start..start + length], &data[start + length..])
    }

    fn decode_oid(bytes: &[u8]) -> Vec<u32> {
        let mut out = vec![bytes[0] as u32 / 40, bytes[0] as u32 % 40];
        let mut part = 0u32;
        for &b in &bytes[1..] {
            part = (part << 7) | (b & 0x7f) as u32;
            if b & 0x80 == 0 {
                out.push(part);
                part = 0;
            }
        }
        out
    }

    fn integer(bytes: &[u8]) -> Vec<u8> {
        let n = bytes.iter().fold(0i64, |acc, b| acc << 8 | *b as i64);
        let mut content = n.to_be_bytes().to_vec();
        while content.len() > 1 && ((content[0] == 0 && content[1] & 0x80 == 0) || (content[0] == 0xff && content[1] & 0x80 != 0)) {
            content.remove(0);
        }
        content
    }

    /// Um agente de mentira: uma árvore de OIDs em ordem, que responde a GET (o valor, ou
    /// noSuchObject) e a GETBULK (os próximos, ou endOfMibView), até `requests` perguntas.
    fn agent(tree: Vec<(&'static str, u8, Vec<u8>)>) -> (SocketAddr, std::thread::JoinHandle<usize>) {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        let mut tree: Vec<(Vec<u32>, &str, u8, Vec<u8>)> = tree.into_iter().map(|(oid, tag, value)| (path(oid).unwrap(), oid, tag, value)).collect();
        tree.sort_by(|a, b| a.0.cmp(&b.0));
        let handle = std::thread::spawn(move || {
            socket.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut packet = [0; 4096];
            let mut answered = 0;
            while let Ok((size, peer)) = socket.recv_from(&mut packet) {
                let (_, message, _) = element(&packet[..size]);
                let (_, _, rest) = element(message);
                let (_, community, rest) = element(rest);
                let (kind, pdu, _) = element(rest);
                let (_, id, rest) = element(pdu);
                let (_, _, rest) = element(rest);
                let (_, repetitions, rest) = element(rest);
                let (_, mut bindings, _) = element(rest);
                let mut vars = Vec::new();
                while !bindings.is_empty() {
                    let (_, binding, more) = element(bindings);
                    bindings = more;
                    let (_, name, _) = element(binding);
                    let asked = decode_oid(name);
                    if kind == 0xa0 {
                        match tree.iter().find(|(oid, ..)| *oid == asked) {
                            Some((_, dotted, tag, value)) => vars.push(var(dotted, *tag, value)),
                            None => vars.push(tlv(0x30, &[tlv(0x06, name), tlv(0x80, &[])].concat())),
                        }
                    } else {
                        let count = repetitions.iter().fold(0usize, |acc, b| acc << 8 | *b as usize);
                        let after: Vec<_> = tree.iter().filter(|(oid, ..)| *oid > asked).take(count).collect();
                        for (_, dotted, tag, value) in &after {
                            vars.push(var(dotted, *tag, value));
                        }
                        if after.len() < count {
                            vars.push(tlv(0x30, &[tlv(0x06, &oid_bytes("1.3.6.1.6.3.99")), tlv(0x82, &[])].concat()));
                        }
                    }
                }
                let id = id.iter().fold(0u32, |acc, b| acc << 8 | *b as u32);
                let community = std::str::from_utf8(community).unwrap().to_string();
                socket.send_to(&snmp::poll_packet(&community, 0xa2, id, 0, &vars.concat()), peer).unwrap();
                answered += 1;
            }
            answered
        });
        (address, handle)
    }

    fn int(n: i64) -> (u8, Vec<u8>) {
        (0x02, integer(&n.to_be_bytes()))
    }

    /// O que uma HP LaserJet colorida responde, enxugado: hrDevice 1 é a impressora.
    fn hp() -> Vec<(&'static str, u8, Vec<u8>)> {
        let s = |text: &str| (0x04u8, text.as_bytes().to_vec());
        let mut tree = vec![
            ("1.3.6.1.2.1.1.1.0", s("HP ETHERNET MULTI-ENVIRONMENT")),
            ("1.3.6.1.2.1.1.3.0", (0x43, vec![0x01, 0x6e, 0x36, 0x00])),
            ("1.3.6.1.2.1.1.5.0", s("NPI8C1D2E")),
            ("1.3.6.1.2.1.25.3.2.1.2.1", (0x06, oid_bytes("1.3.6.1.2.1.25.3.1.5"))),
            ("1.3.6.1.2.1.25.3.2.1.3.1", s("HP Color LaserJet MFP M479fdw")),
            ("1.3.6.1.2.1.25.3.5.1.1.1", int(3)),
            // low_toner (bit 2) e door_open (bit 4) no primeiro octeto; input_tray_empty (bit 13) no segundo.
            ("1.3.6.1.2.1.25.3.5.1.2.1", (0x04, vec![0b0010_1000, 0b0000_0100])),
            ("1.3.6.1.2.1.43.5.1.1.17.1", s("VNB3R12345")),
            ("1.3.6.1.2.1.43.8.2.1.9.1.1", int(50)),
            ("1.3.6.1.2.1.43.8.2.1.9.1.2", int(250)),
            ("1.3.6.1.2.1.43.8.2.1.10.1.1", int(-3)),
            ("1.3.6.1.2.1.43.8.2.1.10.1.2", int(0)),
            ("1.3.6.1.2.1.43.8.2.1.12.1.2", s("Letter")),
            ("1.3.6.1.2.1.43.8.2.1.13.1.1", s("Tray 1")),
            ("1.3.6.1.2.1.43.8.2.1.13.1.2", s("")),
            ("1.3.6.1.2.1.43.8.2.1.18.1.2", s("Tray 2")),
            ("1.3.6.1.2.1.43.10.2.1.4.1.1", (0x41, vec![0x00, 0xb5, 0x3c])),
            ("1.3.6.1.2.1.43.12.1.1.4.1.1", s("black")),
            ("1.3.6.1.2.1.43.12.1.1.4.1.2", s("cyan")),
            ("1.3.6.1.2.1.43.12.1.1.4.1.3", s("magenta")),
            ("1.3.6.1.2.1.43.12.1.1.4.1.4", s("yellow")),
            ("1.3.6.1.2.1.43.16.5.1.2.1.1", s("Ready")),
            ("1.3.6.1.2.1.43.16.5.1.2.1.2", (0x04, vec![0])),
            ("1.3.6.1.2.1.43.16.5.1.2.1.3", s("Cyan cartridge low")),
            ("1.3.6.1.2.1.43.18.1.1.2.1.7", int(4)),
            ("1.3.6.1.2.1.43.18.1.1.7.1.7", int(1104)),
            ("1.3.6.1.2.1.43.18.1.1.8.1.7", s("Cyan Cartridge Low")),
            ("1.3.6.1.2.1.43.18.1.1.2.1.9", int(3)),
            ("1.3.6.1.2.1.43.18.1.1.7.1.9", int(3)),
            ("1.3.6.1.2.1.43.18.1.1.8.1.9", s("Close front door")),
            ("1.3.6.1.2.1.43.18.1.1.2.1.10", int(1)),
            ("1.3.6.1.2.1.43.18.1.1.8.1.10", s("Sleep mode on")),
            // Depois da Printer-MIB, a MIB da HP: a caminhada tem de parar antes.
            ("1.3.6.1.4.1.11.2.3.9.1.1.7.0", s("MFG:HP")),
        ];
        // Os quatro cartuchos e o fusor: preto pela tabela de corantes; o fusor não tem cor.
        let supplies: [(&str, i64, i64, i64, i64); 5] = [
            ("Black Cartridge HP W2020A", 1, 21, 2400, 1800), ("Cyan Cartridge HP W2021A", 2, 21, 2100, 210),
            ("Magenta Cartridge HP W2023A", 3, 21, 2100, -3), ("Yellow Cartridge HP W2022A", 4, 21, 2100, 0),
            ("Fuser Kit", 0, 15, -1, -2),
        ];
        let column = |n: u32, i: usize| -> &'static str { Box::leak(format!("1.3.6.1.2.1.43.11.1.1.{n}.1.{}", i + 1).into_boxed_str()) };
        for (i, (name, colorant, kind, max, level)) in supplies.into_iter().enumerate() {
            tree.push((column(3, i), int(colorant)));
            tree.push((column(5, i), int(kind)));
            tree.push((column(6, i), s(name)));
            tree.push((column(8, i), int(max)));
            tree.push((column(9, i), int(level)));
        }
        tree.into_iter().map(|(oid, (tag, value))| (oid, tag, value)).collect()
    }

    #[test]
    fn a_color_laser_says_everything_in_one_fact() {
        let (address, agent) = agent(hp());
        let fact = observe(address, "public", Some("hp-recepcao"), 900, BUDGET, &AtomicBool::new(false)).unwrap();
        agent.join().unwrap();
        let (head, tail) = fact.split_once(r#","ttl_seconds":900,"#).unwrap();
        assert!(head.starts_with(r#"{"type":"printer.status","schema_version":1,"resource_id":"printer:127.0.0.1","observed_at":""#), "{head}");
        assert_eq!(tail, concat!(
            r#""device":"hp-recepcao","ip":"127.0.0.1","method":"snmp","connection":"network","host":"","model":"HP Color LaserJet MFP M479fdw","serial":"VNB3R12345","#,
            r#""status":"idle","errors":["low_toner","door_open","input_tray_empty"],"#,
            r#""supplies":[{"name":"Black Cartridge HP W2020A","type":"toner","kind":"toner","color":"black","level_percent":75,"state":"ok"},"#,
            r#"{"name":"Cyan Cartridge HP W2021A","type":"toner","kind":"toner","color":"cyan","level_percent":10,"state":"low"},"#,
            r#"{"name":"Magenta Cartridge HP W2023A","type":"toner","kind":"toner","color":"magenta","state":"ok"},"#,
            r#"{"name":"Yellow Cartridge HP W2022A","type":"toner","kind":"toner","color":"yellow","level_percent":0,"state":"empty"},"#,
            r#"{"name":"Fuser Kit","type":"fuser","state":"unknown"}],"#,
            r#""trays":[{"name":"Tray 1","state":"ok"},{"name":"Tray 2","level_percent":0,"state":"empty","media":"Letter"}],"#,
            r#""pages_total":46396,"#,
            r#""alerts":[{"severity":"warning","text":"Cyan Cartridge Low","code":1104},{"severity":"critical","text":"Close front door","code":3}],"#,
            r#""uptime_seconds":240000,"console_text":"Ready | Cyan cartridge low"}"#));
    }

    #[test]
    fn without_the_printer_mib_status_and_errors_still_come_and_the_name_is_the_sysname() {
        let tree = hp().into_iter().filter(|(oid, ..)| !oid.starts_with("1.3.6.1.2.1.43.")).collect();
        let (address, agent) = agent(tree);
        let fact = observe(address, "public", None, 900, BUDGET, &AtomicBool::new(false)).unwrap();
        agent.join().unwrap();
        let tail = fact.split_once(r#","ttl_seconds":900,"#).unwrap().1;
        assert_eq!(tail, concat!(r#""device":"NPI8C1D2E","ip":"127.0.0.1","method":"snmp","connection":"network","host":"","model":"HP Color LaserJet MFP M479fdw","#,
            r#""status":"idle","errors":["low_toner","door_open","input_tray_empty"],"supplies":[],"trays":[],"alerts":[],"uptime_seconds":240000}"#));
    }

    #[test]
    fn who_does_not_answer_gives_nothing_automatically_and_unreachable_when_configured() {
        let quiet = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = quiet.local_addr().unwrap();
        let started = Instant::now();
        assert_eq!(observe(address, "public", None, 900, BUDGET, &AtomicBool::new(false)), None);
        assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());
        let config = SnmpPoll { name: "printer-poll-1".into(), destination: address, community: "public".into(), every: 300,
            input: crate::config::Input { udp: None, tcp: None, source: "observacao".into(), key: "k".into() }, names: Vec::new(), wan: Vec::new() };
        let mut facts = Vec::new();
        cycle(&config, &AtomicBool::new(false), |fact| facts.push(fact));
        assert_eq!(facts.len(), 1);
        assert!(facts[0].ends_with(r#","ttl_seconds":900,"device":"127.0.0.1","ip":"127.0.0.1","method":"snmp","connection":"network","host":"","status":"unreachable"}"#), "{}", facts[0]);
    }

    #[test]
    fn error_bits_count_from_the_top_of_the_first_octet() {
        assert_eq!(errors(&[]), Vec::<&str>::new());
        assert_eq!(errors(&[0x80]), ["low_paper"]);
        assert_eq!(errors(&[0x01]), ["service_requested"]);
        assert_eq!(errors(&[0x00, 0x80]), ["input_tray_missing"]);
        assert_eq!(errors(&[0x00, 0x02]), ["overdue_prevent_maint"]);
        // O 16º bit não tem nome: fica de fora.
        assert_eq!(errors(&[0x00, 0x01]), Vec::<&str>::new());
        assert_eq!(errors(&[0x44, 0x00]), ["no_paper", "jammed"]);
        assert_eq!(errors(&[0xff, 0xfe]), ERRORS);
        // O valor como o SNMP o entrega: texto quando os bytes se leem, hexadecimal quando não.
        assert_eq!(errors(&octets(&Value::Text("@".into()))), ["no_paper"]);
        assert_eq!(errors(&octets(&Value::Bytes("0004".into()))), ["input_tray_empty"]);
    }

    /// A mesma HP, mas uma jato de tinta: os cartuchos são inkCartridge (6), e o low_toner que
    /// o hrPrinterDetectedErrorState liga sai como low_ink.
    #[test]
    fn an_inkjet_says_ink_and_low_ink() {
        let tree = hp().into_iter().map(|(oid, tag, value)| {
            let cartridge = oid.starts_with("1.3.6.1.2.1.43.11.1.1.5.1.") && !oid.ends_with(".5");
            (oid, tag, if cartridge { int(6).1 } else { value })
        }).collect();
        let (address, agent) = agent(tree);
        let fact = observe(address, "public", Some("jato"), 900, BUDGET, &AtomicBool::new(false)).unwrap();
        agent.join().unwrap();
        assert!(fact.contains(r#""errors":["low_ink","door_open","input_tray_empty"],"#), "{fact}");
        assert!(fact.contains(r#"{"name":"Cyan Cartridge HP W2021A","type":"ink","kind":"ink","color":"cyan","level_percent":10,"state":"low"}"#), "{fact}");
        // O fusor não é tinta nem toner, e nenhum nível é negativo.
        assert!(fact.contains(r#"{"name":"Fuser Kit","type":"fuser","state":"unknown"}"#), "{fact}");
        assert!(!fact.contains(r#""level_percent":-"#), "{fact}");
    }

    #[test]
    fn ink_or_toner_by_type_then_by_name() {
        assert_eq!(supply_kind("ink", "Black"), Some("ink"));
        assert_eq!(supply_kind("toner", "Black"), Some("toner"));
        assert_eq!(supply_kind("other", "tri-color ink"), Some("ink"));
        assert_eq!(supply_kind("other", "Cartucho de tinta preto"), Some("ink"));
        assert_eq!(supply_kind("other", "Black Toner TN-1060"), Some("toner"));
        assert_eq!(supply_kind("other", "TonerCartridge"), Some("toner"));
        // O resíduo, o cilindro e o fusor não acabam como tinta ou toner; o tipo deles diz.
        assert_eq!(supply_kind("other", "Waste Toner Box"), None);
        assert_eq!(supply_kind("other", "Waste Ink Pad"), None);
        assert_eq!(supply_kind("waste_toner", "Toner Collection Unit"), None);
        assert_eq!(supply_kind("drum", "Drum Unit"), None);
        assert_eq!(supply_kind("fuser", "Fuser Kit"), None);
        // "ink" como palavra, não dentro de outra.
        assert_eq!(supply_kind("other", "Pinkish Maintenance Kit"), None);
        assert_eq!(supply_kind("other", "Supply 1"), None);
    }

    #[test]
    fn supply_errors_are_named_after_what_runs_out() {
        let errors = || vec!["low_toner", "no_toner", "no_paper"];
        // Quem está baixo ou vazio é tinta: low_ink e no_ink.
        assert_eq!(marker_errors(errors(), &[(Some("ink"), "ok"), (Some("ink"), "empty")]), ["low_ink", "no_ink", "no_paper"]);
        // Ninguém baixo, mas todos os que dizem são tinta: a impressora é de tinta.
        assert_eq!(marker_errors(errors(), &[(Some("ink"), "ok"), (None, "unknown")]), ["low_ink", "no_ink", "no_paper"]);
        // Toner, misto ou sem saber: como sempre foi.
        assert_eq!(marker_errors(errors(), &[(Some("toner"), "low")]), errors());
        assert_eq!(marker_errors(errors(), &[(Some("ink"), "low"), (Some("toner"), "empty")]), errors());
        assert_eq!(marker_errors(errors(), &[(None, "low")]), errors());
        assert_eq!(marker_errors(errors(), &[]), errors());
        // O baixo que é de toner vale mesmo numa colorida com um cartucho de tinta ok.
        assert_eq!(marker_errors(vec!["low_toner"], &[(Some("ink"), "ok"), (Some("toner"), "low")]), ["low_toner"]);
    }

    #[test]
    fn supply_levels_at_the_edges() {
        assert_eq!(level(Some(-3), Some(100)), (None, "ok"));
        assert_eq!(level(Some(-3), Some(-2)), (None, "ok"));
        assert_eq!(level(Some(-2), Some(100)), (None, "unknown"));
        assert_eq!(level(Some(-1), Some(100)), (None, "unknown"));
        assert_eq!(level(None, Some(100)), (None, "unknown"));
        assert_eq!(level(Some(40), Some(-1)), (None, "ok"));
        assert_eq!(level(Some(40), Some(-2)), (None, "ok"));
        assert_eq!(level(Some(0), Some(-1)), (None, "empty"));
        assert_eq!(level(Some(0), Some(100)), (Some(0), "empty"));
        assert_eq!(level(Some(15), Some(100)), (Some(15), "low"));
        assert_eq!(level(Some(16), Some(100)), (Some(16), "ok"));
        assert_eq!(level(Some(1), Some(1000)), (Some(0), "low"));
        assert_eq!(level(Some(150), Some(100)), (Some(100), "ok"));
    }

    #[test]
    fn the_colour_comes_from_the_colorant_or_from_the_name() {
        assert_eq!(colour(Some("Black"), "Toner").as_deref(), Some("black"));
        assert_eq!(colour(Some("photo black"), "Cartridge").as_deref(), Some("photo black"));
        assert_eq!(colour(Some("unknown"), "Cyan Cartridge HP 410A").as_deref(), Some("cyan"));
        assert_eq!(colour(None, "Toner Magenta TN-217M").as_deref(), Some("magenta"));
        assert_eq!(colour(None, "YELLOW TONER").as_deref(), Some("yellow"));
        assert_eq!(colour(None, "Cartucho de toner preto").as_deref(), Some("black"));
        assert_eq!(colour(None, "Toner Amarelo").as_deref(), Some("yellow"));
        assert_eq!(colour(None, "Fuser Kit"), None);
        assert_eq!(colour(None, "Imaging Drum"), None);
        // Uma letra só dentro de uma palavra não é cor.
        assert_eq!(colour(None, "Maintenance Kit"), None);
    }

    #[test]
    fn texts_are_cleaned_and_latin1_is_read() {
        assert_eq!(text(&Value::Bytes("4361727475636865206e6567726f00".into())).as_deref(), Some("Cartuche negro"));
        assert_eq!(text(&Value::Bytes("42616e64656a61206ee3006f".into())).as_deref(), Some("Bandeja n\u{e3} o"));
        assert_eq!(text(&Value::Bytes("00".into())), None);
        assert_eq!(text(&Value::Text("  Ready\r\n".into())).as_deref(), Some("Ready"));
        assert_eq!(text(&Value::Int(3)), None);
    }
}
