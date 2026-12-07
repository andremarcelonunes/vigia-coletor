//! As impressoras da própria máquina: as filas do CUPS, ligadas por USB ou pela rede,
//! perguntadas ao cupsd local por IPP, só leitura, no mesmo fato `printer.status` das
//! impressoras de rede. Sem CUPS, ou com a porta fechada, nada: não há o que dizer.

use super::ipp::{self, Attributes, Value};
use crate::event::rfc3339;
use crate::host_usb::Device;
use crate::json::{self, Object};
use crate::snmp_poll::printer::{colour, level, marker_errors, supply_kind};
use std::collections::HashMap;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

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

/// Quanto se espera, numa coleta, por todas as filas de rede juntas.
const REACH_BUDGET: Duration = Duration::from_secs(2);
/// Quanto vale o que se soube de uma fila de rede.
const REACH_KEEP: Duration = Duration::from_secs(60);

/// Lê as filas do CUPS desta máquina e manda um `printer.status` por impressora (as filas da
/// mesma impressora juntas).
pub(crate) fn cycle(every: u64, emit: &mut dyn FnMut(String)) {
    static REACH: OnceLock<Reachability> = OnceLock::new();
    let reach = REACH.get_or_init(|| Reachability::new(Arc::new(Bonjour), Arc::new(Tcp), REACH_BUDGET, REACH_KEEP));
    let agent = ipp::agent();
    let host = crate::host_metrics::hostname();
    observe_at(&agent, "localhost:631", &host, (every * 3).max(180), &HostUsb, reach, emit);
}

/// Por onde se chega à impressora de uma fila de rede, pelo device-uri.
#[derive(Debug, Clone, PartialEq)]
enum Target {
    /// dnssd://: o nome Bonjour (a instância e o tipo, como `_ipp._tcp`) e o uuid, se o URI diz.
    /// A fila dnssd do CUPS é só um nome guardado: existir não diz que alguém responde por ele.
    Bonjour { instance: String, service: String, uuid: Option<String> },
    /// ipp, ipps, http, https, socket, lpd: o endereço e a porta.
    Tcp { host: String, port: u16 },
}

/// Os %XX de um URI, de volta a bytes.
fn unescape(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = bytes.get(i + 1..i + 3).and_then(|h| std::str::from_utf8(h).ok()).and_then(|h| u8::from_str_radix(h, 16).ok());
        match (bytes[i], hex) {
            (b'%', Some(byte)) => { out.push(byte); i += 3; }
            (byte, _) => { out.push(byte); i += 1; }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// O alvo de uma fila de rede; `None` no que não se sabe testar (smb, beh, hp:/net...).
fn target(uri: &str) -> Option<Target> {
    let (scheme, rest) = uri.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if scheme == "dnssd" {
        // dnssd://Nome%20da%20Impressora._ipp._tcp.local./?uuid=...
        let full = unescape(authority);
        let full = full.trim_end_matches('.');
        let lower = full.to_ascii_lowercase();
        let named = full.get(..full.len().checked_sub(".local".len())?).filter(|_| lower.ends_with(".local"))?;
        let (instance, kind) = named.strip_suffix("._tcp")?.rsplit_once("._")?;
        if instance.is_empty() || kind.is_empty() {
            return None;
        }
        let uuid = query(uri, "uuid").map(bare_uuid);
        return Some(Target::Bonjour { instance: instance.to_string(), service: format!("_{kind}._tcp"), uuid });
    }
    let port = match scheme.as_str() { "ipp" | "ipps" => 631, "http" => 80, "https" => 443, "socket" => 9100, "lpd" => 515, _ => return None };
    let authority = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
    let (host, given) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        (host, after.strip_prefix(':'))
    } else {
        match authority.rsplit_once(':') { Some((host, port)) => (host, Some(port)), None => (authority, None) }
    };
    let port = match given { Some(given) => given.parse().ok()?, None => port };
    (!host.is_empty()).then(|| Target::Tcp { host: unescape(host), port })
}

/// Quem acha um serviço Bonjour na rede. `None` se ninguém responde dentro do prazo.
pub(crate) trait Resolver: Send + Sync {
    fn resolve(&self, instance: &str, service: &str, uuid: Option<&str>, within: Duration) -> Option<SocketAddr>;
}

/// Quem abre (e fecha) uma conexão TCP: `true` se o outro lado aceitou dentro do prazo.
pub(crate) trait Connector: Send + Sync {
    fn connect(&self, host: &str, port: u16, within: Duration) -> bool;
}

/// O Bonjour de verdade: uma pergunta de uma vez só ao grupo mDNS, sem cache (veja `mdns::resolve`).
struct Bonjour;

impl Resolver for Bonjour {
    fn resolve(&self, instance: &str, service: &str, uuid: Option<&str>, within: Duration) -> Option<SocketAddr> {
        super::mdns::resolve(instance, service, uuid, within).map(SocketAddr::V4)
    }
}

/// O TCP de verdade: o nome pelo resolvedor do sistema e um connect com prazo.
struct Tcp;

impl Connector for Tcp {
    fn connect(&self, host: &str, port: u16, within: Duration) -> bool {
        let end = Instant::now() + within;
        let Ok(addresses) = (host, port).to_socket_addrs() else { return false };
        addresses.take(4).any(|address| end.checked_duration_since(Instant::now()).filter(|left| !left.is_zero())
            .is_some_and(|left| TcpStream::connect_timeout(&address, left).is_ok()))
    }
}

/// Se as filas de rede chegam à impressora: as perguntas juntas, cada uma na sua thread, com
/// um prazo só para todas (`budget`); a que não respondeu no prazo não responde. O que se soube
/// vale por `keep`, para a coleta seguinte não perguntar de novo.
pub(crate) struct Reachability {
    resolver: Arc<dyn Resolver>,
    connector: Arc<dyn Connector>,
    budget: Duration,
    keep: Duration,
    cache: Mutex<HashMap<String, (Instant, bool)>>,
}

impl Reachability {
    pub(crate) fn new(resolver: Arc<dyn Resolver>, connector: Arc<dyn Connector>, budget: Duration, keep: Duration) -> Self {
        Reachability { resolver, connector, budget, keep, cache: Mutex::new(HashMap::new()) }
    }

    /// Para cada device-uri que se sabe testar, se chega à impressora.
    fn check(&self, uris: &[&str]) -> HashMap<String, bool> {
        let now = Instant::now();
        let deadline = now + self.budget;
        let mut known = HashMap::new();
        let mut asked = Vec::new();
        {
            let mut cache = self.cache.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            cache.retain(|_, (at, _)| now.duration_since(*at) < self.keep);
            for uri in uris {
                if known.contains_key(*uri) || asked.iter().any(|(u, _)| u == uri) { continue }
                match (cache.get(*uri), target(uri)) {
                    (Some((_, reached)), _) => { known.insert(uri.to_string(), *reached); }
                    (None, Some(target)) => asked.push((uri.to_string(), target)),
                    (None, None) => {}
                }
            }
        }
        if asked.is_empty() {
            return known;
        }
        let (send, receive) = mpsc::channel();
        for (uri, target) in &asked {
            let (resolver, connector, send, uri, target) = (self.resolver.clone(), self.connector.clone(), send.clone(), uri.clone(), target.clone());
            // Sem thread, fica sem resposta: não responde, como a que passou do prazo.
            let _ = std::thread::Builder::new().name("printer-reach".into()).spawn(move || {
                let reached = probe(&*resolver, &*connector, &target, deadline);
                let _ = send.send((uri, reached));
            });
        }
        drop(send);
        let mut answered = HashMap::new();
        while answered.len() < asked.len() {
            let left = deadline.saturating_duration_since(Instant::now());
            match receive.recv_timeout(left) {
                Ok((uri, reached)) => { answered.insert(uri, reached); }
                Err(_) => break,
            }
        }
        let mut cache = self.cache.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        for (uri, _) in asked {
            // Não respondeu no prazo: para quem vê, não responde.
            let reached = answered.get(&uri).copied().unwrap_or(false);
            cache.insert(uri.clone(), (now, reached));
            known.insert(uri, reached);
        }
        known
    }
}

/// Uma pergunta: o Bonjour acha o endereço (com até 60% do que sobra) e o TCP confirma que
/// alguém atende lá; o endereço direto só pelo TCP.
fn probe(resolver: &dyn Resolver, connector: &dyn Connector, target: &Target, deadline: Instant) -> bool {
    let left = || deadline.saturating_duration_since(Instant::now());
    match target {
        Target::Bonjour { instance, service, uuid } => {
            let Some(address) = resolver.resolve(instance, service, uuid.as_deref(), left().mul_f32(0.6)) else { return false };
            let rest = left();
            !rest.is_zero() && connector.connect(&address.ip().to_string(), address.port(), rest)
        }
        Target::Tcp { host, port } => {
            let rest = left();
            !rest.is_zero() && connector.connect(host, *port, rest)
        }
    }
}

/// As filas de rede de uma impressora que saiu do barramento USB: as que se perguntam. Nenhuma
/// para a que está no barramento, a que não é USB ou quando não se sabe.
fn unanswered<'a>(queues: &[&'a (String, Attributes)], bus: Option<&Bus>) -> Vec<&'a str> {
    let has_usb = queues.iter().any(|(_, a)| connection(text(a, "device-uri")) == "usb");
    if !has_usb || printer_presence(queues, bus) != Presence::Absent {
        return Vec::new();
    }
    queues.iter().filter_map(|(_, a)| text(a, "device-uri")).filter(|uri| connection(Some(uri)) == "network").collect()
}

/// Se a impressora responde pela rede: sim se uma fila responde; não se todas as que se
/// testaram não; `None` se nenhuma se testou.
fn reached(uris: &[&str], known: &HashMap<String, bool>) -> Option<bool> {
    let said: Vec<bool> = uris.iter().filter_map(|uri| known.get(*uri).copied()).collect();
    (!said.is_empty()).then(|| said.contains(&true))
}

fn observe_at(agent: &ureq::Agent, server: &str, host: &str, ttl: u64, usb: &dyn UsbInventory, reach: &Reachability, emit: &mut dyn FnMut(String)) {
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
    let printers = group(&answered);
    // O barramento só é lido quando há fila USB: no macOS é um system_profiler.
    let devices = answered.iter().any(|(_, a)| connection(text(a, "device-uri")) == "usb").then(|| usb.devices()).flatten();
    let bus = devices.as_deref().map(|devices| Bus::new(devices, &printers));
    // Fora do barramento e com fila de rede: pergunta-se à rede, todas juntas, num prazo só.
    let paths: Vec<Vec<&str>> = printers.iter().map(|printer| unanswered(printer, bus.as_ref())).collect();
    let everyone: Vec<&str> = paths.iter().flatten().copied().collect();
    let known = if everyone.is_empty() { HashMap::new() } else { reach.check(&everyone) };
    for (printer, uris) in printers.iter().zip(&paths) {
        emit(fact(printer, host, &observed, ttl, bus.as_ref(), reached(uris, &known)));
    }
}

/// O barramento USB, para as filas USB: os dispositivos e o fabricante de cada impressora USB
/// do CUPS (uma por impressora, não por fila), para saber se o fabricante basta.
struct Bus<'a> {
    devices: &'a [Device],
    usb_makers: Vec<String>,
}

impl<'a> Bus<'a> {
    fn new(devices: &'a [Device], printers: &[Vec<&(String, Attributes)>]) -> Self {
        let usb_makers = printers.iter().filter_map(|queues| queues.iter()
            .filter(|(_, a)| connection(text(a, "device-uri")) == "usb").find_map(|(_, a)| queue_maker(a))).collect();
        Bus { devices, usb_makers }
    }

    /// As impressoras (classe `printer`) do barramento de um fabricante.
    fn printers_of<'b>(&'b self, wanted: &'b str) -> impl Iterator<Item = &'a Device> + 'b {
        self.devices.iter().filter(move |d| d.class == "printer" && device_maker(d).as_deref() == Some(wanted))
    }
}

/// Se a impressora de uma fila USB está no barramento. Na dúvida, `Unknown`: vale o que o
/// CUPS diz, como antes.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Presence { Present, Absent, Unknown }

/// O fabricante, para comparar: a primeira palavra, em minúsculas (`Hewlett-Packard` é `hp`).
/// Os nomes que não dizem fabricante (`Generic`, `Raw`, `Local`) não servem.
fn maker(name: &str) -> Option<String> {
    let first = name.split(|c: char| c.is_whitespace() || matches!(c, ',' | '/' | '%' | '?')).find(|w| !w.is_empty())?.to_ascii_lowercase();
    if matches!(first.as_str(), "generic" | "raw" | "local" | "unknown" | "text" | "none") {
        return None;
    }
    Some(if first == "hewlett-packard" || first == "hewlett" { "hp".to_string() } else { first })
}

/// O fabricante de uma fila: o `usb://FABRICANTE/` do device-uri, senão o modelo.
fn queue_maker(attributes: &Attributes) -> Option<String> {
    let uri = text(attributes, "device-uri").unwrap_or("");
    match uri.split_once("://") {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("usb") => maker(rest),
        _ => text(attributes, "printer-make-and-model").and_then(maker),
    }
}

/// O fabricante de um dispositivo USB: o que ele diz de si, senão a primeira palavra do nome.
fn device_maker(device: &Device) -> Option<String> {
    device.vendor.as_deref().and_then(maker).or_else(|| device.product.as_deref().and_then(maker))
}

/// Se a impressora de uma fila USB está no barramento; `None` numa fila que não é USB.
/// - `serial=` no device-uri: ligada se um dispositivo tem esse serial; desligada só se não há
///   no barramento impressora do fabricante sem serial (que poderia ser ela); senão, não se sabe.
/// - o uuid (`uuid=` ou printer-uuid) contra o serial ou o `UUID:` do 1284 Device ID: ligada.
/// - o fabricante (nunca o `Generic`/`Raw`), só entre as impressoras do barramento: nenhuma é
///   desligada; uma só, e uma só impressora USB dele no CUPS, ligada; o resto, não se sabe.
fn presence(attributes: &Attributes, bus: &Bus) -> Option<Presence> {
    let uri = text(attributes, "device-uri").unwrap_or("");
    if connection(Some(uri)) != "usb" {
        return None;
    }
    let wanted = queue_maker(attributes);
    if let Some(serial) = query(uri, "serial") {
        if bus.devices.iter().any(|d| d.serial.as_deref().is_some_and(|s| s.eq_ignore_ascii_case(serial))) {
            return Some(Presence::Present);
        }
        let maybe = bus.devices.iter().any(|d| d.class == "printer" && d.serial.is_none()
            && wanted.as_deref().is_none_or(|w| device_maker(d).as_deref() == Some(w)));
        return Some(if maybe { Presence::Unknown } else { Presence::Absent });
    }
    let uuids: Vec<String> = query(uri, "uuid").map(bare_uuid).into_iter().chain(text(attributes, "printer-uuid").map(bare_uuid)).collect();
    if bus.devices.iter().any(|d| uuids.iter().any(|u| d.printer_uuid.as_deref() == Some(u.as_str())
        || d.serial.as_deref().is_some_and(|s| s.eq_ignore_ascii_case(u)))) {
        return Some(Presence::Present);
    }
    let Some(wanted) = wanted else { return Some(Presence::Unknown) };
    let on_bus = bus.printers_of(&wanted).count();
    let in_cups = bus.usb_makers.iter().filter(|m| **m == wanted).count();
    Some(match (on_bus, in_cups) {
        (0, _) => Presence::Absent,
        (1, 1) => Presence::Present,
        _ => Presence::Unknown,
    })
}

/// A presença de uma impressora, das filas USB dela: ligada se uma a acha; desligada só se
/// todas dizem que não; sem inventário, ou na dúvida, não se sabe.
fn printer_presence(queues: &[&(String, Attributes)], bus: Option<&Bus>) -> Presence {
    let Some(bus) = bus else { return Presence::Unknown };
    let each: Vec<Presence> = queues.iter().filter_map(|(_, a)| presence(a, bus)).collect();
    if each.contains(&Presence::Present) {
        Presence::Present
    } else if !each.is_empty() && each.iter().all(|p| *p == Presence::Absent) {
        Presence::Absent
    } else {
        Presence::Unknown
    }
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

/// Um motivo que o CUPS põe na fila pelo backend de um trabalho (sem papel, atolada, tampa
/// aberta, bandeja de saída cheia...) e só tira quando um trabalho seguinte dá certo. Não são:
/// os suprimentos (marker-supply-*, toner-*, developer-*, opc-*, media-low), que dizem o nível
/// e não o trabalho; `offline`, que a presença decide; e os da própria fila (`paused`,
/// `moving-to-paused`, `shutdown`, os `cups-*`).
fn job_time(reason: &str) -> bool {
    let base = reason.strip_suffix("-error").or_else(|| reason.strip_suffix("-warning")).or_else(|| reason.strip_suffix("-report")).unwrap_or(reason);
    let supply = ["marker-", "toner-", "developer-", "opc-"].iter().any(|p| base.starts_with(p)) || base == "media-low";
    let queue = matches!(base, "offline" | "paused" | "moving-to-paused" | "shutdown") || base.starts_with("cups-");
    !supply && !queue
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
/// Com o inventário USB, a impressora fora do barramento:
/// - só com filas USB, ou com fila de rede que não responde (`network = Some(false)`): não
///   responde, desligada ou fora da rede (não se distingue uma da outra). `status` e
///   `printer_state` `off`, os erros `off` e `offline` além dos que houver; com fila de rede,
///   `connection = usb+network` e `reachable = false`.
/// - com fila de rede que responde (`Some(true)`), ou que não se testou (`None`): a ligação é
///   `network`, e o estado, os erros e os suprimentos são os da fila de rede; `reachable =
///   true` quando se testou.
///
/// A que está no barramento, parada à espera ou imprimindo, não é `offline` só pelo
/// `offline-report` que o CUPS deixa na fila.
fn fact(queues: &[&(String, Attributes)], host: &str, observed: &str, ttl: u64, usb: Option<&Bus>, network: Option<bool>) -> String {
    let device = queues.iter().map(|(name, _)| name).min_by_key(|name| (numbered(name), name.len(), name.as_str())).expect("a printer has a queue");
    let via = |kind: &str, (_, a): &&(String, Attributes)| connection(text(a, "device-uri")) == kind;
    let has_usb = queues.iter().any(|q| via("usb", q));
    let has_network = queues.iter().any(|q| via("network", q));
    let usb_presence = if has_usb { printer_presence(queues, usb) } else { Presence::Unknown };
    // Fora do barramento com fila de rede: a fila dnssd é só um nome guardado, e o CUPS a deixa
    // `idle` com a impressora sumida. Quem diz é a rede: se responde, vale o que a fila de rede
    // diz; se não, não responde por caminho nenhum.
    let absent_with_network = usb_presence == Presence::Absent && has_network;
    let by_network = absent_with_network && network != Some(false);
    let off = usb_presence == Presence::Absent && !by_network;
    let presence = if absent_with_network { Presence::Unknown } else { usb_presence };
    let (_, attributes) = queues.iter().filter(|q| !by_network || via("network", q))
        .max_by_key(|(name, attributes)| (told(attributes), name == device)).expect("a printer has a queue");
    let attached = if by_network { "network" } else if off && has_network { "usb+network" } else if has_usb { "usb" } else { connection(text(attributes, "device-uri")) };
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
        .str("connection", attached);
    if absent_with_network {
        if let Some(reachable) = network {
            event.raw("reachable", if reachable { "true" } else { "false" });
        }
    }
    event.opt("model", model).opt("kind", receipt.then_some("receipt"));
    // O status é o printer_state das impressoras de rede, com o nome de sempre aqui; os dois vão.
    // A que não responde é `off` nos dois.
    let state = if off { "off" } else { printer_state(attributes) };
    event.str("status", state).str("printer_state", state);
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
    let jobs: Vec<u64> = queues.iter().filter_map(|(_, a)| numbers(a, "queued-job-count").first().and_then(|n| u64::try_from(*n).ok())).collect();
    // Fila vazia e parada à espera: o que um trabalho deixou (sem papel, atolada, tampa aberta)
    // não é de agora. O CUPS só limpa esses motivos quando um trabalho seguinte dá certo.
    let quiet = !jobs.is_empty() && jobs.iter().sum::<u64>() == 0 && printer_state(attributes) == "idle";
    let (stale, live): (Vec<&str>, Vec<&str>) = reasons.iter().copied().partition(|r| quiet && job_time(r));
    // Ligada e respondendo, o offline que ficou na fila não vale.
    let current: Vec<&str> = live.into_iter()
        .filter(|r| !(presence == Presence::Present && matches!(state, "idle" | "printing") && r.starts_with("offline"))).collect();
    let mut found = errors(&current);
    if receipt {
        // A térmica não tem toner.
        found.retain(|e| !matches!(*e, "low_toner" | "no_toner"));
    }
    // Tinta ou toner, pelo que os suprimentos dizem.
    let mut found = marker_errors(found, &kinds);
    if off {
        // `offline` também, para as regras de sempre (impressora_com_erro) dispararem.
        for error in ["offline", "off"] {
            if !found.contains(&error) { found.push(error); }
        }
    }
    event.raw("errors", &quoted(found)).raw("reasons", &quoted(reasons.iter().copied()));
    if !stale.is_empty() {
        // Só para quem lê: nenhum alerta sai daqui.
        event.raw("stale_reasons", &quoted(stale));
    }
    event.raw("supplies", &format!("[{}]", supplies.join(",")));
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
        let fact = fact(&[&queue], "caixa-1", "2026-12-05T10:00:00Z", 180, None, None);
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
        observe_at(&ipp::agent(), &server, "caixa-1", 180, &NoUsb, &unreachable(), &mut |fact| facts.push(fact));
        let asked = cupsd.join().unwrap();
        assert_eq!(asked, [("POST / HTTP/1.1".to_string(), CUPS_GET_PRINTERS), ("POST /printers/HP_Color_LaserJet_M255 HTTP/1.1".to_string(), GET_PRINTER_ATTRIBUTES),
                           ("POST /printers/Fila%20da%20recepcao HTTP/1.1".to_string(), GET_PRINTER_ATTRIBUTES)]);
        assert_eq!(facts.len(), 2);
        assert!(facts[0].ends_with(&format!(",{USB_HP_FACT}")), "{}", facts[0]);
        assert!(facts[1].contains(r#""resource_id":"printer:caixa-1:Fila da recepcao","#), "{}", facts[1]);
        assert!(facts[1].ends_with(r#""device":"Fila da recepcao","queues":["Fila da recepcao"],"host":"caixa-1","method":"ipp","connection":"network","status":"stopped","printer_state":"stopped","errors":["offline"],"reasons":["paused"],"supplies":[]}"#), "{}", facts[1]);
    }

    /// Uma fila de uma HP DeskJet 3510: o mesmo uuid no device-uri e no printer-uuid.
    fn deskjet(name: &str, uri: &str, reasons: &[&str], markers: bool, jobs: i32) -> (String, Attributes) {
        let int = |n: i32| n.to_be_bytes().to_vec();
        let mut group = vec![
            (0x42, "printer-name", name.as_bytes().to_vec()),
            (0x23, "printer-state", int(3)),
            (0x41, "printer-make-and-model", b"HP DeskJet 3510 series".to_vec()),
            (0x45, "device-uri", uri.as_bytes().to_vec()),
            (0x45, "printer-uuid", b"urn:uuid:00000000-0000-4000-8000-000000003510".to_vec()),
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
        let uuid = "00000000-0000-4000-8000-000000003510";
        let queues = vec![
            deskjet("HP_DeskJet_3510_series_2", &format!("ippusb://HP%20DeskJet%203510%20series._ipp._tcp.local/?uuid={uuid}"), &["none"], false, 1),
            deskjet("HP_DeskJet_3510_series", &format!("ippusb://HP%20DeskJet%203510%20series._ipp._tcp.local/?uuid={uuid}"), &["none"], false, 0),
            deskjet("HP_DeskJet_3510_series_3", &format!("dnssd://HP%20DeskJet%203510%20series._ipp._tcp.local/?uuid={uuid}"), &["marker-supply-low-warning"], true, 2),
        ];
        let printers = group(&queues);
        assert_eq!(printers.len(), 1);
        let fact = fact(&printers[0], "mac-1", "2026-12-05T10:00:00Z", 180, None, None);
        assert!(fact.contains(&format!(r#""resource_id":"printer:mac-1:{uuid}","#)), "{fact}");
        assert!(fact.contains(r#""device":"HP_DeskJet_3510_series","queues":["HP_DeskJet_3510_series","HP_DeskJet_3510_series_2","HP_DeskJet_3510_series_3"],"#), "{fact}");
        // USB porque duas filas são; o estado e os suprimentos da que mais disse (a dnssd); os trabalhos somados.
        assert!(fact.contains(r#""connection":"usb","model":"HP DeskJet 3510 series","status":"idle","printer_state":"idle","errors":["low_ink"],"reasons":["marker-supply-low-warning"]"#), "{fact}");
        assert!(fact.contains(r#""name":"Tri-color Ink","type":"ink","kind":"ink","#) && fact.contains(r#""level_percent":10,"state":"low"}]"#), "{fact}");
        assert!(fact.ends_with(r#""jobs":3}"#), "{fact}");
    }

    #[test]
    fn two_printers_stay_two() {
        let queues = vec![
            deskjet("HP_DeskJet_3510_series", "ippusb://HP%20DeskJet%203510%20series._ipp._tcp.local/?uuid=00000000-0000-4000-8000-000000003510", &["none"], false, 0),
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
        assert!(fact(&printers[1], "h", "t", 180, None, None).contains(r#""resource_id":"printer:h:aaaa0000-0000-0000-0000-000000000040","#));
        let brother = fact(&printers[2], "h", "t", 180, None, None);
        assert!(brother.contains(r#""resource_id":"printer:h:E78123","#) && brother.contains(r#""device":"Brother","queues":["Brother","Brother_2"],"#), "{brother}");
    }

    #[test]
    fn a_receipt_printer_says_so_and_has_no_toner() {
        let epson = ("EPSON_TM-T20".to_string(), ipp::printers(&response(&[vec![(0x45, "device-uri", b"usb://EPSON/TM-T20?serial=J6HF012345".to_vec()),
            (0x41, "printer-make-and-model", b"EPSON TM-T20".to_vec()), (0x44, "printer-state-reasons", b"media-empty-error".to_vec()),
            (0x44, "", b"toner-empty-warning".to_vec())]])).unwrap()[0].clone());
        let fact = fact(&[&epson], "caixa-1", "t", 180, None, None);
        assert!(fact.contains(r#""model":"EPSON TM-T20","kind":"receipt","status":"unknown","printer_state":"unknown","errors":["no_paper"],"#), "{fact}");
        let text = ("Cupom".to_string(), ipp::printers(&response(&[vec![(0x45, "device-uri", b"serial:/dev/ttyS0?baud=9600".to_vec()),
            (0x41, "printer-make-and-model", b"Generic Text-Only Printer".to_vec())]])).unwrap()[0].clone());
        assert!(super::fact(&[&text], "caixa-1", "t", 180, None, None).contains(r#""kind":"receipt""#));
        let hp = ("HP".to_string(), ipp::printers(&response(&[usb_hp()])).unwrap()[0].clone());
        // A HP não é de cupom: o kind dela é o dos suprimentos, não o da impressora.
        assert!(!super::fact(&[&hp], "caixa-1", "t", 180, None, None).contains(r#""kind":"receipt""#));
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
        let fact = fact(&[&queue], "mac-1", "t", 180, None, None);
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

    const UUID: &str = "00000000-0000-4000-8000-000000003510";

    fn ippusb(reasons: &[&str]) -> (String, Attributes) {
        deskjet("HP_DeskJet_3510_series", &format!("ippusb://HP%20DeskJet%203510%20series._ipp._tcp.local/?uuid={UUID}"), reasons, false, 0)
    }

    /// Um dispositivo que não é impressora (um teclado, uma dock, uma câmera).
    fn gadget(vendor: &str) -> Device {
        Device { class: "hid", ..usb(vendor, "Keyboard", None, None) }
    }

    /// A presença de uma fila sozinha, com o CUPS só com ela.
    fn alone(queue: &(String, Attributes), devices: &[Device]) -> Option<Presence> {
        presence(&queue.1, &Bus::new(devices, &[vec![queue]]))
    }

    fn with_bus(queue: &(String, Attributes), devices: &[Device]) -> String {
        fact(&[queue], "mac-1", "t", 180, Some(&Bus::new(devices, &[vec![queue]])), None)
    }

    fn usb_queue(name: &str, uri: &str, model: &str) -> (String, Attributes) {
        let group = vec![(0x23, "printer-state", 3i32.to_be_bytes().to_vec()), (0x44, "printer-state-reasons", b"offline-report".to_vec()),
                         (0x41, "printer-make-and-model", model.as_bytes().to_vec()), (0x45, "device-uri", uri.as_bytes().to_vec())];
        (name.to_string(), ipp::printers(&response(&[group])).unwrap()[0].clone())
    }

    #[test]
    fn an_unplugged_usb_printer_is_off() {
        let queue = ippusb(&["offline-report", "media-needed"]);
        // Só um mouse no barramento: nenhuma impressora HP.
        let fact = with_bus(&queue, &[Device { vendor: Some("Logitech".into()), ..gadget("x") }]);
        assert!(fact.contains(r#""status":"off","printer_state":"off","errors":["offline","off"],"reasons":["offline-report","media-needed"],"stale_reasons":["media-needed"]"#), "{fact}");
        assert!(!fact.contains("reachable") && !fact.contains("disconnected"), "{fact}");
        // Um teclado e uma dock da HP não são a impressora: desligada do mesmo jeito.
        let fact = with_bus(&ippusb(&["none"]), &[gadget("HP"), gadget("Hewlett-Packard")]);
        assert!(fact.contains(r#""status":"off","printer_state":"off","errors":["offline","off"],"#), "{fact}");
    }

    /// As filas de uma impressora com o barramento: o CUPS só com ela.
    fn printer_with_bus(queues: &[&(String, Attributes)], devices: &[Device]) -> String {
        reaching(queues, devices, None)
    }

    /// Idem, com o que a rede respondeu.
    fn reaching(queues: &[&(String, Attributes)], devices: &[Device], network: Option<bool>) -> String {
        fact(queues, "mac-1", "t", 180, Some(&Bus::new(devices, &[queues.to_vec()])), network)
    }

    #[test]
    fn usb_only_and_unplugged_is_off() {
        // As duas filas ippusb da mesma impressora, nenhuma de rede, nada no barramento.
        let (one, two) = (ippusb(&["none"]), deskjet("HP_DeskJet_3510_series_2", &format!("ippusb://HP%20DeskJet%203510%20series._ipp._tcp.local/?uuid={UUID}"), &["none"], false, 0));
        let fact = printer_with_bus(&[&one, &two], &[]);
        assert!(fact.contains(r#""connection":"usb","model":"HP DeskJet 3510 series","status":"off","printer_state":"off","errors":["offline","off"],"#), "{fact}");
        assert!(!fact.contains("reachable"), "{fact}");
    }

    /// A mesma impressora por ippusb (duas vezes) e por dnssd (Wi-Fi), como o macOS a deixa.
    fn usb_and_wifi() -> [(String, Attributes); 3] {
        let usb_1 = ippusb(&["offline-report"]);
        let usb_2 = deskjet("HP_DeskJet_3510_series_2", &format!("ippusb://HP%20DeskJet%203510%20series._ipp._tcp.local./?uuid={UUID}"), &["offline-report"], false, 0);
        let wifi = deskjet("HP_DeskJet_3510_series_3", &format!("dnssd://HP%20DeskJet%203510%20series%20(2)._ipp._tcp.local./?uuid={UUID}"), &["marker-supply-low-warning", "offline-report", "media-needed"], true, 0);
        [usb_1, usb_2, wifi]
    }

    #[test]
    fn off_the_bus_and_reachable_by_network_reads_the_network_queue() {
        let queues = usb_and_wifi();
        let printers = group(&queues);
        assert_eq!(printers.len(), 1);
        let fact = reaching(&printers[0], &[], Some(true));
        assert!(!fact.contains(r#""off""#), "{fact}");
        // O estado e os suprimentos são os da fila de rede.
        assert!(fact.contains(r#""connection":"network","reachable":true,"model":"HP DeskJet 3510 series","status":"idle","printer_state":"idle","errors":["low_ink","offline"],"#), "{fact}");
        assert!(fact.contains(r#""stale_reasons":["media-needed"]"#), "{fact}");
        assert!(fact.contains(r#""name":"Black Ink""#), "{fact}");
        // A fila de rede parada continua dizendo que está parada.
        let mut stopped = queues.clone();
        stopped[2].1.insert("printer-state".into(), vec![Value::Int(5)]);
        stopped[2].1.insert("printer-state-reasons".into(), vec![Value::Text("paused".into())]);
        let printers = group(&stopped);
        let fact = reaching(&printers[0], &[], Some(true));
        assert!(fact.contains(r#""status":"stopped","printer_state":"stopped","errors":["offline"],"#), "{fact}");
        // Sem fila que se saiba testar (None), como antes: a fila de rede, sem `reachable`.
        let fact = printer_with_bus(&group(&queues)[0], &[]);
        assert!(fact.contains(r#""connection":"network","model":"#) && !fact.contains("reachable"), "{fact}");
    }

    #[test]
    fn off_the_bus_and_silent_on_the_network_is_off() {
        // Desligada: nem no barramento nem na rede. A fila dnssd segue `idle` no CUPS.
        let queues = usb_and_wifi();
        let printers = group(&queues);
        let fact = reaching(&printers[0], &[], Some(false));
        assert!(fact.contains(r#""connection":"usb+network","reachable":false,"model":"HP DeskJet 3510 series","status":"off","printer_state":"off","#), "{fact}");
        assert!(fact.contains(r#""errors":["low_ink","offline","off"],"#), "{fact}");
        assert!(!fact.contains("disconnected") && !fact.contains(r#""idle""#), "{fact}");
        // Os suprimentos são os últimos que se souberam.
        assert!(fact.contains(r#""name":"Black Ink""#), "{fact}");
    }

    #[test]
    fn on_the_bus_nothing_changes() {
        let queues = usb_and_wifi();
        let printers = group(&queues);
        let plugged = [usb("HP", "Deskjet", None, Some(UUID))];
        // Ligada no cabo: USB como antes, sem `reachable`, e o offline-report não vale.
        for network in [None, Some(false), Some(true)] {
            let fact = reaching(&printers[0], &plugged, network);
            assert!(fact.contains(r#""connection":"usb","model":"HP DeskJet 3510 series","status":"idle","printer_state":"idle","errors":["low_ink"],"#), "{fact}");
            assert!(fact.contains(r#""stale_reasons":["media-needed"]"#), "{fact}");
        }
        assert!(unanswered(&printers[0], Some(&Bus::new(&plugged, &[printers[0].clone()]))).is_empty());
        // Fora do barramento, as filas que se perguntam são as de rede.
        assert_eq!(unanswered(&printers[0], Some(&Bus::new(&[], &[printers[0].clone()]))), [queues[2].1.get("device-uri").and_then(|v| v.first())
            .and_then(|v| match v { Value::Text(t) => Some(t.as_str()), _ => None }).unwrap()]);
        // Sem inventário, nada se pergunta.
        assert!(unanswered(&printers[0], None).is_empty());
    }

    #[test]
    fn network_only_is_unaffected_by_the_bus() {
        let wifi = deskjet("HP_DeskJet_3510_series", &format!("dnssd://HP%20DeskJet%203510%20series._ipp._tcp.local/?uuid={UUID}"), &["offline-report"], false, 0);
        let without = fact(&[&wifi], "mac-1", "t", 180, None, None);
        let with = printer_with_bus(&[&wifi], &[]);
        assert_eq!(without, with);
        assert!(with.contains(r#""connection":"network","model":"HP DeskJet 3510 series","status":"idle","printer_state":"idle","errors":["offline"],"#), "{with}");
    }

    /// Uma impressora USB de tinta qualquer, ligada no barramento, com o estado, os trabalhos e
    /// os motivos dados.
    fn plugged_inkjet(state: i32, jobs: i32, reasons: &[&str]) -> String {
        let mut queue = deskjet("Inkjet", "usb://Acme/Inkjet%20100?serial=SN0001", reasons, true, jobs);
        queue.1.insert("printer-state".into(), vec![Value::Int(state)]);
        queue.1.insert("printer-make-and-model".into(), vec![Value::Text("Acme Inkjet 100".into())]);
        let bus = [usb("Acme", "Inkjet 100", Some("SN0001"), None)];
        with_bus(&queue, &bus)
    }

    #[test]
    fn idle_with_an_empty_queue_what_the_last_job_left_is_stale() {
        let fact = plugged_inkjet(3, 0, &["media-needed", "offline-report", "marker-supply-low-warning"]);
        assert!(fact.contains(r#""status":"idle","printer_state":"idle","errors":["low_ink"],"#), "{fact}");
        assert!(!fact.contains("no_paper"), "{fact}");
        assert!(fact.contains(r#""reasons":["media-needed","offline-report","marker-supply-low-warning"],"stale_reasons":["media-needed"],"#), "{fact}");
        // Atolada, tampa aberta, bandeja cheia: o mesmo.
        let fact = plugged_inkjet(3, 0, &["media-jam-error", "door-open-report", "output-area-full-warning", "input-tray-missing", "other-error"]);
        assert!(fact.contains(r#""errors":[],"#), "{fact}");
        assert!(fact.contains(r#""stale_reasons":["media-jam-error","door-open-report","output-area-full-warning","input-tray-missing","other-error"]"#), "{fact}");
    }

    #[test]
    fn with_jobs_waiting_the_paper_is_current() {
        let fact = plugged_inkjet(3, 2, &["media-needed"]);
        assert!(fact.contains(r#""errors":["no_paper"],"#), "{fact}");
        assert!(!fact.contains("stale_reasons"), "{fact}");
        // Parada com trabalhos na fila, idem.
        let fact = plugged_inkjet(5, 1, &["media-needed"]);
        assert!(fact.contains(r#""status":"stopped","printer_state":"stopped","errors":["no_paper"],"#), "{fact}");
    }

    #[test]
    fn printing_a_jam_is_current() {
        let fact = plugged_inkjet(4, 0, &["media-jam-error"]);
        assert!(fact.contains(r#""status":"printing","printer_state":"printing","errors":["jammed"],"#), "{fact}");
        assert!(!fact.contains("stale_reasons"), "{fact}");
    }

    #[test]
    fn supply_states_are_never_stale() {
        let fact = plugged_inkjet(3, 0, &["marker-supply-low-warning", "media-low-report"]);
        assert!(fact.contains(r#""errors":["low_ink","low_paper"],"#), "{fact}");
        assert!(!fact.contains("stale_reasons"), "{fact}");
        let fact = plugged_inkjet(3, 0, &["marker-supply-empty-error"]);
        assert!(fact.contains(r#""errors":["no_ink"],"#), "{fact}");
        assert!(job_time("media-needed") && job_time("cover-open-error") && !job_time("toner-empty-error")
            && !job_time("paused") && !job_time("offline-report") && !job_time("cups-missing-filter-warning"));
    }

    #[test]
    fn off_with_paper_needed_is_off_and_not_out_of_paper() {
        let mut queue = deskjet("Inkjet", "usb://Acme/Inkjet%20100?serial=SN0001", &["offline-report", "media-needed"], false, 0);
        queue.1.insert("printer-make-and-model".into(), vec![Value::Text("Acme Inkjet 100".into())]);
        let fact = with_bus(&queue, &[]);
        assert!(fact.contains(r#""status":"off","printer_state":"off","errors":["offline","off"],"#), "{fact}");
        assert!(fact.contains(r#""stale_reasons":["media-needed"]"#), "{fact}");
    }

    #[test]
    fn a_plugged_usb_printer_is_not_offline_for_an_offline_report() {
        let queue = ippusb(&["offline-report", "media-needed"]);
        // Achada pelo fabricante: a única impressora HP no barramento e a única fila USB HP.
        let hp = [usb("HP", "Deskjet 3510 series", Some("XX0000000000"), None), gadget("HP")];
        let fact = with_bus(&queue, &hp);
        assert!(fact.contains(r#""status":"idle","printer_state":"idle","errors":[],"reasons":["offline-report","media-needed"],"stale_reasons":["media-needed"]"#), "{fact}");
        // Parada (printer-state 5), o offline fica: é a fila que diz.
        let mut stopped = ippusb(&["offline-report"]);
        stopped.1.insert("printer-state".into(), vec![Value::Int(5)]);
        assert!(with_bus(&stopped, &hp).contains(r#""status":"stopped","printer_state":"stopped","errors":["offline"],"#));
    }

    #[test]
    fn unknown_keeps_what_cups_says() {
        let queue = ippusb(&["offline-report"]);
        let before = r#""status":"idle","printer_state":"idle","errors":["offline"],"#;
        // Sem inventário.
        let fact = fact(&[&queue], "mac-1", "t", 180, None, None);
        assert!(fact.contains(before), "{fact}");
        // Duas impressoras HP no barramento: não se sabe qual; o offline-report fica.
        let two = [usb("HP", "Deskjet", Some("A1"), None), usb("HP", "LaserJet", Some("B2"), None)];
        assert_eq!(alone(&queue, &two), Some(Presence::Unknown));
        assert!(with_bus(&queue, &two).contains(before));
        // Uma impressora de rede não se procura no barramento.
        let network = deskjet("Rede", "ipp://printer.example/ipp/print", &["offline-report"], false, 0);
        assert_eq!(alone(&network, &[]), None);
        assert!(with_bus(&network, &[]).contains(before));
    }

    #[test]
    fn by_serial() {
        let queue = ("HP_Color_LaserJet_M255".to_string(), ipp::printers(&response(&[usb_hp()])).unwrap()[0].clone());
        // O serial dela: ligada.
        assert_eq!(alone(&queue, &[usb("HP", "Color LaserJet Pro M255dw", Some("vnb3k00000"), None)]), Some(Presence::Present));
        // Outra HP com outro serial, mais um teclado HP: desligada.
        let other = [usb("HP", "LaserJet", Some("OTHER00000"), None), gadget("HP")];
        assert_eq!(alone(&queue, &other), Some(Presence::Absent));
        let fact = with_bus(&queue, &other);
        assert!(fact.contains(r#""status":"off","printer_state":"off","errors":["low_toner","no_paper","offline","off"],"#), "{fact}");
        // Uma impressora HP sem serial poderia ser ela: não se sabe.
        assert_eq!(alone(&queue, &[usb("HP", "LaserJet", None, None)]), Some(Presence::Unknown));
        // Sem serial, mas de outro fabricante: desligada.
        assert_eq!(alone(&queue, &[usb("EPSON", "TM-T20", None, None)]), Some(Presence::Absent));
    }

    #[test]
    fn by_uuid() {
        let queue = ippusb(&["none"]);
        // Pelo UUID: do 1284 Device ID ou pelo serial, mesmo com outras HP no barramento.
        let crowd = [usb("HP", "LaserJet", Some("B2"), None), usb("HP", "OfficeJet", Some("C3"), None)];
        let by_1284 = [crowd.as_slice(), &[usb("HP", "Deskjet", None, Some(UUID))]].concat();
        assert_eq!(alone(&queue, &by_1284), Some(Presence::Present));
        let by_serial = [crowd.as_slice(), &[usb("HP", "Deskjet", Some(&UUID.to_uppercase()), None)]].concat();
        assert_eq!(alone(&queue, &by_serial), Some(Presence::Present));
    }

    #[test]
    fn by_maker() {
        let queue = ippusb(&["none"]);
        assert_eq!(alone(&queue, &[usb("Hewlett-Packard", "Deskjet", None, None)]), Some(Presence::Present));
        assert_eq!(alone(&queue, &[gadget("HP")]), Some(Presence::Absent));
        assert_eq!(alone(&queue, &[]), Some(Presence::Absent));
        assert_eq!(alone(&queue, &[usb("HP", "Deskjet", None, None), usb("HP", "LaserJet", None, None)]), Some(Presence::Unknown));
        // Duas impressoras USB HP no CUPS e uma no barramento: não se sabe qual é.
        let laser = usb_queue("LaserJet", "ippusb://HP%20LaserJet._ipp._tcp.local/?uuid=aaaa0000-0000-0000-0000-000000000002", "HP LaserJet");
        let bus_devices = [usb("HP", "Deskjet", None, None)];
        let bus = Bus::new(&bus_devices, &[vec![&queue], vec![&laser]]);
        assert_eq!(presence(&queue.1, &bus), Some(Presence::Unknown));
        // As duas filas ippusb da mesma impressora são uma impressora só.
        let twin = ippusb(&["none"]);
        let bus = Bus::new(&bus_devices, &[vec![&queue, &twin]]);
        assert_eq!(printer_presence(&[&queue, &twin], Some(&bus)), Presence::Present);
        // O fabricante vem do usb://FABRICANTE/ antes do modelo.
        assert_eq!(queue_maker(&usb_queue("x", "usb://EPSON/TM-T20", "Generic Text-Only").1).as_deref(), Some("epson"));
        assert_eq!(maker("Hewlett-Packard HP LaserJet").as_deref(), Some("hp"));
        assert_eq!(maker("HP%20Inc/x").as_deref(), Some("hp"));
        assert_eq!(maker("  "), None);
    }

    #[test]
    fn a_generic_or_raw_queue_is_never_off() {
        for (uri, model) in [("usb://Generic/Text?x=1", "Generic Text-Only"), ("usb://Raw/Printer", "Raw Queue"), ("usb://Local/Printer", "Local Raw Printer")] {
            let queue = usb_queue("Cupom", uri, model);
            assert_eq!(alone(&queue, &[]), Some(Presence::Unknown), "{uri}");
            assert!(with_bus(&queue, &[]).contains(r#""status":"idle","printer_state":"idle","errors":["offline"],"#), "{uri}");
        }
        // Uma ippusb que só diz `Generic` no modelo: idem.
        let generic = usb_queue("G", "ippusb://Printer._ipp._tcp.local/", "Generic IPP Everywhere");
        assert_eq!(alone(&generic, &[]), Some(Presence::Unknown));
    }

    #[test]
    fn the_usb_inventory_is_read_only_when_a_queue_is_usb() {
        let list = response(&[vec![(0x42, "printer-name", b"HP_Color_LaserJet_M255".to_vec())]]);
        let (server, answered) = cupsd(vec![list, response(&[usb_hp()])]);
        let inventory = FakeUsb(Some(Vec::new()), Default::default());
        let mut facts = Vec::new();
        observe_at(&ipp::agent(), &server, "caixa-1", 180, &inventory, &unreachable(), &mut |fact| facts.push(fact));
        answered.join().unwrap();
        assert_eq!(inventory.1.get(), 1);
        assert!(facts[0].contains(r#""printer_state":"off""#), "{}", facts[0]);

        let list = response(&[vec![(0x42, "printer-name", b"Rede".to_vec())]]);
        let rede = response(&[vec![(0x23, "printer-state", 3i32.to_be_bytes().to_vec()), (0x45, "device-uri", b"ipp://printer.example/ipp/print".to_vec())]]);
        let (server, answered) = cupsd(vec![list, rede]);
        let inventory = FakeUsb(Some(Vec::new()), Default::default());
        observe_at(&ipp::agent(), &server, "caixa-1", 180, &inventory, &unreachable(), &mut |fact| facts.push(fact));
        answered.join().unwrap();
        assert_eq!(inventory.1.get(), 0);
    }

    /// Um Bonjour de mentira: responde com `answer` depois de `delay`, e conta as perguntas.
    struct FakeResolver { answer: Option<SocketAddr>, delay: Duration, asked: Mutex<Vec<String>> }

    impl Resolver for FakeResolver {
        fn resolve(&self, instance: &str, service: &str, uuid: Option<&str>, within: Duration) -> Option<SocketAddr> {
            self.asked.lock().unwrap().push(format!("{instance}|{service}|{}", uuid.unwrap_or("")));
            std::thread::sleep(self.delay.min(within + Duration::from_millis(500)));
            if self.delay > within { None } else { self.answer }
        }
    }

    /// Um TCP de mentira: aceita os endereços de `open`, depois de `delay`; conta as tentativas.
    struct FakeConnector { open: Vec<(String, u16)>, delay: Duration, tried: Mutex<Vec<(String, u16)>> }

    impl Connector for FakeConnector {
        fn connect(&self, host: &str, port: u16, _within: Duration) -> bool {
            self.tried.lock().unwrap().push((host.to_string(), port));
            std::thread::sleep(self.delay);
            self.open.iter().any(|(h, p)| h == host && *p == port)
        }
    }

    const PRINTER_AT: &str = "192.0.2.10:631";

    fn fakes(found: bool, open: bool, delay: Duration) -> (Arc<FakeResolver>, Arc<FakeConnector>) {
        let at: SocketAddr = PRINTER_AT.parse().unwrap();
        (Arc::new(FakeResolver { answer: found.then_some(at), delay: Duration::ZERO, asked: Mutex::default() }),
         Arc::new(FakeConnector { open: if open { vec![(at.ip().to_string(), at.port())] } else { vec![] }, delay, tried: Mutex::default() }))
    }

    fn reachability(resolver: &Arc<FakeResolver>, connector: &Arc<FakeConnector>, budget: Duration, keep: Duration) -> Reachability {
        Reachability::new(resolver.clone(), connector.clone(), budget, keep)
    }

    /// Ninguém responde, na hora: para os testes que não chegam à rede.
    fn unreachable() -> Reachability {
        let (resolver, connector) = fakes(false, false, Duration::ZERO);
        reachability(&resolver, &connector, Duration::from_millis(200), Duration::ZERO)
    }

    #[test]
    fn the_target_of_a_network_queue() {
        let bonjour = |instance: &str, service: &str, uuid: Option<&str>| Some(Target::Bonjour { instance: instance.into(), service: service.into(), uuid: uuid.map(String::from) });
        assert_eq!(target(&format!("dnssd://Deskjet%203510%20series%20(2)._ipp._tcp.local./?uuid={UUID}")), bonjour("Deskjet 3510 series (2)", "_ipp._tcp", Some(UUID)));
        assert_eq!(target("dnssd://Sala._ipps._tcp.local/"), bonjour("Sala", "_ipps._tcp", None));
        assert_eq!(target("dnssd://Sala._pdl-datastream._tcp.local/?bidi"), bonjour("Sala", "_pdl-datastream._tcp", None));
        // Fora do .local não se sabe perguntar.
        assert_eq!(target("dnssd://Sala._ipp._tcp.example.com/"), None);
        let tcp = |host: &str, port: u16| Some(Target::Tcp { host: host.into(), port });
        assert_eq!(target("ipp://192.0.2.10/ipp/print"), tcp("192.0.2.10", 631));
        assert_eq!(target("ipps://printer.example:8631/ipp/print"), tcp("printer.example", 8631));
        assert_eq!(target("socket://192.0.2.10"), tcp("192.0.2.10", 9100));
        assert_eq!(target("socket://192.0.2.10:9101?contimeout=30"), tcp("192.0.2.10", 9101));
        assert_eq!(target("lpd://user@192.0.2.10/queue"), tcp("192.0.2.10", 515));
        assert_eq!(target("http://[2001:db8::10]:8080/"), tcp("2001:db8::10", 8080));
        assert_eq!(target("https://printer.example/"), tcp("printer.example", 443));
        for uri in ["smb://server/share", "hp:/net/HP_LaserJet?ip=192.0.2.10", "ipp://", "ipp://host:porta/"] {
            assert_eq!(target(uri), None, "{uri}");
        }
    }

    #[test]
    fn bonjour_is_resolved_and_then_connected() {
        let dnssd = format!("dnssd://Sala._ipp._tcp.local./?uuid={UUID}");
        let (resolver, connector) = fakes(true, true, Duration::ZERO);
        let known = reachability(&resolver, &connector, Duration::from_secs(1), Duration::ZERO).check(&[&dnssd]);
        assert_eq!(known.get(&dnssd), Some(&true));
        assert_eq!(*resolver.asked.lock().unwrap(), [format!("Sala|_ipp._tcp|{UUID}")]);
        assert_eq!(*connector.tried.lock().unwrap(), [("192.0.2.10".to_string(), 631)]);
        // Resolvido mas ninguém atende na porta: não responde.
        let (resolver, connector) = fakes(true, false, Duration::ZERO);
        assert_eq!(reachability(&resolver, &connector, Duration::from_secs(1), Duration::ZERO).check(&[&dnssd]).get(&dnssd), Some(&false));
        // Sem resposta do Bonjour: nem se tenta o TCP.
        let (resolver, connector) = fakes(false, true, Duration::ZERO);
        assert_eq!(reachability(&resolver, &connector, Duration::from_secs(1), Duration::ZERO).check(&[&dnssd]).get(&dnssd), Some(&false));
        assert!(connector.tried.lock().unwrap().is_empty());
        // O que não se sabe testar fica de fora.
        assert!(reachability(&resolver, &connector, Duration::from_secs(1), Duration::ZERO).check(&["smb://server/share"]).is_empty());
    }

    #[test]
    fn a_slow_answer_is_no_answer_and_never_holds_the_cycle() {
        // O TCP demora 3 s; o prazo é 300 ms, para as três filas juntas.
        let (resolver, connector) = fakes(true, true, Duration::from_secs(3));
        let reach = reachability(&resolver, &connector, Duration::from_millis(300), Duration::from_secs(60));
        let uris = ["ipp://192.0.2.10/ipp/print", "socket://192.0.2.11", "dnssd://Sala._ipp._tcp.local./"];
        let started = Instant::now();
        let known = reach.check(&uris);
        let took = started.elapsed();
        assert!(took < Duration::from_millis(1000), "{took:?}");
        assert!(uris.iter().all(|uri| known.get(*uri) == Some(&false)), "{known:?}");
        // As três foram perguntadas juntas, não uma depois da outra.
        assert_eq!(connector.tried.lock().unwrap().len(), 3);
        // Um Bonjour que não responde no prazo também não responde.
        let slow = Arc::new(FakeResolver { answer: Some(PRINTER_AT.parse().unwrap()), delay: Duration::from_secs(3), asked: Mutex::default() });
        let reach = Reachability::new(slow, connector.clone(), Duration::from_millis(200), Duration::ZERO);
        let started = Instant::now();
        assert_eq!(reach.check(&["dnssd://Sala._ipp._tcp.local./"]).get("dnssd://Sala._ipp._tcp.local./"), Some(&false));
        assert!(started.elapsed() < Duration::from_millis(1000));
    }

    #[test]
    fn what_was_learned_is_kept_for_a_while() {
        let uri = "ipp://192.0.2.10/ipp/print";
        let connector = Arc::new(FakeConnector { open: vec![("192.0.2.10".into(), 631)], delay: Duration::ZERO, tried: Mutex::default() });
        let (resolver, _) = fakes(false, false, Duration::ZERO);
        let kept = Reachability::new(resolver.clone(), connector.clone(), Duration::from_secs(1), Duration::from_secs(60));
        assert_eq!(kept.check(&[uri, uri]).get(uri), Some(&true));
        assert_eq!(kept.check(&[uri]).get(uri), Some(&true));
        // Duas coletas (e o mesmo URI duas vezes), uma pergunta só.
        assert_eq!(connector.tried.lock().unwrap().len(), 1);
        // Também o que passou do prazo fica guardado: a coleta seguinte não espera de novo.
        let slow = Arc::new(FakeConnector { open: vec![], delay: Duration::from_millis(400), tried: Mutex::default() });
        let kept = Reachability::new(resolver.clone(), slow.clone(), Duration::from_millis(100), Duration::from_secs(60));
        assert_eq!(kept.check(&[uri]).get(uri), Some(&false));
        let started = Instant::now();
        assert_eq!(kept.check(&[uri]).get(uri), Some(&false));
        assert!(started.elapsed() < Duration::from_millis(50));
        assert_eq!(slow.tried.lock().unwrap().len(), 1);
        // Passado o tempo de guardar, pergunta-se de novo.
        let fresh = Reachability::new(resolver, connector.clone(), Duration::from_secs(1), Duration::ZERO);
        fresh.check(&[uri]);
        fresh.check(&[uri]);
        assert_eq!(connector.tried.lock().unwrap().len(), 3);
    }

    /// O cupsd com as três filas da mesma impressora, para `observe_at`.
    fn three_queues_cupsd() -> (String, std::thread::JoinHandle<Vec<(String, u16)>>) {
        let names: Vec<Vec<(u8, &str, Vec<u8>)>> = usb_and_wifi().iter().map(|(name, _)| vec![(0x42, "printer-name", name.as_bytes().to_vec())]).collect();
        let mut answers = vec![response(&names)];
        for (name, _) in usb_and_wifi() {
            let uri = if name.ends_with("_3") { format!("dnssd://HP%20DeskJet%203510%20series%20(2)._ipp._tcp.local./?uuid={UUID}") }
                      else { format!("ippusb://HP%20DeskJet%203510%20series._ipp._tcp.local./?uuid={UUID}") };
            let int = |n: i32| n.to_be_bytes().to_vec();
            answers.push(response(&[vec![(0x42, "printer-name", name.as_bytes().to_vec()), (0x23, "printer-state", int(3)),
                (0x44, "printer-state-reasons", b"offline-report".to_vec()), (0x41, "printer-make-and-model", b"HP DeskJet 3510 series".to_vec()),
                (0x45, "device-uri", uri.into_bytes())]]));
        }
        cupsd(answers)
    }

    #[test]
    fn a_printer_switched_off_is_off_end_to_end() {
        // Nada no barramento, e o Bonjour não acha o nome: não responde.
        let (server, answered) = three_queues_cupsd();
        let (resolver, connector) = fakes(false, false, Duration::ZERO);
        let reach = reachability(&resolver, &connector, Duration::from_secs(1), Duration::ZERO);
        let mut facts = Vec::new();
        observe_at(&ipp::agent(), &server, "mac-1", 180, &FakeUsb(Some(Vec::new()), Default::default()), &reach, &mut |fact| facts.push(fact));
        answered.join().unwrap();
        assert_eq!(facts.len(), 1);
        assert!(facts[0].contains(r#""connection":"usb+network","reachable":false,"model":"HP DeskJet 3510 series","status":"off","printer_state":"off","errors":["offline","off"],"#), "{}", facts[0]);
        assert_eq!(*resolver.asked.lock().unwrap(), [format!("HP DeskJet 3510 series (2)|_ipp._tcp|{UUID}")]);

        // A mesma, achada na rede: o que a fila de rede diz.
        let (server, answered) = three_queues_cupsd();
        let (resolver, connector) = fakes(true, true, Duration::ZERO);
        let reach = reachability(&resolver, &connector, Duration::from_secs(1), Duration::ZERO);
        let mut facts = Vec::new();
        observe_at(&ipp::agent(), &server, "mac-1", 180, &FakeUsb(Some(Vec::new()), Default::default()), &reach, &mut |fact| facts.push(fact));
        answered.join().unwrap();
        assert!(facts[0].contains(r#""connection":"network","reachable":true,"model":"HP DeskJet 3510 series","status":"idle","printer_state":"idle","#), "{}", facts[0]);

        // No barramento: a rede nem se pergunta.
        let (server, answered) = three_queues_cupsd();
        let (resolver, connector) = fakes(false, false, Duration::ZERO);
        let reach = reachability(&resolver, &connector, Duration::from_secs(1), Duration::ZERO);
        let mut facts = Vec::new();
        let plugged = FakeUsb(Some(vec![usb("HP", "Deskjet", None, Some(UUID))]), Default::default());
        observe_at(&ipp::agent(), &server, "mac-1", 180, &plugged, &reach, &mut |fact| facts.push(fact));
        answered.join().unwrap();
        assert!(facts[0].contains(r#""connection":"usb","model":"HP DeskJet 3510 series","status":"idle","printer_state":"idle","errors":[],"#), "{}", facts[0]);
        assert!(resolver.asked.lock().unwrap().is_empty() && connector.tried.lock().unwrap().is_empty());
    }

    #[test]
    fn without_cups_there_is_nothing_to_say() {
        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = closed.local_addr().unwrap().to_string();
        drop(closed);
        let mut facts = Vec::new();
        observe_at(&ipp::agent(), &server, "caixa-1", 180, &NoUsb, &unreachable(), &mut |fact| facts.push(fact));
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
