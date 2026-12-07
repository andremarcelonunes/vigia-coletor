use super::{receive, Scope};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, UdpSocket};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::net::SocketAddrV4;
use std::sync::atomic::AtomicBool;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::sync::atomic::Ordering;
use std::time::Duration;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::time::Instant;

const GROUP: (Ipv4Addr, u16) = (Ipv4Addr::new(224, 0, 0, 251), 5353);
const BROWSE: &[&str] = &[
    "_ipp._tcp", "_ipps._tcp", "_printer._tcp", "_pdl-datastream._tcp",
    "_airplay._tcp", "_raop._tcp", "_googlecast._tcp", "_smb._tcp", "_ssh._tcp",
    "_workstation._tcp", "_http._tcp", "_uscan._tcp", "_uscans._tcp",
    "_scanner._tcp", "_sane-port._tcp",
];
const MAX_INSTANCES: usize = 32;
const MAX_RECORDS: usize = 768;
const ADDRESS: u16 = 1;
const POINTER: u16 = 12;
const TEXT: u16 = 16;
const SERVICE: u16 = 33;

type Name = Vec<String>;

pub(super) struct Service {
    pub ip: Ipv4Addr,
    pub hostname: String,
    pub name: String,
    pub kind: String,
    pub model: Option<String>,
    pub port: u16,
    pub resource: Option<String>,
}

enum Value {
    Addresses(Ipv4Addr),
    Pointer(Name),
    Service { port: u16, host: Name },
    Text(BTreeMap<String, String>),
}

struct Record {
    name: Name,
    value: Value,
}

fn number(packet: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(packet.get(at..at + 2)?.try_into().ok()?))
}

fn read_name(packet: &[u8], offset: &mut usize) -> Option<Name> {
    let mut pos = *offset;
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut expanded = 0;
    for _ in 0..128 {
        let first = *packet.get(pos)?;
        if first == 0 {
            if !jumped {
                *offset = pos + 1;
            }
            return Some(labels);
        }
        if first & 0xc0 == 0xc0 {
            let target = usize::from(number(packet, pos)? & 0x3fff);
            if target >= pos {
                return None;
            }
            if !jumped {
                *offset = pos + 2;
                jumped = true;
            }
            pos = target;
            continue;
        }
        if first > 63 {
            return None;
        }
        let size = first as usize;
        expanded += size + 1;
        if expanded > 254 {
            return None;
        }
        let label = std::str::from_utf8(packet.get(pos + 1..pos + 1 + size)?).ok()?;
        if label.chars().any(char::is_control) {
            return None;
        }
        labels.push(label.to_string());
        pos += size + 1;
    }
    None
}

fn text_pairs(mut data: &[u8]) -> Option<BTreeMap<String, String>> {
    let mut fields = BTreeMap::new();
    while let Some((&length, rest)) = data.split_first() {
        let length = length as usize;
        let part = rest.get(..length)?;
        data = &rest[length..];
        if let Ok(field) = std::str::from_utf8(part) {
            if let Some((key, value)) = field.split_once('=') {
                let key = key.to_ascii_lowercase();
                if matches!(key.as_str(), "fn" | "ty" | "md" | "model" | "rp" | "uuid") {
                    fields.entry(key).or_insert_with(|| value.to_owned());
                }
            }
        }
    }
    Some(fields)
}

fn records(packet: &[u8], ids: &BTreeSet<u16>) -> Option<Vec<Record>> {
    let id = number(packet, 0)?;
    let flags = number(packet, 2)?;
    if flags & 0xf80f != 0x8000 || !ids.contains(&id) {
        return None;
    }
    let questions = number(packet, 4)? as usize;
    let count = [6, 8, 10].into_iter().map(|offset| number(packet, offset).map(usize::from))
        .collect::<Option<Vec<_>>>()?.into_iter().sum::<usize>();
    if questions > 24 || count > 128 {
        return None;
    }
    let mut offset = 12;
    for _ in 0..questions {
        read_name(packet, &mut offset)?;
        offset += 4;
    }
    let mut result = Vec::new();
    for _ in 0..count {
        let name = read_name(packet, &mut offset)?;
        let kind = number(packet, offset)?;
        let class = number(packet, offset + 2)? & 0x7fff;
        let ttl = packet.get(offset + 4..offset + 8)?;
        let size = number(packet, offset + 8)? as usize;
        offset += 10;
        let end = offset + size;
        let data = packet.get(offset..end)?;
        let value = if class != 1 || ttl == [0; 4] {
            None
        } else {
            match kind {
                ADDRESS if size == 4 => Some(Value::Addresses(Ipv4Addr::new(data[0], data[1], data[2], data[3]))),
                POINTER | SERVICE if size > if kind == SERVICE { 6 } else { 0 } => {
                    let mut target = offset + if kind == SERVICE { 6 } else { 0 };
                    let name = read_name(packet, &mut target)?;
                    if target != end {
                        return None;
                    }
                    if kind == SERVICE {
                        Some(Value::Service { port: number(data, 4)?, host: name })
                    } else {
                        Some(Value::Pointer(name))
                    }
                }
                TEXT => Some(Value::Text(text_pairs(data)?)),
                _ => None,
            }
        };
        if let Some(value) = value {
            result.push(Record { name, value });
        }
        offset = end;
    }
    Some(result)
}

fn local(name: &[String]) -> bool {
    name.len() >= 2 && name.last().is_some_and(|label| label.eq_ignore_ascii_case("local"))
}

fn dns_name(dotted: &str) -> Name {
    dotted.split('.').map(ToOwned::to_owned).collect()
}

fn key(name: &[String]) -> Name {
    name.iter().map(|label| label.to_ascii_lowercase()).collect()
}

fn is_service(name: &[String]) -> bool {
    name.len() == 3 && local(name) && matches!(name[1].as_str(), "_tcp" | "_udp") && name[0].starts_with('_')
}

fn query(id: u16, name: &Name, kind: u16) -> Vec<u8> {
    let mut packet = vec![0; 12];
    packet[..2].copy_from_slice(&id.to_be_bytes());
    packet[5] = 1;
    for label in name {
        packet.push(label.len() as u8);
        packet.extend(label.as_bytes());
    }
    packet.push(0);
    packet.extend(kind.to_be_bytes());
    packet.extend([0, 1]);
    packet
}

#[derive(Default)]
struct Browse {
    types: BTreeSet<Name>,
    instances: BTreeMap<(Name, Name), String>,
    endpoints: BTreeMap<Name, (u16, Name)>,
    text: BTreeMap<Name, BTreeMap<String, String>>,
    addresses: BTreeMap<Name, BTreeSet<Ipv4Addr>>,
    processed: usize,
}

impl Browse {
    fn add(&mut self, items: Vec<Record>) {
        for Record { name, value } in items.into_iter().take(MAX_RECORDS - self.processed) {
            self.processed += 1;
            let owner = key(&name);
            if !local(&owner) { continue }
            match value {
                Value::Pointer(target) if owner == dns_name("_services._dns-sd._udp.local") => {
                    let target = key(&target);
                    if is_service(&target) && self.types.len() < 24 {
                        self.types.insert(target);
                    }
                }
                Value::Pointer(target) if is_service(&owner) && target.len() == 4 && self.instances.len() < MAX_INSTANCES => {
                    let target_key = key(&target);
                    if target_key[1..] == owner {
                        self.instances.entry((owner, target_key)).or_insert(target[0].clone());
                    }
                }
                Value::Service { port, host } if port != 0 && local(&host) => {
                    self.endpoints.entry(owner).or_insert((port, key(&host)));
                }
                Value::Text(text) => {
                    self.text.entry(owner).or_insert(text);
                }
                Value::Addresses(ip) => {
                    self.addresses.entry(owner).or_default().insert(ip);
                }
                _ => {}
            }
        }
    }

    fn services(&self, scope: &Scope) -> Vec<Service> {
        let mut found = Vec::new();
        for ((service, instance), name) in &self.instances {
            let Some((port, host)) = self.endpoints.get(instance) else { continue };
            let Some(addresses) = self.addresses.get(host) else { continue };
            let text = self.text.get(instance);
            let get = |field: &str| text.and_then(|values| values.get(field)).cloned();
            for ip in addresses.iter().filter(|&&ip| scope.includes(ip)).take(4) {
                let kind = service[..2].join(".");
                found.push(Service {
                    ip: *ip, hostname: host.join("."),
                    name: get("fn").unwrap_or_else(|| name.clone()),
                    kind, model: get("ty").or_else(|| get("md")).or_else(|| get("model")),
                    port: *port, resource: get("rp"),
                });
            }
        }
        found
    }
}

fn round(socket: &UdpSocket, scope: &Scope, stop: &AtomicBool, state: &mut Browse, id: &mut u16,
         questions: impl IntoIterator<Item = (Name, u16)>, wait: Duration) -> bool {
    let mut ids = BTreeSet::new();
    for (name, kind) in questions.into_iter().take(48) {
        *id = id.wrapping_add(1).max(1);
        if socket.send_to(&query(*id, &name, kind), GROUP).is_ok() {
            ids.insert(*id);
        }
    }
    if ids.is_empty() {
        return false;
    }
    receive(socket, wait, stop, |data, peer| {
        if peer.port() == GROUP.1 && scope.includes(*peer.ip()) {
            if let Some(items) = records(data, &ids) {
                state.add(items);
            }
        }
    });
    true
}

pub(super) fn browse(scope: &Scope, stop: &AtomicBool) -> (Vec<Service>, &'static str) {
    let Ok(socket) = scope.multicast_socket() else { return (Vec::new(), "socket_error") };
    let mut state = Browse::default();
    let mut id = 0;
    let known: BTreeSet<_> = BROWSE.iter().map(|name| dns_name(&format!("{name}.local"))).collect();
    let queries = known.iter().cloned().chain(std::iter::once(dns_name("_services._dns-sd._udp.local")))
        .map(|name| (name, POINTER));
    if !round(&socket, scope, stop, &mut state, &mut id, queries, Duration::from_millis(1400)) {
        return (Vec::new(), "socket_error");
    }
    let follow: Vec<_> = state.types.difference(&known).take(12).cloned().map(|name| (name, POINTER)).collect();
    round(&socket, scope, stop, &mut state, &mut id, follow, Duration::from_millis(900));
    let mut queries = BTreeSet::new();
    for (_, name) in state.instances.keys() {
        if !state.endpoints.contains_key(name) {
            queries.insert((name.clone(), SERVICE));
        }
        if !state.text.contains_key(name) {
            queries.insert((name.clone(), TEXT));
        }
    }
    round(&socket, scope, stop, &mut state, &mut id, queries, Duration::from_millis(1000));
    let follow: BTreeSet<_> = state.endpoints.values().map(|(_, host)| host)
        .filter(|host| !state.addresses.contains_key(*host)).cloned().map(|host| (host, ADDRESS)).collect();
    round(&socket, scope, stop, &mut state, &mut id, follow, Duration::from_millis(900));
    (state.services(scope), "ok")
}

/// O nome inteiro de uma instância: o rótulo dela (que pode ter pontos e espaços) e o tipo.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn instance_name(instance: &str, service: &str) -> Name {
    std::iter::once(instance.to_owned()).chain(service.split('.').map(ToOwned::to_owned)).chain(std::iter::once("local".to_owned())).collect()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl Browse {
    /// Se a instância diz no TXT o `UUID` pedido.
    fn same_uuid(&self, name: &Name, uuid: Option<&str>) -> bool {
        uuid.is_some_and(|uuid| self.text.get(name).and_then(|text| text.get("uuid"))
            .is_some_and(|said| said.trim().trim_start_matches("urn:uuid:").eq_ignore_ascii_case(uuid)))
    }

    /// Onde está a instância pedida, ou a do mesmo `UUID` no TXT (a impressora que voltou com
    /// outro nome, sem o `(2)` de um conflito antigo): a porta do SRV e o endereço do alvo dele.
    fn endpoint(&self, wanted: &Name, uuid: Option<&str>) -> Option<SocketAddrV4> {
        let wanted = key(wanted);
        std::iter::once(&wanted).chain(self.text.keys().filter(|name| **name != wanted && self.same_uuid(name, uuid)))
            .find_map(|name| {
                let (port, host) = self.endpoints.get(name)?;
                self.addresses.get(host)?.iter().next().map(|ip| SocketAddrV4::new(*ip, *port))
            })
    }

    /// O que falta perguntar para chegar a ela: o SRV dos nomes que valem, o TXT das instâncias
    /// do tipo (para ver o uuid) e o endereço dos alvos.
    fn missing(&self, wanted: &Name, service: &Name, uuid: Option<&str>) -> Vec<(Name, u16)> {
        let wanted = key(wanted);
        let mut out = Vec::new();
        if !self.endpoints.contains_key(&wanted) {
            out.push((wanted.clone(), SERVICE));
        }
        if uuid.is_some() {
            for (_, instance) in self.instances.keys().filter(|(kind, _)| *kind == key(service)) {
                if !self.text.contains_key(instance) {
                    out.push((instance.clone(), TEXT));
                } else if self.same_uuid(instance, uuid) && !self.endpoints.contains_key(instance) {
                    out.push((instance.clone(), SERVICE));
                }
            }
        }
        for (_, host) in self.endpoints.values() {
            if !self.addresses.contains_key(host) {
                out.push((host.clone(), ADDRESS));
            }
        }
        out.truncate(16);
        out
    }
}

/// Onde está um serviço Bonjour (`instance` + `service`, como `_ipp._tcp`), perguntado agora à
/// rede e não a um cache: perguntas de uma vez só (legacy unicast, RFC 6762 §6.7), de uma porta
/// qualquer ao grupo, e quem tem o nome responde direto a ela. Uma impressora desligada não
/// responde. Com `uuid`, vale também a instância do tipo que diz o mesmo `UUID` no TXT. `None`
/// se ninguém diz dentro de `within`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn resolve(instance: &str, service: &str, uuid: Option<&str>, within: Duration) -> Option<SocketAddrV4> {
    let end = Instant::now() + within;
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket.set_multicast_ttl_v4(255).ok()?;
    let _ = socket.set_multicast_loop_v4(false);
    let wanted = instance_name(instance, service);
    let kind = dns_name(&format!("{service}.local"));
    let mut state = Browse::default();
    let mut id = 0u16;
    let mut questions = vec![(wanted.clone(), SERVICE)];
    if uuid.is_some() {
        questions.push((kind.clone(), POINTER));
    }
    for round in 0..3 {
        let mut ids = BTreeSet::new();
        for (name, kind) in questions.iter().take(16) {
            id = id.wrapping_add(1).max(1);
            if socket.send_to(&query(id, name, *kind), GROUP).is_ok() {
                ids.insert(id);
            }
        }
        if ids.is_empty() {
            return None;
        }
        // As duas primeiras voltas esperam a metade do que sobra; a última, o resto.
        let left = end.checked_duration_since(Instant::now())?;
        let wait = if round < 2 { left / 2 } else { left };
        let found = AtomicBool::new(false);
        receive(&socket, wait, &found, |data, _| {
            if let Some(items) = records(data, &ids) {
                state.add(items);
                if state.endpoint(&wanted, uuid).is_some() {
                    found.store(true, Ordering::Relaxed);
                }
            }
        });
        if let Some(at) = state.endpoint(&wanted, uuid) {
            return Some(at);
        }
        questions = state.missing(&wanted, &kind, uuid);
        if questions.is_empty() {
            questions = vec![(wanted.clone(), SERVICE)];
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_compressed_ptr_and_rejects_unbounded_names() {
        let mut packet = query(7, &dns_name("_ipp._tcp.local"), POINTER);
        packet[2] = 0x84;
        packet[7] = 1;
        packet.extend([0xc0, 12, 0, 12, 0, 1, 0, 0, 0, 10, 0, 5, 2, b'H', b'P', 0xc0, 12]);
        let parsed = records(&packet, &BTreeSet::from([7])).unwrap();
        assert!(matches!(&parsed[0].value, Value::Pointer(name) if name == &dns_name("HP._ipp._tcp.local")));
        assert!(records(&packet, &BTreeSet::from([8])).is_none());
        assert!(records(&packet[..packet.len() - 1], &BTreeSet::from([7])).is_none());
        assert!(read_name(&[0xc0, 0], &mut 0).is_none());
    }

    #[test]
    fn resolves_printer_records_without_accepting_off_link_addresses() {
        let mut browse = Browse::default();
        let printer = dns_name("HP Deskjet._ipp._tcp.local");
        let host = dns_name("printer.local");
        browse.add(vec![
            Record { name: dns_name("_ipp._tcp.local"), value: Value::Pointer(printer.clone()) },
            Record { name: printer.clone(), value: Value::Service { port: 631, host: host.clone() } },
            Record { name: printer, value: Value::Text(text_pairs(b"\x0crp=ipp/print").unwrap()) },
            Record { name: host.clone(), value: Value::Addresses(Ipv4Addr::new(192, 168, 0, 40)) },
            Record { name: host, value: Value::Addresses(Ipv4Addr::new(192, 168, 1, 40)) },
        ]);
        let scope = Scope {
            interface: "en0".into(), index: 1, address: Ipv4Addr::new(192, 168, 0, 10),
            network: Ipv4Addr::new(192, 168, 0, 0), mask: 0xffffff00,
        };
        let services = browse.services(&scope);
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].ip, Ipv4Addr::new(192, 168, 0, 40));
        assert_eq!(services[0].resource.as_deref(), Some("ipp/print"));
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn finds_an_instance_by_name_or_by_the_uuid_it_announces() {
        let uuid = "00000000-0000-4000-8000-000000000001";
        let asked = instance_name("Sala (2)", "_ipp._tcp");
        assert_eq!(asked, ["Sala (2)", "_ipp", "_tcp", "local"]);
        let service = dns_name("_ipp._tcp.local");
        let mut browse = Browse::default();
        assert_eq!(browse.endpoint(&asked, Some(uuid)), None);
        assert_eq!(browse.missing(&asked, &service, Some(uuid)), [(key(&asked), SERVICE)]);
        // Quem responde é a mesma impressora com outro nome: o PTR, depois o TXT com o uuid.
        let renamed = dns_name("Sala._ipp._tcp.local");
        let host = dns_name("sala.local");
        browse.add(vec![Record { name: service.clone(), value: Value::Pointer(renamed.clone()) }]);
        assert!(browse.missing(&asked, &service, Some(uuid)).contains(&(key(&renamed), TEXT)));
        browse.add(vec![Record { name: renamed.clone(), value: Value::Text(text_pairs(format!("\x29UUID={uuid}").as_bytes()).unwrap()) }]);
        assert!(browse.missing(&asked, &service, Some(uuid)).contains(&(key(&renamed), SERVICE)));
        browse.add(vec![Record { name: renamed.clone(), value: Value::Service { port: 631, host: host.clone() } }]);
        assert!(browse.missing(&asked, &service, Some(uuid)).contains(&(host.clone(), ADDRESS)));
        browse.add(vec![Record { name: host, value: Value::Addresses(Ipv4Addr::new(192, 0, 2, 10)) }]);
        assert_eq!(browse.endpoint(&asked, Some(uuid)), Some(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 631)));
        // Sem o uuid, só o nome pedido vale.
        assert_eq!(browse.endpoint(&asked, None), None);
        assert_eq!(browse.endpoint(&asked, Some("00000000-0000-4000-8000-000000000002")), None);
        // Pelo nome, sem uuid nenhum.
        assert_eq!(browse.endpoint(&renamed, None), Some(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 631)));
    }
}
