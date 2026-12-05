#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) mod cups;
// No Windows quem pergunta por IPP é o CUPS, que lá não há: o IPP fica sem uso.
#[cfg_attr(windows, allow(dead_code))]
pub(crate) mod ipp;
mod mdns;
mod platform;
mod ports;
mod snmp;
mod windows;

use crate::config::Discovery;
use crate::event::rfc3339;
use crate::json::{self, Object};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

const MAX_DEVICES: usize = 256;

/// A rede que se descobre quando ninguém disse qual, como `discovery.network` a escreve
/// (`192.168.0.0/24`): a da interface da rota padrão, reduzida a /24 quando é maior.
pub fn default_network() -> Option<String> {
    platform::default_network().map(|(network, prefix)| format!("{network}/{prefix}"))
}
const MAX_IPP: usize = 8;
/// Impressoras lidas pelo Printer-MIB a cada ciclo, no máximo, e o prazo para todas.
const MAX_PRINTERS: usize = 16;
const PRINTER_BUDGET: Duration = Duration::from_secs(60);

struct Scope {
    interface: String,
    index: u32,
    address: Ipv4Addr,
    network: Ipv4Addr,
    mask: u32,
}

impl Scope {
    fn includes(&self, address: Ipv4Addr) -> bool {
        let raw = u32::from(address);
        let network = u32::from(self.network);
        raw & self.mask == network && raw != network && raw != (network | !self.mask) && address != self.address
    }

    fn multicast_socket(&self) -> io::Result<UdpSocket> {
        let socket = UdpSocket::bind((self.address, 0))?;
        socket2::SockRef::from(&socket).set_multicast_if_v4(&self.address)?;
        socket.set_multicast_ttl_v4(1)?;
        socket.set_multicast_loop_v4(false)?;
        Ok(socket)
    }
}

fn receive(socket: &UdpSocket, duration: Duration, stop: &AtomicBool, mut consume: impl FnMut(&[u8], SocketAddrV4)) {
    let end = Instant::now() + duration;
    let mut packet = [0; 8192];
    for _ in 0..160 {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let Some(left) = end.checked_duration_since(Instant::now()) else { break };
        if left.is_zero() || socket.set_read_timeout(Some(left)).is_err() {
            break;
        }
        match socket.recv_from(&mut packet) {
            Ok((size, SocketAddr::V4(peer))) => consume(&packet[..size], peer),
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            // No Windows, o ICMP de porta fechada de um envio anterior volta como erro no
            // próximo recv_from (WSAECONNRESET): não é o fim da espera.
            Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
            Err(_) => break,
        }
    }
}

fn ssdp(scope: &Scope, stop: &AtomicBool) -> (BTreeMap<Ipv4Addr, BTreeSet<String>>, &'static str) {
    let mut devices = BTreeMap::<_, BTreeSet<_>>::new();
    let Ok(socket) = scope.multicast_socket() else { return (devices, "socket_error") };
    let discovery = b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n";
    if socket.send_to(discovery, (Ipv4Addr::new(239, 255, 255, 250), 1900)).is_err() {
        return (devices, "socket_error");
    }
    receive(&socket, Duration::from_millis(1500), stop, |packet, peer| {
        if !scope.includes(*peer.ip()) {
            return;
        }
        let Ok(text) = std::str::from_utf8(packet) else { return };
        let mut lines = text.lines();
        if !lines.next().is_some_and(|status| status.starts_with("HTTP/1.1 200 ")) {
            return;
        }
        let services = devices.entry(*peer.ip()).or_default();
        for line in lines.take(40) {
            let Some((key, value)) = line.split_once(':') else { continue };
            if key.eq_ignore_ascii_case("ST") && services.len() < 16 {
                let value = value.trim();
                if !value.is_empty() {
                    services.insert(value.chars().take(160).collect());
                }
            }
        }
    });
    (devices, "ok")
}

#[derive(Default)]
struct Device {
    mac: Option<[u8; 6]>,
    hostname: Option<String>,
    name: Option<String>,
    model: Option<String>,
    services: BTreeSet<String>,
    ssdp: BTreeSet<String>,
    gateway: bool,
    ssdp_seen: bool,
    ipp_path: Option<String>,
    /// O que respondeu ao GET de SNMP, se respondeu.
    snmp: Option<snmp::Answer>,
    /// As portas TCP conhecidas que aceitaram conexão, pelo nome.
    ports: BTreeMap<&'static str, u16>,
}

impl Device {
    fn add_service(&mut self, service: mdns::Service) {
        let preferred = matches!(service.kind.as_str(), "_ipp._tcp" | "_ipps._tcp" | "_googlecast._tcp");
        self.services.insert(service.kind.clone());
        self.hostname.get_or_insert(service.hostname);
        if preferred || self.name.is_none() {
            self.name = Some(service.name);
        }
        if preferred || self.model.is_none() {
            self.model = service.model.or_else(|| self.model.take());
        }
        if service.kind == "_ipp._tcp" && service.port == 631 && self.ipp_path.is_none() {
            self.ipp_path = service.resource.as_deref().and_then(ipp::resource_path);
        }
    }

    /// O nome pelo qual uma pessoa conhece o dispositivo: o que ele anuncia, o sysName que
    /// diz por SNMP, ou o endereço.
    fn friendly(&self, address: Ipv4Addr) -> String {
        self.name.clone().or_else(|| self.hostname.as_ref().map(|h| h.trim_end_matches(".local").to_string()))
            .or_else(|| self.snmp.as_ref().and_then(|answer| answer.sysname.clone())).unwrap_or_else(|| address.to_string())
    }

    /// As portas abertas vão em evidence, cada nome uma vez só (o IPP pode já ter posto o seu)...
    fn port_evidence<'a>(&'a self, evidence: &mut Vec<&'a str>) {
        for name in self.ports.keys() {
            if !evidence.contains(name) { evidence.push(name) }
        }
    }

    /// ... e em details, cada uma como `{"port": N}` sob o nome que o inventário lê.
    fn port_details(&self, payload: &mut Object) {
        for (name, port) in &self.ports {
            payload.raw(name, &ports::details(*port));
        }
    }

    fn identity(&self, address: Ipv4Addr) -> (String, &'static str) {
        if let Some(mac) = self.mac {
            (format!("mac:{}", mac_text(mac)), "mac_hint")
        } else if let Some(host) = &self.hostname {
            (format!("mdns:{host}"), "advertised_hostname")
        } else {
            (format!("ip:{address}"), "provisional_ip")
        }
    }

    fn classification(&self) -> (&'static str, &'static str, &'static str) {
        let has = |names: &[&str]| names.iter().any(|name| self.services.contains(*name));
        if self.gateway {
            ("gateway", "confirmed", "default_route")
        } else if has(&["_ipp._tcp", "_ipps._tcp", "_printer._tcp", "_pdl-datastream._tcp"]) {
            ("printer", "inferred", "advertised_service")
        } else if has(&["_uscan._tcp", "_uscans._tcp", "_scanner._tcp", "_sane-port._tcp"]) {
            ("scanner_service", "inferred", "advertised_service")
        } else if has(&["_airplay._tcp", "_raop._tcp", "_googlecast._tcp"]) || self.ssdp.iter().any(|item| item.to_ascii_lowercase().contains("mediarenderer")) {
            ("media_device", "inferred", "advertised_service")
        } else if has(&["_ssh._tcp", "_smb._tcp", "_workstation._tcp"]) {
            ("computer_or_server", "inferred", "advertised_service")
        } else {
            ("unknown", "unknown", "insufficient_evidence")
        }
    }
}

fn mac_text(mac: [u8; 6]) -> String {
    mac.iter().map(|byte| format!("{byte:02x}")).collect::<Vec<_>>().join(":")
}

fn array<'a>(values: impl IntoIterator<Item = &'a str>) -> String {
    let mut result = String::from("[");
    for (index, value) in values.into_iter().enumerate() {
        if index != 0 { result.push(',') }
        json::text(&mut result, value);
    }
    result.push(']');
    result
}

pub(crate) struct Monitor {
    ipp: ureq::Agent,
}

impl Monitor {
    pub(crate) fn new() -> Self {
        Self { ipp: ipp::agent() }
    }

    pub(crate) fn cycle(&mut self, config: &Discovery, stop: &AtomicBool, mut emit: impl FnMut(String)) {
        let at = rfc3339(SystemTime::now());
        let fact = |kind: &str, id: &str| {
            let mut event = Object::new();
            event.str("type", kind).uint("schema_version", 1).str("resource_id", id)
                .str("observed_at", &at).uint("ttl_seconds", config.every * 3);
            event
        };
        let mut status = fact("discovery.status", "lan-discovery");
        let scope = match platform::scope(config) {
            Ok(scope) => scope,
            Err(reason) => {
                status.str("status", reason).str("coverage", "unknown");
                emit(status.finish());
                return;
            }
        };
        let tables = platform::tables(&scope);
        let mut network = fact("network.scope", "default-network");
        network.str("interface", &scope.interface).uint("interface_index", scope.index.into())
            .str("address", &scope.address.to_string()).str("network", &format!("{}/{}", config.network, config.prefix))
            .str("wan_visibility", "default_path_only");
        let mut devices = BTreeMap::<Ipv4Addr, Device>::new();
        if let Some(gateway) = tables.gateway.filter(|&ip| scope.includes(ip)) {
            network.str("gateway", &gateway.to_string());
            devices.entry(gateway).or_default().gateway = true;
        }
        emit(network.finish());
        let arp_status = if tables.neighbors.is_ok() { "ok" } else { "unavailable" };
        for (ip, mac) in tables.neighbors.unwrap_or_default() {
            if scope.includes(ip) && mac != [0; 6] && mac[0] & 1 == 0
                && (devices.len() < MAX_DEVICES || devices.contains_key(&ip)) {
                devices.entry(ip).or_default().mac = Some(mac);
            }
        }
        let (services, mdns_status) = mdns::browse(&scope, stop);
        for service in services {
            if devices.len() < MAX_DEVICES || devices.contains_key(&service.ip) {
                devices.entry(service.ip).or_default().add_service(service);
            }
        }
        if stop.load(Ordering::Relaxed) { return }
        let (ssdp, ssdp_status) = ssdp(&scope, stop);
        for (ip, types) in ssdp {
            if devices.len() < MAX_DEVICES || devices.contains_key(&ip) {
                let device = devices.entry(ip).or_default();
                device.ssdp = types;
                device.ssdp_seen = true;
            }
        }
        // Depois de ARP, mDNS e SSDP, um GET de SNMP a cada um: o gateway primeiro, os demais
        // na ordem dos endereços, com poucas perguntas no ar e um prazo para o todo.
        let mut snmp_probes = 0;
        let snmp_status = match &config.snmp {
            Some(community) => {
                let targets: Vec<_> = devices.iter().filter(|(_, d)| d.gateway).chain(devices.iter().filter(|(_, d)| !d.gateway))
                    .map(|(ip, _)| SocketAddrV4::new(*ip, 161)).collect();
                snmp_probes = targets.len();
                for (target, answer) in snmp::probe(&targets, community, snmp::TIMEOUT, snmp::BUDGET, stop) {
                    if let Some(device) = devices.get_mut(target.ip()) {
                        device.snmp = Some(answer);
                    }
                }
                "ok"
            }
            None => "off",
        };
        if stop.load(Ordering::Relaxed) { return }
        // Depois do SNMP, uma conexão a cada porta conhecida de cada um, na mesma ordem.
        let (mut port_probes, mut port_answers) = (0, 0);
        let ports_status = if config.ports {
            let targets: Vec<_> = devices.iter().filter(|(_, d)| d.gateway).chain(devices.iter().filter(|(_, d)| !d.gateway))
                .flat_map(|(ip, _)| ports::PORTS.iter().map(move |&(name, port)| (SocketAddrV4::new(*ip, port), name))).collect();
            let found = ports::probe(&targets, ports::TIMEOUT, ports::BUDGET, stop);
            port_probes = found.tried;
            for (ip, open) in found.open {
                if let Some(device) = devices.get_mut(&ip) {
                    port_answers += open.len();
                    device.ports = open;
                }
            }
            "ok"
        } else { "off" };
        if stop.load(Ordering::Relaxed) { return }
        let snmp_answers = devices.values().filter(|d| d.snmp.is_some()).count();
        let mut ipp_count = 0;
        let mut printers = Vec::new();
        for (ip, device) in &devices {
            if stop.load(Ordering::Relaxed) { return }
            let (id, quality) = device.identity(*ip);
            let (mut category, mut confidence, mut basis) = device.classification();
            if let Some(refined) = ports::refine(category, &device.ports.keys().copied().collect()) {
                (category, confidence, basis) = (refined, "inferred", "open_port");
            }
            let mut model = device.model.as_deref();
            let mut evidence = Vec::new();
            if device.gateway { evidence.push("gateway") }
            if device.mac.is_some() { evidence.push("neighbor_cache") }
            if !device.services.is_empty() { evidence.push("mdns") }
            if device.ssdp_seen { evidence.push("ssdp") }
            let friendly = device.friendly(*ip);
            if device.snmp.is_some() { evidence.push("snmp") }
            let printer = device.ipp_path.as_deref().filter(|_| ipp_count < MAX_IPP).map(|path| {
                ipp_count += 1;
                ipp::query(&self.ipp, *ip, path)
            });
            if let Some(ipp) = &printer {
                let mut event = fact("printer.status", &id);
                event.str("device", &friendly).str("ip", &ip.to_string()).str("method", "ipp").str("status", ipp.status);
                if let Some(attributes) = &ipp.attributes {
                    // O estado como se lê: 3 parado à espera, 4 imprimindo, 5 parado com problema.
                    let state = |n: &str| attributes.contains(&format!("\"printer-state\":{n}"));
                    event.str("printer_state", if state("3") { "idle" } else if state("4") { "printing" } else if state("5") { "stopped" } else { "unknown" });
                    if let Some(start) = attributes.find("\"printer-state-reasons\":[") {
                        let rest = &attributes[start + 24..];
                        if let Some(end) = rest.find(']') { event.raw("printer_reasons", &format!("[{}]", &rest[..end])); }
                    }
                    event.raw("accepting_jobs", if attributes.contains("\"printer-is-accepting-jobs\":true") { "true" } else if attributes.contains("\"printer-is-accepting-jobs\":false") { "false" } else { "null" });
                }
                if let Some(attributes) = &ipp.attributes { event.raw("attributes", attributes); }
                if let Some(code) = ipp.code {
                    event.uint(if ipp.status == "ipp_error" { "ipp_status" } else { "http_status" }, code.into());
                }
                if ipp.status == "ok" {
                    evidence.push("ipp");
                    confidence = "confirmed";
                    basis = "ipp_response";
                    model = ipp.model.as_deref().or(model);
                }
                emit(event.finish());
            }
            device.port_evidence(&mut evidence);
            // O modelo dito por SNMP só vale para quem não tinha outro, nem pelo mDNS nem pelo IPP.
            let snmp_model = device.snmp.as_ref().and_then(snmp::Answer::model);
            let model = model.or(snmp_model.as_deref());
            let mut payload = Object::new();
            payload.str("ip", &ip.to_string()).opt("mac", device.mac.map(mac_text).as_deref())
                .opt("hostname", device.hostname.as_deref()).opt("name", device.name.as_deref())
                .opt("model_hint", model).str("category", category).str("classification_basis", basis)
                .str("classification_confidence", confidence)
                .raw("services", &array(device.services.iter().map(String::as_str)))
                .raw("ssdp", &array(device.ssdp.iter().map(String::as_str))).raw("evidence", &array(evidence));
            if let (Some(answer), Some(community)) = (&device.snmp, &config.snmp) {
                payload.raw("snmp", &answer.details(community));
            }
            device.port_details(&mut payload);
            if category == "printer" && (device.snmp.is_some() || device.ports.contains_key("jetdirect")) {
                printers.push((*ip, friendly.clone()));
            }
            if category == "printer" {
                let mut capabilities = Object::new();
                capabilities.raw("ipp", if printer.as_ref().is_some_and(|status| status.status == "ok") { "true" } else { "null" })
                    .raw("printer_status", if printer.as_ref().is_some_and(|status| status.state_supported) { "true" } else { "null" })
                    .raw("snmp", if device.snmp.is_some() { "true" } else { "null" }).raw("ink_level", "null");
                payload.raw("capabilities", &capabilities.finish());
            }
            let mut event = fact("device.observed", &id);
            event.str("device", &friendly).str("name", &friendly).str("ip", &ip.to_string()).opt("mac", device.mac.map(mac_text).as_deref())
                .str("category", category).opt("model", model).str("identity_quality", quality).raw("details", &payload.finish());
            emit(event.finish());
        }
        // Por fim, cada impressora que fala SNMP (ou jetdirect) lida pelo Printer-MIB, com a
        // comunidade da descoberta, poucas por ciclo e com um prazo para o todo.
        let mut printer_polls = 0;
        let printers_status = match (&config.snmp, config.printers) {
            (Some(community), true) => {
                let end = Instant::now() + PRINTER_BUDGET;
                for (ip, name) in printers.iter().take(MAX_PRINTERS) {
                    let Some(left) = end.checked_duration_since(Instant::now()) else { break };
                    if stop.load(Ordering::Relaxed) { return }
                    printer_polls += 1;
                    let budget = left.min(crate::snmp_poll::printer::BUDGET);
                    if let Some(fact) = crate::snmp_poll::printer::observe(SocketAddr::from((*ip, 161)), community, Some(name), config.every * 3, budget, stop) {
                        emit(fact);
                    }
                }
                "ok"
            }
            _ => "off",
        };
        let mut methods = Object::new();
        methods.str("neighbors", arp_status).str("mdns", mdns_status).str("ssdp", ssdp_status).str("snmp", snmp_status).str("ports", ports_status)
            .str("printers", printers_status);
        status.str("status", "completed").str("coverage", "partial_observed_lan").uint("devices", devices.len() as u64)
            .uint("ipp_probes", ipp_count as u64)
            .uint("snmp_probes", snmp_probes as u64).uint("snmp_answers", snmp_answers as u64)
            .uint("port_probes", port_probes as u64).uint("port_answers", port_answers as u64).uint("printer_polls", printer_polls).uint("limit", MAX_DEVICES as u64).raw("methods", &methods.finish());
        emit(status.finish());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_other_hosts_on_the_configured_network() {
        let scope = Scope { interface: "eth0".into(), index: 1, address: Ipv4Addr::new(192, 168, 5, 7),
                            network: Ipv4Addr::new(192, 168, 5, 0), mask: 0xffffff00 };
        assert!(scope.includes(Ipv4Addr::new(192, 168, 5, 8)));
        for address in ["192.168.5.0", "192.168.5.7", "192.168.5.255", "192.168.6.8", "8.8.8.8"] {
            assert!(!scope.includes(address.parse().unwrap()), "{address}");
        }
    }

    #[test]
    fn what_a_device_says_by_snmp_names_it_only_when_nothing_better_did() {
        let (address, agent) = snmp::tests::agent("Cisco IOS Software, C1111\nTechnical Support", "borda-matriz");
        let mut answers = snmp::probe(&[address], "public", snmp::TIMEOUT, snmp::BUDGET, &AtomicBool::new(false));
        agent.join().unwrap();
        let answer = answers.remove(&address).unwrap();
        let ip = Ipv4Addr::new(192, 168, 0, 1);
        let mut silent = Device::default();
        assert_eq!(silent.friendly(ip), "192.168.0.1");
        silent.snmp = Some(answer.clone());
        assert_eq!(silent.friendly(ip), "borda-matriz");
        assert_eq!(answer.model().as_deref(), Some("Cisco IOS Software, C1111"));
        assert_eq!(answer.details("public"), r#"{"community":"public","sysdescr":"Cisco IOS Software, C1111\nTechnical Support","sysname":"borda-matriz"}"#);
        let announced = Device { hostname: Some("roteador.local".into()), snmp: Some(answer), ..Device::default() };
        assert_eq!(announced.friendly(ip), "roteador");
    }

    #[test]
    fn open_ports_go_to_details_and_evidence() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let open = listener.local_addr().unwrap().port();
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let shut = closed.local_addr().unwrap().port();
        drop(closed);
        let started = Instant::now();
        let targets = [(SocketAddrV4::new(Ipv4Addr::LOCALHOST, open), "ipp"), (SocketAddrV4::new(Ipv4Addr::LOCALHOST, shut), "smb")];
        let mut found = ports::probe(&targets, ports::TIMEOUT, ports::BUDGET, &AtomicBool::new(false));
        assert!(started.elapsed() < ports::TIMEOUT + Duration::from_millis(500), "{:?}", started.elapsed());
        let device = Device { ports: found.open.remove(&Ipv4Addr::LOCALHOST).unwrap(), ..Device::default() };
        // O IPP já confirmado não se repete em evidence.
        let mut evidence = vec!["neighbor_cache", "ipp"];
        device.port_evidence(&mut evidence);
        assert_eq!(evidence, ["neighbor_cache", "ipp"]);
        let mut payload = Object::new();
        payload.str("ip", "127.0.0.1");
        device.port_details(&mut payload);
        assert_eq!(payload.finish(), format!(r#"{{"ip":"127.0.0.1","ipp":{{"port":{open}}}}}"#));
        let ssh = Device { ports: [("ssh", 22), ("jetdirect", 9100)].into_iter().collect(), ..Device::default() };
        let mut evidence = vec!["mdns"];
        ssh.port_evidence(&mut evidence);
        assert_eq!(evidence, ["mdns", "jetdirect", "ssh"]);
    }
}
