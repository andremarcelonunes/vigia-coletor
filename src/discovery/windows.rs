//! A rede vista do Windows: as interfaces, a rota padrão e os vizinhos, pelo PowerShell
//! (`Get-NetIPAddress`, `Get-NetRoute`, `Get-NetNeighbor`), que escreve uma linha separada por
//! tabulação por item, sem nada traduzido; e `arp -a` quando o PowerShell não diz os vizinhos.
//! Os leitores são separados de quem pergunta, para serem testados em qualquer sistema com
//! saídas capturadas; fora do Windows só os testes os usam.
#![cfg_attr(not(windows), allow(dead_code))]

use super::platform::{network_of, Tables};
use super::Scope;
use crate::config::Discovery;
use std::io;
use std::net::Ipv4Addr;

/// Um endereço IPv4 de uma interface, como `Get-NetIPAddress` o diz.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Address {
    pub index: u32,
    pub alias: String,
    pub address: Ipv4Addr,
    pub prefix: u8,
}

/// O que o PowerShell disse: os endereços em uso, as rotas padrão com gateway (interface,
/// gateway, métrica somada à da interface) e os vizinhos (interface, endereço, MAC). `None`
/// nos vizinhos quando `Get-NetNeighbor` não chegou ao fim.
#[derive(Debug, Default)]
pub(super) struct Snapshot {
    pub addresses: Vec<Address>,
    pub routes: Vec<(u32, Ipv4Addr, u32)>,
    pub neighbors: Option<Vec<(u32, Ipv4Addr, [u8; 6])>>,
}

/// O que se pede ao PowerShell. Os nomes dos estados (`Preferred`, `Reachable`) são os da
/// enumeração, nunca traduzidos; a saída vai em UTF-8 para o nome da interface chegar inteiro.
const SCRIPT: &str = "$ErrorActionPreference = 'SilentlyContinue'\n\
[Console]::OutputEncoding = [Text.Encoding]::UTF8\n\
Get-NetIPAddress -AddressFamily IPv4 | ForEach-Object { \"A`t$($_.InterfaceIndex)`t$($_.InterfaceAlias)`t$($_.IPAddress)`t$($_.PrefixLength)`t$($_.AddressState)\" }\n\
Get-NetRoute -AddressFamily IPv4 -DestinationPrefix 0.0.0.0/0 | ForEach-Object { \"R`t$($_.InterfaceIndex)`t$($_.NextHop)`t$([int]$_.RouteMetric + [int]$_.InterfaceMetric)\" }\n\
try { Get-NetNeighbor -AddressFamily IPv4 -ErrorAction Stop | ForEach-Object { \"N`t$($_.InterfaceIndex)`t$($_.IPAddress)`t$($_.LinkLayerAddress)`t$($_.State)\" }; 'N' } catch {}\n";

/// Lê a saída de `SCRIPT`. Só valem os endereços `Preferred` (não os em conflito ou à espera),
/// as rotas com gateway e os vizinhos com MAC conhecido (não `Incomplete` nem `Unreachable`).
pub(super) fn snapshot(text: &str) -> Snapshot {
    let mut found = Snapshot::default();
    let mut neighbors = Vec::new();
    for line in text.lines() {
        let fields: Vec<_> = line.trim_end_matches('\r').split('\t').collect();
        match fields[..] {
            ["A", index, alias, address, prefix, "Preferred"] => {
                let (Ok(index), Ok(address), Ok(prefix)) = (index.parse(), address.parse::<Ipv4Addr>(), prefix.parse::<u8>()) else { continue };
                if prefix <= 32 && !address.is_loopback() && !alias.is_empty() {
                    found.addresses.push(Address { index, alias: alias.to_string(), address, prefix });
                }
            }
            ["R", index, gateway, metric] => {
                let (Ok(index), Ok(gateway), Ok(metric)) = (index.parse(), gateway.parse::<Ipv4Addr>(), metric.parse()) else { continue };
                if !gateway.is_unspecified() {
                    found.routes.push((index, gateway, metric));
                }
            }
            ["N", index, address, mac, state] if !matches!(state, "Incomplete" | "Unreachable") => {
                let (Ok(index), Ok(address), Some(mac)) = (index.parse(), address.parse(), mac_of(mac)) else { continue };
                if neighbors.len() < super::MAX_DEVICES {
                    neighbors.push((index, address, mac));
                }
            }
            // O fim de `Get-NetNeighbor`: a tabela foi lida, mesmo que vazia.
            ["N"] => found.neighbors = Some(std::mem::take(&mut neighbors)),
            _ => {}
        }
    }
    found
}

/// Um MAC escrito com hífens (`a4-2b-b0-11-22-33`, como o Windows escreve) ou dois-pontos.
fn mac_of(text: &str) -> Option<[u8; 6]> {
    let parts: Vec<_> = text.split(['-', ':']).map(|part| (part.len() == 2).then(|| u8::from_str_radix(part, 16).ok()).flatten()).collect::<Option<_>>()?;
    parts.try_into().ok()
}

/// Os vizinhos de `arp -a` na seção da interface de endereço dado. Os cabeçalhos mudam com a
/// língua do Windows (`Interface:`/`Endereço IP`), mas a linha da seção é sempre
/// `<palavra>: <IP> --- 0x<índice>` e as linhas da tabela começam por IP e MAC. O tipo
/// (`dinâmico`/`estático`) não é lido: as entradas fixas de difusão e multicast caem pelo MAC.
pub(super) fn arp(text: &str, interface: Ipv4Addr) -> Vec<(Ipv4Addr, [u8; 6])> {
    let mut section = None;
    let mut found = Vec::new();
    for line in text.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        if let [_, address, "---", ..] = fields[..] {
            section = address.parse::<Ipv4Addr>().ok();
            continue;
        }
        if section != Some(interface) || found.len() >= super::MAX_DEVICES {
            continue;
        }
        if let [address, mac, ..] = fields[..] {
            if let (Ok(address), Some(mac)) = (address.parse::<Ipv4Addr>(), mac_of(mac)) {
                if mac[0] & 1 == 0 && !address.is_multicast() && !address.is_broadcast() {
                    found.push((address, mac));
                }
            }
        }
    }
    found
}

fn netmask(prefix: u8) -> u32 {
    if prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(prefix.min(32))) }
}

/// A interface da rede autorizada, como no Linux e no macOS: a rede dada é parte da rede da
/// interface, nunca maior, e duas interfaces nela são ambíguas.
pub(super) fn scope_of(addresses: &[Address], config: &Discovery) -> Result<Scope, &'static str> {
    let mask = netmask(config.prefix);
    let mut found: Option<Scope> = None;
    for item in addresses {
        let own = netmask(item.prefix);
        if own & mask != own || u32::from(item.address) & mask != u32::from(config.network) {
            continue;
        }
        if found.as_ref().is_some_and(|scope| scope.interface != item.alias || scope.address != item.address) {
            return Err("ambiguous_scope");
        }
        found = Some(Scope { interface: item.alias.clone(), index: item.index, address: item.address, network: config.network, mask });
    }
    found.ok_or("authorized_network_not_on_link")
}

/// A rede da interface da rota padrão de menor métrica, como `platform::network_of` a reduz.
pub(super) fn default_network_of(snapshot: &Snapshot) -> Option<(Ipv4Addr, u8)> {
    let &(index, _, _) = snapshot.routes.iter().min_by_key(|(_, _, metric)| *metric)?;
    let interfaces: Vec<_> = snapshot.addresses.iter().filter(|item| item.index == index)
        .map(|item| (item.alias.clone(), item.address, netmask(item.prefix))).collect();
    network_of(&interfaces, &interfaces.first()?.0)
}

/// O gateway da interface (o da rota padrão de menor métrica nela) e os vizinhos dela.
pub(super) fn tables_of(snapshot: &Snapshot, scope: &Scope, arp_text: impl FnOnce() -> Option<String>) -> Tables {
    let gateway = snapshot.routes.iter().filter(|(index, _, _)| *index == scope.index)
        .min_by_key(|(_, _, metric)| *metric).map(|(_, gateway, _)| *gateway);
    let neighbors = match &snapshot.neighbors {
        Some(neighbors) => Ok(neighbors.iter().filter(|(index, _, _)| *index == scope.index).map(|(_, ip, mac)| (*ip, *mac)).collect()),
        None => arp_text().map(|text| arp(&text, scope.address)).ok_or_else(|| io::Error::other("neighbor table unavailable")),
    };
    Tables { gateway, neighbors }
}

/// Base64 de bytes, para `-EncodedCommand`: o script vai sem aspas a escapar na linha de comando.
fn base64(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let value = chunk.iter().enumerate().fold(0u32, |acc, (i, byte)| acc | u32::from(*byte) << (16 - 8 * i));
        for i in 0..4 {
            out.push(if i <= chunk.len() { DIGITS[(value >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    out
}

/// O script como `-EncodedCommand` o pede: UTF-16LE em base64.
fn encoded(script: &str) -> String {
    base64(&script.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<_>>())
}

#[cfg(windows)]
fn system_program(relative: &str, name: &str) -> String {
    std::env::var("SystemRoot").map(|root| format!("{root}\\{relative}")).unwrap_or_else(|_| name.to_string())
}

/// Pergunta ao PowerShell, com o prazo dele (`host_inventory::POWERSHELL_WAIT`, 20 s).
#[cfg(windows)]
fn ask() -> Option<Snapshot> {
    let program = system_program("System32\\WindowsPowerShell\\v1.0\\powershell.exe", "powershell");
    let ran = crate::host_inventory::run(&program, &["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", &encoded(SCRIPT)])?;
    Some(snapshot(&ran.out))
}

#[cfg(windows)]
pub(super) fn scope(config: &Discovery) -> Result<Scope, &'static str> {
    scope_of(&ask().ok_or("interfaces_unavailable")?.addresses, config)
}

#[cfg(windows)]
pub(super) fn default_network() -> Option<(Ipv4Addr, u8)> {
    default_network_of(&ask()?)
}

#[cfg(windows)]
pub(super) fn tables(scope: &Scope) -> Tables {
    let snapshot = ask().unwrap_or_default();
    tables_of(&snapshot, scope, || {
        let address = scope.address.to_string();
        crate::host_inventory::run(&system_program("System32\\arp.exe", "arp"), &["-a", "-N", &address])
            .filter(|ran| ran.code == Some(0)).map(|ran| ran.out)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Capturada de um Windows 11 em inglês (`arp -a`), com uma segunda interface virtual.
    const ARP_EN: &str = "\r\n\
Interface: 192.168.0.23 --- 0xb\r\n\
  Internet Address      Physical Address      Type\r\n\
  192.168.0.1           a4-2b-b0-11-22-33     dynamic   \r\n\
  192.168.0.40          3c-2a-f4-aa-bb-cc     dynamic   \r\n\
  192.168.0.77          00-11-32-de-ad-01     static    \r\n\
  192.168.0.255         ff-ff-ff-ff-ff-ff     static    \r\n\
  224.0.0.22            01-00-5e-00-00-16     static    \r\n\
  224.0.0.251           01-00-5e-00-00-fb     static    \r\n\
  239.255.255.250       01-00-5e-7f-ff-fa     static    \r\n\
  255.255.255.255       ff-ff-ff-ff-ff-ff     static    \r\n\
\r\n\
Interface: 172.28.112.1 --- 0x1c\r\n\
  Internet Address      Physical Address      Type\r\n\
  172.28.127.255        ff-ff-ff-ff-ff-ff     static    \r\n\
  172.28.120.5          00-15-5d-01-02-03     dynamic   \r\n";

    // A mesma tabela num Windows em português, lida como o coletor a lê (bytes de OEM perdidos).
    const ARP_PT: &str = "\r\n\
Interface: 192.168.0.23 --- 0xb\r\n\
  Endere\u{fffd}o IP           Endere\u{fffd}o f\u{fffd}sico       Tipo\r\n\
  192.168.0.1           a4-2b-b0-11-22-33     din\u{fffd}mico    \r\n\
  192.168.0.40          3c-2a-f4-aa-bb-cc     din\u{fffd}mico    \r\n\
  192.168.0.255         ff-ff-ff-ff-ff-ff     est\u{fffd}tico    \r\n\
  224.0.0.22            01-00-5e-00-00-16     est\u{fffd}tico    \r\n";

    #[test]
    fn arp_a_gives_the_neighbors_of_the_interface_in_english_and_portuguese() {
        let mine = Ipv4Addr::new(192, 168, 0, 23);
        let en = arp(ARP_EN, mine);
        assert_eq!(en, vec![
            (Ipv4Addr::new(192, 168, 0, 1), [0xa4, 0x2b, 0xb0, 0x11, 0x22, 0x33]),
            (Ipv4Addr::new(192, 168, 0, 40), [0x3c, 0x2a, 0xf4, 0xaa, 0xbb, 0xcc]),
            (Ipv4Addr::new(192, 168, 0, 77), [0x00, 0x11, 0x32, 0xde, 0xad, 0x01]),
        ]);
        assert_eq!(arp(ARP_PT, mine), en[..2].to_vec());
        assert_eq!(arp(ARP_EN, Ipv4Addr::new(172, 28, 112, 1)), vec![(Ipv4Addr::new(172, 28, 120, 5), [0, 0x15, 0x5d, 1, 2, 3])]);
        assert!(arp(ARP_EN, Ipv4Addr::new(10, 0, 0, 1)).is_empty());
        assert!(arp("No ARP Entries Found.\r\n", mine).is_empty());
    }

    // O que `SCRIPT` escreve num Windows com cabo, Wi-Fi desligado e uma rede do Hyper-V.
    const POWERSHELL: &str = "A\t11\tEthernet\t192.168.0.23\t24\tPreferred\r\n\
A\t1\tLoopback Pseudo-Interface 1\t127.0.0.1\t8\tPreferred\r\n\
A\t28\tvEthernet (Default Switch)\t172.28.112.1\t20\tPreferred\r\n\
A\t14\tWi-Fi\t169.254.10.3\t16\tTentative\r\n\
A\t15\tConex\u{e3}o Local* 2\t10.9.0.4\t16\tPreferred\r\n\
R\t11\t192.168.0.1\t35\r\n\
R\t15\t10.9.0.1\t70\r\n\
R\t28\t0.0.0.0\t5\r\n\
N\t11\t192.168.0.1\ta4-2b-b0-11-22-33\tReachable\r\n\
N\t11\t192.168.0.40\t3C-2A-F4-AA-BB-CC\tStale\r\n\
N\t11\t192.168.0.41\t00-00-00-00-00-00\tUnreachable\r\n\
N\t11\t192.168.0.42\t\tIncomplete\r\n\
N\t11\t192.168.0.255\tFF-FF-FF-FF-FF-FF\tPermanent\r\n\
N\t28\t172.28.120.5\t00-15-5D-01-02-03\tStale\r\n\
N\r\n";

    fn config(network: Ipv4Addr, prefix: u8) -> Discovery {
        let read = |_: &str| Some("k".to_string());
        let mut config = crate::config::parse("vigia = https://v\ndir = /q\ndiscovery.key_file = /k\ndiscovery.network = 192.168.0.0/24\n", &read)
            .ok().and_then(|c| c.discovery).expect("discovery");
        config.network = network;
        config.prefix = prefix;
        config
    }

    #[test]
    fn powershell_gives_addresses_default_routes_and_neighbors() {
        let found = snapshot(POWERSHELL);
        assert_eq!(found.addresses.iter().map(|a| (a.index, a.alias.as_str(), a.prefix)).collect::<Vec<_>>(),
                   vec![(11, "Ethernet", 24), (28, "vEthernet (Default Switch)", 20), (15, "Conex\u{e3}o Local* 2", 16)]);
        assert_eq!(found.routes, vec![(11, Ipv4Addr::new(192, 168, 0, 1), 35), (15, Ipv4Addr::new(10, 9, 0, 1), 70)]);
        let neighbors = found.neighbors.as_ref().unwrap();
        assert_eq!(neighbors.len(), 4);
        assert_eq!(neighbors[1], (11, Ipv4Addr::new(192, 168, 0, 40), [0x3c, 0x2a, 0xf4, 0xaa, 0xbb, 0xcc]));
        // Sem o fim de `Get-NetNeighbor`, a tabela não foi lida: fica para `arp -a`.
        assert!(snapshot(POWERSHELL.trim_end_matches("N\r\n")).neighbors.is_none());
        assert!(snapshot("").addresses.is_empty());
    }

    #[test]
    fn the_default_network_on_windows_is_that_of_the_default_routes_interface() {
        assert_eq!(default_network_of(&snapshot(POWERSHELL)), Some((Ipv4Addr::new(192, 168, 0, 0), 24)));
        // A rota de menor métrica manda; um /16 vira o /24 do endereço.
        let other = POWERSHELL.replace("R\t15\t10.9.0.1\t70", "R\t15\t10.9.0.1\t10");
        assert_eq!(default_network_of(&snapshot(&other)), Some((Ipv4Addr::new(10, 9, 0, 0), 24)));
        assert_eq!(default_network_of(&snapshot("A\t11\tEthernet\t192.168.0.23\t24\tPreferred\n")), None);
    }

    #[test]
    fn the_scope_and_the_tables_on_windows_are_those_of_the_authorized_network() {
        let found = snapshot(POWERSHELL);
        let scope = scope_of(&found.addresses, &config(Ipv4Addr::new(192, 168, 0, 0), 24)).unwrap();
        assert_eq!((scope.interface.as_str(), scope.index, scope.address), ("Ethernet", 11, Ipv4Addr::new(192, 168, 0, 23)));
        // Parte de uma rede maior serve; maior que a da interface, não; e fora dela, também não.
        assert_eq!(scope_of(&found.addresses, &config(Ipv4Addr::new(172, 28, 112, 0), 24)).unwrap().index, 28);
        assert_eq!(scope_of(&found.addresses, &config(Ipv4Addr::new(192, 168, 0, 0), 16)).err(), Some("authorized_network_not_on_link"));
        assert_eq!(scope_of(&found.addresses, &config(Ipv4Addr::new(10, 1, 0, 0), 24)).err(), Some("authorized_network_not_on_link"));
        let twice = snapshot("A\t11\tEthernet\t192.168.0.23\t24\tPreferred\nA\t12\tWi-Fi\t192.168.0.24\t24\tPreferred\n");
        assert_eq!(scope_of(&twice.addresses, &config(Ipv4Addr::new(192, 168, 0, 0), 24)).err(), Some("ambiguous_scope"));

        let tables = tables_of(&found, &scope, || panic!("arp -a only without Get-NetNeighbor"));
        assert_eq!(tables.gateway, Some(Ipv4Addr::new(192, 168, 0, 1)));
        assert_eq!(tables.neighbors.unwrap().len(), 3);
        let without = snapshot(POWERSHELL.trim_end_matches("N\r\n"));
        let tables = tables_of(&without, &scope, || Some(ARP_PT.to_string()));
        assert_eq!(tables.neighbors.unwrap().len(), 2);
        assert!(tables_of(&without, &scope, || None).neighbors.is_err());
    }

    #[test]
    fn the_script_goes_encoded_as_powershell_asks() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
        // `Get-Date` em UTF-16LE, como o próprio PowerShell o codifica.
        assert_eq!(encoded("Get-Date"), "RwBlAHQALQBEAGEAdABlAA==");
        assert_eq!(mac_of("a4-2b-b0-11-22-33"), Some([0xa4, 0x2b, 0xb0, 0x11, 0x22, 0x33]));
        assert_eq!(mac_of("a4-2b-b0-11-22"), None);
        assert_eq!(mac_of("a4-2b-b0-11-22-3"), None);
    }
}
