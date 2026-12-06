#[cfg(unix)]
use super::Scope;
#[cfg(unix)]
use crate::config::Discovery;
#[cfg(unix)]
use std::ffi::CStr;
use std::io;
use std::net::Ipv4Addr;
#[cfg(unix)]
use std::ptr;

/// Uma interface IPv4 como `getifaddrs` a dá: nome, endereço, máscara e as flags.
#[cfg(unix)]
pub(super) struct Interface {
    pub name: String,
    pub address: Ipv4Addr,
    pub netmask: u32,
    pub flags: i32,
}

#[cfg(unix)]
pub(super) fn scope(config: &Discovery) -> Result<Scope, &'static str> {
    let mut head = ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err("interfaces_unavailable");
    }
    let mut all = Vec::new();
    let mut current = head;
    while !current.is_null() {
        let interface = unsafe { &*current };
        current = interface.ifa_next;
        if interface.ifa_addr.is_null() || interface.ifa_netmask.is_null() || interface.ifa_name.is_null()
            || unsafe { (*interface.ifa_addr).sa_family as libc::c_int } != libc::AF_INET {
            continue;
        }
        let Ok(name) = unsafe { CStr::from_ptr(interface.ifa_name) }.to_str() else { continue };
        all.push(Interface {
            name: name.to_string(),
            address: Ipv4Addr::from(u32::from_be(unsafe { (*interface.ifa_addr.cast::<libc::sockaddr_in>()).sin_addr.s_addr })),
            netmask: u32::from_be(unsafe { (*interface.ifa_netmask.cast::<libc::sockaddr_in>()).sin_addr.s_addr }),
            flags: interface.ifa_flags as i32,
        });
    }
    unsafe { libc::freeifaddrs(head) };
    pick(&all, config, &|name| index_of(std::path::Path::new("/sys/class/net"), name))
}

/// O índice de uma interface. No Linux, de `/sys/class/net/<nome>/ifindex` primeiro: o
/// `if_nametoindex` do musl abre um soquete AF_UNIX, que a unidade do systemd
/// (`RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK`) recusa, e devolvia 0, deixando a
/// rede autorizada "fora do link" mesmo na interface certa.
#[cfg(unix)]
pub(super) fn index_of(sys: &std::path::Path, name: &str) -> u32 {
    let from_sys = std::fs::read_to_string(sys.join(name).join("ifindex")).ok().and_then(|t| t.trim().parse().ok());
    from_sys.unwrap_or_else(|| std::ffi::CString::new(name).map(|c| unsafe { libc::if_nametoindex(c.as_ptr()) }).unwrap_or(0))
}

/// A interface em que a rede autorizada está: de pé, multicast, sem loopback, com a rede
/// autorizada dentro da rede dela (um /24 de um /16, nunca maior). Mais de uma é ambíguo.
/// No Linux o índice só é dito no fato (a tabela ARP se lê pelo nome); no macOS ele lê as rotas.
#[cfg(unix)]
pub(super) fn pick(all: &[Interface], config: &Discovery, index_of: &dyn Fn(&str) -> u32) -> Result<Scope, &'static str> {
    let required = libc::IFF_UP | libc::IFF_MULTICAST;
    let mask = u32::MAX << (32 - config.prefix);
    let mut found: Option<Scope> = None;
    for interface in all {
        if interface.flags & required != required || interface.flags & libc::IFF_LOOPBACK != 0 {
            continue;
        }
        if interface.netmask & mask != interface.netmask || u32::from(interface.address) & mask != u32::from(config.network) {
            continue;
        }
        let index = index_of(&interface.name);
        if index == 0 && !cfg!(target_os = "linux") {
            continue;
        }
        if found.as_ref().is_some_and(|scope| scope.interface != interface.name || scope.address != interface.address) {
            return Err("ambiguous_scope");
        }
        found = Some(Scope { interface: interface.name.clone(), index, address: interface.address, network: config.network, mask });
    }
    found.ok_or("authorized_network_not_on_link")
}

/// As interfaces IPv4 de pé, sem a de loopback: nome, endereço e máscara.
#[cfg(unix)]
fn interfaces() -> Vec<(String, Ipv4Addr, u32)> {
    let mut head = ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Vec::new();
    }
    let mut found = Vec::new();
    let mut current = head;
    while !current.is_null() {
        let interface = unsafe { &*current };
        current = interface.ifa_next;
        if interface.ifa_flags as libc::c_int & libc::IFF_UP == 0
            || interface.ifa_flags as libc::c_int & libc::IFF_LOOPBACK != 0
            || interface.ifa_addr.is_null() || interface.ifa_netmask.is_null() || interface.ifa_name.is_null()
            || unsafe { (*interface.ifa_addr).sa_family as libc::c_int } != libc::AF_INET {
            continue;
        }
        let addr = Ipv4Addr::from(u32::from_be(unsafe { (*interface.ifa_addr.cast::<libc::sockaddr_in>()).sin_addr.s_addr }));
        let netmask = u32::from_be(unsafe { (*interface.ifa_netmask.cast::<libc::sockaddr_in>()).sin_addr.s_addr });
        let Ok(name) = unsafe { CStr::from_ptr(interface.ifa_name) }.to_str() else { continue };
        found.push((name.to_string(), addr, netmask));
    }
    unsafe { libc::freeifaddrs(head) };
    found
}

/// A rede de uma interface, como `discovery.network` a diz: a da interface, reduzida a /24
/// quando é maior, e só se é privada. Uma máscara que não é contígua, ou menor que /30, não serve.
pub(super) fn network_of(interfaces: &[(String, Ipv4Addr, u32)], interface: &str) -> Option<(Ipv4Addr, u8)> {
    let (_, addr, netmask) = interfaces.iter().find(|(name, _, _)| name == interface)?;
    if netmask.leading_ones() + netmask.trailing_zeros() != 32 || !addr.is_private() {
        return None;
    }
    let prefix = netmask.leading_ones().max(24);
    if prefix > 30 {
        return None;
    }
    let mask = u32::MAX << (32 - prefix);
    Some((Ipv4Addr::from(u32::from(*addr) & mask), prefix as u8))
}

/// A interface da rota padrão na tabela de `/proc/net/route`: destino 0, de pé e com
/// gateway, a de menor métrica.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(super) fn route_interface(table: &str) -> Option<String> {
    table.lines().skip(1).filter_map(|line| {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() < 8 || fields[1] != "00000000" || u16::from_str_radix(fields[3], 16).ok()? & 3 != 3 {
            return None;
        }
        Some((fields[6].parse::<u32>().ok()?, fields[0].to_string()))
    }).min_by_key(|(metric, _)| *metric).map(|(_, name)| name)
}

#[cfg(target_os = "linux")]
fn default_interface() -> Option<String> {
    route_interface(&std::fs::read_to_string("/proc/net/route").ok()?)
}

#[cfg(target_os = "macos")]
fn default_interface() -> Option<String> {
    mac::default_interface()
}

/// A rede local que se descobre sem ninguém dizer qual: a da interface da rota padrão.
#[cfg(unix)]
pub(super) fn default_network() -> Option<(Ipv4Addr, u8)> {
    network_of(&interfaces(), &default_interface()?)
}

// No Windows, pelo PowerShell e por `arp -a`: os mesmos dados, a mesma inferência.
#[cfg(windows)]
pub(super) use super::windows::{default_network, scope, tables};

pub(super) struct Tables {
    pub gateway: Option<Ipv4Addr>,
    pub neighbors: io::Result<Vec<(Ipv4Addr, [u8; 6])>>,
}

#[cfg(target_os = "linux")]
pub(super) fn tables(scope: &Scope) -> Tables {
    let neighbors = std::fs::read_to_string("/proc/net/arp").map(|table| {
        table.lines().skip(1).filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.len() < 6 || fields[5] != scope.interface || u32::from_str_radix(fields[2].trim_start_matches("0x"), 16).ok()? & 2 == 0 {
                return None;
            }
            let address = fields[0].parse().ok()?;
            let mac: Vec<_> = fields[3].split(':').map(|part| u8::from_str_radix(part, 16)).collect::<Result<_, _>>().ok()?;
            Some((address, mac.try_into().ok()?))
        }).take(super::MAX_DEVICES).collect()
    });
    let gateway = std::fs::read_to_string("/proc/net/route").ok().and_then(|table| {
        table.lines().skip(1).filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.len() < 8 || fields[0] != scope.interface || fields[1] != "00000000"
                || u16::from_str_radix(fields[3], 16).ok()? & 3 != 3 {
                return None;
            }
            let next_hop = u32::from_str_radix(fields[2], 16).ok()?;
            Some((fields[6].parse::<u32>().ok()?, Ipv4Addr::from(next_hop.to_le_bytes())))
        }).min_by_key(|(metric, _)| *metric).map(|(_, gateway)| gateway)
    });
    Tables { gateway, neighbors }
}

#[cfg(target_os = "macos")]
mod mac {
    use super::*;
    use std::mem::size_of;

    fn sysctl(kind: libc::c_int, flags: libc::c_int) -> io::Result<Vec<u8>> {
        let mut name = [libc::CTL_NET, libc::PF_ROUTE, 0, libc::AF_INET, kind, flags];
        let mut length = 0;
        let mut requested = |data: *mut libc::c_void, length: &mut usize| unsafe {
            libc::sysctl(name.as_mut_ptr(), name.len() as libc::c_uint, data, length, ptr::null_mut(), 0)
        };
        if requested(ptr::null_mut(), &mut length) != 0 {
            return Err(io::Error::last_os_error());
        }
        if length > 1024 * 1024 {
            return Err(io::Error::other("routing table limit"));
        }
        let mut data = vec![0; length];
        if requested(data.as_mut_ptr().cast(), &mut length) != 0 {
            return Err(io::Error::last_os_error());
        }
        data.truncate(length);
        Ok(data)
    }

    fn addresses(mut data: &[u8], flags: libc::c_int) -> Option<(&[u8], &[u8])> {
        let mut destination = None;
        let mut gateway = None;
        for bit in 0..2 {
            if flags & (1 << bit) == 0 {
                continue;
            }
            let length = *data.first()? as usize;
            let address = data.get(..length)?;
            if bit == 0 { destination = Some(address) } else { gateway = Some(address) }
            data = data.get(length.max(1).div_ceil(4) * 4..)?;
        }
        Some((destination?, gateway?))
    }

    fn ip(address: &[u8]) -> Option<Ipv4Addr> {
        if *address.get(1)? != libc::AF_INET as u8 {
            return None;
        }
        let octets: [u8; 4] = address.get(4..8)?.try_into().ok()?;
        Some(Ipv4Addr::from(octets))
    }

    /// Cada rota de IPv4 da tabela, da interface dada ou de todas: a interface, as marcas, o
    /// destino e o gateway.
    fn walk(mut data: &[u8], index: Option<u32>, mut use_row: impl FnMut(u32, libc::c_int, Ipv4Addr, &[u8])) {
        let size = size_of::<libc::rt_msghdr>();
        while data.len() >= size {
            let header = unsafe { data.as_ptr().cast::<libc::rt_msghdr>().read_unaligned() };
            let length = usize::from(header.rtm_msglen);
            if length < size || length > data.len() {
                break;
            }
            if i32::from(header.rtm_version) == libc::RTM_VERSION && index.is_none_or(|i| i == u32::from(header.rtm_index)) {
                if let Some((destination, gateway)) = addresses(&data[size..length], header.rtm_addrs) {
                    if let Some(destination) = ip(destination) {
                        use_row(u32::from(header.rtm_index), header.rtm_flags, destination, gateway);
                    }
                }
            }
            data = &data[length..];
        }
    }

    pub(super) fn tables(scope: &Scope) -> Tables {
        let neighbors = sysctl(libc::NET_RT_FLAGS, libc::RTF_LLINFO).map(|data| {
            let mut result = Vec::new();
            walk(&data, Some(scope.index), |_, _, destination, link| {
                if let [_, family, _, _, _, name_len, 6, _, ..] = link {
                    if *family == libc::AF_LINK as u8 && result.len() < super::super::MAX_DEVICES {
                        let offset = 8 + usize::from(*name_len);
                        if let Some(mac) = link.get(offset..offset + 6).and_then(|bytes| bytes.try_into().ok()) {
                            result.push((destination, mac));
                        }
                    }
                }
            });
            result
        });
        let mut gateway = None;
        if let Ok(data) = sysctl(libc::NET_RT_DUMP, 0) {
            walk(&data, Some(scope.index), |_, flags, destination, next| {
                if gateway.is_none() && destination.is_unspecified()
                    && flags & (libc::RTF_UP | libc::RTF_GATEWAY) == libc::RTF_UP | libc::RTF_GATEWAY {
                    gateway = ip(next);
                }
            });
        }
        Tables { gateway, neighbors }
    }

    /// A interface da primeira rota padrão de pé e com gateway.
    pub(super) fn default_interface() -> Option<String> {
        let data = sysctl(libc::NET_RT_DUMP, 0).ok()?;
        let mut found = None;
        walk(&data, None, |index, flags, destination, _| {
            if found.is_none() && destination.is_unspecified()
                && flags & (libc::RTF_UP | libc::RTF_GATEWAY) == libc::RTF_UP | libc::RTF_GATEWAY {
                found = Some(index);
            }
        });
        let mut name = [0 as libc::c_char; libc::IF_NAMESIZE];
        if unsafe { libc::if_indextoname(found?, name.as_mut_ptr()) }.is_null() {
            return None;
        }
        unsafe { CStr::from_ptr(name.as_ptr()) }.to_str().ok().map(String::from)
    }
}

#[cfg(target_os = "macos")]
pub(super) fn tables(scope: &Scope) -> Tables {
    mac::tables(scope)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// O Linux do lab: wls8 na rede de casa, um /32 no lo, as pontes do Docker, o cni0 e o
    /// flannel.1 do k3s e um tun0 de VPN. Sob a unidade do systemd o `if_nametoindex` do musl dá
    /// 0 (o soquete AF_UNIX é recusado); o índice vem de /sys/class/net.
    #[cfg(unix)]
    #[test]
    fn the_lab_network_is_on_wls8_even_when_if_nametoindex_is_refused() {
        let up = libc::IFF_UP | libc::IFF_RUNNING;
        let iface = |name: &str, address: [u8; 4], prefix: u32, flags: i32| Interface {
            name: name.into(), address: Ipv4Addr::from(address), netmask: if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) }, flags,
        };
        let mut all = vec![
            iface("lo", [127, 0, 0, 1], 8, up | libc::IFF_LOOPBACK),
            iface("lo", [192, 168, 1, 8], 32, up | libc::IFF_LOOPBACK),
            iface("wls8", [192, 168, 0, 113], 24, up | libc::IFF_BROADCAST | libc::IFF_MULTICAST),
            iface("docker0", [172, 17, 0, 1], 16, up | libc::IFF_BROADCAST | libc::IFF_MULTICAST),
            iface("cni0", [10, 42, 0, 1], 24, up | libc::IFF_BROADCAST | libc::IFF_MULTICAST),
            iface("tun0", [10, 0, 230, 4], 24, up | libc::IFF_POINTOPOINT | libc::IFF_MULTICAST),
            iface("flannel.1", [10, 42, 0, 0], 32, up | libc::IFF_BROADCAST | libc::IFF_MULTICAST),
        ];
        for n in 18..=29 {
            all.push(iface(&format!("br-{n}"), [172, n, 0, 1], 16, libc::IFF_UP | libc::IFF_BROADCAST | libc::IFF_MULTICAST));
        }
        let config = |network: [u8; 4], prefix: u8| Discovery {
            network: Ipv4Addr::from(network), prefix, every: 300, snmp: None, ports: false, printers: false,
            input: crate::config::Input { udp: None, tcp: None, source: "observacao".into(), key: "k".into() },
        };
        // um /sys/class/net de mentira, com o índice da wls8
        let sys = std::env::temp_dir().join(format!("vigia-sys-class-net-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&sys);
        std::fs::create_dir_all(sys.join("wls8")).unwrap();
        std::fs::write(sys.join("wls8/ifindex"), "3\n").unwrap();
        let refused = |name: &str| std::fs::read_to_string(sys.join(name).join("ifindex")).ok().and_then(|t| t.trim().parse().ok()).unwrap_or(0);
        let scope = pick(&all, &config([192, 168, 0, 0], 24), &refused).unwrap();
        assert_eq!((scope.interface.as_str(), scope.index, scope.address), ("wls8", 3, Ipv4Addr::new(192, 168, 0, 113)));
        assert_eq!(index_of(&sys, "wls8"), 3);
        // sem índice nenhum, no Linux a interface ainda vale (a tabela ARP se lê pelo nome)
        if cfg!(target_os = "linux") {
            assert_eq!(pick(&all, &config([192, 168, 0, 0], 24), &|_| 0).unwrap().interface, "wls8");
        }
        // o /32 do lo não é a rede de ninguém; a do cni0 é dela
        assert_eq!(pick(&all, &config([192, 168, 1, 0], 24), &refused).err(), Some("authorized_network_not_on_link"));
        assert_eq!(pick(&all, &config([10, 42, 0, 0], 24), &|_| 7).unwrap().interface, "cni0");
        let _ = std::fs::remove_dir_all(&sys);
    }

    #[test]
    fn the_default_network_is_that_of_the_default_routes_interface_at_most_a_24() {
        let table = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
                     wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
                     eth0\t00000000\t0100000A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
                     eth0\t0000000A\t00000000\t0001\t0\t0\t100\t0000FFFF\t0\t0\t0\n";
        assert_eq!(route_interface(table).as_deref(), Some("eth0"));
        assert_eq!(route_interface("Iface\tDestination\n"), None);
        let interfaces = vec![
            ("eth0".to_string(), Ipv4Addr::new(10, 1, 7, 9), 0xffff0000),
            ("en0".to_string(), Ipv4Addr::new(192, 168, 0, 23), 0xffffff00),
            ("en1".to_string(), Ipv4Addr::new(172, 16, 4, 130), 0xffffff80),
            ("wan".to_string(), Ipv4Addr::new(200, 1, 2, 3), 0xffffff00),
            ("ptp".to_string(), Ipv4Addr::new(192, 168, 9, 1), 0xffffffff),
        ];
        assert_eq!(network_of(&interfaces, "eth0"), Some((Ipv4Addr::new(10, 1, 7, 0), 24)));
        assert_eq!(network_of(&interfaces, "en0"), Some((Ipv4Addr::new(192, 168, 0, 0), 24)));
        assert_eq!(network_of(&interfaces, "en1"), Some((Ipv4Addr::new(172, 16, 4, 128), 25)));
        for name in ["wan", "ptp", "nenhuma"] {
            assert_eq!(network_of(&interfaces, name), None, "{name}");
        }
    }
}
