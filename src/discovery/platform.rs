use super::Scope;
use crate::config::Discovery;
use std::ffi::CStr;
use std::io;
use std::net::Ipv4Addr;
use std::ptr;

pub(super) fn scope(config: &Discovery) -> Result<Scope, &'static str> {
    let mut head = ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err("interfaces_unavailable");
    }
    let required = libc::IFF_UP | libc::IFF_MULTICAST;
    let mask = u32::MAX << (32 - config.prefix);
    let mut found = None;
    let mut current = head;
    while !current.is_null() {
        let interface = unsafe { &*current };
        current = interface.ifa_next;
        if interface.ifa_flags as libc::c_int & required != required
            || interface.ifa_flags as libc::c_int & libc::IFF_LOOPBACK != 0
            || interface.ifa_addr.is_null() || interface.ifa_netmask.is_null() || interface.ifa_name.is_null()
            || unsafe { (*interface.ifa_addr).sa_family as libc::c_int } != libc::AF_INET {
            continue;
        }
        let addr = Ipv4Addr::from(u32::from_be(unsafe { (*interface.ifa_addr.cast::<libc::sockaddr_in>()).sin_addr.s_addr }));
        let netmask = u32::from_be(unsafe { (*interface.ifa_netmask.cast::<libc::sockaddr_in>()).sin_addr.s_addr });
        if netmask != mask || u32::from(addr) & mask != u32::from(config.network) {
            continue;
        }
        let name = unsafe { CStr::from_ptr(interface.ifa_name) };
        let Ok(text) = name.to_str() else { continue };
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        if index == 0 {
            continue;
        }
        if found.as_ref().is_some_and(|scope: &Scope| scope.interface != text || scope.address != addr) {
            unsafe { libc::freeifaddrs(head) };
            return Err("ambiguous_scope");
        }
        found = Some(Scope { interface: text.into(), index, address: addr, network: config.network, mask });
    }
    unsafe { libc::freeifaddrs(head) };
    found.ok_or("authorized_network_not_on_link")
}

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

    fn walk(mut data: &[u8], index: u32, mut use_row: impl FnMut(libc::c_int, Ipv4Addr, &[u8])) {
        let size = size_of::<libc::rt_msghdr>();
        while data.len() >= size {
            let header = unsafe { data.as_ptr().cast::<libc::rt_msghdr>().read_unaligned() };
            let length = usize::from(header.rtm_msglen);
            if length < size || length > data.len() {
                break;
            }
            if i32::from(header.rtm_version) == libc::RTM_VERSION && u32::from(header.rtm_index) == index {
                if let Some((destination, gateway)) = addresses(&data[size..length], header.rtm_addrs) {
                    if let Some(destination) = ip(destination) {
                        use_row(header.rtm_flags, destination, gateway);
                    }
                }
            }
            data = &data[length..];
        }
    }

    pub(super) fn tables(scope: &Scope) -> Tables {
        let neighbors = sysctl(libc::NET_RT_FLAGS, libc::RTF_LLINFO).map(|data| {
            let mut result = Vec::new();
            walk(&data, scope.index, |_, destination, link| {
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
            walk(&data, scope.index, |flags, destination, next| {
                if gateway.is_none() && destination.is_unspecified()
                    && flags & (libc::RTF_UP | libc::RTF_GATEWAY) == libc::RTF_UP | libc::RTF_GATEWAY {
                    gateway = ip(next);
                }
            });
        }
        Tables { gateway, neighbors }
    }
}

#[cfg(target_os = "macos")]
pub(super) fn tables(scope: &Scope) -> Tables {
    mac::tables(scope)
}
