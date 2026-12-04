//! Quem pode mandar, e quanto. O coletor escuta numa rede e não escolhe quem liga: aqui ele
//! recusa quem não está na lista, e segura quem manda demais.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Instant;

/// As redes de onde se aceita: vazia, aceita de qualquer uma.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Allow(Vec<(IpAddr, u8)>);

impl Allow {
    /// Lê `10.0.0.0/8, 192.168.1.7, fd00::/8`: redes, ou endereços sozinhos.
    pub fn parse(list: &str) -> Result<Allow, String> {
        let mut out = Vec::new();
        for item in list.split(',').map(str::trim).filter(|i| !i.is_empty()) {
            let (addr, bits) = match item.split_once('/') {
                Some((a, b)) => (a, Some(b)),
                None => (item, None),
            };
            let addr: IpAddr = addr.parse().map_err(|_| format!("{item:?} is not an address or a network like 10.0.0.0/8"))?;
            let most = if addr.is_ipv4() { 32 } else { 128 };
            let bits = match bits {
                Some(b) => b.parse::<u8>().ok().filter(|b| *b <= most).ok_or_else(|| format!("{item:?}: the size of the network is a number up to {most}"))?,
                None => most,
            };
            out.push((addr, bits));
        }
        Ok(Allow(out))
    }

    pub fn is_open(&self) -> bool {
        self.0.is_empty()
    }

    pub fn allows(&self, ip: IpAddr) -> bool {
        if self.0.is_empty() {
            return true;
        }
        // Um endereço IPv4 que chegou por um soquete IPv6 é o mesmo endereço.
        let ip = ip.to_canonical();
        self.0.iter().any(|(net, bits)| match (ip, net) {
            (IpAddr::V4(a), IpAddr::V4(n)) => *bits == 0 || u32::from(a) >> (32 - *bits as u32) == u32::from(*n) >> (32 - *bits as u32),
            (IpAddr::V6(a), IpAddr::V6(n)) => *bits == 0 || u128::from(a) >> (128 - *bits as u32) == u128::from(*n) >> (128 - *bits as u32),
            _ => false,
        })
    }
}

/// Um teto de mensagens por segundo para cada um que manda. Quem passa do teto tem o excesso
/// largado, e os outros não pagam por ele.
#[derive(Default)]
pub struct Limiter {
    seen: HashMap<String, (f64, Instant)>,
}

impl Limiter {
    /// Se `who` ainda pode mandar agora, com o teto de `per_second`. Uma rajada de até um
    /// segundo de mensagens passa inteira.
    pub fn allows(&mut self, who: &str, per_second: u32, now: Instant) -> bool {
        // Um teto de quantos se lembra: quem inventa remetentes não enche a memória.
        if self.seen.len() >= 10_000 && !self.seen.contains_key(who) {
            self.seen.clear();
        }
        let cap = per_second as f64;
        let (left, last) = self.seen.entry(who.to_string()).or_insert((cap, now));
        *left = (*left + now.saturating_duration_since(*last).as_secs_f64() * cap).min(cap);
        *last = now;
        if *left >= 1.0 {
            *left -= 1.0;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn allows_only_the_networks_it_was_given() {
        let open = Allow::parse(" ").unwrap();
        assert!(open.is_open() && open.allows("203.0.113.9".parse().unwrap()));
        let some = Allow::parse("10.0.0.0/8, 192.168.1.7 ,fd00::/8, 172.16.0.0/12").unwrap();
        for (ip, want) in [("10.255.0.1", true), ("11.0.0.1", false), ("192.168.1.7", true), ("192.168.1.8", false), ("172.31.255.255", true), ("172.32.0.0", false), ("fd12::1", true), ("fe80::1", false), ("::ffff:10.1.2.3", true), ("::ffff:11.1.2.3", false)] {
            assert_eq!(some.allows(ip.parse().unwrap()), want, "{ip}");
        }
        assert!(Allow::parse("0.0.0.0/0").unwrap().allows("8.8.8.8".parse().unwrap()));
        assert!(!Allow::parse("0.0.0.0/0").unwrap().allows("::1".parse().unwrap()));
        for bad in ["10.0.0.0/33", "rede", "10.0.0.0/x", "fd00::/129", "10.0.0/8"] {
            assert!(Allow::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn holds_back_who_sends_too_much_and_only_them() {
        let mut l = Limiter::default();
        let t = Instant::now();
        // uma rajada de um segundo passa; o que excede, não
        assert_eq!((0..15).filter(|_| l.allows("a", 10, t)).count(), 10);
        assert!(l.allows("b", 10, t), "another sender is not held back");
        // meio segundo depois, cabem mais cinco
        assert_eq!((0..15).filter(|_| l.allows("a", 10, t + Duration::from_millis(500))).count(), 5);
        // parado por muito tempo, não acumula mais que um segundo
        assert_eq!((0..50).filter(|_| l.allows("a", 10, t + Duration::from_secs(60))).count(), 10);
        // remetentes inventados não crescem sem fim
        for i in 0..20_050 {
            l.allows(&format!("x{i}"), 10, t);
        }
        assert!(l.seen.len() <= 10_000);
    }
}
