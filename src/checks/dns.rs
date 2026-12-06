//! O DNS, pelo resolvedor do sistema (o mesmo que os programas da filial usam): o nome
//! resolve? E, se pedido, só para os endereços esperados (`expect`)?

use super::{elapsed_ms, Outcome, State};
use crate::config::Check;
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// O que o nome deu, do tipo pedido (A, IPv4; ou AAAA, IPv6), sem repetir, na ordem do sistema.
pub(crate) fn of_record(found: &[IpAddr], aaaa: bool) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = Vec::new();
    for a in found.iter().filter(|a| a.is_ipv6() == aaaa) {
        if !out.contains(a) {
            out.push(*a);
        }
    }
    out
}

/// Confere o resultado: com `expect`, cada endereço que veio tem de estar entre os esperados
/// (um endereço a mais é o sinal de um DNS trocado). Devolve o motivo quando não confere.
pub(crate) fn judge(got: &[IpAddr], expect: &[IpAddr]) -> Option<String> {
    if got.is_empty() {
        return Some("dns não resolveu".into());
    }
    if !expect.is_empty() && got.iter().any(|a| !expect.contains(a)) {
        let join = |list: &[IpAddr]| list.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(", ");
        return Some(format!("dns resolveu {}, esperado {}", join(got), join(expect)));
    }
    None
}

pub(crate) fn check(check: &Check) -> Outcome {
    let started = Instant::now();
    let deadline = started + Duration::from_secs(check.timeout);
    // A porta não importa: é só para o resolvedor.
    let found = match super::tcp::lookup(&format!("{}:0", host_for_lookup(&check.target)), deadline) {
        Ok(addrs) => addrs.into_iter().map(|a| a.ip()).collect::<Vec<_>>(),
        Err((state, reason)) => {
            let mut out = Outcome::ok();
            out.fail(state, reason);
            return out;
        }
    };
    let got = of_record(&found, check.aaaa);
    let mut out = Outcome::ok();
    out.response_ms = Some(elapsed_ms(started));
    if let Some(reason) = judge(&got, &check.expect) {
        out.fail(State::Critical, reason);
    }
    out.list("addresses", &got.iter().map(|a| a.to_string()).collect::<Vec<_>>());
    out
}

/// Um IPv6 vai entre colchetes antes da porta.
fn host_for_lookup(host: &str) -> String {
    if host.contains(':') { format!("[{host}]") } else { host.to_string() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::CheckKind;

    #[test]
    fn localhost_resolves_to_loopback() {
        let out = check(&Check::new("local", CheckKind::Dns, "localhost"));
        assert_eq!(out.state, State::Ok, "{out:?}");
        assert!(out.field("addresses").unwrap().contains("127.0.0.1"));
        let mut c = Check::new("local", CheckKind::Dns, "localhost");
        c.expect = vec!["127.0.0.1".parse().unwrap()];
        assert_eq!(check(&c).state, State::Ok);
        c.expect = vec!["10.9.9.9".parse().unwrap()];
        let out = check(&c);
        assert_eq!((out.state, out.reason.as_str()), (State::Critical, "dns resolveu 127.0.0.1, esperado 10.9.9.9"));
        let mut c = Check::new("nada", CheckKind::Dns, "nao-existe.invalid");
        c.timeout = 5;
        assert_eq!(check(&c).state, State::Critical);
    }

    #[test]
    fn the_record_and_the_expected_list_are_compared() {
        let a: IpAddr = "1.2.3.4".parse().unwrap();
        let b: IpAddr = "5.6.7.8".parse().unwrap();
        let v6: IpAddr = "::1".parse().unwrap();
        assert_eq!(of_record(&[a, v6, a, b], false), [a, b]);
        assert_eq!(of_record(&[a, v6], true), [v6]);
        assert_eq!(judge(&[a], &[b]).as_deref(), Some("dns resolveu 1.2.3.4, esperado 5.6.7.8"));
        assert_eq!(judge(&[a], &[a, b]), None);
        assert_eq!(judge(&[a, b], &[a]).as_deref(), Some("dns resolveu 1.2.3.4, 5.6.7.8, esperado 1.2.3.4"));
        assert_eq!(judge(&[], &[]).as_deref(), Some("dns não resolveu"));
        assert_eq!(judge(&[a], &[]), None);
    }
}
