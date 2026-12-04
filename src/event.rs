//! O que o coletor envia ao vigia: um objeto JSON por mensagem de syslog ou por trap.
//! É este o contrato com as fontes `syslog` e `snmp` da biblioteca do vigia.

use crate::json::Object;
use crate::snmp::{self, Trap, Value};
use crate::syslog::{Message, FACILITIES, SEVERITIES};
use std::time::{SystemTime, UNIX_EPOCH};

/// Um instante em RFC 3339, em UTC, com milissegundos.
pub fn rfc3339(at: SystemTime) -> String {
    let since = at.duration_since(UNIX_EPOCH).unwrap_or_default();
    let (secs, millis) = (since.as_secs() as i64, since.subsec_millis());
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // De dias desde 1970 para ano, mês e dia (o algoritmo de Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (day, month) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
    let year = yoe + era * 400 + if month <= 2 { 1 } else { 0 };
    format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{millis:03}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

/// Uma mensagem de syslog, como vai para o vigia.
pub fn syslog(collector: &str, peer: &str, received: SystemTime, m: &Message) -> String {
    let mut o = Object::new();
    o.str("kind", "syslog").str("collector", collector).str("peer", peer);
    // Quem mandou: o nome que a mensagem diz, ou o endereço de onde veio.
    o.str("host", m.host.as_deref().unwrap_or(peer));
    o.str("facility", FACILITIES.get(m.facility as usize).copied().unwrap_or("unknown"));
    o.str("severity", SEVERITIES[(m.severity & 7) as usize]);
    o.opt("app", m.app.as_deref()).opt("pid", m.pid.as_deref()).opt("msgid", m.msgid.as_deref());
    o.str("message", &m.text);
    // O instante é o que a mensagem diz por inteiro, ou o da chegada.
    o.str("ts", &m.time.clone().unwrap_or_else(|| rfc3339(received)));
    o.finish()
}

fn value_json(v: &Value) -> String {
    let mut out = String::new();
    match v {
        Value::Int(n) => out.push_str(&n.to_string()),
        Value::Uint(n) => out.push_str(&n.to_string()),
        Value::Text(s) | Value::Bytes(s) | Value::Oid(s) | Value::Ip(s) => crate::json::text(&mut out, s),
        Value::Null => out.push_str("null"),
    }
    out
}

const IF_INDEX: &str = "1.3.6.1.2.1.2.2.1.1.";
const IF_DESCR: &str = "1.3.6.1.2.1.2.2.1.2.";
const IF_NAME: &str = "1.3.6.1.2.1.31.1.1.1.1.";

/// Uma trap, como vai para o vigia. A comunidade não vai: é uma senha.
pub fn snmp(collector: &str, peer: &str, received: SystemTime, t: &Trap) -> String {
    let mut o = Object::new();
    o.str("kind", "snmp").str("collector", collector).str("peer", peer).str("version", t.version).str("trap_oid", &t.trap_oid);
    // As notificações que todo equipamento manda têm nome, e dizem se é a ida ou a volta; as
    // de fabricante seguem pelo OID, como um disparo.
    match snmp::standard(&t.trap_oid) {
        Some((name, object, state)) => o.str("trap", name).str("object", object).str("state", state),
        None => o.str("object", &t.trap_oid).str("state", "triggered"),
    };
    o.opt("enterprise", t.enterprise.as_deref()).opt("agent", t.agent.as_deref());
    if let Some(up) = t.uptime {
        o.uint("uptime", up);
    }
    // A interface, quando a trap fala de uma: é o que separa um link de outro no mesmo equipamento.
    for (name, v) in &t.vars {
        match v {
            Value::Int(n) if name.starts_with(IF_INDEX) => o.int("if_index", *n),
            Value::Text(s) if name.starts_with(IF_DESCR) || name.starts_with(IF_NAME) => o.str("if_name", s),
            _ => continue,
        };
    }
    let mut vars = String::from("{");
    for (i, (name, v)) in t.vars.iter().enumerate() {
        if i > 0 {
            vars.push(',');
        }
        crate::json::text(&mut vars, name);
        vars.push(':');
        vars.push_str(&value_json(v));
    }
    vars.push('}');
    o.raw("vars", &vars).str("ts", &rfc3339(received));
    o.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn at(secs: u64, millis: u32) -> SystemTime {
        UNIX_EPOCH + Duration::new(secs, millis * 1_000_000)
    }

    #[test]
    fn writes_instants_as_rfc3339() {
        assert_eq!(rfc3339(at(0, 0)), "1970-01-01T00:00:00.000Z");
        assert_eq!(rfc3339(at(951_782_400, 7)), "2000-02-29T00:00:00.007Z");
        assert_eq!(rfc3339(at(1_796_342_399, 999)), "2026-12-03T23:59:59.999Z");
        assert_eq!(rfc3339(at(4_102_444_800, 0)), "2100-01-01T00:00:00.000Z");
    }

    #[test]
    fn a_syslog_message_as_the_event_it_becomes() {
        let m = crate::syslog::parse(b"<27>Oct 11 22:14:15 fw-01 kernel[7]: link \"eth0\" down");
        assert_eq!(
            syslog("dc-sp", "10.0.0.9", at(0, 0), &m),
            r#"{"kind":"syslog","collector":"dc-sp","peer":"10.0.0.9","host":"fw-01","facility":"daemon","severity":"err","app":"kernel","pid":"7","message":"link \"eth0\" down","ts":"1970-01-01T00:00:00.000Z"}"#
        );
        // sem nome na mensagem, quem mandou é o endereço; com data inteira, vale a da mensagem
        let m = crate::syslog::parse(b"<165>1 2026-12-03T10:00:00Z - app - - - hi");
        let event = syslog("dc-sp", "10.0.0.9", at(0, 0), &m);
        assert!(event.contains(r#""host":"10.0.0.9""#) && event.contains(r#""ts":"2026-12-03T10:00:00Z""#) && event.contains(r#""facility":"local4""#), "{event}");
    }

    #[test]
    fn a_trap_as_the_event_it_becomes() {
        use crate::snmp::tests::{v1, v2c, var};
        let t = crate::snmp::parse(&v2c(0xa7, "1.3.6.1.6.3.1.1.5.3", &[var("1.3.6.1.2.1.2.2.1.1.3", 0x02, &[3]), var("1.3.6.1.2.1.2.2.1.2.3", 0x04, b"Gi0/3"), var("1.3.6.1.4.1.9.1", 0x05, &[])])).unwrap();
        assert_eq!(
            snmp("dc-sp", "10.0.0.1", at(0, 0), &t),
            r#"{"kind":"snmp","collector":"dc-sp","peer":"10.0.0.1","version":"2c","trap_oid":"1.3.6.1.6.3.1.1.5.3","trap":"linkDown","object":"link","state":"triggered","uptime":66051,"if_index":3,"if_name":"Gi0/3","vars":{"1.3.6.1.2.1.2.2.1.1.3":3,"1.3.6.1.2.1.2.2.1.2.3":"Gi0/3","1.3.6.1.4.1.9.1":null},"ts":"1970-01-01T00:00:00.000Z"}"#
        );
        // a volta do link tem o mesmo objeto, e diz que é a volta
        let up = crate::snmp::parse(&v2c(0xa7, "1.3.6.1.6.3.1.1.5.4", &[])).unwrap();
        assert!(snmp("c", "p", at(0, 0), &up).contains(r#""trap":"linkUp","object":"link","state":"recovered""#));
        // a de um fabricante segue pelo OID, e a comunidade nunca vai
        let vendor = crate::snmp::parse(&v1("1.3.6.1.4.1.2636.4.1", 6, 7, &[])).unwrap();
        let event = snmp("c", "p", at(0, 0), &vendor);
        assert!(event.contains(r#""object":"1.3.6.1.4.1.2636.4.1.0.7","state":"triggered","enterprise":"1.3.6.1.4.1.2636.4.1","agent":"10.0.0.7""#), "{event}");
        assert!(!event.contains("public"));
    }
}
