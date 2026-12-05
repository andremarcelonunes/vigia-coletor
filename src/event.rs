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

/// Uma mensagem de e-mail, como vai para o vigia. O estado e o que alerta saem do assunto.
pub fn email(collector: &str, peer: &str, received: SystemTime, mail: &crate::email::Mail, recovered: &[String], problem: &[String]) -> String {
    let m = crate::email::parse(&mail.data);
    let (state, object) = crate::email::reading(&m.subject, recovered, problem);
    let mut o = Object::new();
    o.str("kind", "email").str("collector", collector).str("peer", peer);
    // Quem mandou: o que a mensagem diz, ou o que a conversa SMTP disse.
    o.str("from", m.from.as_deref().unwrap_or(&mail.from)).str("sender", &mail.from).str("to", &mail.to.join(", "));
    o.str("subject", &m.subject).str("state", state).str("object", &object);
    o.opt("message_id", m.id.as_deref()).opt("date", m.date.as_deref());
    // O corpo vai cortado: é para ler, não para guardar o anexo de alguém.
    o.str("body", &m.body.chars().take(4000).collect::<String>());
    o.str("ts", &rfc3339(received));
    o.finish()
}

/// Uma linha de um arquivo de log, como vai para o vigia.
pub fn file(collector: &str, path: &str, line: &str, matched: &str, severity: &str, received: SystemTime) -> String {
    let mut o = Object::new();
    o.str("kind", "file").str("collector", collector).str("path", path).str("severity", severity);
    if !matched.is_empty() {
        o.str("match", matched);
    }
    o.str("line", line).str("ts", &rfc3339(received));
    o.finish()
}

/// Uma linha escrita por um comando, como vai para o vigia. Se a linha é um objeto JSON, vai
/// inteira em `data`, para a fonte ler os campos dela; senão, vai como texto.
pub fn exec(collector: &str, name: &str, line: &str, matched: &str, severity: &str, received: SystemTime) -> String {
    let mut o = Object::new();
    o.str("kind", "exec").str("collector", collector).str("command", name).str("severity", severity);
    if !matched.is_empty() {
        o.str("match", matched);
    }
    if crate::json::is_object(line) {
        o.raw("data", line.trim());
    } else {
        o.str("line", line);
    }
    o.str("ts", &rfc3339(received));
    o.finish()
}

/// Uma linha do log de um contêiner de um pod, como vai para a fonte `kubernetes` do vigia:
/// o pod, quem o criou (`owner`, o Deployment no lugar do ReplicaSet), o contêiner, a linha
/// sem o carimbo de tempo, a palavra achada, e o instante que a linha tem (`ts`).
#[allow(clippy::too_many_arguments)]
pub fn kubernetes(collector: &str, cluster: &str, namespace: &str, pod: &str, owner: Option<(&str, &str)>, container: &str, line: &str, matched: &str, severity: &str, at: &str) -> String {
    let mut o = Object::new();
    o.str("kind", "kubernetes").str("collector", collector).str("cluster", cluster).str("namespace", namespace).str("pod", pod);
    if let Some((kind, name)) = owner {
        let mut who = Object::new();
        who.str("kind", kind).str("name", name);
        o.raw("owner", &who.finish());
    }
    o.str("container", container).str("severity", severity);
    if !matched.is_empty() {
        o.str("match", matched);
    }
    // Sempre como texto, também a linha em JSON: é o título do alerta no vigia.
    o.str("line", line).str("ts", at);
    o.finish()
}

/// O sinal de vida do coletor: que está no ar, e como vai.
#[allow(clippy::too_many_arguments)]
pub fn heartbeat(collector: &str, version: &str, received: u64, sent: u64, refused: u64, lost: u64, dropped: u64, queued_bytes: u64, at: SystemTime) -> String {
    let mut o = Object::new();
    o.str("type", "collector_heartbeat").str("collector", collector).str("version", version);
    o.uint("received", received).uint("sent", sent).uint("refused", refused).uint("lost", lost).uint("dropped", dropped).uint("queued_bytes", queued_bytes);
    o.str("ts", &rfc3339(at));
    o.finish()
}

/// Uma trap, como vai para o vigia. A comunidade não vai: é uma senha. `names` dá nome às
/// traps de fabricante, que de outro modo seguem só pelo OID.
pub fn snmp(collector: &str, peer: &str, received: SystemTime, t: &Trap, names: &[(String, crate::config::TrapName)]) -> String {
    snmp_named(collector, peer, received, t, names, &crate::mib::Objects::default())
}

/// Acrescenta um campo de texto a um evento já escrito.
pub fn with(event: &str, name: &str, value: &str) -> String {
    let mut out = String::with_capacity(event.len() + name.len() + value.len() + 8);
    out.push_str(event.strip_suffix('}').unwrap_or(event));
    out.push(',');
    crate::json::text(&mut out, name);
    out.push(':');
    crate::json::text(&mut out, value);
    out.push('}');
    out
}

/// O que identifica uma mensagem recebida da rede: quem mandou e os bytes que mandou. Dois
/// coletores que recebem a mesma mensagem dão a ela o mesmo identificador, e o vigia fica
/// com uma só (`-ingest-dedup-field dup`).
pub fn dup(kind: &str, peer: &str, raw: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let hash = Sha256::new().chain_update(kind).chain_update([0]).chain_update(peer).chain_update([0]).chain_update(raw).finalize();
    hash[..12].iter().map(|b| format!("{b:02x}")).collect()
}

/// Uma trap como evento, com as variáveis também pelo nome que as MIBs dão a elas.
pub fn snmp_named(collector: &str, peer: &str, received: SystemTime, t: &Trap, names: &[(String, crate::config::TrapName)], objects: &crate::mib::Objects) -> String {
    let mut o = Object::new();
    o.str("kind", "snmp").str("collector", collector).str("peer", peer).str("version", t.version).str("trap_oid", &t.trap_oid);
    // As notificações que todo equipamento manda têm nome, e dizem se é a ida ou a volta; as
    // de fabricante seguem pelo OID, como um disparo.
    match (names.iter().find(|(oid, _)| *oid == t.trap_oid), snmp::standard(&t.trap_oid)) {
        // O nome que a casa deu vale mais do que o padrão.
        (Some((_, n)), _) => o.str("trap", &n.name).str("object", &n.object).str("state", &n.state),
        (None, Some((name, object, state))) => o.str("trap", name).str("object", object).str("state", state),
        (None, None) => o.str("object", &t.trap_oid).str("state", "triggered"),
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
    o.raw("vars", &vars);
    // As mesmas variáveis pelo nome, e com o número trocado pelo que ele quer dizer, onde a MIB diz.
    let mut named = String::from("{");
    for (oid, v) in &t.vars {
        let Some((name, values)) = objects.name(oid) else { continue };
        if named.len() > 1 {
            named.push(',');
        }
        crate::json::text(&mut named, &name);
        named.push(':');
        match v {
            Value::Int(n) => match values.iter().find(|(k, _)| k == n) {
                Some((_, meaning)) => crate::json::text(&mut named, meaning),
                None => named.push_str(&n.to_string()),
            },
            other => named.push_str(&value_json(other)),
        }
    }
    if named.len() > 1 {
        named.push('}');
        o.raw("named", &named);
    }
    o.str("ts", &rfc3339(received));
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
    fn names_the_variables_the_mibs_know() {
        use crate::snmp::Trap;
        let mut objects = crate::mib::Objects::default();
        objects.insert("1.3.6.1.2.1.2.2.1.8", "ifOperStatus", &[(1, "up"), (2, "down")]);
        objects.insert("1.3.6.1.2.1.2.2.1.2", "ifDescr", &[]);
        let t = Trap { version: "2c", trap_oid: "1.3.6.1.6.3.1.1.5.3".into(), enterprise: None, agent: None, uptime: None, vars: vec![("1.3.6.1.2.1.2.2.1.8.7".into(), Value::Int(2)), ("1.3.6.1.2.1.2.2.1.2.7".into(), Value::Text("Gi0/7".into())), ("1.3.6.1.4.1.9.1".into(), Value::Int(5)), ("1.3.6.1.2.1.2.2.1.8.9".into(), Value::Int(6))], reply: None };
        let got = snmp_named("c", "10.0.0.1", at(0, 0), &t, &[], &objects);
        assert!(got.contains(r#""named":{"ifOperStatus.7":"down","ifDescr.7":"Gi0/7","ifOperStatus.9":6},"ts""#), "{got}");
        assert!(got.contains(r#""vars":{"1.3.6.1.2.1.2.2.1.8.7":2,"#), "{got}");
        // sem MIB nenhuma, nada a mais
        assert!(!snmp("c", "10.0.0.1", at(0, 0), &t, &[]).contains("named"));
        // o identificador é de quem mandou e do que mandou, e não de quem recebeu
        assert_eq!(dup("syslog", "10.0.0.1", b"<27>x"), dup("syslog", "10.0.0.1", b"<27>x"));
        assert_eq!(dup("syslog", "10.0.0.1", b"<27>x").len(), 24);
        assert!(dup("syslog", "10.0.0.1", b"<27>x") != dup("syslog", "10.0.0.2", b"<27>x") && dup("syslog", "10.0.0.1", b"<27>x") != dup("snmp", "10.0.0.1", b"<27>x") && dup("a", "bc", b"") != dup("ab", "c", b""));
        assert_eq!(with(r#"{"a":1}"#, "dup", "x\"y"), r#"{"a":1,"dup":"x\"y"}"#);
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
        let t = crate::snmp::parse_one(&v2c(0xa7, "1.3.6.1.6.3.1.1.5.3", &[var("1.3.6.1.2.1.2.2.1.1.3", 0x02, &[3]), var("1.3.6.1.2.1.2.2.1.2.3", 0x04, b"Gi0/3"), var("1.3.6.1.4.1.9.1", 0x05, &[])])).unwrap();
        assert_eq!(
            snmp("dc-sp", "10.0.0.1", at(0, 0), &t, &[]),
            r#"{"kind":"snmp","collector":"dc-sp","peer":"10.0.0.1","version":"2c","trap_oid":"1.3.6.1.6.3.1.1.5.3","trap":"linkDown","object":"link","state":"triggered","uptime":66051,"if_index":3,"if_name":"Gi0/3","vars":{"1.3.6.1.2.1.2.2.1.1.3":3,"1.3.6.1.2.1.2.2.1.2.3":"Gi0/3","1.3.6.1.4.1.9.1":null},"ts":"1970-01-01T00:00:00.000Z"}"#
        );
        // a volta do link tem o mesmo objeto, e diz que é a volta
        let up = crate::snmp::parse_one(&v2c(0xa7, "1.3.6.1.6.3.1.1.5.4", &[])).unwrap();
        assert!(snmp("c", "p", at(0, 0), &up, &[]).contains(r#""trap":"linkUp","object":"link","state":"recovered""#));
        // a de um fabricante segue pelo OID, e a comunidade nunca vai
        let vendor = crate::snmp::parse_one(&v1("1.3.6.1.4.1.2636.4.1", 6, 7, &[])).unwrap();
        let event = snmp("c", "p", at(0, 0), &vendor, &[]);
        assert!(event.contains(r#""object":"1.3.6.1.4.1.2636.4.1.0.7","state":"triggered","enterprise":"1.3.6.1.4.1.2636.4.1","agent":"10.0.0.7""#), "{event}");
        assert!(!event.contains("public"));
        // com um nome dado pela casa, a de fabricante deixa de ser só um número, e pode ter volta
        let names = vec![("1.3.6.1.4.1.2636.4.1.0.7".to_string(), crate::config::TrapName { name: "jnxPowerSupplyOK".into(), object: "power supply".into(), state: "recovered".into() })];
        assert!(snmp("c", "p", at(0, 0), &vendor, &names).contains(r#""trap":"jnxPowerSupplyOK","object":"power supply","state":"recovered""#));
    }

    #[test]
    fn an_email_a_log_line_and_a_heartbeat_as_events() {
        let mail = crate::email::Mail { from: "nagios@tool.local".into(), to: vec!["noc@acme.com".into()], data: b"From: Nagios <n@tool.local>\r\nSubject: RECOVERY: Disk full on db-1\r\nMessage-ID: <1@tool>\r\n\r\nok now".to_vec() };
        let rec = vec!["recovery".to_string()];
        let prob = vec!["problem".to_string()];
        assert_eq!(
            email("dc-sp", "10.0.0.5", at(0, 0), &mail, &rec, &prob),
            r#"{"kind":"email","collector":"dc-sp","peer":"10.0.0.5","from":"Nagios <n@tool.local>","sender":"nagios@tool.local","to":"noc@acme.com","subject":"RECOVERY: Disk full on db-1","state":"recovered","object":"disk full on db-1","message_id":"1@tool","body":"ok now","ts":"1970-01-01T00:00:00.000Z"}"#
        );
        // um corpo enorme vai cortado
        let big = crate::email::Mail { from: "a@b".into(), to: vec![], data: format!("Subject: x\r\n\r\n{}", "y".repeat(10_000)).into_bytes() };
        assert!(email("c", "p", at(0, 0), &big, &rec, &prob).len() < 4500);
        assert_eq!(
            file("dc-sp", "/var/log/app.log", "2026 ERROR \"disk\"", "ERROR", "err", at(0, 0)),
            r#"{"kind":"file","collector":"dc-sp","path":"/var/log/app.log","severity":"err","match":"ERROR","line":"2026 ERROR \"disk\"","ts":"1970-01-01T00:00:00.000Z"}"#
        );
        assert!(!file("c", "/a", "l", "", "err", at(0, 0)).contains("match"));
        // a saída de um comando: um objeto JSON vai inteiro, o resto vai como texto
        assert_eq!(
            exec("dc-sp", "eventos", r#" {"id": 7036, "message": "parou"} "#, "", "err", at(0, 0)),
            r#"{"kind":"exec","collector":"dc-sp","command":"eventos","severity":"err","data":{"id": 7036, "message": "parou"},"ts":"1970-01-01T00:00:00.000Z"}"#
        );
        assert_eq!(
            exec("dc-sp", "journal", "{not json", "", "warning", at(0, 0)),
            r#"{"kind":"exec","collector":"dc-sp","command":"journal","severity":"warning","line":"{not json","ts":"1970-01-01T00:00:00.000Z"}"#
        );
        assert_eq!(
            heartbeat("dc-sp", "0.2.0", 10, 9, 0, 0, 1, 2048, at(0, 0)),
            r#"{"type":"collector_heartbeat","collector":"dc-sp","version":"0.2.0","received":10,"sent":9,"refused":0,"lost":0,"dropped":1,"queued_bytes":2048,"ts":"1970-01-01T00:00:00.000Z"}"#
        );
    }
}
