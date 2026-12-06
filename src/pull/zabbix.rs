//! O Zabbix, pela API JSON-RPC (`api_jsonrpc.php`), com o token de um usuário que só lê.
//!
//! O token vai no cabeçalho (`Authorization: Bearer`, do Zabbix 6.4 em diante); um Zabbix
//! mais velho, que não o aceita ali, recebe-o no corpo (`auth`), e daí em diante assim.

use super::{text_of, Client, Item, Problem, Sample};
use crate::json::{Object, Value};
use std::collections::BTreeMap;

/// Quantos hosts por pedido de itens: a lista de itens vem em pedaços.
const HOSTS_PER_PAGE: usize = 100;
/// Quantos eventos por pedido dos hosts deles.
const EVENTS_PER_PAGE: usize = 500;

/// O endereço da API: o dado, ou o do frontend com `/api_jsonrpc.php`.
fn path(c: &Client) -> &'static str {
    if c.base.ends_with(".php") { "" } else { "/api_jsonrpc.php" }
}

/// Um erro de autenticação: o Zabbix antes da 6.4 não lê o token do cabeçalho.
fn about_auth(message: &str) -> bool {
    let m = message.to_lowercase();
    m.contains("not authori") || m.contains("re-login") || m.contains("session terminated") || m.contains("authentication")
}

/// Uma chamada JSON-RPC: o `result`, ou o erro que o Zabbix disse.
pub(crate) fn call(c: &Client, method: &str, params: &str) -> Result<Value, String> {
    loop {
        let mut body = Object::new();
        body.str("jsonrpc", "2.0").str("method", method).raw("params", params).uint("id", 1);
        if c.legacy.get() {
            body.opt("auth", c.token.as_deref());
        }
        let answer = c.post(path(c), &body.finish())?;
        let error = answer.get("error");
        if error.is_null() {
            return match answer {
                Value::Map(fields) => Ok(fields.into_iter().find(|(k, _)| k == "result").map(|(_, v)| v).unwrap_or(Value::Null)),
                _ => Err(format!("{method}: the answer is not JSON-RPC")),
            };
        }
        let said = [error.get("message").text(), error.get("data").text()].into_iter().flatten().collect::<Vec<_>>().join(" ");
        if !c.legacy.get() && about_auth(&said) {
            c.legacy.set(true);
            continue;
        }
        return Err(c.redact(&format!("{method}: {}", said.chars().take(300).collect::<String>())));
    }
}

fn ids(list: &[String]) -> String {
    let mut out = String::from("[");
    for (n, id) in list.iter().enumerate() {
        if n > 0 {
            out.push(',');
        }
        crate::json::text(&mut out, id);
    }
    out.push(']');
    out
}

/// As etiquetas como o webhook as diz: `service:checkout, env:prd`.
fn tags(list: &Value) -> String {
    list.items().iter().filter_map(|t| {
        let tag = t.get("tag").text()?;
        Some(match t.get("value").text().filter(|v| !v.is_empty()) {
            Some(value) => format!("{tag}:{value}"),
            None => tag.to_string(),
        })
    }).collect::<Vec<_>>().join(", ")
}

/// O nome que as pessoas veem, ou o técnico.
fn host_name(h: &Value) -> String {
    h.get("name").text().filter(|n| !n.is_empty()).or_else(|| h.get("host").text()).unwrap_or("").to_string()
}

/// Um host que o Zabbix não alcança: o agente passivo, o ativo (7.0) ou uma interface.
fn unreachable(h: &Value) -> bool {
    let two = |v: &Value| text_of(v) == "2";
    two(h.get("available")) || two(h.get("active_available")) || h.get("interfaces").items().iter().any(|i| two(i.get("available")))
}

/// Os hosts monitorados, com o que se pede deles.
fn hosts(c: &Client, extra: &str) -> Result<Vec<Value>, String> {
    let params = format!(r#"{{"output":"extend","filter":{{"status":"0"}}{extra}}}"#);
    Ok(call(c, "host.get", &params)?.items().into_iter().cloned().collect())
}

/// Os problemas abertos, com o host de cada um, e os hosts sem resposta como um problema a mais.
pub(crate) fn problems(c: &Client) -> Result<Vec<Problem>, String> {
    let found = call(c, "problem.get", r#"{"output":["eventid","objectid","name","severity","clock"],"selectTags":"extend","source":0,"object":0,"sortfield":["eventid"],"sortorder":"DESC","limit":5000}"#)?;
    let found = found.items();
    // O problem.get não diz o host: o event.get diz, em pedaços.
    let events: Vec<String> = found.iter().map(|p| text_of(p.get("eventid"))).filter(|id| !id.is_empty()).collect();
    let mut host_of: BTreeMap<String, String> = BTreeMap::new();
    for chunk in events.chunks(EVENTS_PER_PAGE) {
        let params = format!(r#"{{"eventids":{},"output":["eventid"],"selectHosts":["hostid","host","name"]}}"#, ids(chunk));
        for e in call(c, "event.get", &params)?.items() {
            if let Some(h) = e.get("hosts").items().first() {
                host_of.insert(text_of(e.get("eventid")), host_name(h));
            }
        }
    }
    let mut out = Vec::new();
    for p in found {
        let event = text_of(p.get("eventid"));
        if event.is_empty() {
            continue;
        }
        let severity = text_of(p.get("severity"));
        let mut problem = Problem::new(event.clone(), severity.clone());
        problem.set("event_id", event.clone()).set("trigger_id", text_of(p.get("objectid"))).set("severity", severity)
            .set("host", host_of.get(&event).cloned().unwrap_or_default()).set("name", p.get("name").text().unwrap_or(""))
            .set("tags", tags(p.get("tags")));
        out.push(problem);
    }
    // Os hosts sem resposta, fora os em manutenção: um problema sintético por host.
    for h in hosts(c, r#","selectInterfaces":"extend","selectTags":"extend""#)? {
        if !unreachable(&h) || text_of(h.get("maintenance_status")) == "1" {
            continue;
        }
        let id = format!("host-{}", text_of(h.get("hostid")));
        let mut problem = Problem::new(id.clone(), "4");
        problem.set("event_id", id.clone()).set("trigger_id", id).set("severity", "4").set("host", host_name(&h))
            .set("name", "host sem resposta").set("tags", tags(h.get("tags")));
        out.push(problem);
    }
    Ok(out)
}

/// O corpo como o webhook do Zabbix o manda: `value` 1 ao abrir, 0 ao resolver.
pub(crate) fn body(p: &Problem, open: bool) -> String {
    let mut o = Object::new();
    o.str("event_id", p.get("event_id")).str("trigger_id", p.get("trigger_id")).str("value", if open { "1" } else { "0" })
        .str("severity", p.get("severity")).str("host", p.get("host")).str("name", p.get("name")).str("tags", p.get("tags"));
    o.finish()
}

/// O nome de uma chave e os parâmetros dela: `vfs.fs.size[/var,pused]` é `vfs.fs.size`, `["/var", "pused"]`.
pub(crate) fn key_parts(key: &str) -> (&str, Vec<String>) {
    let Some((name, rest)) = key.split_once('[') else { return (key, Vec::new()) };
    let inner = rest.strip_suffix(']').unwrap_or(rest);
    let (mut params, mut current, mut quoted) = (Vec::new(), String::new(), false);
    for ch in inner.chars() {
        match ch {
            '"' => quoted = !quoted,
            ',' if !quoted => params.push(std::mem::take(&mut current).trim().to_string()),
            _ => current.push(ch),
        }
    }
    params.push(current.trim().to_string());
    (name, params)
}

/// Uma medida do Zabbix com o nome normalizado, ou nada quando a chave não é das essenciais.
pub(crate) fn sample(host: &str, key: &str, value: &str, units: &str) -> Option<Sample> {
    let (name, params) = key_parts(key);
    let param = |n: usize| params.get(n).map(String::as_str).unwrap_or("");
    let v: f64 = value.trim().parse().ok()?;
    match name {
        // Só o uso total: system.cpu.util[,user] e companhia ficam de fora.
        "system.cpu.util" if param(1).is_empty() && matches!(param(0), "" | "all") => Sample::number(host, "cpu_percent", v, "%"),
        "vm.memory.utilization" => Sample::number(host, "memory_used_percent", v, "%"),
        "vm.memory.size" if param(0) == "pused" => Sample::number(host, "memory_used_percent", v, "%"),
        "vfs.fs.size" | "vfs.fs.dependent.size" if param(1) == "pused" => Some(Sample::number(host, "disk_used_percent", v, "%")?.labeled("mount", param(0))),
        "icmpping" => Some(Sample::flag(host, "ping_ok", v >= 1.0)),
        "icmppingsec" => Sample::number(host, "ping_ms", v * 1000.0, "ms"),
        "agent.ping" => Some(Sample::flag(host, "agent_ok", v >= 1.0)),
        "net.if.in" | "net.if.out" if !param(0).is_empty() => {
            // Os modelos guardam bits por segundo; um item em bytes por segundo vira bits.
            let bps = if units == "Bps" || param(1) == "bytes" { v * 8.0 } else { v };
            let metric = if name == "net.if.in" { "if_in_bps" } else { "if_out_bps" };
            Some(Sample::number(host, metric, bps, "bps")?.labeled("interface", param(0)))
        }
        // O ifOperStatus: 1 é no ar.
        "net.if.status" if !param(0).is_empty() => Some(Sample::flag(host, "if_up", v == 1.0).labeled("interface", param(0))),
        _ => None,
    }
}

/// As medidas essenciais de cada host monitorado, pedidas de 100 em 100 hosts.
pub(crate) fn metrics(c: &Client) -> Result<Vec<Sample>, String> {
    let params = r#"{"output":["hostid","host","name"],"filter":{"status":"0"}}"#;
    let hosts: Vec<(String, String)> = call(c, "host.get", params)?.items().iter().map(|h| (text_of(h.get("hostid")), host_name(h))).collect();
    let names: BTreeMap<&str, &str> = hosts.iter().map(|(id, name)| (id.as_str(), name.as_str())).collect();
    let ids_only: Vec<String> = hosts.iter().map(|(id, _)| id.clone()).collect();
    let mut out = Vec::new();
    for (page, chunk) in ids_only.chunks(HOSTS_PER_PAGE).enumerate() {
        if page >= super::MAX_PAGES {
            break;
        }
        let params = format!(concat!(r#"{{"output":["itemid","hostid","key_","lastvalue","units"],"hostids":{},"monitored":true,"#,
            r#""search":{{"key_":["system.cpu.util","vm.memory.utilization","vm.memory.size[pused]","vfs.fs.size","vfs.fs.dependent.size","icmpping","agent.ping","net.if.in","net.if.out","net.if.status"]}},"#,
            r#""searchByAny":true,"startSearch":true}}"#), ids(chunk));
        for item in call(c, "item.get", &params)?.items() {
            let host = names.get(text_of(item.get("hostid")).as_str()).copied().unwrap_or("");
            let (key, value) = (item.get("key_").text().unwrap_or(""), text_of(item.get("lastvalue")));
            if host.is_empty() || value.is_empty() {
                continue;
            }
            if let Some(s) = sample(host, key, &value, item.get("units").text().unwrap_or("")) {
                out.push(s);
            }
        }
    }
    Ok(out)
}

/// Os hosts, com os grupos, as etiquetas, os modelos e se respondem. O Zabbix 6.2 trocou
/// `selectGroups` por `selectHostGroups`: tenta-se o novo, e o velho se o novo não existe.
pub(crate) fn inventory(c: &Client) -> Result<Vec<Item>, String> {
    let rest = r#","selectInterfaces":"extend","selectTags":"extend","selectParentTemplates":["name"]"#;
    let found = match call(c, "host.get", &format!(r#"{{"output":"extend","selectHostGroups":["name"]{rest}}}"#)) {
        Ok(found) => found,
        Err(_) => call(c, "host.get", &format!(r#"{{"output":"extend","selectGroups":["name"]{rest}}}"#))?,
    };
    let names = |list: &Value| -> Vec<String> { list.items().iter().filter_map(|g| g.get("name").text().map(str::to_string)).collect() };
    let mut out = Vec::new();
    for h in found.items() {
        let interfaces = h.get("interfaces").items();
        let main = interfaces.iter().find(|i| text_of(i.get("main")) == "1").or(interfaces.first());
        let groups = if h.get("hostgroups").is_null() { names(h.get("groups")) } else { names(h.get("hostgroups")) };
        let status = if text_of(h.get("status")) == "1" {
            "disabled"
        } else if text_of(h.get("maintenance_status")) == "1" {
            "maintenance"
        } else if unreachable(h) {
            "unreachable"
        } else {
            "ok"
        };
        out.push(Item {
            host: host_name(h),
            ip: main.map(|i| text_of(i.get("ip"))).unwrap_or_default(),
            groups,
            tags: tags(h.get("tags")).split(", ").filter(|t| !t.is_empty()).map(str::to_string).collect(),
            kinds: names(h.get("parentTemplates")),
            status: status.into(),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::super::tests::{cycle, dir, fake, find, inventory, logger, pull, samples, Route};
    use super::super::Puller;
    use super::*;
    use crate::config::Tool;
    use std::sync::{Arc, Mutex};

    /// Duas respostas de problem.get: a de agora pode mudar entre um ciclo e outro.
    const PROBLEMS: &str = r#"[
        {"eventid":"48213","source":"0","object":"0","objectid":"19874","clock":"1764583200","ns":"0","r_eventid":"0","r_clock":"0","correlationid":"0","userid":"0",
         "name":"Uso de CPU acima de 90% por 5 min","acknowledged":"0","severity":"4","suppressed":"0","opdata":"","urls":[],
         "tags":[{"tag":"service","value":"checkout"},{"tag":"env","value":"prd"},{"tag":"class","value":"os"}]},
        {"eventid":"48214","source":"0","object":"0","objectid":"19900","clock":"1764583260","ns":"0","name":"Disco / acima de 90%","acknowledged":"1","severity":"2","suppressed":"0","tags":[]}
    ]"#;
    const EVENTS: &str = r#"[{"eventid":"48213","hosts":[{"hostid":"10084","host":"app-0","name":"APP-0"}]},{"eventid":"48214","hosts":[{"hostid":"10085","host":"db-1","name":""}]}]"#;
    const HOSTS: &str = r#"[
        {"hostid":"10084","host":"app-0","name":"APP-0","status":"0","maintenance_status":"0","active_available":"1",
         "interfaces":[{"interfaceid":"1","ip":"10.0.0.10","type":"1","main":"1","available":"1"}],"tags":[],
         "hostgroups":[{"groupid":"2","name":"Linux servers"}],"parentTemplates":[{"templateid":"10001","name":"Linux by Zabbix agent"}]},
        {"hostid":"10085","host":"db-1","name":"","status":"0","maintenance_status":"0",
         "interfaces":[{"interfaceid":"2","ip":"10.0.0.11","type":"1","main":"1","available":"1"}],"tags":[{"tag":"env","value":"prd"}],
         "hostgroups":[{"groupid":"2","name":"Linux servers"},{"groupid":"5","name":"Databases"}],"parentTemplates":[]},
        {"hostid":"10090","host":"sw-loja-12","name":"SW Loja 12","status":"0","maintenance_status":"0","active_available":"0",
         "interfaces":[{"interfaceid":"3","ip":"192.168.12.2","type":"2","main":"1","available":"2"}],"tags":[{"tag":"site","value":"loja-12"}],
         "hostgroups":[{"groupid":"9","name":"Switches"}],"parentTemplates":[{"templateid":"10200","name":"Network Generic Device by SNMP"}]}
    ]"#;
    const ITEMS: &str = r#"[
        {"itemid":"1","hostid":"10084","key_":"system.cpu.util","lastvalue":"93.4512","units":"%"},
        {"itemid":"2","hostid":"10084","key_":"system.cpu.util[,user]","lastvalue":"80","units":"%"},
        {"itemid":"3","hostid":"10084","key_":"vm.memory.utilization","lastvalue":"61.2","units":"%"},
        {"itemid":"4","hostid":"10084","key_":"vfs.fs.dependent.size[/,pused]","lastvalue":"42.5","units":"%"},
        {"itemid":"5","hostid":"10084","key_":"vfs.fs.size[/var,used]","lastvalue":"1024","units":"B"},
        {"itemid":"6","hostid":"10084","key_":"net.if.in[\"eth0\"]","lastvalue":"123456","units":"bps"},
        {"itemid":"7","hostid":"10084","key_":"net.if.out[\"eth0\"]","lastvalue":"654321","units":"bps"},
        {"itemid":"8","hostid":"10084","key_":"agent.ping","lastvalue":"1","units":""},
        {"itemid":"9","hostid":"10090","key_":"icmpping","lastvalue":"0","units":""},
        {"itemid":"10","hostid":"10090","key_":"icmppingsec","lastvalue":"0.0123","units":"s"},
        {"itemid":"11","hostid":"10090","key_":"icmppingloss","lastvalue":"100","units":"%"},
        {"itemid":"12","hostid":"10090","key_":"net.if.status[ifOperStatus.3]","lastvalue":"2","units":""},
        {"itemid":"13","hostid":"10085","key_":"vfs.fs.size[C:,pused]","lastvalue":"","units":"%"}
    ]"#;

    /// Um Zabbix de mentira; `modern` diz se aceita o token no cabeçalho (6.4+).
    fn zabbix(problems: Arc<Mutex<String>>, modern: bool) -> (String, Arc<Mutex<Vec<(String, String, String, String)>>>) {
        let route: Route = Arc::new(move |method, target, body| {
            assert_eq!((method, target), ("POST", "/zabbix/api_jsonrpc.php"));
            let request = crate::json::parse(body).unwrap();
            if !modern && request.get("auth").text() != Some("s3cr3t-token") {
                return (200, r#"{"jsonrpc":"2.0","error":{"code":-32602,"message":"Invalid params.","data":"Not authorised."},"id":1}"#.into());
            }
            let result = match request.get("method").text().unwrap() {
                "problem.get" => problems.lock().unwrap().clone(),
                "event.get" => EVENTS.to_string(),
                "host.get" if body.contains("selectHostGroups") && !modern => {
                    return (200, r#"{"jsonrpc":"2.0","error":{"code":-32602,"message":"Invalid params.","data":"Invalid parameter \"/\": unexpected parameter \"selectHostGroups\"."},"id":1}"#.into());
                }
                "host.get" if !modern => HOSTS.replace("hostgroups", "groups"),
                "host.get" => HOSTS.to_string(),
                "item.get" => ITEMS.to_string(),
                other => panic!("{other}"),
            };
            (200, format!(r#"{{"jsonrpc":"2.0","result":{result},"id":1}}"#))
        });
        fake(route)
    }

    #[test]
    fn problems_open_once_recover_once_and_stay_quiet() {
        let problems = Arc::new(Mutex::new(PROBLEMS.to_string()));
        let (url, seen) = zabbix(problems.clone(), true);
        let dir = dir("zabbix");
        let (log, lines) = logger();
        let mut puller = Puller::new(pull(Tool::Zabbix, &format!("{url}/zabbix")), &dir, log);
        // a primeira vez: os dois problemas e o switch sem resposta, como alertas
        let first = cycle(&mut puller);
        assert_eq!(first.len(), 3, "{first:?}");
        let cpu = first.iter().find(|b| b.get("event_id").text() == Some("48213")).unwrap();
        for (field, value) in [("trigger_id", "19874"), ("value", "1"), ("severity", "4"), ("host", "APP-0"), ("name", "Uso de CPU acima de 90% por 5 min"), ("tags", "service:checkout, env:prd, class:os")] {
            assert_eq!(cpu.get(field).text(), Some(value), "{field}");
        }
        // sem nome visível, o técnico
        assert_eq!(first.iter().find(|b| b.get("event_id").text() == Some("48214")).unwrap().get("host").text(), Some("db-1"));
        let switch = first.iter().find(|b| b.get("event_id").text() == Some("host-10090")).unwrap();
        assert_eq!((switch.get("name").text(), switch.get("host").text(), switch.get("severity").text(), switch.get("tags").text()),
                   (Some("host sem resposta"), Some("SW Loja 12"), Some("4"), Some("site:loja-12")));
        // o token no cabeçalho
        assert!(seen.lock().unwrap()[0].2.contains("authorization: bearer s3cr3t-token"));
        // igual: nada
        assert!(cycle(&mut puller).is_empty());
        // o de CPU resolveu: uma recuperação, com value 0
        *problems.lock().unwrap() = format!("[{}", PROBLEMS.split_once("{\"eventid\":\"48214\"").map(|(_, rest)| format!("{{\"eventid\":\"48214\"{rest}")).unwrap());
        let second = cycle(&mut puller);
        assert_eq!(second.len(), 1, "{second:?}");
        assert_eq!((second[0].get("event_id").text(), second[0].get("value").text(), second[0].get("host").text()), (Some("48213"), Some("0"), Some("APP-0")));
        assert!(cycle(&mut puller).is_empty());
        // um coletor que reinicia lembra o que estava aberto
        let (log, _) = logger();
        let mut again = Puller::new(pull(Tool::Zabbix, &format!("{url}/zabbix")), &dir, log);
        assert!(cycle(&mut again).is_empty());
        assert!(lines.lock().unwrap().is_empty(), "{:?}", lines.lock().unwrap());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn an_older_zabbix_takes_the_token_in_the_body_and_the_old_groups() {
        let (url, seen) = zabbix(Arc::new(Mutex::new(PROBLEMS.to_string())), false);
        let dir = dir("zabbix-old");
        let (log, lines) = logger();
        let mut puller = Puller::new(pull(Tool::Zabbix, &format!("{url}/zabbix/api_jsonrpc.php")), &dir, log);
        assert_eq!(cycle(&mut puller).len(), 3);
        let facts = inventory(&mut puller);
        assert_eq!(facts.len(), 1);
        let hosts = facts[0].get("hosts").items();
        assert_eq!(hosts[1].get("groups").items().iter().map(|g| g.text().unwrap()).collect::<Vec<_>>(), ["Linux servers", "Databases"]);
        assert!(lines.lock().unwrap().is_empty());
        assert!(seen.lock().unwrap().iter().skip(1).all(|(_, _, _, body)| body.contains(r#""auth":"s3cr3t-token""#)));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_essential_items_become_normalized_samples() {
        let (url, seen) = zabbix(Arc::new(Mutex::new("[]".into())), true);
        let (log, _) = logger();
        let mut puller = Puller::new(pull(Tool::Zabbix, &format!("{url}/zabbix")), &dir("zabbix-metrics"), log);
        let facts = samples(&mut puller);
        assert_eq!(facts.len(), 9, "{facts:?}");
        let value = |host, metric, label| find(&facts, host, metric, label).get("value").clone();
        assert_eq!(value("APP-0", "cpu_percent", None).number(), Some(93.451));
        assert_eq!(value("APP-0", "memory_used_percent", None).number(), Some(61.2));
        assert_eq!(value("APP-0", "disk_used_percent", Some(("mount", "/"))).number(), Some(42.5));
        assert_eq!(value("APP-0", "if_in_bps", Some(("interface", "eth0"))).number(), Some(123456.0));
        assert_eq!(value("APP-0", "if_out_bps", Some(("interface", "eth0"))).number(), Some(654321.0));
        assert_eq!(value("APP-0", "agent_ok", None).bool(), Some(true));
        assert_eq!(value("SW Loja 12", "ping_ok", None).bool(), Some(false));
        assert_eq!(value("SW Loja 12", "ping_ms", None).number(), Some(12.3));
        assert_eq!(value("SW Loja 12", "if_up", Some(("interface", "ifOperStatus.3"))).bool(), Some(false));
        let cpu = find(&facts, "APP-0", "cpu_percent", None);
        assert_eq!((cpu.get("type").text(), cpu.get("resource_id").text(), cpu.get("tool").text(), cpu.get("unit").text()),
                   (Some("metric.sample"), Some("zabbix:APP-0"), Some("zabbix"), Some("%")));
        // os itens pedidos pelos hosts, numa busca pelo começo da chave
        let asked = seen.lock().unwrap();
        let items = asked.iter().find(|(_, _, _, b)| b.contains("item.get")).unwrap();
        assert!(items.3.contains(r#""hostids":["10084","10085","10090"]"#) && items.3.contains(r#""startSearch":true"#));
    }

    #[test]
    fn keys_are_read_with_their_parameters() {
        assert_eq!(key_parts("vfs.fs.size[\"C:\\\\\",pused]"), ("vfs.fs.size", vec!["C:\\\\".to_string(), "pused".into()]));
        assert_eq!(key_parts("agent.ping"), ("agent.ping", vec![]));
        assert!(sample("h", "system.cpu.util[,idle]", "3", "%").is_none());
        assert!(sample("h", "vfs.fs.size[/,free]", "3", "B").is_none());
        assert_eq!(sample("h", "net.if.in[eth0,bytes]", "100", "Bps").unwrap().value, super::super::Reading::Number(800.0));
        assert!(sample("h", "system.cpu.util", "nan-ish", "%").is_none());
    }
}
