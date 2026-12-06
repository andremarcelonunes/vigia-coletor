//! O Datadog, pela API v1, com a chave da API e uma chave de aplicação de escopos de leitura
//! (`monitors_read`, `metrics_read`, `hosts_read`).

use super::{text_of, Client, Item, Problem, Sample};
use crate::json::{Object, Value};

/// Quantos monitores e hosts por página.
const PAGE: usize = 1000;

/// Os estados de problema de um monitor, e como o webhook os diz.
fn transition(state: &str) -> Option<&'static str> {
    match state {
        "Alert" => Some("Triggered"),
        "Warn" => Some("Warn"),
        "No Data" => Some("No Data"),
        _ => None,
    }
}

/// Os monitores em alerta, aviso ou sem dados: um problema por grupo (`host:app-0`), ou um
/// pelo monitor inteiro quando ele não tem grupos.
pub(crate) fn problems(c: &Client) -> Result<Vec<Problem>, String> {
    let mut out = Vec::new();
    for page in 0..super::MAX_PAGES {
        let found = c.get(&format!("/api/v1/monitor?group_states=alert,warn,no%20data&page={page}&page_size={PAGE}"))?;
        let monitors = found.items();
        for m in &monitors {
            let id = text_of(m.get("id"));
            if id.is_empty() {
                continue;
            }
            let tags = m.get("tags").items().iter().filter_map(|t| t.text()).collect::<Vec<_>>().join(",");
            let priority = m.get("priority").number().map(|p| format!("P{}", p as u32)).unwrap_or_default();
            let overall = m.get("overall_state").text().unwrap_or("");
            let mut add = |scope: &str, state: &str| {
                let mut p = Problem::new(format!("{id}/{scope}"), state);
                p.set("monitor_id", id.clone()).set("title", m.get("name").text().unwrap_or("")).set("query", m.get("query").text().unwrap_or(""))
                    .set("state", state).set("scope", scope).set("tags", tags.clone()).set("priority", priority.clone());
                out.push(p);
            };
            let groups: Vec<(String, String)> = match m.get("state").get("groups") {
                Value::Map(groups) => groups.iter().map(|(name, g)| (name.clone(), g.get("status").text().unwrap_or("").to_string())).collect(),
                _ => Vec::new(),
            };
            let open: Vec<&(String, String)> = groups.iter().filter(|(_, s)| transition(s).is_some()).collect();
            if !open.is_empty() {
                for (scope, state) in open {
                    add(scope, state);
                }
            } else if transition(overall).is_some() {
                add("", overall);
            }
        }
        if monitors.len() < PAGE {
            break;
        }
    }
    Ok(out)
}

/// O corpo como o webhook do Datadog o manda à fonte `datadog` (o modelo do vigia).
pub(crate) fn body(p: &Problem, open: bool) -> String {
    let status = if open { transition(p.get("state")).unwrap_or("Triggered") } else { "Recovered" };
    let mut labels = Object::new();
    labels.str("severity", p.get("priority"));
    let mut annotations = Object::new();
    annotations.str("summary", p.get("title")).str("monitor_title", p.get("title")).str("monitor_query", p.get("query"))
        .str("monitor_status", if open { p.get("state") } else { "OK" }).str("monitor_scope", p.get("scope")).str("monitor_tags", p.get("tags"));
    let mut alert = Object::new();
    alert.str("status", status).raw("labels", &labels.finish()).raw("annotations", &annotations.finish())
        .str("fingerprint", &format!("dd-{}", p.get("monitor_id")));
    let mut o = Object::new();
    o.raw("alerts", &format!("[{}]", alert.finish()));
    o.finish()
}

/// As consultas, uma por medida (o limite de pedidos de medidas é por hora).
const QUERIES: &[(&str, &str, &str, Option<(&str, &str)>)] = &[
    ("cpu_percent", "avg:system.cpu.user{*} by {host} + avg:system.cpu.system{*} by {host}", "%", None),
    ("memory_used_percent", "100 - avg:system.mem.pct_usable{*} by {host} * 100", "%", None),
    ("disk_used_percent", "avg:system.disk.in_use{*} by {host,device} * 100", "%", Some(("mount", "device"))),
];

/// O valor de uma etiqueta numa série: `host:app-0` em `tag_set`.
fn tag<'a>(series: &'a Value, name: &str) -> Option<&'a str> {
    series.get("tag_set").items().into_iter().filter_map(|t| t.text()).find_map(|t| t.strip_prefix(name)?.strip_prefix(':'))
}

/// O último ponto com valor de cada série dos últimos 10 minutos.
pub(crate) fn metrics(c: &Client) -> Result<Vec<Sample>, String> {
    let to = crate::kubernetes::now_secs();
    let mut out = Vec::new();
    for (metric, query, unit, label) in QUERIES {
        let answer = c.get(&format!("/api/v1/query?from={}&to={to}&query={}", to - 600, super::encode(query)))?;
        if answer.get("status").text() == Some("error") {
            return Err(c.redact(&format!("/api/v1/query: {}", answer.get("error").text().unwrap_or("error"))));
        }
        for series in answer.get("series").items() {
            let Some(host) = tag(series, "host") else { continue };
            let last = series.get("pointlist").items().into_iter().rev().find_map(|p| p.items().get(1).and_then(|v| v.number()));
            let Some(sample) = last.and_then(|v| Sample::number(host, metric, v, unit)) else { continue };
            out.push(match label {
                Some((name, from)) => sample.labeled(name, tag(series, from).unwrap_or("")),
                None => sample,
            });
        }
    }
    Ok(out)
}

/// Os hosts que o Datadog vê, com as fontes, as etiquetas, as aplicações e se estão no ar.
pub(crate) fn inventory(c: &Client) -> Result<Vec<Item>, String> {
    let mut out = Vec::new();
    for page in 0..super::MAX_PAGES {
        let found = c.get(&format!("/api/v1/hosts?start={}&count={PAGE}", page * PAGE))?;
        let list = found.get("host_list").items();
        for h in &list {
            let mut tags = Vec::new();
            if let Value::Map(sources) = h.get("tags_by_source") {
                for (_, list) in sources {
                    tags.extend(list.items().iter().filter_map(|t| t.text()).map(str::to_string));
                }
            }
            tags.sort();
            tags.dedup();
            let texts = |v: &Value| -> Vec<String> { v.items().iter().filter_map(|t| t.text()).map(str::to_string).collect() };
            out.push(Item {
                host: h.get("name").text().or(h.get("host_name").text()).unwrap_or("").to_string(),
                ip: String::new(),
                groups: texts(h.get("sources")),
                tags,
                kinds: texts(h.get("apps")),
                status: match h.get("up").bool() {
                    Some(true) => "up".into(),
                    Some(false) => "down".into(),
                    None => String::new(),
                },
            });
        }
        let total = found.get("total_matching").number().unwrap_or(0.0) as usize;
        if list.len() < PAGE || out.len() >= total {
            break;
        }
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

    const CHECKOUT: &str = r#"{"id":9000101,"name":"[checkout] taxa de erro","type":"query alert","query":"avg(last_5m):sum:trace.http.request.errors{service:checkout} by {host} > 50",
        "message":"@webhook-vigia","tags":["service:checkout","env:prd","team:pagamentos"],"priority":2,"overall_state":"Alert",
        "state":{"groups":{"host:APP-0":{"status":"Alert","name":"host:APP-0","last_triggered_ts":1764583200},"host:APP-1":{"status":"OK","name":"host:APP-1"}}}}"#;
    const DISK: &str = r#"{"id":9000202,"name":"Disco quase cheio","type":"metric alert","query":"avg(last_5m):avg:system.disk.in_use{*} > 0.9",
        "tags":[],"priority":null,"overall_state":"Warn","state":{"groups":{}}}"#;

    #[test]
    fn monitors_in_alert_shape_as_the_webhook() {
        let monitors = Arc::new(Mutex::new(format!("[{CHECKOUT},{DISK}]")));
        let now = monitors.clone();
        let route: Route = Arc::new(move |_, target, _| {
            assert_eq!(target, "/api/v1/monitor?group_states=alert,warn,no%20data&page=0&page_size=1000");
            (200, now.lock().unwrap().clone())
        });
        let (url, seen) = fake(route);
        let dir = dir("datadog");
        let (log, lines) = logger();
        let mut puller = Puller::new(pull(Tool::Datadog, &url), &dir, log);
        let first = cycle(&mut puller);
        assert_eq!(first.len(), 2, "{first:?}");
        let alert = |b: &Value| b.get("alerts").items()[0].clone();
        let checkout = first.iter().map(alert).find(|a| a.get("fingerprint").text() == Some("dd-9000101")).unwrap();
        assert_eq!((checkout.get("status").text(), checkout.get("labels").get("severity").text()), (Some("Triggered"), Some("P2")));
        let a = checkout.get("annotations");
        assert_eq!((a.get("monitor_title").text(), a.get("monitor_scope").text(), a.get("monitor_tags").text(), a.get("monitor_status").text()),
                   (Some("[checkout] taxa de erro"), Some("host:APP-0"), Some("service:checkout,env:prd,team:pagamentos"), Some("Alert")));
        let disk = first.iter().map(alert).find(|a| a.get("fingerprint").text() == Some("dd-9000202")).unwrap();
        assert_eq!((disk.get("status").text(), disk.get("labels").get("severity").text(), disk.get("annotations").get("monitor_scope").text()), (Some("Warn"), Some(""), Some("")));
        let asked = seen.lock().unwrap()[0].2.clone();
        assert!(asked.contains("dd-api-key: dd-api") && asked.contains("dd-application-key: dd-app"));
        assert!(cycle(&mut puller).is_empty());
        // o checkout voltou ao normal
        *monitors.lock().unwrap() = format!("[{DISK}]");
        let second = cycle(&mut puller);
        assert_eq!(second.len(), 1);
        let recovered = alert(&second[0]);
        assert_eq!((recovered.get("status").text(), recovered.get("fingerprint").text(), recovered.get("annotations").get("monitor_scope").text()),
                   (Some("Recovered"), Some("dd-9000101"), Some("host:APP-0")));
        assert!(cycle(&mut puller).is_empty());
        assert!(lines.lock().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn one_query_per_metric_and_the_hosts() {
        let route: Route = Arc::new(|_, target, _| {
            if target.starts_with("/api/v1/hosts") {
                return (200, r#"{"host_list":[{"name":"app-0","host_name":"app-0","aliases":["i-0abc"],"apps":["agent","nginx"],"sources":["agent","aws"],"up":true,"is_muted":false,
                    "tags_by_source":{"Datadog":["env:prd","host:app-0"],"Amazon Web Services":["region:sa-east-1","env:prd"]}}],"total_matching":1,"total_returned":1}"#.into());
            }
            assert!(target.starts_with("/api/v1/query?from="), "{target}");
            let series = if target.contains("system.cpu.user") {
                r#"{"metric":"system.cpu.user","scope":"host:app-0","tag_set":["host:app-0"],"pointlist":[[1764582900000.0,20.5],[1764583200000.0,null]]}"#
            } else if target.contains("pct_usable") {
                r#"{"metric":"system.mem.pct_usable","scope":"host:app-0","tag_set":["host:app-0"],"pointlist":[[1764583200000.0,38.25]]}"#
            } else {
                r#"{"metric":"system.disk.in_use","scope":"device:/dev/root,host:app-0","tag_set":["device:/dev/root","host:app-0"],"pointlist":[[1764583200000.0,71.5]]}"#
            };
            (200, format!(r#"{{"status":"ok","res_type":"time_series","series":[{series}],"from_date":1764582600000,"to_date":1764583200000}}"#))
        });
        let (url, seen) = fake(route);
        let (log, _) = logger();
        let mut puller = Puller::new(pull(Tool::Datadog, &url), &dir("datadog-metrics"), log);
        let facts = samples(&mut puller);
        assert_eq!(facts.len(), 3);
        assert_eq!(find(&facts, "app-0", "cpu_percent", None).get("value").number(), Some(20.5));
        assert_eq!(find(&facts, "app-0", "memory_used_percent", None).get("value").number(), Some(38.25));
        assert_eq!(find(&facts, "app-0", "disk_used_percent", Some(("mount", "/dev/root"))).get("value").number(), Some(71.5));
        assert_eq!(seen.lock().unwrap().len(), 3);
        let facts = inventory(&mut puller);
        let host = &facts[0].get("hosts").items()[0];
        assert_eq!((host.get("host").text(), host.get("status").text()), (Some("app-0"), Some("up")));
        assert_eq!(host.get("apps").items().len(), 2);
        assert_eq!(host.get("tags").items().iter().map(|t| t.text().unwrap()).collect::<Vec<_>>(), ["env:prd", "host:app-0", "region:sa-east-1"]);
    }
}
