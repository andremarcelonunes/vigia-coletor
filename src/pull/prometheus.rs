//! O Prometheus, pela API HTTP (`/api/v1/...`), com um bearer opcional (o de um proxy na
//! frente dele). Os alertas que disparam viram a notificação do Alertmanager, com um alerta só.

use super::{text_of, Client, Item, Problem, Sample};
use crate::json::{Object, Value};
use std::collections::BTreeMap;
use std::time::SystemTime;

/// O título do alerta sintético de um alvo que o Prometheus não lê.
const DOWN: &str = "alvo fora do ar";

/// O `data` de uma resposta da API, ou o erro que ela deu.
fn data(c: &Client, path: &str) -> Result<Value, String> {
    let answer = c.get(path)?;
    if answer.get("status").text() != Some("success") {
        let why = answer.get("error").text().unwrap_or("the answer is not a success");
        return Err(c.redact(&format!("{}: {why}", path.split('?').next().unwrap_or(path))));
    }
    Ok(answer.get("data").clone())
}

/// Os pares de um objeto (os rótulos), em ordem.
fn pairs(v: &Value) -> BTreeMap<String, String> {
    match v {
        Value::Map(fields) => fields.iter().map(|(k, v)| (k.clone(), text_of(v))).collect(),
        _ => BTreeMap::new(),
    }
}

/// A marca de um alerta pelos rótulos: a mesma de ciclo em ciclo.
pub(crate) fn fingerprint(labels: &BTreeMap<String, String>) -> String {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    for (k, v) in labels {
        hash.update(k.as_bytes());
        hash.update([0]);
        hash.update(v.as_bytes());
        hash.update([0xff]);
    }
    hash.finalize()[..8].iter().map(|b| format!("{b:02x}")).collect()
}

fn problem(labels: BTreeMap<String, String>, annotations: BTreeMap<String, String>, since: &str) -> Problem {
    let mut p = Problem::new(fingerprint(&labels), labels.get("severity").cloned().unwrap_or_default());
    p.set("startsAt", since);
    for (k, v) in labels {
        p.set(format!("label.{k}"), v);
    }
    for (k, v) in annotations {
        p.set(format!("annotation.{k}"), v);
    }
    p
}

/// Os alertas que disparam; sem regra de alerta nenhuma, os alvos com `up == 0`.
pub(crate) fn problems(c: &Client) -> Result<Vec<Problem>, String> {
    let alerts = data(c, "/api/v1/alerts")?;
    let mut out: Vec<Problem> = alerts.get("alerts").items().iter().filter(|a| a.get("state").text() == Some("firing"))
        .map(|a| problem(pairs(a.get("labels")), pairs(a.get("annotations")), a.get("activeAt").text().unwrap_or(""))).collect();
    let rules = data(c, "/api/v1/rules?type=alert")?;
    let any_rule = rules.get("groups").items().iter().any(|g| !g.get("rules").items().is_empty());
    if !any_rule {
        let down = data(c, &format!("/api/v1/query?query={}", super::encode("up == 0")))?;
        for r in down.get("result").items() {
            let mut labels = pairs(r.get("metric"));
            labels.remove("__name__");
            let instance = labels.get("instance").cloned().unwrap_or_default();
            labels.insert("alertname".into(), DOWN.into());
            labels.entry("severity".into()).or_insert_with(|| "critical".into());
            let summary = format!("o Prometheus não consegue ler {instance}");
            out.push(problem(labels, [("summary".to_string(), summary)].into(), ""));
        }
    }
    Ok(out)
}

/// O corpo como o Alertmanager notifica um webhook: um grupo com um alerta, firing ou resolved.
pub(crate) fn body(p: &Problem, open: bool, url: &str, at: SystemTime) -> String {
    let status = if open { "firing" } else { "resolved" };
    let mut labels = Object::new();
    for (k, v) in p.with_prefix("label") {
        labels.str(k, v);
    }
    let labels = labels.finish();
    let mut annotations = Object::new();
    for (k, v) in p.with_prefix("annotation") {
        annotations.str(k, v);
    }
    let since = if p.get("startsAt").is_empty() { crate::event::rfc3339(at) } else { p.get("startsAt").to_string() };
    let mut alert = Object::new();
    alert.str("status", status).raw("labels", &labels).raw("annotations", &annotations.finish()).str("startsAt", &since)
        .str("endsAt", &if open { "0001-01-01T00:00:00Z".to_string() } else { crate::event::rfc3339(at) })
        .str("generatorURL", url).str("fingerprint", &p.id);
    let mut group = Object::new();
    let name = p.get("label.alertname");
    let mut group_labels = Object::new();
    group_labels.str("alertname", name);
    group.str("version", "4").str("groupKey", &format!("{{}}:{{alertname=\"{name}\"}}")).str("status", status).str("receiver", "vigia")
        .raw("groupLabels", &group_labels.finish()).raw("commonLabels", &labels).raw("commonAnnotations", "{}").str("externalURL", url)
        .raw("alerts", &format!("[{}]", alert.finish()));
    group.finish()
}

/// O host de um `instance`: sem a porta.
pub(crate) fn host_of(instance: &str) -> String {
    if let Some(inside) = instance.strip_prefix('[') {
        return inside.split(']').next().unwrap_or(inside).to_string();
    }
    match instance.rsplit_once(':') {
        Some((host, port)) if port.chars().all(|c| c.is_ascii_digit()) && !host.contains(':') => host.to_string(),
        _ => instance.to_string(),
    }
}

/// As consultas do node_exporter: a medida, a consulta, a unidade e o rótulo que acompanha.
const QUERIES: &[(&str, &str, &str, Option<(&str, &str)>)] = &[
    ("cpu_percent", r#"100 - avg by(instance)(rate(node_cpu_seconds_total{mode="idle"}[5m])) * 100"#, "%", None),
    ("memory_used_percent", "100 * (1 - node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes)", "%", None),
    ("disk_used_percent", r#"100 * (1 - node_filesystem_avail_bytes{fstype!~"tmpfs|overlay|squashfs|ramfs|devtmpfs"} / node_filesystem_size_bytes{fstype!~"tmpfs|overlay|squashfs|ramfs|devtmpfs"})"#, "%", Some(("mount", "mountpoint"))),
    ("if_in_bps", r#"rate(node_network_receive_bytes_total{device!~"lo|veth.*|docker.*|br-.*|cali.*"}[5m]) * 8"#, "bps", Some(("interface", "device"))),
    ("if_out_bps", r#"rate(node_network_transmit_bytes_total{device!~"lo|veth.*|docker.*|br-.*|cali.*"}[5m]) * 8"#, "bps", Some(("interface", "device"))),
    ("target_up", "up", "", None),
];

/// As medidas do node_exporter e se cada alvo responde.
pub(crate) fn metrics(c: &Client) -> Result<Vec<Sample>, String> {
    let mut out = Vec::new();
    for (metric, query, unit, label) in QUERIES {
        let answer = data(c, &format!("/api/v1/query?query={}", super::encode(query)))?;
        for r in answer.get("result").items() {
            let instance = r.get("metric").get("instance").text().unwrap_or("");
            let Some(value) = r.get("value").items().get(1).and_then(|v| v.number()) else { continue };
            if instance.is_empty() {
                continue;
            }
            let host = host_of(instance);
            let sample = if *metric == "target_up" { Some(Sample::flag(&host, metric, value >= 1.0)) } else { Sample::number(&host, metric, value, unit) };
            let Some(mut sample) = sample else { continue };
            if let Some((name, from)) = label {
                sample = sample.labeled(name, r.get("metric").get(from).text().unwrap_or(""));
            }
            out.push(sample);
        }
    }
    Ok(out)
}

/// Os alvos ativos, um por host: os jobs que o leem e se respondem.
pub(crate) fn inventory(c: &Client) -> Result<Vec<Item>, String> {
    let targets = data(c, "/api/v1/targets?state=active")?;
    let mut hosts: BTreeMap<String, Item> = BTreeMap::new();
    for t in targets.get("activeTargets").items() {
        let labels = pairs(t.get("labels"));
        let Some(instance) = labels.get("instance") else { continue };
        let host = host_of(instance);
        let scrape = t.get("scrapeUrl").text().unwrap_or("");
        let address = super::server(scrape);
        let item = hosts.entry(host.clone()).or_insert_with(|| Item {
            host: host.clone(),
            ip: if address.parse::<std::net::IpAddr>().is_ok() { address } else { String::new() },
            status: "up".into(),
            ..Default::default()
        });
        if let Some(job) = labels.get("job").filter(|j| !item.groups.contains(j)) {
            item.groups.push(job.clone());
        }
        for (k, v) in labels.iter().filter(|(k, _)| !matches!(k.as_str(), "instance" | "job")) {
            let tag = format!("{k}:{v}");
            if !item.tags.contains(&tag) {
                item.tags.push(tag);
            }
        }
        // Um job que não lê o alvo basta para ele não estar bem.
        match t.get("health").text() {
            Some("down") => item.status = "down".into(),
            Some("unknown") if item.status == "up" => item.status = "unknown".into(),
            _ => {}
        }
    }
    Ok(hosts.into_values().map(|mut item| {
        item.kinds = item.groups.clone();
        item
    }).collect())
}

#[cfg(test)]
mod tests {
    use super::super::tests::{cycle, dir, fake, find, inventory, logger, pull, samples, Route};
    use super::super::Puller;
    use super::*;
    use crate::config::Tool;
    use std::sync::{Arc, Mutex};

    const FIRING: &str = r#"{"labels":{"alertname":"TaxaDeErroAlta","severity":"critical","service":"checkout","env":"prd","instance":"app-0:9100"},
        "annotations":{"summary":"Erros acima de 5%"},"state":"firing","activeAt":"2026-12-01T10:00:00.123Z","value":"7.2e-02"}"#;
    const PENDING: &str = r#"{"labels":{"alertname":"DiscoCheio","severity":"warning","instance":"db-1:9100"},"annotations":{},"state":"pending","activeAt":"2026-12-01T10:01:00Z","value":"91"}"#;

    fn ok(data: &str) -> (u16, String) {
        (200, format!(r#"{{"status":"success","data":{data}}}"#))
    }

    #[test]
    fn firing_alerts_shape_as_an_alertmanager_notification() {
        let alerts = Arc::new(Mutex::new(format!("[{FIRING},{PENDING}]")));
        let now = alerts.clone();
        let route: Route = Arc::new(move |_, target, _| match target.split('?').next().unwrap() {
            "/api/v1/alerts" => ok(&format!(r#"{{"alerts":{}}}"#, now.lock().unwrap())),
            "/api/v1/rules" => ok(r#"{"groups":[{"name":"app","file":"/etc/prometheus/rules.yml","rules":[{"name":"TaxaDeErroAlta","type":"alerting","state":"firing"}]}]}"#),
            other => panic!("{other}"),
        });
        let (url, seen) = fake(route);
        let dir = dir("prometheus");
        let (log, lines) = logger();
        let mut puller = Puller::new(pull(Tool::Prometheus, &url), &dir, log);
        let first = cycle(&mut puller);
        assert_eq!(first.len(), 1, "o pendente não dispara: {first:?}");
        let alert = &first[0].get("alerts").items()[0];
        assert_eq!((first[0].get("status").text(), first[0].get("receiver").text()), (Some("firing"), Some("vigia")));
        assert_eq!((alert.get("status").text(), alert.get("labels").get("alertname").text(), alert.get("labels").get("severity").text()),
                   (Some("firing"), Some("TaxaDeErroAlta"), Some("critical")));
        assert_eq!((alert.get("labels").get("instance").text(), alert.get("labels").get("service").text(), alert.get("annotations").get("summary").text()),
                   (Some("app-0:9100"), Some("checkout"), Some("Erros acima de 5%")));
        assert_eq!((alert.get("startsAt").text(), alert.get("endsAt").text()), (Some("2026-12-01T10:00:00.123Z"), Some("0001-01-01T00:00:00Z")));
        let fingerprint = alert.get("fingerprint").text().unwrap().to_string();
        assert_eq!(fingerprint.len(), 16);
        assert!(seen.lock().unwrap()[0].2.contains("authorization: bearer s3cr3t-token"));
        assert!(cycle(&mut puller).is_empty());
        *alerts.lock().unwrap() = format!("[{PENDING}]");
        let second = cycle(&mut puller);
        assert_eq!(second.len(), 1);
        let resolved = &second[0].get("alerts").items()[0];
        assert_eq!((second[0].get("status").text(), resolved.get("status").text(), resolved.get("fingerprint").text()), (Some("resolved"), Some("resolved"), Some(fingerprint.as_str())));
        assert!(resolved.get("endsAt").text().unwrap().starts_with("20"));
        assert!(cycle(&mut puller).is_empty());
        assert!(lines.lock().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn without_rules_the_targets_down_are_alerts() {
        let route: Route = Arc::new(|_, target, _| match target.split('?').next().unwrap() {
            "/api/v1/alerts" => ok(r#"{"alerts":[]}"#),
            "/api/v1/rules" => ok(r#"{"groups":[]}"#),
            "/api/v1/query" => {
                assert_eq!(target, "/api/v1/query?query=up%20%3D%3D%200");
                ok(r#"{"resultType":"vector","result":[{"metric":{"__name__":"up","instance":"192.168.12.2:9100","job":"node"},"value":[1764583200.5,"0"]}]}"#)
            }
            other => panic!("{other}"),
        });
        let (url, _) = fake(route);
        let (log, _) = logger();
        let mut p = pull(Tool::Prometheus, &url);
        p.token = None;
        let dir = dir("prometheus-up");
        let first = cycle(&mut Puller::new(p, &dir, log));
        assert_eq!(first.len(), 1);
        let alert = &first[0].get("alerts").items()[0];
        assert_eq!((alert.get("labels").get("alertname").text(), alert.get("labels").get("severity").text(), alert.get("labels").get("instance").text()),
                   (Some("alvo fora do ar"), Some("critical"), Some("192.168.12.2:9100")));
        assert!(alert.get("labels").get("__name__").is_null());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn node_exporter_queries_become_samples_and_targets_the_inventory() {
        let route: Route = Arc::new(|_, target, _| {
            if target.starts_with("/api/v1/targets") {
                return ok(r#"{"activeTargets":[
                    {"discoveredLabels":{},"labels":{"instance":"10.0.0.10:9100","job":"node","env":"prd"},"scrapePool":"node","scrapeUrl":"http://10.0.0.10:9100/metrics","health":"up","lastError":""},
                    {"discoveredLabels":{},"labels":{"instance":"10.0.0.10:8080","job":"app"},"scrapePool":"app","scrapeUrl":"http://10.0.0.10:8080/metrics","health":"down","lastError":"connection refused"}],"droppedTargets":[]}"#);
            }
            let query = target.split_once("query=").unwrap().1;
            let result = if query.starts_with("100%20-%20avg") {
                r#"{"metric":{"instance":"10.0.0.10:9100"},"value":[1764583200,"23.456789"]}"#
            } else if query.contains("MemAvailable") {
                r#"{"metric":{"instance":"10.0.0.10:9100"},"value":[1764583200,"61.5"]}"#
            } else if query.contains("filesystem") {
                r#"{"metric":{"instance":"10.0.0.10:9100","mountpoint":"/var","device":"/dev/sda2","fstype":"ext4"},"value":[1764583200,"88.1"]}"#
            } else if query.contains("receive") {
                r#"{"metric":{"instance":"10.0.0.10:9100","device":"eth0"},"value":[1764583200,"8000"]}"#
            } else if query.contains("transmit") {
                r#"{"metric":{"instance":"10.0.0.10:9100","device":"eth0"},"value":[1764583200,"NaN"]}"#
            } else {
                assert_eq!(query, "up");
                r#"{"metric":{"__name__":"up","instance":"10.0.0.10:9100","job":"node"},"value":[1764583200,"1"]},{"metric":{"__name__":"up","instance":"10.0.0.10:8080","job":"app"},"value":[1764583200,"0"]}"#
            };
            ok(&format!(r#"{{"resultType":"vector","result":[{result}]}}"#))
        });
        let (url, _) = fake(route);
        let (log, _) = logger();
        let mut puller = Puller::new(pull(Tool::Prometheus, &url), &dir("prometheus-metrics"), log);
        let facts = samples(&mut puller);
        let value = |metric, label| find(&facts, "10.0.0.10", metric, label).get("value").clone();
        assert_eq!(value("cpu_percent", None).number(), Some(23.457));
        assert_eq!(value("memory_used_percent", None).number(), Some(61.5));
        assert_eq!(value("disk_used_percent", Some(("mount", "/var"))).number(), Some(88.1));
        assert_eq!(value("if_in_bps", Some(("interface", "eth0"))).number(), Some(8000.0));
        // o NaN fica de fora; um alvo de pé, outro não
        assert_eq!(facts.len(), 6, "{facts:?}");
        assert_eq!(facts.iter().filter(|f| f.get("metric").text() == Some("target_up") && f.get("value").bool() == Some(false)).count(), 1);
        assert_eq!(find(&facts, "10.0.0.10", "cpu_percent", None).get("resource_id").text(), Some("prometheus:10.0.0.10"));
        let inventory = inventory(&mut puller);
        let hosts = inventory[0].get("hosts").items();
        assert_eq!(hosts.len(), 1);
        assert_eq!((hosts[0].get("host").text(), hosts[0].get("ip").text(), hosts[0].get("status").text()), (Some("10.0.0.10"), Some("10.0.0.10"), Some("down")));
        assert_eq!(hosts[0].get("jobs").items().iter().map(|j| j.text().unwrap()).collect::<Vec<_>>(), ["node", "app"]);
    }

    #[test]
    fn hosts_without_ports() {
        assert_eq!((host_of("app-0:9100"), host_of("[::1]:9090"), host_of("app-0"), host_of("fe80::1")), ("app-0".into(), "::1".into(), "app-0".into(), "fe80::1".into()));
    }
}
