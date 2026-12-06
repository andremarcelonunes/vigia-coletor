//! O PRTG, pela API de tabelas (`/api/table.json`), com o `apitoken` de um usuário que só lê
//! (ou usuário e passhash, nas versões sem token).

use super::{text_of, Client, Item, Problem, Sample};
use crate::json::{Object, Value};
use std::collections::{BTreeMap, BTreeSet};

/// Quantos itens por página.
const PAGE: usize = 500;
/// Quantos sensores têm os canais lidos por ciclo (memória, disco, tráfego): um pedido por sensor.
const MAX_CHANNELS: usize = 300;

/// Os estados de problema: fora do ar, aviso, incomum, fora do ar reconhecido, fora do ar parcial.
const OPEN: [u32; 5] = [5, 4, 10, 13, 14];

/// Uma tabela inteira, página a página.
fn table(c: &Client, content: &str, columns: &str, filter: &str) -> Result<Vec<Value>, String> {
    let mut out = Vec::new();
    for page in 0..super::MAX_PAGES {
        let path = format!("/api/table.json?content={content}&columns={columns}{filter}&count={PAGE}&start={}", page * PAGE);
        let answer = c.get(&path)?;
        let got: Vec<Value> = answer.get(content).items().into_iter().cloned().collect();
        let total = answer.get("treesize").number().unwrap_or(0.0) as usize;
        let n = got.len();
        out.extend(got);
        if n < PAGE || out.len() >= total {
            break;
        }
    }
    Ok(out)
}

/// O código do estado (`status_raw`).
fn status_raw(s: &Value) -> u32 {
    s.get("status_raw").number().unwrap_or(0.0) as u32
}

/// Um texto sem as marcas de HTML que o PRTG põe nas mensagens.
fn plain(html: &str) -> String {
    let (mut out, mut inside) = (String::new(), false);
    for ch in html.chars() {
        match ch {
            '<' => inside = true,
            '>' => inside = false,
            _ if !inside => out.push(ch),
            _ => {}
        }
    }
    out.replace("&nbsp;", " ").replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").trim().to_string()
}

/// As etiquetas do PRTG (separadas por espaço) como a fonte as lê: `service:checkout, env:prd`.
fn tags(s: &Value) -> String {
    s.get("tags").text().unwrap_or("").split_whitespace().collect::<Vec<_>>().join(", ")
}

/// A prioridade de 1 a 5 (o PRTG a mostra em estrelas).
fn priority(s: &Value) -> String {
    let raw = text_of(s.get("priority_raw"));
    if !raw.is_empty() {
        return raw;
    }
    let shown = s.get("priority").text().unwrap_or("");
    if !shown.is_empty() && shown.chars().all(|c| c == '*') {
        return shown.len().to_string();
    }
    shown.to_string()
}

/// Os sensores em problema.
pub(crate) fn problems(c: &Client) -> Result<Vec<Problem>, String> {
    let filter: String = OPEN.iter().map(|s| format!("&filter_status={s}")).collect();
    let sensors = table(c, "sensors", "objid,device,sensor,status,status_raw,message,lastvalue,group,tags,priority", &filter)?;
    let mut out = Vec::new();
    for s in &sensors {
        let id = text_of(s.get("objid"));
        // Um filtro que a versão não entendeu não traz o que está no ar.
        if id.is_empty() || !OPEN.contains(&status_raw(s)) {
            continue;
        }
        let message = s.get("message_raw").text().map(str::to_string).unwrap_or_else(|| plain(s.get("message").text().unwrap_or("")));
        let mut p = Problem::new(id.clone(), status_raw(s).to_string());
        p.set("sensorid", id).set("device", s.get("device").text().unwrap_or("")).set("sensor", s.get("sensor").text().unwrap_or(""))
            .set("status", s.get("status").text().unwrap_or("")).set("message", message).set("priority", priority(s))
            .set("group", s.get("group").text().unwrap_or("")).set("tags", tags(s)).set("lastvalue", s.get("lastvalue").text().unwrap_or(""));
        out.push(p);
    }
    Ok(out)
}

/// O corpo como a notificação HTTP do PRTG o manda à fonte `prtg`: `state` triggered ou recovered.
pub(crate) fn body(p: &Problem, open: bool) -> String {
    let mut o = Object::new();
    o.str("state", if open { "triggered" } else { "recovered" }).str("sensorid", p.get("sensorid")).str("device", p.get("device"))
        .str("sensor", p.get("sensor")).str("status", if open { p.get("status") } else { "Up" })
        .str("message", if open { p.get("message") } else { "OK" }).str("priority", p.get("priority"))
        .str("group", p.get("group")).str("tags", p.get("tags"));
    if open {
        o.str("lastvalue", p.get("lastvalue"));
    }
    o.finish()
}

/// Um valor como o PRTG o mostra (`45 %`, `12 msec`, `1.234 kbit/s`, `< 0,01 %`): o número e a unidade.
pub(crate) fn shown(text: &str) -> Option<(f64, String)> {
    let text = text.trim().trim_start_matches(['<', '>']).trim();
    let (number, unit) = text.split_once(char::is_whitespace).unwrap_or((text, ""));
    // A vírgula com três dígitos depois separa milhares; com outra coisa, é a decimal.
    let thousands = |n: &str, sep: char| n.rsplit_once(sep).is_some_and(|(_, tail)| tail.len() == 3 && tail.chars().all(|c| c.is_ascii_digit()));
    let normal = if number.contains(',') && number.contains('.') {
        if number.rfind(',') > number.rfind('.') { number.replace('.', "").replace(',', ".") } else { number.replace(',', "") }
    } else if number.contains(',') {
        if thousands(number, ',') { number.replace(',', "") } else { number.replace(',', ".") }
    } else {
        number.to_string()
    };
    normal.parse::<f64>().ok().filter(|n| n.is_finite()).map(|n| (n, unit.trim().to_string()))
}

/// Bits por segundo de um valor de tráfego mostrado.
fn bps(value: f64, unit: &str) -> Option<f64> {
    let unit = unit.to_lowercase();
    let scale = match unit.as_str() {
        "bit/s" => 1.0,
        "kbit/s" => 1e3,
        "mbit/s" => 1e6,
        "gbit/s" => 1e9,
        "byte/s" | "b/s" => 8.0,
        "kbyte/s" | "kb/s" => 8e3,
        "mbyte/s" | "mb/s" => 8e6,
        "gbyte/s" | "gb/s" => 8e9,
        _ => return None,
    };
    Some(value * scale)
}

/// O que um sensor mede, pelo tipo dele.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    Ping,
    Cpu,
    Memory,
    Disk,
    Traffic,
}

fn kind(t: &str) -> Option<Kind> {
    let t = t.to_lowercase();
    if t.contains("ping") {
        Some(Kind::Ping)
    } else if t.contains("cpu") {
        Some(Kind::Cpu)
    } else if t.contains("mem") {
        Some(Kind::Memory)
    } else if t.contains("disk") || t.contains("volume") || t.contains("drive") {
        Some(Kind::Disk)
    } else if t.contains("traffic") || t.contains("bandwidth") {
        Some(Kind::Traffic)
    } else {
        None
    }
}

/// O valor de um sensor ou canal: o mostrado (com unidade), ou o bruto.
fn value(v: &Value) -> Option<(f64, String)> {
    shown(v.get("lastvalue").text().unwrap_or("")).or_else(|| v.get("lastvalue_raw").number().map(|n| (n, String::new())))
}

/// As medidas dos sensores de ping, CPU, memória, disco e tráfego.
pub(crate) fn metrics(c: &Client) -> Result<Vec<Sample>, String> {
    let sensors = table(c, "sensors", "objid,device,host,sensor,type,status,lastvalue", "")?;
    let mut out = Vec::new();
    let mut channels_read = 0;
    for s in &sensors {
        let Some(k) = kind(s.get("type_raw").text().or(s.get("type").text()).unwrap_or("")) else { continue };
        let device = s.get("device").text().unwrap_or("");
        let status = status_raw(s);
        // Pausado, desconhecido: não há o que dizer.
        if device.is_empty() || !matches!(status, 3 | 4 | 5 | 10 | 13 | 14) {
            continue;
        }
        match k {
            Kind::Ping => {
                out.push(Sample::flag(device, "ping_ok", matches!(status, 3 | 4 | 10)));
                if let Some((ms, _)) = value(s).filter(|_| matches!(status, 3 | 4 | 10)) {
                    out.extend(Sample::number(device, "ping_ms", ms, "ms"));
                }
            }
            Kind::Cpu => {
                if let Some((percent, _)) = value(s) {
                    out.extend(Sample::number(device, "cpu_percent", percent, "%"));
                }
            }
            Kind::Memory | Kind::Disk | Kind::Traffic => {
                if channels_read >= MAX_CHANNELS {
                    continue;
                }
                channels_read += 1;
                let id = text_of(s.get("objid"));
                let channels = c.get(&format!("/api/table.json?content=channels&columns=name,lastvalue&id={id}"))?;
                out.extend(from_channels(k, device, s.get("sensor").text().unwrap_or(""), &channels.get("channels").items()));
            }
        }
    }
    Ok(out)
}

/// As medidas tiradas dos canais de um sensor de memória, de disco ou de tráfego.
fn from_channels(k: Kind, device: &str, sensor: &str, channels: &[&Value]) -> Vec<Sample> {
    let mut out = Vec::new();
    for ch in channels {
        let name = ch.get("name").text().unwrap_or("");
        let Some((v, unit)) = value(ch) else { continue };
        let lower = name.to_lowercase();
        match k {
            // A memória em porcentagem é a disponível: o usado é o resto.
            Kind::Memory if unit == "%" && lower.contains("avail") => {
                out.extend(Sample::number(device, "memory_used_percent", 100.0 - v, "%"));
                break;
            }
            Kind::Memory if unit == "%" && lower.contains("used") => {
                out.extend(Sample::number(device, "memory_used_percent", v, "%"));
                break;
            }
            // O disco: cada canal em porcentagem é o livre de uma unidade, menos o total.
            Kind::Disk if unit == "%" && !lower.contains("total") && !lower.contains("downtime") => {
                let mount = name.trim_start_matches("Free Space").trim();
                let mount = if mount.is_empty() { sensor } else { mount };
                if let Some(s) = Sample::number(device, "disk_used_percent", 100.0 - v, "%") {
                    out.push(s.labeled("mount", mount));
                }
            }
            Kind::Traffic if lower.contains("traffic in") || lower.contains("traffic out") => {
                let metric = if lower.contains("traffic in") { "if_in_bps" } else { "if_out_bps" };
                if let Some(s) = bps(v, &unit).and_then(|b| Sample::number(device, metric, b, "bps")) {
                    out.push(s.labeled("interface", sensor));
                }
            }
            _ => {}
        }
    }
    out
}

/// Os aparelhos, com o grupo, a sonda, as etiquetas e os tipos de sensor que têm.
pub(crate) fn inventory(c: &Client) -> Result<Vec<Item>, String> {
    let devices = table(c, "devices", "objid,device,host,group,probe,tags,status", "")?;
    let sensors = table(c, "sensors", "objid,parentid,type", "")?;
    let mut types: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for s in &sensors {
        let t = s.get("type_raw").text().or(s.get("type").text()).unwrap_or("");
        if !t.is_empty() {
            types.entry(text_of(s.get("parentid"))).or_default().insert(t.to_string());
        }
    }
    Ok(devices.iter().map(|d| {
        let id = text_of(d.get("objid"));
        Item {
            host: d.get("device").text().unwrap_or("").to_string(),
            ip: d.get("host").text().unwrap_or("").to_string(),
            groups: [d.get("group").text(), d.get("probe").text()].into_iter().flatten().filter(|g| !g.is_empty()).map(str::to_string).collect(),
            tags: d.get("tags").text().unwrap_or("").split_whitespace().map(str::to_string).collect(),
            kinds: types.remove(&id).map(|t| t.into_iter().collect()).unwrap_or_default(),
            status: d.get("status").text().unwrap_or("").to_string(),
        }
    }).collect())
}

#[cfg(test)]
mod tests {
    use super::super::tests::{cycle, dir, fake, find, inventory, logger, pull, samples, Route};
    use super::super::Puller;
    use super::*;
    use crate::config::Tool;
    use std::sync::{Arc, Mutex};

    // Como o /api/table.json responde: cada coluna com o valor mostrado e o bruto (`_raw`).
    const DOWN: &str = r#"{"objid":2031,"objid_raw":2031,"device":"APP-0","device_raw":"APP-0","sensor":"HTTP (HTTP)","sensor_raw":"HTTP (HTTP)",
        "status":"Down","status_raw":5,"message":"<div class=\"status\">503 Service Unavailable</div>","message_raw":"503 Service Unavailable",
        "lastvalue":"-","lastvalue_raw":"","group":"Servidores","group_raw":"Servidores","tags":"httpsensor service:checkout env:prd","tags_raw":"httpsensor service:checkout env:prd",
        "priority":"****","priority_raw":4}"#;
    const WARN: &str = r#"{"objid":2044,"device":"SW Loja 12","sensor":"Ping","status":"Warning","status_raw":4,"message":"<div>Ping acima de 100 ms</div>",
        "lastvalue":"140 msec","lastvalue_raw":140,"group":"Lojas","tags":"pingsensor","priority":"***","priority_raw":3}"#;

    fn sensors(list: &[&str]) -> String {
        format!(r#"{{"prtg-version":"24.1.92.1554","treesize":{},"sensors":[{}]}}"#, list.len(), list.join(","))
    }

    #[test]
    fn sensors_down_open_once_and_recover_once() {
        let answer = Arc::new(Mutex::new(sensors(&[DOWN, WARN])));
        let now = answer.clone();
        let route: Route = Arc::new(move |method, target, _| {
            assert_eq!(method, "GET");
            assert!(target.starts_with("/api/table.json?content=sensors&columns=objid,device,sensor,status,status_raw,message,lastvalue,group,tags"), "{target}");
            assert!(target.contains("&filter_status=5&filter_status=4&filter_status=10&filter_status=13&filter_status=14&count=500&start=0&apitoken=s3cr3t-token"), "{target}");
            (200, now.lock().unwrap().clone())
        });
        let (url, _) = fake(route);
        let dir = dir("prtg");
        let (log, lines) = logger();
        let mut puller = Puller::new(pull(Tool::Prtg, &url), &dir, log);
        let first = cycle(&mut puller);
        assert_eq!(first.len(), 2);
        let down = first.iter().find(|b| b.get("sensorid").text() == Some("2031")).unwrap();
        for (field, value) in [("state", "triggered"), ("device", "APP-0"), ("sensor", "HTTP (HTTP)"), ("status", "Down"), ("message", "503 Service Unavailable"),
                               ("priority", "4"), ("tags", "httpsensor, service:checkout, env:prd")] {
            assert_eq!(down.get(field).text(), Some(value), "{field}");
        }
        assert_eq!(first.iter().find(|b| b.get("sensorid").text() == Some("2044")).unwrap().get("priority").text(), Some("3"));
        assert!(cycle(&mut puller).is_empty());
        // o HTTP voltou; o ping piorou: uma recuperação e um alerta de novo
        *answer.lock().unwrap() = sensors(&[&WARN.replace("\"status\":\"Warning\",\"status_raw\":4", "\"status\":\"Down\",\"status_raw\":5")]);
        let second = cycle(&mut puller);
        assert_eq!(second.len(), 2, "{second:?}");
        assert_eq!((second[0].get("sensorid").text(), second[0].get("state").text(), second[0].get("status").text()), (Some("2031"), Some("recovered"), Some("Up")));
        assert_eq!((second[1].get("sensorid").text(), second[1].get("state").text(), second[1].get("status").text()), (Some("2044"), Some("triggered"), Some("Down")));
        assert!(cycle(&mut puller).is_empty());
        assert!(lines.lock().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn ping_cpu_memory_disk_and_traffic_become_samples() {
        let route: Route = Arc::new(|_, target, _| {
            let channels = |list: &str| (200, format!(r#"{{"prtg-version":"24.1","treesize":3,"channels":[{list}]}}"#));
            if target.contains("content=channels") {
                return if target.contains("id=3001") {
                    channels(r#"{"name":"Available Memory","lastvalue":"3.912 MByte","lastvalue_raw":4102029312},{"name":"Percent Available Memory","lastvalue":"38 %","lastvalue_raw":38}"#)
                } else if target.contains("id=3002") {
                    channels(r#"{"name":"Free Space C:","lastvalue":"22 %","lastvalue_raw":22},{"name":"Free Space D:","lastvalue":"81,5 %","lastvalue_raw":81.5},{"name":"Total","lastvalue":"40 %","lastvalue_raw":40}"#)
                } else {
                    channels(r#"{"name":"Traffic In","lastvalue":"1,234 kbit/s","lastvalue_raw":154},{"name":"Traffic Out","lastvalue":"12 Mbit/s","lastvalue_raw":1500000},{"name":"Traffic Total","lastvalue":"13 Mbit/s","lastvalue_raw":1600000}"#)
                };
            }
            (200, sensors(&[
                r#"{"objid":2001,"device":"SW Loja 12","host":"192.168.12.2","sensor":"Ping","type":"Ping","type_raw":"ping","status":"Up","status_raw":3,"lastvalue":"4 msec","lastvalue_raw":4}"#,
                r#"{"objid":2002,"device":"Roteador","host":"192.168.12.1","sensor":"Ping","type":"Ping","type_raw":"ping","status":"Down","status_raw":5,"lastvalue":"-","lastvalue_raw":""}"#,
                r#"{"objid":2003,"device":"SRV-01","host":"10.0.0.5","sensor":"CPU Load","type":"WMI CPU Load","type_raw":"wmicpuloadsensor","status":"Up","status_raw":3,"lastvalue":"17 %","lastvalue_raw":17}"#,
                r#"{"objid":3001,"device":"SRV-01","host":"10.0.0.5","sensor":"Memory","type":"WMI Memory","type_raw":"wmimemory","status":"Up","status_raw":3,"lastvalue":"3.912 MByte"}"#,
                r#"{"objid":3002,"device":"SRV-01","host":"10.0.0.5","sensor":"Disk Free","type":"WMI Free Disk Space (Multi Drive)","type_raw":"wmidiskspace","status":"Up","status_raw":3,"lastvalue":"40 %"}"#,
                r#"{"objid":3003,"device":"SW Loja 12","host":"192.168.12.2","sensor":"(001) Gi0/1","type":"SNMP Traffic","type_raw":"snmptraffic","status":"Up","status_raw":3,"lastvalue":"13 Mbit/s"}"#,
                r#"{"objid":3004,"device":"SRV-01","host":"10.0.0.5","sensor":"HTTP","type":"HTTP","type_raw":"http","status":"Up","status_raw":3,"lastvalue":"80 msec"}"#,
                r#"{"objid":3005,"device":"SRV-02","host":"10.0.0.6","sensor":"CPU Load","type":"SNMP CPU Load","type_raw":"snmpcpu","status":"Paused by User","status_raw":7,"lastvalue":"-"}"#
            ]))
        });
        let (url, seen) = fake(route);
        let (log, _) = logger();
        let mut p = pull(Tool::Prtg, &url);
        p.token = None;
        p.user = Some("vigia".into());
        p.passhash = Some("1234567890".into());
        let mut puller = Puller::new(p, &dir("prtg-metrics"), log);
        let facts = samples(&mut puller);
        let value = |host, metric, label| find(&facts, host, metric, label).get("value").clone();
        assert_eq!(value("SW Loja 12", "ping_ok", None).bool(), Some(true));
        assert_eq!(value("SW Loja 12", "ping_ms", None).number(), Some(4.0));
        assert_eq!(value("Roteador", "ping_ok", None).bool(), Some(false));
        assert_eq!(value("SRV-01", "cpu_percent", None).number(), Some(17.0));
        assert_eq!(value("SRV-01", "memory_used_percent", None).number(), Some(62.0));
        assert_eq!(value("SRV-01", "disk_used_percent", Some(("mount", "C:"))).number(), Some(78.0));
        assert_eq!(value("SRV-01", "disk_used_percent", Some(("mount", "D:"))).number(), Some(18.5));
        assert_eq!(value("SW Loja 12", "if_in_bps", Some(("interface", "(001) Gi0/1"))).number(), Some(1_234_000.0));
        assert_eq!(value("SW Loja 12", "if_out_bps", Some(("interface", "(001) Gi0/1"))).number(), Some(12_000_000.0));
        assert_eq!(facts.len(), 9, "{facts:?}");
        assert_eq!(find(&facts, "SRV-01", "cpu_percent", None).get("resource_id").text(), Some("prtg:SRV-01"));
        assert!(seen.lock().unwrap().iter().all(|(_, t, _, _)| t.ends_with("&username=vigia&passhash=1234567890")));
    }

    #[test]
    fn devices_with_their_sensor_types() {
        let route: Route = Arc::new(|_, target, _| {
            if target.contains("content=devices") {
                (200, r#"{"treesize":2,"devices":[{"objid":40,"device":"SRV-01","host":"10.0.0.5","group":"Servidores","probe":"Probe Local","tags":"windows prd","status":"Up","status_raw":3},
                         {"objid":41,"device":"SW Loja 12","host":"192.168.12.2","group":"Lojas","probe":"Loja 12","tags":"","status":"Down","status_raw":5}]}"#.into())
            } else {
                (200, r#"{"treesize":3,"sensors":[{"objid":1,"parentid":40,"type":"WMI CPU Load","type_raw":"wmicpuloadsensor"},{"objid":2,"parentid":40,"type":"Ping","type_raw":"ping"},{"objid":3,"parentid":41,"type":"Ping","type_raw":"ping"}]}"#.into())
            }
        });
        let (url, _) = fake(route);
        let (log, _) = logger();
        let facts = inventory(&mut Puller::new(pull(Tool::Prtg, &url), &dir("prtg-inventory"), log));
        assert_eq!(facts.len(), 1);
        assert_eq!((facts[0].get("type").text(), facts[0].get("tool").text(), facts[0].get("count").number()), (Some("tool.inventory"), Some("prtg"), Some(2.0)));
        let hosts = facts[0].get("hosts").items();
        assert_eq!((hosts[0].get("host").text(), hosts[0].get("ip").text(), hosts[0].get("status").text()), (Some("SRV-01"), Some("10.0.0.5"), Some("Up")));
        assert_eq!(hosts[0].get("sensor_types").items().iter().map(|t| t.text().unwrap()).collect::<Vec<_>>(), ["ping", "wmicpuloadsensor"]);
        assert_eq!(hosts[0].get("groups").items().iter().map(|t| t.text().unwrap()).collect::<Vec<_>>(), ["Servidores", "Probe Local"]);
        assert_eq!(hosts[0].get("tags").items().len(), 2);
    }

    #[test]
    fn shown_values_in_any_locale() {
        assert_eq!(shown("45 %"), Some((45.0, "%".into())));
        assert_eq!(shown("1.234 kbit/s"), Some((1.234, "kbit/s".into())));
        assert_eq!(shown("1,234 kbit/s"), Some((1234.0, "kbit/s".into())));
        assert_eq!(shown("81,5 %"), Some((81.5, "%".into())));
        assert_eq!(shown("1.234,5 MByte"), Some((1234.5, "MByte".into())));
        assert_eq!(shown("< 0,01 %"), Some((0.01, "%".into())));
        assert_eq!(shown("-"), None);
        assert_eq!(plain("<div class=\"x\">503 &amp; mais</div>"), "503 & mais");
    }
}
