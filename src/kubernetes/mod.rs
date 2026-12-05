//! Um cluster Kubernetes visto de dentro: a cada ciclo, os nós, os pods, as cargas e os avisos
//! viram fatos (`k8s.node`, `k8s.pod`, `k8s.workload`, `k8s.event`); e as linhas de log dos pods
//! pedidos viram eventos, como as de um comando (ver `logs`).
//!
//! Só leitura, pela API do cluster, com o token da conta de serviço do pod. Cada pedido tem
//! prazo, e o ciclo inteiro também: uma API lenta atrasa um ciclo, não para o coletor.

pub(crate) mod facts;
pub(crate) mod logs;

use crate::config::Kubernetes;
use crate::json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// O prazo de cada pedido à API.
const REQUEST: Duration = Duration::from_secs(10);
/// Quantos itens por página: uma lista grande vem em pedaços, e nenhum pedaço é enorme.
const PAGE: usize = 250;
/// O teto de uma resposta: um cluster grande não enche a memória do coletor.
const MAX_BODY: u64 = 64 << 20;

/// Por que um pedido à API não deu certo.
#[derive(Debug, PartialEq)]
pub(crate) enum Failure {
    /// 403: a conta de serviço não tem a permissão.
    Forbidden,
    /// 404: o recurso não existe neste cluster (a API de métricas sem o metrics-server).
    Missing,
    Other(String),
}

/// O cliente da API do cluster.
pub(crate) struct Api {
    base: String,
    token_file: Option<std::path::PathBuf>,
    agent: ureq::Agent,
    /// O dos logs que se acompanham: sem prazo para a resposta inteira, que não acaba, mas com
    /// prazo para cada leitura, para o fio olhar de tempos em tempos se ainda deve seguir.
    stream: ureq::Agent,
}

impl Api {
    pub(crate) fn new(k: &Kubernetes) -> Result<Api, String> {
        Api::with_read_timeout(k, logs::READ)
    }

    pub(crate) fn with_read_timeout(k: &Kubernetes, read: Duration) -> Result<Api, String> {
        let ua = concat!("vigia-coletor/", env!("CARGO_PKG_VERSION"));
        let mut agent = ureq::AgentBuilder::new().timeout_connect(REQUEST).timeout(REQUEST).user_agent(ua);
        let mut stream = ureq::AgentBuilder::new().timeout_connect(REQUEST).timeout_read(read).user_agent(ua);
        // As autoridades do cluster só valem para HTTPS; um `kubectl proxy` fala às claras.
        if let (Some(file), true) = (&k.ca_file, k.api.starts_with("https://")) {
            let pem = std::fs::read_to_string(file).map_err(|e| format!("the certificate authorities of the API, {}, cannot be read: {e}", file.display()))?;
            agent = crate::sink::with_authorities(agent, &pem)?;
            stream = crate::sink::with_authorities(stream, &pem)?;
        }
        Ok(Api { base: k.api.clone(), token_file: k.token_file.clone(), agent: agent.build(), stream: stream.build() })
    }

    /// O token, lido a cada pedido: o kubelet troca o arquivo antes de o token vencer.
    fn token(&self) -> Option<String> {
        let file = self.token_file.as_ref()?;
        std::fs::read_to_string(file).ok().map(|t| t.trim().to_string()).filter(|t| !t.is_empty())
    }

    fn request(&self, agent: &ureq::Agent, path: &str) -> Result<ureq::Response, Failure> {
        let mut request = agent.get(&format!("{}{path}", self.base)).set("Accept", "application/json");
        if let Some(token) = self.token() {
            request = request.set("Authorization", &format!("Bearer {token}"));
        }
        match request.call() {
            Ok(response) => Ok(response),
            Err(ureq::Error::Status(403, _)) => Err(Failure::Forbidden),
            Err(ureq::Error::Status(404, _)) => Err(Failure::Missing),
            Err(ureq::Error::Status(code, response)) => {
                let said = response.into_string().unwrap_or_default();
                let said = crate::json::parse(&said).and_then(|v| v.get("message").text().map(str::to_string)).unwrap_or(said);
                Err(Failure::Other(format!("HTTP {code}: {}", said.trim().chars().take(200).collect::<String>())))
            }
            Err(e) => Err(Failure::Other(e.to_string())),
        }
    }

    /// Um objeto da API, lido inteiro (até o teto).
    pub(crate) fn get(&self, path: &str) -> Result<Value, Failure> {
        let response = self.request(&self.agent, path)?;
        let mut body = String::new();
        response.into_reader().take(MAX_BODY).read_to_string(&mut body).map_err(|e| Failure::Other(e.to_string()))?;
        crate::json::parse(&body).ok_or_else(|| Failure::Other(format!("{path}: the answer is not JSON")))
    }

    /// Os itens de uma lista, página a página, até o prazo do ciclo.
    pub(crate) fn list(&self, path: &str, deadline: Instant) -> Result<Vec<Value>, Failure> {
        let mut items = Vec::new();
        let mut next: Option<String> = None;
        loop {
            if Instant::now() >= deadline {
                return Err(Failure::Other("the cycle ran out of time".into()));
            }
            let join = if path.contains('?') { '&' } else { '?' };
            let page = match &next {
                Some(token) => format!("{path}{join}limit={PAGE}&continue={}", encode(token)),
                None => format!("{path}{join}limit={PAGE}"),
            };
            let (got, more) = take_items(self.get(&page)?);
            items.extend(got);
            match more {
                Some(token) => next = Some(token),
                None => return Ok(items),
            }
        }
    }

    /// O pedido de um log que se acompanha: a resposta fica aberta enquanto o contêiner escreve.
    pub(crate) fn follow(&self, path: &str) -> Result<Box<dyn Read + Send + Sync>, Failure> {
        Ok(self.request(&self.stream, path)?.into_reader())
    }
}

/// Tira de uma lista os itens (sem copiá-los) e a marca da próxima página, se há.
fn take_items(list: Value) -> (Vec<Value>, Option<String>) {
    let Value::Map(fields) = list else { return (Vec::new(), None) };
    let (mut items, mut more) = (Vec::new(), None);
    for (key, value) in fields {
        match (key.as_str(), value) {
            ("items", Value::List(list)) => items = list,
            ("metadata", meta) => more = meta.get("continue").text().filter(|t| !t.is_empty()).map(str::to_string),
            _ => {}
        }
    }
    (items, more)
}

/// Um valor posto numa URL: o que não é letra, dígito ou `-._~` vai como `%XX`.
pub(crate) fn encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Uma quantidade de CPU do Kubernetes (`250m`, `2`, `0.5`, `123456789n`) em milésimos de núcleo.
pub(crate) fn millicores(q: &str) -> Option<f64> {
    let q = q.trim();
    let (number, scale) = match q.as_bytes().last()? {
        b'n' => (&q[..q.len() - 1], 1e-6),
        b'u' => (&q[..q.len() - 1], 1e-3),
        b'm' => (&q[..q.len() - 1], 1.0),
        _ => (q, 1000.0),
    };
    number.parse::<f64>().ok().filter(|n| n.is_finite() && *n >= 0.0).map(|n| n * scale)
}

/// Uma quantidade de memória do Kubernetes (`128Mi`, `1Gi`, `512M`, `129e6`, `1048576`) em bytes.
pub(crate) fn bytes(q: &str) -> Option<f64> {
    let q = q.trim();
    const BINARY: [(&str, f64); 6] = [("Ki", 1024.0), ("Mi", 1048576.0), ("Gi", 1073741824.0), ("Ti", 1099511627776.0), ("Pi", 1125899906842624.0), ("Ei", 1152921504606846976.0)];
    const DECIMAL: [(&str, f64); 7] = [("m", 1e-3), ("k", 1e3), ("M", 1e6), ("G", 1e9), ("T", 1e12), ("P", 1e15), ("E", 1e18)];
    let number = |n: &str| n.parse::<f64>().ok().filter(|n| n.is_finite() && *n >= 0.0);
    for (suffix, scale) in BINARY {
        if let Some(n) = q.strip_suffix(suffix) {
            return number(n).map(|n| n * scale);
        }
    }
    // Com expoente (`129e6`) ou sem nada, é o número mesmo.
    if let Some(n) = number(q) {
        return Some(n);
    }
    for (suffix, scale) in DECIMAL {
        if let Some(n) = q.strip_suffix(suffix) {
            return number(n).map(|n| n * scale);
        }
    }
    None
}

/// Um instante RFC 3339 (`2026-12-05T10:00:00Z`, com fração e com fuso) em segundos e
/// nanossegundos desde 1970.
pub(crate) fn instant(text: &str) -> Option<(i64, u32)> {
    let b = text.trim().as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b't' | b' ') || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let num = |from: usize, to: usize| -> Option<i64> { std::str::from_utf8(&b[from..to]).ok()?.parse().ok() };
    let (year, month, day, hour, minute, second) = (num(0, 4)?, num(5, 7)?, num(8, 10)?, num(11, 13)?, num(14, 16)?, num(17, 19)?);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let mut at = 19;
    let mut nanos = 0u32;
    if b.get(at) == Some(&b'.') {
        at += 1;
        let start = at;
        while at < b.len() && b[at].is_ascii_digit() {
            at += 1;
        }
        let digits = &text.trim()[start..at];
        if digits.is_empty() {
            return None;
        }
        // Só os nove primeiros dígitos contam: mais que isso é menos que um nanossegundo.
        let nine: String = digits.chars().chain(std::iter::repeat('0')).take(9).collect();
        nanos = nine.parse().ok()?;
    }
    let offset = match b.get(at)? {
        b'Z' | b'z' if at + 1 == b.len() => 0,
        sign @ (b'+' | b'-') if at + 6 == b.len() && b[at + 3] == b':' => {
            let minutes = num(at + 1, at + 3)? * 60 + num(at + 4, at + 6)?;
            if *sign == b'+' { minutes * 60 } else { -minutes * 60 }
        }
        _ => return None,
    };
    // De ano, mês e dia para dias desde 1970 (o algoritmo de Howard Hinnant, o de `rfc3339` ao contrário).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some((days * 86_400 + hour * 3600 + minute * 60 + second - offset, nanos))
}

/// Agora, em segundos desde 1970.
pub(crate) fn now_secs() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// O que cada lista é, para dizer que permissão falta quando a API recusa.
fn permission(resource: &str) -> String {
    let (group, name) = match resource {
        "deployments" | "statefulsets" | "daemonsets" | "replicasets" => ("apps", resource),
        "nodes metrics" => ("metrics.k8s.io", "nodes"),
        "pods metrics" => ("metrics.k8s.io", "pods"),
        _ => ("\"\" (core)", resource),
    };
    format!("kubernetes: the service account may not list {resource}: the ClusterRole needs get and list on {name} in the API group {group}; going on without them")
}

/// Quem observa o cluster de ciclo em ciclo: lembra até onde os avisos foram vistos e o que já
/// disse no log.
pub(crate) struct Monitor {
    events: facts::Events,
    /// As permissões que faltam, ditas uma vez cada.
    said: BTreeSet<String>,
    /// Por que a API não respondeu, dito uma vez por motivo.
    down: String,
    log: std::sync::Arc<dyn Fn(&str) + Send + Sync>,
}

impl Monitor {
    pub(crate) fn new(every: u64, log: std::sync::Arc<dyn Fn(&str) + Send + Sync>) -> Monitor {
        // Na primeira vez, os avisos do último ciclo: um coletor que reinicia não perde o que
        // houve enquanto subia, e não repete o dia inteiro.
        Monitor { events: facts::Events::since(now_secs() - every as i64), said: BTreeSet::new(), down: String::new(), log }
    }

    /// Uma lista, ou nada: o que não se pôde ler é dito (a permissão, uma vez) e fica de fora.
    fn list(&mut self, api: &Api, path: &str, resource: &str, deadline: Instant) -> Option<Vec<Value>> {
        match api.list(path, deadline) {
            Ok(items) => Some(items),
            Err(Failure::Forbidden) => {
                if self.said.insert(resource.to_string()) {
                    (self.log)(&permission(resource));
                }
                None
            }
            // Sem o metrics-server, a API de métricas não existe: os fatos saem sem o uso.
            Err(Failure::Missing) if resource.ends_with("metrics") => {
                if self.said.insert(resource.to_string()) {
                    (self.log)(&format!("kubernetes: the metrics API (metrics.k8s.io) does not answer for {resource}; facts go without usage until it does"));
                }
                None
            }
            Err(Failure::Missing) => None,
            Err(Failure::Other(why)) => {
                if self.said.insert(format!("{resource}: {why}")) {
                    (self.log)(&format!("kubernetes: {resource} could not be listed: {why}"));
                }
                None
            }
        }
    }

    /// Um ciclo: lê o cluster e entrega um fato por nó, pod, carga e aviso novo.
    pub(crate) fn cycle(&mut self, k: &Kubernetes, stop: &AtomicBool, mut emit: impl FnMut(String)) {
        // O ciclo inteiro tem prazo: metade do intervalo, entre 15 s e 50 s.
        let deadline = Instant::now() + Duration::from_secs((k.every / 2).clamp(15, 50));
        let api = match Api::new(k) {
            Ok(api) => api,
            Err(why) => {
                if why != self.down {
                    (self.log)(&format!("kubernetes: {why}"));
                    self.down = why;
                }
                return;
            }
        };
        // Os nós vêm primeiro: se nem eles vêm, a API está fora, e não há o que dizer do resto.
        let nodes = match api.list("/api/v1/nodes", deadline) {
            Ok(nodes) => {
                if !self.down.is_empty() {
                    (self.log)(&format!("kubernetes: the API at {} answers again", k.api));
                    self.down.clear();
                }
                Some(nodes)
            }
            Err(Failure::Forbidden) => {
                if self.said.insert("nodes".into()) {
                    (self.log)(&permission("nodes"));
                }
                None
            }
            Err(failure) => {
                let why = match failure {
                    Failure::Other(why) => why,
                    _ => "HTTP 404".into(),
                };
                if why != self.down {
                    (self.log)(&format!("kubernetes: the API at {} cannot be read: {why}", k.api));
                    self.down = why;
                }
                return;
            }
        };
        let stopped = || stop.load(Ordering::Relaxed);
        // Os namespaces pedidos, ou o cluster inteiro.
        let scopes: Vec<String> = if k.namespaces.is_empty() { vec![String::new()] } else { k.namespaces.iter().map(|n| format!("/namespaces/{n}")).collect() };
        let many = |me: &mut Monitor, prefix: &str, rest: &str, resource: &str| -> Vec<Value> {
            let mut all = Vec::new();
            for scope in &scopes {
                if stopped() {
                    break;
                }
                all.extend(me.list(&api, &format!("{prefix}{scope}/{rest}"), resource, deadline).unwrap_or_default());
            }
            all
        };
        let node_usage = if stopped() { None } else { self.list(&api, "/apis/metrics.k8s.io/v1beta1/nodes", "nodes metrics", deadline) };
        let pods = many(self, "/api/v1", "pods", "pods");
        let pod_usage = many(self, "/apis/metrics.k8s.io/v1beta1", "pods", "pods metrics");
        let replicasets = many(self, "/apis/apps/v1", "replicasets", "replicasets");
        let mut workloads = Vec::new();
        for (kind, resource) in [("Deployment", "deployments"), ("StatefulSet", "statefulsets"), ("DaemonSet", "daemonsets")] {
            for item in many(self, "/apis/apps/v1", resource, resource) {
                workloads.push((kind, item));
            }
        }
        let events = many(self, "/api/v1", "events?fieldSelector=type%3DWarning", "events");
        if stopped() {
            return;
        }

        let header = facts::Header { cluster: k.cluster.clone(), observed_at: crate::event::rfc3339(SystemTime::now()), ttl: (k.every * 3).max(180) };
        let now = now_secs();
        // O uso de cada nó e de cada pod, pelo nome.
        let usage: BTreeMap<String, &Value> = node_usage.iter().flatten().filter_map(|m| Some((m.get("metadata").get("name").text()?.to_string(), m))).collect();
        let pod_key = |v: &Value| -> Option<String> { Some(format!("{}/{}", v.get("metadata").get("namespace").text()?, v.get("metadata").get("name").text()?)) };
        let pod_use: BTreeMap<String, &Value> = pod_usage.iter().filter_map(|m| Some((pod_key(m)?, m))).collect();
        // Quantos pods vivos há em cada nó.
        let mut per_node: BTreeMap<&str, u64> = BTreeMap::new();
        for pod in &pods {
            if let (Some(node), false) = (pod.get("spec").get("nodeName").text(), matches!(pod.get("status").get("phase").text(), Some("Succeeded" | "Failed"))) {
                *per_node.entry(node).or_default() += 1;
            }
        }
        for node in nodes.iter().flatten() {
            let name = node.get("metadata").get("name").text().unwrap_or("");
            emit(facts::node(node, usage.get(name).copied(), per_node.get(name).copied().unwrap_or(0), &header));
        }
        // O dono de um pod de um ReplicaSet é o Deployment do ReplicaSet, quando há um.
        let owners: BTreeMap<String, String> = replicasets.iter().filter_map(|rs| Some((pod_key(rs)?, facts::controller(rs)?))).collect();
        for pod in &pods {
            let key = pod_key(pod).unwrap_or_default();
            let owner = facts::controller(pod).map(|owner| match owner.strip_prefix("ReplicaSet/") {
                Some(rs) => owners.get(&format!("{}/{rs}", pod.get("metadata").get("namespace").text().unwrap_or(""))).filter(|o| o.starts_with("Deployment/")).cloned().unwrap_or(owner),
                None => owner,
            });
            if let Some(fact) = facts::pod(pod, pod_use.get(&key).copied(), owner.as_deref(), now, &header) {
                emit(fact);
            }
        }
        for (kind, item) in &workloads {
            emit(facts::workload(kind, item, &header));
        }
        for event in self.events.fresh(&events) {
            emit(facts::event(event, &header));
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::sync::{Arc, Mutex};

    /// O que a API de mentira responde num caminho.
    pub(crate) enum Answer {
        Json(String),
        Status(u16),
        /// Um log que se acompanha: cada conexão leva a próxima lista de (espera em ms, texto);
        /// acabadas as listas, as conexões seguintes não dão nada e fecham.
        Streams(Vec<Vec<(u64, String)>>),
    }

    /// Uma API do Kubernetes de mentira em 127.0.0.1: responde pelo caminho (sem a consulta) e
    /// guarda cada pedido, com a consulta.
    pub(crate) fn fake_api(routes: Vec<(&'static str, Answer)>) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let seen: Arc<Mutex<Vec<String>>> = Arc::default();
        let routes = Arc::new(Mutex::new(routes));
        let asked = seen.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (routes, asked) = (routes.clone(), asked.clone());
                std::thread::spawn(move || {
                    let mut reader = BufReader::new(stream);
                    let mut first = String::new();
                    let _ = reader.read_line(&mut first);
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                            break;
                        }
                    }
                    let target = first.split(' ').nth(1).unwrap_or("").to_string();
                    asked.lock().unwrap().push(target.clone());
                    let path = target.split('?').next().unwrap_or("").to_string();
                    let mut out = reader.into_inner();
                    enum Reply { Body(String), Code(u16), Lines(Vec<(u64, String)>) }
                    let reply = match routes.lock().unwrap().iter_mut().find(|(p, _)| *p == path) {
                        Some((_, Answer::Json(body))) => Reply::Body(body.clone()),
                        Some((_, Answer::Status(code))) => Reply::Code(*code),
                        Some((_, Answer::Streams(list))) => Reply::Lines(if list.is_empty() { Vec::new() } else { list.remove(0) }),
                        None => Reply::Code(404),
                    };
                    match reply {
                        Reply::Lines(parts) => {
                            let _ = write!(out, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n");
                            for (wait, text) in parts {
                                std::thread::sleep(Duration::from_millis(wait));
                                let _ = write!(out, "{:x}\r\n{text}\r\n", text.len());
                                let _ = out.flush();
                            }
                            let _ = write!(out, "0\r\n\r\n");
                        }
                        Reply::Body(body) => {
                            let _ = write!(out, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                        }
                        Reply::Code(code) => {
                            let body = r#"{"kind":"Status","message":"no"}"#;
                            let _ = write!(out, "HTTP/1.1 {code} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                        }
                    }
                });
            }
        });
        (url, seen)
    }

    pub(crate) fn cluster(url: &str) -> Kubernetes {
        Kubernetes { every: 60, api: url.into(), token_file: None, ca_file: None, namespaces: vec![], cluster: "prod".into(),
                     input: crate::config::Input { udp: None, tcp: None, source: "observacao".into(), key: "k".into() }, logs: vec![] }
    }

    #[test]
    fn a_cycle_reads_the_cluster_and_says_what_it_may_not() {
        use facts::tests::*;
        let (url, seen) = fake_api(vec![
            ("/api/v1/nodes", Answer::Json(NODES.into())),
            ("/apis/metrics.k8s.io/v1beta1/nodes", Answer::Json(NODE_METRICS.into())),
            ("/api/v1/pods", Answer::Json(PODS.into())),
            ("/apis/metrics.k8s.io/v1beta1/pods", Answer::Status(404)),
            ("/apis/apps/v1/replicasets", Answer::Json(REPLICASETS.into())),
            ("/apis/apps/v1/deployments", Answer::Json(DEPLOYMENTS.into())),
            ("/apis/apps/v1/statefulsets", Answer::Status(403)),
            ("/apis/apps/v1/daemonsets", Answer::Json(r#"{"items":[]}"#.into())),
            ("/api/v1/events", Answer::Json(EVENTS.into())),
        ]);
        let said: Arc<Mutex<Vec<String>>> = Arc::default();
        let into = said.clone();
        let mut monitor = Monitor::new(60, Arc::new(move |line: &str| into.lock().unwrap().push(line.to_string())));
        // Os avisos da amostra são de 2026-12-05: a marca vai para antes deles.
        monitor.events = facts::Events::since(1_796_464_800 - 3600);
        let mut got = Vec::new();
        monitor.cycle(&cluster(&url), &AtomicBool::new(false), |fact| got.push(fact));
        let kinds: Vec<&str> = got.iter().map(|f| crate::json::parse(f).unwrap().get("type").text().map(|t| t.to_string())).map(|t| match t.as_deref() { Some("k8s.node") => "node", Some("k8s.pod") => "pod", Some("k8s.workload") => "workload", Some("k8s.event") => "event", _ => "?" }).collect();
        assert_eq!(kinds, ["node", "node", "pod", "pod", "workload", "workload", "event", "event"], "the old finished pod stays out: {got:?}");
        assert!(got[0].contains(r#""cpu_used_millicores":1235"#) && got[0].contains(r#""pods":2"#), "{}", got[0]);
        assert!(got[2].contains(r#""owner":"Deployment/web""#) && !got[2].contains("cpu_used"), "the pod's owner is the Deployment, and without the metrics API there is no usage: {}", got[2]);
        let said = said.lock().unwrap().clone();
        assert_eq!(said.len(), 2, "{said:?}");
        assert!(said[0].contains("metrics API") && said[1].contains("may not list statefulsets"), "{said:?}");
        // de novo: nada mais é dito, e os avisos não se repetem
        let mut again = Vec::new();
        monitor.cycle(&cluster(&url), &AtomicBool::new(false), |fact| again.push(fact));
        assert_eq!(again.len(), 6);
        let asked = seen.lock().unwrap().clone();
        assert!(asked.contains(&"/api/v1/events?fieldSelector=type%3DWarning&limit=250".to_string()), "{asked:?}");
        // uma API fora do ar é dita uma vez, e o ciclo acaba logo
        let mut down = Monitor::new(60, Arc::new(|_: &str| {}));
        let started = Instant::now();
        down.cycle(&cluster("http://127.0.0.1:9"), &AtomicBool::new(false), |_| panic!("no facts"));
        assert!(started.elapsed() < Duration::from_secs(12) && !down.down.is_empty());
    }

    #[test]
    fn reads_the_quantities_of_kubernetes() {
        assert_eq!(millicores("250m"), Some(250.0));
        assert_eq!(millicores("2"), Some(2000.0));
        assert_eq!(millicores("0.5"), Some(500.0));
        assert_eq!(millicores("123456789n"), Some(123.456789));
        assert_eq!(millicores("1500u"), Some(1.5));
        assert_eq!(millicores("x"), None);
        assert_eq!(millicores(""), None);
        assert_eq!(bytes("128Mi"), Some(134217728.0));
        assert_eq!(bytes("1Gi"), Some(1073741824.0));
        assert_eq!(bytes("16374604Ki"), Some(16374604.0 * 1024.0));
        assert_eq!(bytes("512M"), Some(512e6));
        assert_eq!(bytes("129e6"), Some(129e6));
        assert_eq!(bytes("1048576"), Some(1048576.0));
        assert_eq!(bytes("100k"), Some(100e3));
        assert_eq!(bytes("lots"), None);
    }

    #[test]
    fn reads_instants_and_puts_values_in_urls() {
        assert_eq!(instant("1970-01-01T00:00:00Z"), Some((0, 0)));
        assert_eq!(instant("2026-12-03T23:59:59Z"), Some((1_796_342_399, 0)));
        assert_eq!(instant("2026-12-03T23:59:59.5Z"), Some((1_796_342_399, 500_000_000)));
        assert_eq!(instant("2026-12-03T23:59:59.123456789Z"), Some((1_796_342_399, 123_456_789)));
        assert_eq!(instant("2026-12-04T01:59:59+02:00"), Some((1_796_342_399, 0)));
        assert_eq!(instant("2000-02-29T00:00:00.007Z"), Some((951_782_400, 7_000_000)));
        // de volta, o mesmo instante que `rfc3339` escreve
        let at = UNIX_EPOCH + Duration::new(1_796_342_399, 999_000_000);
        assert_eq!(instant(&crate::event::rfc3339(at)), Some((1_796_342_399, 999_000_000)));
        for bad in ["", "2026-12-03", "2026-13-03T00:00:00Z", "2026-12-03T00:00:00", "2026-12-03T00:00:00.Z", "2026-12-03T00:00:00Zx"] {
            assert_eq!(instant(bad), None, "{bad}");
        }
        assert_eq!(encode("app=web,tier in (a,b)"), "app%3Dweb%2Ctier%20in%20%28a%2Cb%29");
        assert_eq!(encode("2026-12-05T10:00:00Z"), "2026-12-05T10%3A00%3A00Z");
        let (items, more) = take_items(crate::json::parse(r#"{"kind":"PodList","metadata":{"continue":"abc"},"items":[{"a":1},{"a":2}]}"#).unwrap());
        assert_eq!((items.len(), more.as_deref()), (2, Some("abc")));
        let (items, more) = take_items(crate::json::parse(r#"{"metadata":{"continue":""},"items":[]}"#).unwrap());
        assert_eq!((items.len(), more), (0, None));
    }

    #[test]
    fn says_which_permission_is_missing() {
        assert!(permission("deployments").contains("on deployments in the API group apps"));
        assert!(permission("pods metrics").contains("on pods in the API group metrics.k8s.io"));
        assert!(permission("events").contains("on events in the API group \"\" (core)"));
    }
}
