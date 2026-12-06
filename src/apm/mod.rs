//! As aplicações vistas sem instrumentar: o Beyla (eBPF, ao lado do coletor) mede as chamadas
//! que entram e saem de cada processo e expõe métricas Prometheus em `127.0.0.1`; o coletor lê
//! esse endpoint a cada `apm.every`, tira a diferença entre duas leituras e manda, por janela:
//!
//! - `apm.red`: por serviço, rota e método, do lado de quem atende (`http_server_*`,
//!   `rpc_server_*`): chamadas, erros, soma dos tempos e as faixas da janela;
//! - `apm.edge`: por ligação: o grafo de serviços do Beyla (`traces_service_graph_*`, do lado de
//!   quem atende) e as chamadas de cliente a banco, fila e HTTP/gRPC fora do cluster.
//!
//! A primeira leitura só serve de base. Um contador que volta para trás (o Beyla reiniciou)
//! conta do zero; uma série nova conta inteira; uma que some é esquecida. Nunca sai corpo,
//! cabeçalho, parâmetro ou valor de SQL: o Beyla não os põe nas métricas, e a rota é
//! generalizada de novo aqui (`route`).

pub(crate) mod expo;
pub(crate) mod profile;
pub(crate) mod route;

use crate::checks::number;
use crate::config::{Apm, Kubernetes};
use crate::event::rfc3339;
use crate::json::Object;
use expo::Line;
use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

/// O prazo da leitura do endpoint.
const REQUEST: Duration = Duration::from_secs(10);
/// O teto do texto lido: um Beyla com cardinalidade fora de controle não enche a memória.
const MAX_BODY: u64 = 64 << 20;
/// Por quanto tempo vale o rótulo `app.kubernetes.io/part-of` lido de uma carga.
const LABEL_TTL: Duration = Duration::from_secs(600);

/// Os namespaces de sistema, fora por omissão.
pub(crate) const SYSTEM_NAMESPACES: &[&str] = &["kube-system", "kube-public", "kube-node-lease", "*-system"];

/// As métricas do lado de quem atende (o `apm.red`): HTTP e gRPC, nos nomes do Beyla 2.x e nos
/// da convenção nova (`rpc_server_call_duration_seconds`).
const SERVER: &[&str] = &["http_server_request_duration_seconds", "rpc_server_duration_seconds", "rpc_server_call_duration_seconds"];
/// As do lado de quem chama, que viram ligação quando o destino é banco, fila ou fora do cluster.
const CLIENT_HTTP: &[&str] = &["http_client_request_duration_seconds", "rpc_client_duration_seconds", "rpc_client_call_duration_seconds"];
const CLIENT_DB: &str = "db_client_operation_duration_seconds";
const CLIENT_QUEUE: &[&str] = &["messaging_publish_duration_seconds", "messaging_process_duration_seconds", "messaging_publish_duration", "messaging_process_duration"];
/// O grafo de serviços do Beyla.
const GRAPH_SERVER: &str = "traces_service_graph_request_server_seconds";
const GRAPH_FAILED: &str = "traces_service_graph_request_failed_total";

/// Os códigos do gRPC que são erro do lado de quem atende (a convenção do OpenTelemetry):
/// UNKNOWN, DEADLINE_EXCEEDED, UNIMPLEMENTED, INTERNAL, UNAVAILABLE e DATA_LOSS.
const GRPC_SERVER_ERRORS: &[&str] = &["2", "4", "12", "13", "14", "15", "UNKNOWN", "DEADLINE_EXCEEDED", "UNIMPLEMENTED", "INTERNAL", "UNAVAILABLE", "DATA_LOSS"];

/// Um namespace casa com um padrão: o nome, ou com `*` no começo ou no fim (`*-system`).
pub(crate) fn matches(pattern: &str, namespace: &str) -> bool {
    match (pattern.strip_prefix('*'), pattern.strip_suffix('*')) {
        (Some(""), _) => true,
        (Some(suffix), _) => namespace.ends_with(suffix),
        (None, Some(prefix)) => namespace.starts_with(prefix),
        (None, None) => pattern == namespace,
    }
}

/// Se um namespace é observado: os pedidos (vazio, todos), menos os excluídos; os de sistema
/// ficam fora, a não ser que tenham sido pedidos pelo nome.
pub(crate) fn watched(apm: &Apm, namespace: &str) -> bool {
    if apm.exclude_namespaces.iter().any(|p| matches(p, namespace)) {
        return false;
    }
    if !apm.namespaces.is_empty() {
        return apm.namespaces.iter().any(|p| matches(p, namespace));
    }
    !SYSTEM_NAMESPACES.iter().any(|p| matches(p, namespace))
}

/// Um histograma lido: as faixas acumuladas (`le` em segundos, `+Inf` por último), a soma e a
/// contagem.
#[derive(Debug, Clone, PartialEq, Default)]
pub(crate) struct Histogram {
    pub buckets: Vec<(f64, f64)>,
    pub sum: f64,
    pub count: f64,
}

/// Uma leitura do endpoint: os histogramas e os contadores, pela série (nome e rótulos).
#[derive(Debug, Clone, Default)]
pub(crate) struct Scrape {
    pub histograms: BTreeMap<Series, Histogram>,
    pub counters: BTreeMap<Series, f64>,
}

/// Uma série: o nome (sem `_bucket`, `_sum`, `_count`) e os rótulos (sem `le`).
pub(crate) type Series = (String, BTreeMap<String, String>);

impl Scrape {
    pub(crate) fn of(lines: Vec<Line>) -> Scrape {
        let bases: std::collections::BTreeSet<String> = lines.iter().filter(|l| l.labels.contains_key("le"))
            .filter_map(|l| l.name.strip_suffix("_bucket").map(str::to_string)).collect();
        let mut s = Scrape::default();
        for mut l in lines {
            if !l.value.is_finite() || l.value < 0.0 {
                continue;
            }
            if let Some(base) = l.name.strip_suffix("_bucket").filter(|b| bases.contains(*b)) {
                let Some(le) = l.labels.remove("le") else { continue };
                let le = if le == "+Inf" { f64::INFINITY } else { match le.parse() { Ok(v) => v, Err(_) => continue } };
                s.histograms.entry((base.to_string(), l.labels)).or_default().buckets.push((le, l.value));
            } else if let Some(base) = l.name.strip_suffix("_sum").filter(|b| bases.contains(*b)) {
                s.histograms.entry((base.to_string(), l.labels)).or_default().sum = l.value;
            } else if let Some(base) = l.name.strip_suffix("_count").filter(|b| bases.contains(*b)) {
                s.histograms.entry((base.to_string(), l.labels)).or_default().count = l.value;
            } else if l.name.ends_with("_total") {
                s.counters.insert((l.name, l.labels), l.value);
            }
        }
        for h in s.histograms.values_mut() {
            h.buckets.sort_by(|a, b| a.0.total_cmp(&b.0));
        }
        s
    }
}

/// A janela de um histograma: o que entrou desde a leitura anterior. Sem anterior (série nova),
/// tudo; quando algo voltou para trás (o Beyla reiniciou) ou as faixas mudaram, tudo também.
pub(crate) fn window(now: &Histogram, before: Option<&Histogram>) -> Histogram {
    let Some(b) = before else { return now.clone() };
    let same_faixas = now.buckets.len() == b.buckets.len() && now.buckets.iter().zip(&b.buckets).all(|(x, y)| x.0 == y.0);
    let reset = !same_faixas || now.count < b.count || now.sum < b.sum - 1e-9 || now.buckets.iter().zip(&b.buckets).any(|(x, y)| x.1 < y.1);
    if reset {
        return now.clone();
    }
    Histogram {
        buckets: now.buckets.iter().zip(&b.buckets).map(|(x, y)| (x.0, x.1 - y.1)).collect(),
        sum: now.sum - b.sum,
        count: now.count - b.count,
    }
}

/// A janela de um contador, do mesmo jeito.
pub(crate) fn counter_window(now: f64, before: Option<f64>) -> f64 {
    match before {
        Some(b) if now >= b => now - b,
        _ => now,
    }
}

/// O que se soma de várias séries num fato: chamadas, erros, a soma dos tempos e as contagens
/// de cada faixa (não acumuladas; a chave é o `le` em microssegundos, `u64::MAX` para `+Inf`).
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Totals {
    pub calls: f64,
    pub errors: f64,
    pub sum_seconds: f64,
    pub buckets: BTreeMap<u64, f64>,
}

impl Totals {
    /// Soma a janela de um histograma; `error` diz se as chamadas dele são todas erro.
    pub(crate) fn add(&mut self, h: &Histogram, error: bool) {
        self.calls += h.count;
        if error {
            self.errors += h.count;
        }
        self.sum_seconds += h.sum;
        let mut below = 0.0;
        for (le, cumulative) in &h.buckets {
            let key = if le.is_finite() { (le * 1_000_000.0).round() as u64 } else { u64::MAX };
            *self.buckets.entry(key).or_default() += (cumulative - below).max(0.0);
            below = below.max(*cumulative);
        }
    }

    /// `[{le_ms, count}]`, da menor faixa à maior; a última com `le_ms: null`.
    fn buckets_json(&self) -> String {
        let parts: Vec<String> = self.buckets.iter().map(|(le, count)| {
            let le = if *le == u64::MAX { "null".to_string() } else { number(*le as f64 / 1000.0) };
            format!(r#"{{"le_ms":{le},"count":{}}}"#, count.round() as u64)
        }).collect();
        format!("[{}]", parts.join(","))
    }

    fn put(&self, o: &mut Object) {
        o.uint("calls", self.calls.round() as u64).uint("errors", self.errors.min(self.calls).round() as u64)
            .raw("sum_ms", &number(self.sum_seconds * 1000.0)).raw("buckets", &self.buckets_json());
    }
}

/// Quem é um serviço visto pelas métricas dele: o nome (a carga do Kubernetes, senão o
/// `service_name`), o namespace e a aplicação.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct Who {
    pub service: String,
    pub namespace: String,
    pub application: String,
}

/// Onde se lê o rótulo `app.kubernetes.io/part-of` de uma carga, quando o Beyla não o deu.
pub(crate) trait PartOf {
    fn part_of(&mut self, namespace: &str, kind: &str, name: &str) -> Option<String>;
}

/// Sem API do cluster: a aplicação é o namespace.
pub(crate) struct NoCluster;

impl PartOf for NoCluster {
    fn part_of(&mut self, _: &str, _: &str, _: &str) -> Option<String> {
        None
    }
}

/// O rótulo lido pela API do cluster, guardado por 10 minutos (também quando não há).
pub(crate) struct Workloads {
    api: crate::kubernetes::Api,
    cache: HashMap<(String, String, String), (Instant, Option<String>)>,
    log: Arc<dyn Fn(&str) + Send + Sync>,
    said: bool,
}

impl Workloads {
    pub(crate) fn new(k: &Kubernetes, log: Arc<dyn Fn(&str) + Send + Sync>) -> Option<Workloads> {
        match crate::kubernetes::Api::new(k) {
            Ok(api) => Some(Workloads { api, cache: HashMap::new(), log, said: false }),
            Err(e) => {
                log(&format!("apm: the cluster API cannot be used to read app.kubernetes.io/part-of ({e}); the namespace is the application"));
                None
            }
        }
    }
}

impl PartOf for Workloads {
    fn part_of(&mut self, namespace: &str, kind: &str, name: &str) -> Option<String> {
        let key = (namespace.to_string(), kind.to_string(), name.to_string());
        if let Some((at, value)) = self.cache.get(&key) {
            if at.elapsed() < LABEL_TTL {
                return value.clone();
            }
        }
        let path = format!("/apis/apps/v1/namespaces/{}/{kind}/{}", crate::kubernetes::encode(namespace), crate::kubernetes::encode(name));
        let value = match self.api.get(&path) {
            Ok(v) => {
                let label = |m: &crate::json::Value| m.get("labels").get("app.kubernetes.io/part-of").text().filter(|t| !t.is_empty()).map(str::to_string);
                label(v.get("metadata")).or_else(|| label(v.get("spec").get("template").get("metadata")))
            }
            Err(e) => {
                if !self.said && e != crate::kubernetes::Failure::Missing {
                    (self.log)(&format!("apm: {path} could not be read ({e:?}); the namespace is the application"));
                    self.said = true;
                }
                None
            }
        };
        self.cache.insert(key, (Instant::now(), value.clone()));
        value
    }
}

fn label<'a>(labels: &'a BTreeMap<String, String>, name: &str) -> &'a str {
    labels.get(name).map(String::as_str).unwrap_or("")
}

fn first<'a>(labels: &'a BTreeMap<String, String>, names: &[&str]) -> &'a str {
    names.iter().map(|n| label(labels, n)).find(|v| !v.is_empty()).unwrap_or("")
}

/// Quem é o serviço de uma série das métricas de aplicação.
fn who(labels: &BTreeMap<String, String>, part_of: &mut dyn PartOf) -> Option<Who> {
    let namespace = first(labels, &["k8s_namespace_name"]);
    let (kind, workload) = [("deployments", "k8s_deployment_name"), ("statefulsets", "k8s_statefulset_name"), ("daemonsets", "k8s_daemonset_name")]
        .iter().map(|(kind, l)| (*kind, label(labels, l))).find(|(_, v)| !v.is_empty()).unwrap_or(("", ""));
    let service = [workload, label(labels, "k8s_owner_name"), label(labels, "service_name")].into_iter().find(|v| !v.is_empty())?;
    let service_namespace = label(labels, "service_namespace");
    let namespace = if namespace.is_empty() { service_namespace } else { namespace };
    // O Beyla põe em service_namespace o rótulo app.kubernetes.io/part-of do pod (senão o
    // namespace); sem ele, a carga é lida pela API.
    let application = if !service_namespace.is_empty() {
        service_namespace.to_string()
    } else if !kind.is_empty() && !namespace.is_empty() {
        part_of.part_of(namespace, kind, workload).unwrap_or_else(|| namespace.to_string())
    } else {
        namespace.to_string()
    };
    Some(Who { service: service.to_string(), namespace: namespace.to_string(), application })
}

/// O status HTTP é erro? 5xx do lado de quem atende; do lado de quem chama, também a falha de
/// conexão (status 0).
fn http_error(labels: &BTreeMap<String, String>, client: bool) -> bool {
    match label(labels, "http_response_status_code").parse::<u16>() {
        Ok(code) => code >= 500 || (client && code == 0),
        Err(_) => false,
    }
}

fn grpc_error(labels: &BTreeMap<String, String>, client: bool) -> bool {
    let code = first(labels, &["rpc_grpc_status_code", "rpc_response_status_code"]);
    GRPC_SERVER_ERRORS.contains(&code) || (client && !code.is_empty() && code != "0" && code != "OK")
}

/// Um destino dentro do cluster? Um nome de serviço (`frete`, `frete.loja`,
/// `frete.loja.svc.cluster.local`) ou um endereço privado. Um nome com ponto que não termina
/// em `.svc`/`.local`/`.internal` é de fora.
fn internal(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    if let Ok(ip) = host.trim_start_matches('[').trim_end_matches(']').parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local() || v4.octets()[0] == 100 && (64..128).contains(&v4.octets()[1]),
            std::net::IpAddr::V6(v6) => v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00 || (v6.segments()[0] & 0xffc0) == 0xfe80,
        };
    }
    !host.contains('.') || [".svc", ".svc.cluster.local", ".cluster.local", ".local", ".internal"].iter().any(|s| host.ends_with(s))
        || host.split('.').count() == 2 && !host.contains("..") && host.split('.').nth(1).is_some_and(|ns| ns.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-') && !is_tld(ns))
}

/// Os domínios de topo comuns: `api.correios` não é `serviço.namespace`, mas `correios.com.br` é
/// de fora pelo número de pontos; aqui só se decide o caso de dois pedaços.
fn is_tld(text: &str) -> bool {
    matches!(text, "com" | "net" | "org" | "io" | "br" | "dev" | "app" | "cloud" | "co" | "ai" | "gov" | "edu" | "info" | "biz" | "us" | "eu" | "me")
}

/// O destino de uma chamada a banco ou fila: `postgres.loja.svc.cluster.local` vira o serviço
/// `postgres` no namespace `loja`; um endereço fica como está.
fn destination(host: &str, fallback: &str) -> (String, Option<String>) {
    let host = host.trim_end_matches('.');
    if host.is_empty() {
        return (fallback.to_string(), None);
    }
    if host.parse::<std::net::IpAddr>().is_err() {
        let parts: Vec<&str> = host.split('.').collect();
        if parts.len() >= 3 && parts[2] == "svc" {
            return (parts[0].to_string(), Some(parts[1].to_string()));
        }
    }
    (host.to_string(), None)
}

/// Uma ligação: de quem, para quem, e o tipo do destino.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Edge {
    pub from: Who,
    pub to_service: String,
    pub to_namespace: Option<String>,
    pub to_application: Option<String>,
    pub kind: &'static str,
}

/// Uma linha do `apm.red`: serviço, rota e método.
type RedKey = (Who, String, Option<String>);

/// O que uma janela deu: as somas por serviço e rota, e por ligação.
#[derive(Debug, Default)]
pub(crate) struct Windowed {
    pub red: BTreeMap<RedKey, Totals>,
    pub edges: BTreeMap<Edge, Totals>,
}

/// Junta a janela entre duas leituras nos fatos que ela dá.
pub(crate) fn aggregate(apm: &Apm, now: &Scrape, before: &Scrape, part_of: &mut dyn PartOf) -> Windowed {
    let mut out = Windowed::default();
    // Quem é cada serviço pelo nome que o Beyla dá no grafo (`service_name` e
    // `service_namespace`): a carga, o namespace e a aplicação.
    let mut known: HashMap<(String, String), Who> = HashMap::new();
    for ((name, labels), h) in &now.histograms {
        let server = SERVER.contains(&name.as_str());
        let client_http = CLIENT_HTTP.contains(&name.as_str());
        let db = name == CLIENT_DB;
        let queue = CLIENT_QUEUE.contains(&name.as_str());
        if !(server || client_http || db || queue) {
            continue;
        }
        let Some(me) = who(labels, part_of) else { continue };
        known.entry((label(labels, "service_name").to_string(), label(labels, "service_namespace").to_string())).or_insert_with(|| me.clone());
        if !watched(apm, &me.namespace) {
            continue;
        }
        let w = window(h, before.histograms.get(&(name.clone(), labels.clone())));
        if w.count <= 0.0 {
            continue;
        }
        let rpc = name.starts_with("rpc_");
        if server {
            let route = route::generalize(if rpc { label(labels, "rpc_method") } else { label(labels, "http_route") });
            let route = if route.is_empty() { "*".to_string() } else { route };
            let method = (!rpc).then(|| label(labels, "http_request_method").to_ascii_uppercase()).filter(|m| !m.is_empty() && m.len() <= 16);
            let error = if rpc { grpc_error(labels, false) } else { http_error(labels, false) };
            out.red.entry((me, route, method)).or_default().add(&w, error);
            continue;
        }
        let (to, to_namespace, kind, error) = if db {
            let system = first(labels, &["db_system_name", "db_system"]);
            let (to, ns) = destination(label(labels, "server_address"), if system.is_empty() { "database" } else { system });
            (to, ns, "database", !label(labels, "error_type").is_empty())
        } else if queue {
            let system = first(labels, &["messaging_system"]);
            let (to, ns) = destination(label(labels, "server_address"), if system.is_empty() { "queue" } else { system });
            (to, ns, "queue", !label(labels, "error_type").is_empty())
        } else {
            // HTTP e gRPC de cliente só para fora do cluster: dentro, a ligação vem do grafo,
            // do lado de quem atende, e não se conta duas vezes.
            let host = label(labels, "server_address");
            if host.is_empty() || internal(host) {
                continue;
            }
            (host.to_ascii_lowercase(), None, "external", if rpc { grpc_error(labels, true) } else { http_error(labels, true) })
        };
        let to_application = to_namespace.clone();
        out.edges.entry(Edge { from: me, to_service: to, to_namespace, to_application, kind }).or_default().add(&w, error);
    }
    // O grafo de serviços, do lado de quem atende: as chamadas e o tempo pelo histograma do
    // servidor, os erros pelo contador de falhas (que o lado de quem chama também conta: os
    // erros nunca passam das chamadas).
    for ((name, labels), h) in &now.histograms {
        if name != GRAPH_SERVER {
            continue;
        }
        let w = window(h, before.histograms.get(&(name.clone(), labels.clone())));
        if w.count <= 0.0 {
            continue;
        }
        let resolve = |service: &str, ns_key: &str| -> Who {
            let namespace = label(labels, ns_key);
            known.get(&(service.to_string(), namespace.to_string())).cloned()
                .unwrap_or_else(|| Who { service: service.to_string(), namespace: namespace.to_string(), application: namespace.to_string() })
        };
        let (client, server) = (label(labels, "client"), label(labels, "server"));
        if client.is_empty() || server.is_empty() {
            continue;
        }
        let from = resolve(client, "client_service_namespace");
        let to = resolve(server, "server_service_namespace");
        if from == to || !watched(apm, &to.namespace) {
            continue;
        }
        let failed_key = (GRAPH_FAILED.to_string(), labels.clone());
        let failed = now.counters.get(&failed_key).map(|v| counter_window(*v, before.counters.get(&failed_key).copied())).unwrap_or(0.0);
        let totals = out.edges.entry(Edge { from, to_service: to.service, to_namespace: Some(to.namespace), to_application: Some(to.application), kind: "service" }).or_default();
        totals.add(&w, false);
        totals.errors += failed;
    }
    out.red.retain(|_, t| t.calls >= 0.5);
    out.edges.retain(|_, t| t.calls >= 0.5);
    out
}

fn who_json(w: &Who) -> String {
    let mut o = Object::new();
    o.str("service", &w.service).str("namespace", &w.namespace).str("application", &w.application);
    o.finish()
}

fn head(o: &mut Object, kind: &str, id: &str, apm: &Apm, at: SystemTime, window: u64) {
    o.str("type", kind).uint("schema_version", 1).str("resource_id", id).str("observed_at", &rfc3339(at))
        .uint("ttl_seconds", apm.every * 3).uint("window_seconds", window).str("cluster", &apm.cluster);
}

/// Os fatos de uma janela: um `apm.red` por serviço, rota e método, e um `apm.edge` por ligação.
pub(crate) fn facts(apm: &Apm, w: &Windowed, at: SystemTime, window: u64) -> Vec<String> {
    let mut out = Vec::new();
    for ((who, route, method), totals) in &w.red {
        let mut o = Object::new();
        head(&mut o, "apm.red", &format!("apm:{}:{}/{}", apm.cluster, who.namespace, who.service), apm, at, window);
        o.str("namespace", &who.namespace).str("application", &who.application).str("service", &who.service).str("kind", "service")
            .str("route", route);
        match method {
            Some(m) => o.str("method", m),
            None => o.raw("method", "null"),
        };
        totals.put(&mut o);
        out.push(o.finish());
    }
    for (edge, totals) in &w.edges {
        let to_id = match &edge.to_namespace {
            Some(ns) => format!("{ns}/{}", edge.to_service),
            None => edge.to_service.clone(),
        };
        let mut o = Object::new();
        head(&mut o, "apm.edge", &format!("apm-edge:{}:{}/{}->{to_id}", apm.cluster, edge.from.namespace, edge.from.service), apm, at, window);
        let mut to = Object::new();
        to.str("service", &edge.to_service);
        if let Some(ns) = &edge.to_namespace {
            to.str("namespace", ns);
        }
        if let Some(app) = &edge.to_application {
            to.str("application", app);
        }
        to.str("kind", edge.kind);
        o.raw("from", &who_json(&edge.from)).raw("to", &to.finish());
        totals.put(&mut o);
        out.push(o.finish());
    }
    out
}

/// Os serviços que têm série de aplicação nesta leitura, os deste nó.
fn local_services(s: &Scrape, part_of: &mut dyn PartOf) -> std::collections::BTreeSet<(String, String)> {
    s.histograms.keys().filter(|(name, _)| SERVER.contains(&name.as_str()) || CLIENT_HTTP.contains(&name.as_str()) || name == CLIENT_DB || CLIENT_QUEUE.contains(&name.as_str()))
        .filter_map(|(_, labels)| who(labels, part_of)).map(|w| (w.namespace, w.service)).collect()
}

/// A API do cluster pela conta de serviço do pod, quando o coletor roda dentro de um.
pub(crate) fn in_cluster(apm: &Apm) -> Option<Kubernetes> {
    let account = std::path::Path::new(crate::config::SERVICE_ACCOUNT);
    account.join("token").exists().then(|| Kubernetes {
        every: 0,
        api: "https://kubernetes.default.svc".into(),
        token_file: Some(account.join("token")),
        ca_file: Some(account.join("ca.crt")),
        namespaces: Vec::new(),
        cluster: apm.cluster.clone(),
        input: apm.input.clone(),
        logs: Vec::new(),
    })
}

/// Quem lê o Beyla a cada ciclo e guarda a leitura anterior.
pub(crate) struct Monitor {
    apm: Apm,
    agent: ureq::Agent,
    before: Option<(Scrape, SystemTime)>,
    part_of: Box<dyn PartOf + Send>,
    log: Arc<dyn Fn(&str) + Send + Sync>,
    said: Option<String>,
    /// Os serviços (namespace, nome) vistos neste nó na última leitura: o perfil de um serviço
    /// que não roda aqui não se abre aqui.
    pub(crate) local: Arc<std::sync::Mutex<std::collections::BTreeSet<(String, String)>>>,
}

impl Monitor {
    pub(crate) fn new(apm: Apm, cluster: Option<Kubernetes>, log: Arc<dyn Fn(&str) + Send + Sync>) -> Monitor {
        let ua = concat!("vigia-coletor/", env!("CARGO_PKG_VERSION"));
        let agent = ureq::AgentBuilder::new().timeout_connect(REQUEST).timeout(REQUEST).user_agent(ua).build();
        let part_of: Box<dyn PartOf + Send> = match cluster.as_ref().and_then(|k| Workloads::new(k, log.clone())) {
            Some(w) => Box::new(w),
            None => Box::new(NoCluster),
        };
        Monitor { apm, agent, before: None, part_of, log, said: None, local: Arc::default() }
    }

    fn read(&self) -> Result<String, String> {
        let response = self.agent.get(&self.apm.metrics_url).call().map_err(|e| e.to_string())?;
        let mut body = String::new();
        response.into_reader().take(MAX_BODY).read_to_string(&mut body).map_err(|e| e.to_string())?;
        Ok(body)
    }

    /// Um ciclo: lê, tira a janela contra a leitura anterior e emite os fatos. A primeira só
    /// serve de base; uma leitura que falha é dita uma vez por motivo, e a anterior fica.
    pub(crate) fn cycle(&mut self, at: SystemTime, emit: &mut dyn FnMut(String)) {
        let text = match self.read() {
            Ok(text) => text,
            Err(e) => {
                let why = format!("apm: {} could not be read ({e}); is Beyla running beside the collector?", self.apm.metrics_url);
                if self.said.as_deref() != Some(why.as_str()) {
                    (self.log)(&why);
                    self.said = Some(why);
                }
                return;
            }
        };
        if self.said.take().is_some() {
            (self.log)(&format!("apm: {} answers again", self.apm.metrics_url));
        }
        let now = Scrape::of(expo::parse(&text));
        let seen = local_services(&now, self.part_of.as_mut());
        *self.local.lock().unwrap_or_else(|e| e.into_inner()) = seen;
        if let Some((before, then)) = &self.before {
            let window = at.duration_since(*then).map(|d| d.as_secs_f64().round() as u64).unwrap_or(self.apm.every).max(1);
            let w = aggregate(&self.apm, &now, before, self.part_of.as_mut());
            for fact in facts(&self.apm, &w, at, window) {
                emit(fact);
            }
        }
        self.before = Some((now, at));
    }
}

#[cfg(test)]
mod tests;
