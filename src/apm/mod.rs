//! As aplicações vistas sem instrumentar: o Beyla (eBPF, ao lado do coletor) mede as chamadas
//! que entram e saem de cada processo e expõe métricas Prometheus em `127.0.0.1`; o coletor lê
//! esse endpoint a cada `apm.every`, tira a diferença entre duas leituras e manda, por janela:
//!
//! - `apm.red`: por serviço, rota e método, do lado de quem atende (`http_server_*`,
//!   `rpc_server_*`): chamadas, erros, soma dos tempos e as faixas da janela;
//! - `apm.edge`: por ligação, do lado de quem chama: as chamadas de cliente (HTTP, gRPC, banco,
//!   fila) com o destino resolvido pela API do cluster até a carga que atende (`peers`); o que
//!   não é do cluster vai como `external`. O grafo de serviços do Beyla 2.x
//!   (`traces_service_graph_*`, do lado de quem atende) entra só nas ligações que as chamadas de
//!   cliente não deram (o Beyla 3 não o expõe pelo Prometheus).
//!
//! A primeira leitura só serve de base. Um contador que volta para trás (o Beyla reiniciou)
//! conta do zero; uma série nova conta inteira; uma que some é esquecida. Nunca sai corpo,
//! cabeçalho, parâmetro ou valor de SQL: o Beyla não os põe nas métricas, e a rota é
//! generalizada de novo aqui (`route`).

pub(crate) mod containers;
pub(crate) mod expo;
pub(crate) mod health;
pub(crate) mod peers;
pub(crate) mod preflight;
pub(crate) mod processes;
pub(crate) mod profile;
pub(crate) mod route;

use crate::checks::number;
use crate::config::{Apm, Kubernetes};
use crate::event::rfc3339;
use crate::json::Object;
use expo::Line;
use peers::{Directory, Peer};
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
/// De quanto em quanto tempo se relê a lista de pods e Services que resolve os destinos.
const PEERS_TTL: Duration = Duration::from_secs(120);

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

impl Who {
    /// Um contêiner numa máquina: o serviço pelo nome dele, e a aplicação pelo projeto do
    /// Compose, quando é de um.
    fn rename(&mut self, named: Option<containers::Named>) {
        if let Some(n) = named {
            self.service = n.service;
            if let Some(a) = n.application {
                self.application = a;
            }
        }
    }
}

/// O que se lê do cluster: o rótulo `app.kubernetes.io/part-of` de uma carga, quando o Beyla
/// não o deu, e para quem vai o endereço de uma chamada de cliente.
pub(crate) trait PartOf {
    fn part_of(&mut self, namespace: &str, kind: &str, name: &str) -> Option<String>;

    /// O destino `host` (na porta `port`) de uma chamada de um processo do namespace `namespace`;
    /// `system`, o sistema de um banco ou fila (`redis`).
    fn peer(&mut self, _namespace: &str, _host: &str, _port: Option<u16>, _system: Option<&str>) -> Peer {
        Peer::Unknown
    }

    /// Numa máquina fora do Kubernetes (`Machine`): o nome dela e a aplicação de todos os
    /// serviços dela. Lá não há namespace, e um destino que não se resolve fica pelo endereço.
    fn machine(&self) -> Option<(&str, &str)> {
        None
    }

    /// Numa máquina com `apm.include_containers = docker`: onde roda o processo de uma série.
    fn container(&mut self, _labels: &BTreeMap<String, String>) -> Seen {
        Seen::Host
    }

    /// Numa máquina com `apm.include_containers = docker`: o contêiner que publica a porta.
    fn published(&mut self, _port: u16) -> Option<containers::Named> {
        None
    }

    /// Numa máquina com `apm.include_containers = docker`: o contêiner que um serviço da
    /// aplicação `application` chama por `host` (o serviço do Compose, o nome do contêiner).
    fn called(&mut self, _application: &str, _host: &str) -> Option<containers::Named> {
        None
    }

    /// Os fatos de mais a mandar neste ciclo, além das janelas (`apm.nodeports` no cluster).
    fn more_facts(&mut self, _apm: &Apm, _at: SystemTime) -> Vec<String> {
        Vec::new()
    }

    /// O que houver para dizer no log, uma vez.
    fn said(&mut self) -> Option<String> {
        None
    }
}

/// Onde roda o processo de uma série numa máquina com `apm.include_containers = docker`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Seen {
    /// Na máquina: o serviço que o Beyla deu.
    Host,
    /// Num pod de um cluster da máquina: fica de fora.
    Skip,
    /// Num contêiner fora do Kubernetes: o serviço é o nome dele, e a aplicação o projeto do
    /// Compose, quando é de um.
    Named(containers::Named),
}

/// Uma máquina Linux comum com o Beyla ao lado, sem cluster: o serviço é o `service_name` do
/// Beyla (o processo, ou o `OTEL_SERVICE_NAME` dele), o namespace fica vazio, a aplicação é o
/// nome da máquina (ou `apm.application`), e o destino de uma chamada fica como `host:porta`
/// (o loopback com o nome da máquina: `localhost:6379` de duas máquinas não é o mesmo nó).
pub(crate) struct Machine {
    pub name: String,
    pub application: String,
    /// Com `apm.include_containers = docker`: onde roda cada processo e o nome dos contêineres.
    pub containers: Option<containers::Containers>,
    told: bool,
    /// O estado do Docker dito por último (`apm.docker`), e quando; e onde está a configuração
    /// do Beyla da máquina (`None` nos testes que não a leem).
    docker_said: Option<(Instant, String)>,
    beyla_config: Option<std::path::PathBuf>,
}

/// Onde o instalador do vigia põe a configuração do Beyla de uma máquina.
pub(crate) const BEYLA_CONFIG: &str = "/etc/vigia-beyla.yaml";
/// De quanto em quanto tempo o estado do Docker (`apm.docker`) é dito, se não mudou.
const DOCKER_EVERY: Duration = Duration::from_secs(600);

/// A configuração do Beyla deixa ver os processos em contêineres? Não, enquanto tem a entrada
/// `containers_only: true` entre o que deixa de fora (a de omissão, que o instalador tira com
/// Docker).
pub(crate) fn beyla_sees_containers(yaml: &str) -> bool {
    !yaml.lines().map(|l| l.split('#').next().unwrap_or("").trim()).any(|l| l.replace(' ', "") == "containers_only:true")
}

/// O que a tela mostra do Docker numa máquina: `ok`, ou o que falta, em português.
pub(crate) fn docker_status(mode: &str, access: &crate::docker::Access, beyla_sees: Option<bool>) -> String {
    use crate::docker::Access;
    match (mode, access) {
        ("docker", Access::Denied) => "sem acesso ao Docker: reinstale com Docker".into(),
        ("docker", Access::Absent) => "sem Docker nesta máquina".into(),
        ("docker", Access::Failed(e)) => format!("o Docker não respondeu: {e}"),
        ("docker" | "yes", _) if beyla_sees == Some(false) => "o Beyla não vê os contêineres: reinstale com Docker".into(),
        _ => "ok".into(),
    }
}

/// Um host é o loopback?
fn loopback(host: &str) -> bool {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    bare == "localhost" || bare.ends_with(".localhost") || bare.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

impl Machine {
    pub(crate) fn new(apm: &Apm) -> Machine {
        let name = preflight::hostname();
        let containers = apm.docker_only.then(|| containers::Containers::new(std::path::Path::new("/proc"), &apm.docker_socket));
        Machine { application: apm.application.clone().unwrap_or_else(|| name.clone()), name, containers, told: false, docker_said: None, beyla_config: Some(BEYLA_CONFIG.into()) }
    }

    /// Só o nome e a aplicação, sem os contêineres.
    pub(crate) fn plain(name: &str, application: &str) -> Machine {
        Machine { name: name.to_string(), application: application.to_string(), containers: None, told: false, docker_said: None, beyla_config: None }
    }

    /// O fato `apm.docker`: se há Docker, se o coletor fala com ele, se o Beyla vê os
    /// contêineres, e o que falta para incluí-los, numa frase que a tela mostra.
    fn docker_fact(&mut self, apm: &Apm, at: SystemTime) -> Option<String> {
        let access = match self.containers.as_mut() {
            Some(c) => {
                c.touch();
                c.access.clone()
            }
            None => match crate::docker::ask(&apm.docker_socket, "/_ping") {
                Ok(_) => crate::docker::Access::Ok,
                Err(a) => a,
            },
        };
        let listed = self.containers.as_ref().filter(|_| access == crate::docker::Access::Ok).map(|c| c.listed);
        let beyla = self.beyla_config.as_ref().and_then(|p| std::fs::read_to_string(p).ok()).map(|t| beyla_sees_containers(&t));
        let mode = if apm.docker_only { "docker" } else if apm.include_containers { "yes" } else { "no" };
        let status = docker_status(mode, &access, beyla);
        let mut o = Object::new();
        o.str("type", "apm.docker").uint("schema_version", 1).str("resource_id", &format!("apm-docker:{}", apm.cluster)).str("observed_at", &rfc3339(at))
            .uint("ttl_seconds", DOCKER_EVERY.as_secs() * 3).str("cluster", &apm.cluster).str("node", &self.name).str("mode", mode)
            .raw("present", if access == crate::docker::Access::Absent { "false" } else { "true" }).str("docker", access.word());
        if let crate::docker::Access::Failed(e) = &access {
            o.str("docker_error", e);
        }
        o.raw("beyla_sees_containers", match beyla { Some(true) => "true", Some(false) => "false", None => "null" });
        match listed {
            Some(n) => o.uint("containers", n as u64),
            None => o.raw("containers", "null"),
        };
        o.raw("ok", if status == "ok" { "true" } else { "false" }).str("status", &status);
        // Dito ao mudar, e de 10 em 10 minutos.
        let key = format!("{mode} {} {beyla:?} {listed:?} {status}", access.word());
        if self.docker_said.as_ref().is_some_and(|(when, k)| *k == key && when.elapsed() < DOCKER_EVERY) {
            return None;
        }
        self.docker_said = Some((Instant::now(), key));
        Some(o.finish())
    }

    /// O host é esta máquina: o loopback ou o nome dela.
    fn local(&self, host: &str) -> bool {
        let host = host.trim().trim_end_matches('.');
        loopback(&host.to_ascii_lowercase()) || host.eq_ignore_ascii_case(&self.name)
    }

    /// O destino pelo endereço: `host:porta`, ou só o host sem porta.
    fn address(&self, host: &str, port: Option<u16>) -> String {
        let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        let host = if loopback(&host) { self.name.to_ascii_lowercase() } else { host };
        match port {
            Some(p) => format!("{host}:{p}"),
            None => host,
        }
    }
}

impl PartOf for Machine {
    fn part_of(&mut self, _: &str, _: &str, _: &str) -> Option<String> {
        None
    }

    fn more_facts(&mut self, apm: &Apm, at: SystemTime) -> Vec<String> {
        self.docker_fact(apm, at).into_iter().collect()
    }

    fn machine(&self) -> Option<(&str, &str)> {
        Some((&self.name, &self.application))
    }

    fn container(&mut self, labels: &BTreeMap<String, String>) -> Seen {
        let Some(c) = self.containers.as_mut() else { return Seen::Host };
        if let Some(pid) = containers::pid_of(labels) {
            return match c.place_of(pid) {
                containers::Place::Host => Seen::Host,
                containers::Place::Pod => Seen::Skip,
                containers::Place::Container(id) => Seen::Named(c.name(&id)),
            };
        }
        // Sem o pid: o Beyla com os contêineres à vista dá o contêiner pelo nome (e às vezes
        // pelo id). Um pod fica de fora; um nome que o Docker não conhece também.
        if labels.iter().any(|(k, v)| k.starts_with("k8s_") && !v.is_empty()) {
            return Seen::Skip;
        }
        if let Some(id) = labels.get("container_id").and_then(|v| crate::docker::hex_id(v)) {
            return Seen::Named(c.name(&id));
        }
        match labels.get("container_name").map(|n| n.trim_start_matches('/')).filter(|n| !n.is_empty()) {
            Some(name) => c.by_name(name).map(Seen::Named).unwrap_or(Seen::Skip),
            None if contained(labels) => Seen::Skip,
            None => Seen::Host,
        }
    }

    fn published(&mut self, port: u16) -> Option<containers::Named> {
        self.containers.as_mut()?.published(port)
    }

    fn called(&mut self, application: &str, host: &str) -> Option<containers::Named> {
        self.containers.as_mut()?.called(application, host)
    }

    fn said(&mut self) -> Option<String> {
        let why = self.containers.as_ref()?.said.clone();
        match why {
            Some(w) if !self.told => {
                self.told = true;
                Some(w)
            }
            Some(_) => None,
            None => {
                self.told = false;
                None
            }
        }
    }
}

/// Sem API do cluster: a aplicação é o namespace, e só `localhost` se resolve.
pub(crate) struct NoCluster;

impl PartOf for NoCluster {
    fn part_of(&mut self, _: &str, _: &str, _: &str) -> Option<String> {
        None
    }

    fn peer(&mut self, namespace: &str, host: &str, port: Option<u16>, system: Option<&str>) -> Peer {
        Directory::default().resolve(namespace, host, port, system)
    }
}

/// O rótulo lido pela API do cluster, guardado por 10 minutos (também quando não há).
pub(crate) struct Workloads {
    api: crate::kubernetes::Api,
    cache: HashMap<(String, String, String), (Instant, Option<String>)>,
    /// Os pods e Services do cluster, e quando foram lidos.
    directory: Option<(Instant, Directory)>,
    /// Os nós do cluster, lidos com a lista de pods e Services; e se ainda não foram ditos.
    nodes: Vec<(String, Vec<String>)>,
    nodes_new: bool,
    log: Arc<dyn Fn(&str) + Send + Sync>,
    said: bool,
    said_peers: bool,
    said_slices: bool,
}

impl Workloads {
    pub(crate) fn new(k: &Kubernetes, log: Arc<dyn Fn(&str) + Send + Sync>) -> Option<Workloads> {
        match crate::kubernetes::Api::new(k) {
            Ok(api) => Some(Workloads { api, cache: HashMap::new(), directory: None, nodes: Vec::new(), nodes_new: false, log, said: false, said_peers: false, said_slices: false }),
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

    fn peer(&mut self, namespace: &str, host: &str, port: Option<u16>, system: Option<&str>) -> Peer {
        self.refresh();
        self.directory.as_ref().map(|(_, d)| d.resolve(namespace, host, port, system)).unwrap_or(Peer::Unknown)
    }

    fn more_facts(&mut self, apm: &Apm, at: SystemTime) -> Vec<String> {
        self.refresh();
        if !self.nodes_new {
            return Vec::new();
        }
        self.nodes_new = false;
        let Some((_, d)) = &self.directory else { return Vec::new() };
        vec![nodeports_fact(apm, at, &self.nodes, &d.node_ports())]
    }
}

impl Workloads {
    /// Relê os pods, os Services, as EndpointSlices e os nós, a cada `PEERS_TTL`.
    fn refresh(&mut self) {
        if self.directory.as_ref().is_none_or(|(at, _)| at.elapsed() >= PEERS_TTL) {
            let deadline = Instant::now() + Duration::from_secs(20);
            let read = self.api.list("/api/v1/pods?fieldSelector=status.phase%3DRunning", deadline)
                .and_then(|pods| Ok((pods, self.api.list("/api/v1/services", deadline)?)));
            match read {
                Ok((pods, services)) => {
                    // As EndpointSlices dizem que pod atende que porta; sem elas (um papel antigo,
                    // sem a permissão), resolve-se pelo seletor e pelas portas dos contêineres.
                    let slices = match self.api.list("/apis/discovery.k8s.io/v1/endpointslices", deadline) {
                        Ok(slices) => slices,
                        Err(e) => {
                            if !self.said_slices {
                                (self.log)(&format!("apm: the endpointslices of the cluster could not be listed ({e:?}); a Service is resolved by its selector only"));
                                self.said_slices = true;
                            }
                            Vec::new()
                        }
                    };
                    if self.said_peers {
                        (self.log)("apm: the pods and services are read again; calls inside the cluster become edges");
                        self.said_peers = false;
                    }
                    self.directory = Some((Instant::now(), Directory::of(&pods, &services, &slices)));
                    // Os nós, para as NodePorts: sem eles (um papel antigo), nada se diz delas.
                    if let Ok(list) = self.api.list("/api/v1/nodes", deadline) {
                        (self.nodes, self.nodes_new) = (peers::nodes(&list), true);
                    }
                }
                Err(e) => {
                    if !self.said_peers {
                        (self.log)(&format!("apm: the pods and services of the cluster could not be listed ({e:?}); calls inside the cluster give no edge until they can"));
                        self.said_peers = true;
                    }
                    // Tenta de novo no próximo prazo, com o que já se sabia.
                    let old = self.directory.take().map(|(_, d)| d).unwrap_or_default();
                    self.directory = Some((Instant::now(), old));
                }
            }
        }
    }
}

/// Quantos nós, endereços de um nó e NodePorts vão no fato `apm.nodeports`, no máximo.
pub(crate) const MAX_NODES: usize = 50;
pub(crate) const MAX_NODE_ADDRESSES: usize = 8;
pub(crate) const MAX_NODE_PORTS: usize = 200;

/// O fato `apm.nodeports`: os nós do cluster e cada NodePort com o Service e a carga que a
/// atende, para o vigia ligar a chamada de uma máquina a `nó:porta` ao serviço do cluster.
pub(crate) fn nodeports_fact(apm: &Apm, at: SystemTime, nodes: &[(String, Vec<String>)], ports: &[peers::NodePort]) -> String {
    let nodes: Vec<String> = nodes.iter().take(MAX_NODES).map(|(name, addresses)| {
        let list: Vec<String> = addresses.iter().take(MAX_NODE_ADDRESSES).map(|a| { let mut s = String::new(); crate::json::text(&mut s, a); s }).collect();
        let mut o = Object::new();
        o.str("name", name).raw("addresses", &format!("[{}]", list.join(",")));
        o.finish()
    }).collect();
    let ports: Vec<String> = ports.iter().take(MAX_NODE_PORTS).map(|p| {
        let mut o = Object::new();
        o.uint("port", u64::from(p.port)).str("protocol", "TCP").str("namespace", &p.namespace).str("service", &p.service);
        if let Some(t) = &p.target {
            o.str("workload_namespace", &t.namespace).str("workload", &t.name);
        }
        o.finish()
    }).collect();
    let mut o = Object::new();
    o.str("type", "apm.nodeports").uint("schema_version", 1).str("resource_id", &format!("apm-nodeports:{}", apm.cluster))
        .str("observed_at", &rfc3339(at)).uint("ttl_seconds", PEERS_TTL.as_secs() * 3).str("cluster", &apm.cluster)
        .raw("nodes", &format!("[{}]", nodes.join(","))).raw("ports", &format!("[{}]", ports.join(",")));
    o.finish()
}

fn label<'a>(labels: &'a BTreeMap<String, String>, name: &str) -> &'a str {
    labels.get(name).map(String::as_str).unwrap_or("")
}

fn first<'a>(labels: &'a BTreeMap<String, String>, names: &[&str]) -> &'a str {
    names.iter().map(|n| label(labels, n)).find(|v| !v.is_empty()).unwrap_or("")
}

/// A série é de um processo em contêiner (rótulo `k8s_*` ou `container_*` com valor)?
fn contained(labels: &BTreeMap<String, String>) -> bool {
    labels.iter().any(|(k, v)| !v.is_empty() && (k.starts_with("k8s_") || k.starts_with("container_")))
}

/// Quem é o serviço de uma série das métricas de aplicação.
fn who(labels: &BTreeMap<String, String>, part_of: &mut dyn PartOf) -> Option<Who> {
    if let Some((_, application)) = part_of.machine() {
        let service = label(labels, "service_name");
        return (!service.is_empty()).then(|| Who { service: service.to_string(), namespace: String::new(), application: application.to_string() });
    }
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
pub(crate) fn aggregate(apm: &Apm, now: &Scrape, before: &Scrape, cluster: &mut dyn PartOf) -> Windowed {
    let mut out = Windowed::default();
    // Numa máquina sem cluster os namespaces não existem: tudo o que o Beyla mede é observado.
    let on_machine = cluster.machine().map(|(name, application)| Machine::plain(name, application));
    let observed = |apm: &Apm, namespace: &str| on_machine.is_some() || watched(apm, namespace);
    // Quem é cada serviço pelo nome que o Beyla dá no grafo (`service_name` e
    // `service_namespace`), e pela carga (namespace e nome): a carga, o namespace e a aplicação.
    let mut known: HashMap<(String, String), Who> = HashMap::new();
    let mut by_workload: HashMap<(String, String), Who> = HashMap::new();
    for (name, labels) in now.histograms.keys() {
        if !(SERVER.contains(&name.as_str()) || CLIENT_HTTP.contains(&name.as_str()) || name == CLIENT_DB || CLIENT_QUEUE.contains(&name.as_str())) {
            continue;
        }
        let Some(renamed) = machine_place(apm, on_machine.is_some(), labels, cluster) else { continue };
        if let Some(mut me) = who(labels, cluster) {
            me.rename(renamed);
            known.entry((label(labels, "service_name").to_string(), label(labels, "service_namespace").to_string())).or_insert_with(|| me.clone());
            by_workload.entry((me.namespace.clone(), me.service.clone())).or_insert(me);
        }
    }
    // A carga de destino como um serviço: a aplicação que as métricas dela dizem, senão o
    // rótulo part-of dela, senão o namespace.
    let target_who = |t: &peers::Target, cluster: &mut dyn PartOf| -> Who {
        by_workload.get(&(t.namespace.clone(), t.name.clone())).cloned().unwrap_or_else(|| {
            let application = (!t.kind.is_empty()).then(|| cluster.part_of(&t.namespace, t.kind, &t.name)).flatten().unwrap_or_else(|| t.namespace.clone());
            Who { service: t.name.clone(), namespace: t.namespace.clone(), application }
        })
    };
    for ((name, labels), h) in &now.histograms {
        let server = SERVER.contains(&name.as_str());
        let client_http = CLIENT_HTTP.contains(&name.as_str());
        let db = name == CLIENT_DB;
        let queue = CLIENT_QUEUE.contains(&name.as_str());
        if !(server || client_http || db || queue) {
            continue;
        }
        let Some(renamed) = machine_place(apm, on_machine.is_some(), labels, cluster) else { continue };
        let Some(mut me) = who(labels, cluster) else { continue };
        me.rename(renamed);
        if !observed(apm, &me.namespace) {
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
        let host = label(labels, "server_address");
        let (kind, error) = if db {
            ("database", !label(labels, "error_type").is_empty())
        } else if queue {
            ("queue", !label(labels, "error_type").is_empty())
        } else {
            ("service", if rpc { grpc_error(labels, true) } else { http_error(labels, true) })
        };
        let port = label(labels, "server_port").parse::<u16>().ok().filter(|p| *p > 0);
        let system = if db { first(labels, &["db_system_name", "db_system"]) } else if queue { first(labels, &["messaging_system"]) } else { "" };
        let system_node = |me: Who| Edge { from: me, to_service: if system.is_empty() { kind.to_string() } else { system.to_string() }, to_namespace: None, to_application: None, kind };
        // Numa máquina sem cluster: o destino pelo endereço, o de fora como `external`.
        if let Some(m) = &on_machine {
            let edge = if host.is_empty() {
                if !(db || queue) {
                    continue;
                }
                system_node(me)
            } else if !(db || queue) && !internal(host) {
                Edge { from: me, to_service: host.to_ascii_lowercase(), to_namespace: None, to_application: None, kind: "external" }
            } else {
                // Uma porta da máquina que um contêiner publica, ou um contêiner chamado pelo
                // nome (o serviço do Compose): a ligação vai para ele.
                let to = match apm.docker_only {
                    true if m.local(host) => port.and_then(|p| cluster.published(p)),
                    true => cluster.called(&me.application, host),
                    false => None,
                };
                match to {
                    Some(n) => Edge { from: me, to_service: n.service, to_namespace: None, to_application: n.application, kind },
                    None => Edge { from: me, to_service: m.address(host, port), to_namespace: None, to_application: None, kind },
                }
            };
            out.edges.entry(edge).or_default().add(&w, error);
            continue;
        }
        let edge = match cluster.peer(&me.namespace, host, port, (!system.is_empty()).then_some(system)) {
            // O destino é uma carga do cluster: a ligação vai para ela (o próprio serviço não).
            Peer::Workload(t) if !(t.namespace == me.namespace && t.name == me.service) => {
                let to = target_who(&t, cluster);
                Edge { from: me, to_service: to.service, to_namespace: Some(to.namespace), to_application: Some(to.application), kind }
            }
            // O próprio pod ou a própria carga: um banco ou fila ao lado vira o sistema dele
            // (`redis`); HTTP e gRPC para si mesmo não são ligação.
            Peer::Local | Peer::Workload(_) if db || queue => system_node(me),
            Peer::Local | Peer::Workload(_) => continue,
            // Um Service cuja carga não se sabe: a ligação vai para o nome dele, com o tipo do
            // que se chamou; o Service com o nome do próprio serviço, num banco, é o sistema.
            Peer::Service(ns, name) => {
                if ns == me.namespace && name == me.service {
                    if db || queue { system_node(me) } else { continue }
                } else {
                    let to = target_who(&peers::Target { namespace: ns, name, kind: "" }, cluster);
                    Edge { from: me, to_service: to.service, to_namespace: Some(to.namespace), to_application: Some(to.application), kind }
                }
            }
            Peer::Unknown if db || queue => {
                let (to, ns) = destination(host, if system.is_empty() { kind } else { system });
                Edge { from: me, to_service: to, to_application: ns.clone(), to_namespace: ns, kind }
            }
            // HTTP e gRPC que não se resolvem: de fora do cluster, `external`; dentro, sem
            // ligação (um nome que a API não conhece não vira nó).
            Peer::Unknown => {
                if host.is_empty() || internal(host) {
                    continue;
                }
                Edge { from: me, to_service: host.to_ascii_lowercase(), to_namespace: None, to_application: None, kind: "external" }
            }
        };
        out.edges.entry(edge).or_default().add(&w, error);
    }
    // O grafo de serviços do Beyla 2.x, do lado de quem atende: as chamadas e o tempo pelo
    // histograma do servidor, os erros pelo contador de falhas (que o lado de quem chama também
    // conta: os erros nunca passam das chamadas). Só onde as chamadas de cliente não deram a
    // ligação: a mesma chamada não se conta duas vezes.
    let from_clients: std::collections::BTreeSet<(Who, String, Option<String>)> = out.edges.keys()
        .map(|e| (e.from.clone(), e.to_service.clone(), e.to_namespace.clone())).collect();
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
        if from == to || !observed(apm, &to.namespace) || from_clients.contains(&(from.clone(), to.service.clone(), Some(to.namespace.clone()))) {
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

/// Se uma série entra numa máquina, e com que nome: `None` fica de fora (um pod, ou um
/// contêiner sem `apm.include_containers`); `Some(Some(nome))` é um contêiner, pelo nome dele.
fn machine_place(apm: &Apm, on_machine: bool, labels: &BTreeMap<String, String>, cluster: &mut dyn PartOf) -> Option<Option<containers::Named>> {
    if !on_machine {
        return Some(None);
    }
    if apm.docker_only {
        return match cluster.container(labels) {
            Seen::Skip => None,
            Seen::Host => Some(None),
            Seen::Named(n) => Some(Some(n)),
        };
    }
    if !apm.include_containers && contained(labels) {
        return None;
    }
    Some(None)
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

/// Os serviços que têm série de aplicação nesta leitura, os deste nó, com o nome que os fatos
/// dão (o do contêiner, numa máquina com `apm.include_containers = docker`).
fn local_services(apm: &Apm, s: &Scrape, part_of: &mut dyn PartOf) -> std::collections::BTreeSet<(String, String)> {
    let on_machine = part_of.machine().is_some();
    s.histograms.keys().filter(|(name, _)| SERVER.contains(&name.as_str()) || CLIENT_HTTP.contains(&name.as_str()) || name == CLIENT_DB || CLIENT_QUEUE.contains(&name.as_str()))
        .filter_map(|(_, labels)| {
            let renamed = machine_place(apm, on_machine, labels, part_of)?;
            let mut w = who(labels, part_of)?;
            w.rename(renamed);
            Some((w.namespace, w.service))
        }).collect()
}

/// O serviço de cada processo que o Beyla vê, pelo pid do rótulo `instance`: o nome do
/// contêiner, com `apm.include_containers = docker`, senão o `service_name`.
fn services_by_pid(s: &Scrape, part_of: &mut dyn PartOf) -> BTreeMap<u32, String> {
    let mut out = BTreeMap::new();
    for (_, labels) in s.histograms.keys() {
        let Some(pid) = containers::pid_of(labels) else { continue };
        if out.contains_key(&pid) {
            continue;
        }
        let name = match part_of.container(labels) {
            Seen::Named(n) => n.service,
            Seen::Skip => continue,
            Seen::Host => label(labels, "service_name").to_string(),
        };
        if !name.is_empty() {
            out.insert(pid, name);
        }
    }
    out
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
    /// Como estão o Beyla e o perfilador, para o estado que o coletor diz ao vigia.
    pub(crate) health: Arc<health::Health>,
    /// Numa máquina: os processos que mais usam a CPU, para o perfil de qualquer um.
    top: Option<processes::Top>,
}

impl Monitor {
    pub(crate) fn new(apm: Apm, cluster: Option<Kubernetes>, log: Arc<dyn Fn(&str) + Send + Sync>) -> Monitor {
        let ua = concat!("vigia-coletor/", env!("CARGO_PKG_VERSION"));
        let agent = ureq::AgentBuilder::new().timeout_connect(REQUEST).timeout(REQUEST).user_agent(ua).build();
        // Sem cluster nenhum, uma máquina comum; com um cluster cuja API não se usa, a
        // aplicação é o namespace.
        let part_of: Box<dyn PartOf + Send> = match &cluster {
            None => Box::new(Machine::new(&apm)),
            Some(k) => match Workloads::new(k, log.clone()) {
                Some(w) => Box::new(w),
                None => Box::new(NoCluster),
            },
        };
        let health = Arc::new(health::Health::new(apm.profiles.is_some(), std::time::Instant::now()));
        let proc = std::path::Path::new("/proc");
        let top = (cluster.is_none() && proc.join("self").join("stat").exists()).then(|| processes::Top::new(proc));
        Monitor { apm, agent, before: None, part_of, log, said: None, local: Arc::default(), health, top }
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
                self.health.beyla(Err(format!("Beyla sem resposta em {} ({e})", self.apm.metrics_url)), std::time::Instant::now());
                let why = format!("apm: {} could not be read ({e}); is Beyla running beside the collector?", self.apm.metrics_url);
                if self.said.as_deref() != Some(why.as_str()) {
                    (self.log)(&why);
                    self.said = Some(why);
                }
                return;
            }
        };
        self.health.beyla(Ok(()), std::time::Instant::now());
        if self.said.take().is_some() {
            (self.log)(&format!("apm: {} answers again", self.apm.metrics_url));
        }
        let now = Scrape::of(expo::parse(&text));
        let seen = local_services(&self.apm, &now, self.part_of.as_mut());
        *self.local.lock().unwrap_or_else(|e| e.into_inner()) = seen;
        if let Some((before, then)) = &self.before {
            let window = at.duration_since(*then).map(|d| d.as_secs_f64().round() as u64).unwrap_or(self.apm.every).max(1);
            let w = aggregate(&self.apm, &now, before, self.part_of.as_mut());
            for fact in facts(&self.apm, &w, at, window) {
                emit(fact);
            }
        }
        for fact in self.part_of.more_facts(&self.apm, at) {
            emit(fact);
        }
        if let Some(why) = self.part_of.said() {
            (self.log)(&why);
        }
        if let (Some(top), Some((node, _))) = (self.top.as_mut(), self.part_of.machine()) {
            let busy = top.sample();
            if !busy.is_empty() {
                let node = node.to_string();
                let services = services_by_pid(&now, self.part_of.as_mut());
                emit(processes::fact(&self.apm.cluster, &node, self.apm.every * 3, at, &busy, &services));
            }
        }
        self.before = Some((now, at));
    }
}

#[cfg(test)]
mod tests;
