//! Para quem vai uma chamada de cliente: o `server_address` que o Beyla põe nas métricas de
//! quem chama, resolvido pela API do cluster até a carga (Deployment, StatefulSet, DaemonSet)
//! que atende.
//!
//! O Beyla 3 não dá o grafo de serviços pelo Prometheus (`traces_service_graph_*`): a ligação
//! entre dois serviços do cluster sai daqui, do lado de quem chama. O endereço pode ser o nome
//! de um Service (`frete`, `frete.loja`, `frete.loja.svc`, `frete.loja.svc.cluster.local`, do
//! cabeçalho Host ou do DNS que o processo consultou), o ClusterIP dele, o IP de um pod, ou o
//! nome de uma carga (o Beyla resolve o IP do pod para o nome do serviço dele). `localhost` é o
//! próprio pod. O Beyla também dá ao IP de quem atende o nome de serviço do pod (o rótulo
//! `app.kubernetes.io/name`), que num Helm chart é o mesmo em todas as cargas: quando o nome
//! pega mais de uma carga, escolhe a porta chamada (as EndpointSlices dizem que pod atende que
//! porta, também a que o contêiner não declara) e, num banco ou fila sem porta, o sistema
//! (`redis` → a carga com imagem de redis ou que atende 6379). Um Service que nada escolhe é a
//! ligação para o nome dele, nunca nada. O resto fica como antes: interno sem ligação, externo
//! como `external`.

use crate::json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};

/// Uma carga do cluster: o namespace, o nome e o recurso dela na API (`deployments`,
/// `statefulsets`, `daemonsets`; vazio para o que não é nenhum desses).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Target {
    pub namespace: String,
    pub name: String,
    pub kind: &'static str,
}

/// O que um endereço é.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Peer {
    /// O próprio pod (`localhost`, `127.0.0.1`, `::1`).
    Local,
    /// Uma carga do cluster.
    Workload(Target),
    /// Um Service (namespace, nome) cuja carga não se sabe: sem seletor, ou com pods de mais de
    /// uma carga e nada (porta, sistema do banco) que escolha uma. A ligação vai para o nome dele.
    Service(String, String),
    /// Não se sabe: um IP que não é de pod nem de Service, um nome de fora, um ExternalName.
    Unknown,
}

/// A carga dona de um pod: o Deployment pelo ReplicaSet (`<deployment>-<pod-template-hash>`),
/// o StatefulSet, o DaemonSet; de outro dono (Job, ...), o nome dele; sem dono, o pod.
pub(crate) fn owner(pod: &Value) -> Option<Target> {
    let meta = pod.get("metadata");
    let namespace = meta.get("namespace").text()?.to_string();
    let refs = meta.get("ownerReferences").items();
    let owner = refs.iter().find(|o| o.get("controller").bool() == Some(true)).or_else(|| refs.first());
    let Some(owner) = owner else {
        return Some(Target { namespace, name: meta.get("name").text()?.to_string(), kind: "" });
    };
    let name = owner.get("name").text()?;
    let (name, kind) = match owner.get("kind").text() {
        Some("ReplicaSet") => {
            let hash = meta.get("labels").get("pod-template-hash").text().unwrap_or("");
            match name.strip_suffix(hash).and_then(|n| n.strip_suffix('-')).filter(|_| !hash.is_empty()) {
                Some(deployment) => (deployment, "deployments"),
                None => (name, ""),
            }
        }
        Some("StatefulSet") => (name, "statefulsets"),
        Some("DaemonSet") => (name, "daemonsets"),
        _ => (name, ""),
    };
    Some(Target { namespace, name: name.to_string(), kind })
}

/// O que identifica quem atende um sistema de banco ou fila (o `db_system_name` ou
/// `messaging_system` do Beyla): as portas de costume e pedaços do nome da imagem.
fn system(name: &str) -> Option<(&'static [u16], &'static [&'static str])> {
    Some(match name.to_ascii_lowercase().as_str() {
        "redis" | "valkey" => (&[6379, 6380, 26379], &["redis", "valkey", "keydb", "dragonfly"]),
        "postgresql" | "postgres" => (&[5432], &["postgres", "postgis", "timescale", "cockroach"]),
        "mysql" | "mariadb" => (&[3306], &["mysql", "mariadb", "percona"]),
        "mongodb" => (&[27017], &["mongo"]),
        "memcached" => (&[11211], &["memcached"]),
        "elasticsearch" | "opensearch" => (&[9200], &["elasticsearch", "opensearch"]),
        "cassandra" => (&[9042], &["cassandra", "scylla"]),
        "kafka" => (&[9092], &["kafka", "redpanda"]),
        "rabbitmq" => (&[5672], &["rabbitmq"]),
        "nats" => (&[4222], &["nats"]),
        _ => return None,
    })
}

/// Um Service: as cargas que ele pega (pelo seletor e pelas EndpointSlices), e por porta do
/// Service as que atendem nela.
#[derive(Debug, Default)]
struct Service {
    all: HashSet<Target>,
    by_port: HashMap<u16, HashSet<Target>>,
    /// ExternalName: um nome de fora com apelido no cluster.
    external: bool,
}

impl Service {
    /// A carga do Service: a única que ele pega; com mais de uma, a única que atende na porta
    /// chamada.
    fn target(&self, port: Option<u16>) -> Option<Target> {
        let one = |set: &HashSet<Target>| (set.len() == 1).then(|| set.iter().next().cloned()).flatten();
        one(&self.all).or_else(|| one(self.by_port.get(&port?)?))
    }
}

/// O que se sabe do cluster para resolver endereços, montado das listas de pods, Services e
/// EndpointSlices.
#[derive(Debug, Default)]
pub(crate) struct Directory {
    /// IP de pod → a carga; `None` quando o IP é de mais de uma (pods com `hostNetwork`).
    pods: HashMap<String, Option<Target>>,
    /// (namespace, Service) → as cargas que ele pega.
    services: HashMap<(String, String), Service>,
    /// ClusterIP → (namespace, Service).
    cluster_ips: HashMap<String, (String, String)>,
    /// (namespace, nome) das cargas com pod.
    workloads: HashMap<(String, String), Target>,
    /// (namespace, nome de serviço que o Beyla dá ao pod) → as cargas: o Beyla resolve o IP de
    /// quem atende para esse nome (a anotação `resource.opentelemetry.io/service.name`, senão o
    /// rótulo `app.kubernetes.io/name`), que pode ser o mesmo em todas as cargas de uma
    /// aplicação.
    names: HashMap<(String, String), HashSet<Target>>,
    /// As portas TCP em que cada carga atende: as dos contêineres e as das EndpointSlices.
    serves: HashMap<Target, HashSet<u16>>,
    /// As imagens dos contêineres de cada carga.
    images: HashMap<Target, HashSet<String>>,
    namespaces: HashSet<String>,
    /// As NodePorts: a porta nos nós, o Service (namespace, nome) e a porta dele.
    node_ports: Vec<(u16, String, String, u16)>,
}

/// Uma NodePort do cluster: a porta aberta em todos os nós, o Service dela e a carga que a
/// atende, quando uma só atende.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NodePort {
    pub port: u16,
    pub namespace: String,
    pub service: String,
    pub target: Option<Target>,
}

/// Os nós do cluster, da lista de `/api/v1/nodes`: o nome e os endereços (`status.addresses`:
/// InternalIP, ExternalIP, Hostname), cada um uma vez.
pub(crate) fn nodes(list: &[Value]) -> Vec<(String, Vec<String>)> {
    list.iter().filter_map(|n| {
        let name = n.get("metadata").get("name").text()?.to_string();
        let mut addresses: Vec<String> = Vec::new();
        for a in n.get("status").get("addresses").items() {
            if let Some(t) = a.get("address").text().filter(|t| !t.is_empty()) {
                if !addresses.iter().any(|x| x == t) {
                    addresses.push(t.to_string());
                }
            }
        }
        Some((name, addresses))
    }).collect()
}

fn tcp(port: &Value) -> bool {
    port.get("protocol").text().is_none_or(|p| p.eq_ignore_ascii_case("TCP"))
}

impl Directory {
    pub(crate) fn of(pods: &[Value], services: &[Value], slices: &[Value]) -> Directory {
        let mut d = Directory::default();
        // Os pods de cada namespace, com os rótulos, para casar com o seletor dos Services.
        let mut by_namespace: HashMap<String, Vec<(BTreeMap<String, String>, Vec<(u64, String)>, Target)>> = HashMap::new();
        for pod in pods {
            let Some(target) = owner(pod) else { continue };
            d.namespaces.insert(target.namespace.clone());
            d.workloads.entry((target.namespace.clone(), target.name.clone())).or_insert_with(|| target.clone());
            let meta = pod.get("metadata");
            let status = pod.get("status");
            let host_network = pod.get("spec").get("hostNetwork").bool() == Some(true);
            let mut ips: Vec<&str> = status.get("podIPs").items().iter().filter_map(|i| i.get("ip").text()).collect();
            ips.extend(status.get("podIP").text());
            for ip in ips {
                let slot = d.pods.entry(ip.to_string()).or_insert_with(|| Some(target.clone()));
                if host_network || slot.as_ref() != Some(&target) {
                    *slot = None;
                }
            }
            let labels: BTreeMap<String, String> = match meta.get("labels") {
                Value::Map(fields) => fields.iter().filter_map(|(k, v)| Some((k.clone(), v.text()?.to_string()))).collect(),
                _ => BTreeMap::new(),
            };
            let beyla_name = meta.get("annotations").get("resource.opentelemetry.io/service.name").text()
                .or_else(|| labels.get("app.kubernetes.io/name").map(String::as_str)).filter(|n| !n.is_empty());
            if let Some(name) = beyla_name {
                d.names.entry((target.namespace.clone(), name.to_ascii_lowercase())).or_default().insert(target.clone());
            }
            let containers = pod.get("spec").get("containers").items();
            let ports: Vec<(u64, String)> = containers.iter().flat_map(|c| c.get("ports").items()).filter(|p| tcp(p))
                .map(|p| (p.get("containerPort").number().unwrap_or(0.0) as u64, p.get("name").text().unwrap_or("").to_string())).collect();
            d.serves.entry(target.clone()).or_default().extend(ports.iter().filter_map(|(n, _)| u16::try_from(*n).ok()));
            d.images.entry(target.clone()).or_default().extend(containers.iter().filter_map(|c| c.get("image").text()).map(str::to_ascii_lowercase));
            by_namespace.entry(target.namespace.clone()).or_default().push((labels, ports, target));
        }
        // As EndpointSlices: por Service e nome de porta, as cargas por trás (pelo IP do pod); e
        // a porta em que cada uma atende, também a que o contêiner não declara.
        let mut sliced: HashMap<(String, String), HashMap<String, HashSet<Target>>> = HashMap::new();
        for slice in slices {
            let meta = slice.get("metadata");
            let (Some(namespace), Some(service)) = (meta.get("namespace").text(), meta.get("labels").get("kubernetes.io/service-name").text()) else { continue };
            let targets: Vec<Target> = slice.get("endpoints").items().iter()
                .filter(|e| e.get("conditions").get("terminating").bool() != Some(true))
                .flat_map(|e| e.get("addresses").items()).filter_map(|a| a.text())
                .filter_map(|ip| d.pods.get(ip).cloned().flatten()).collect();
            let by_name = sliced.entry((namespace.to_string(), service.to_string())).or_default();
            for port in slice.get("ports").items().into_iter().filter(|p| tcp(p)) {
                let name = port.get("name").text().unwrap_or("").to_string();
                by_name.entry(name).or_default().extend(targets.iter().cloned());
                if let Some(n) = port.get("port").number().and_then(|n| u16::try_from(n as u64).ok()) {
                    for t in &targets {
                        d.serves.entry(t.clone()).or_default().insert(n);
                    }
                }
            }
        }
        for svc in services {
            let meta = svc.get("metadata");
            let (Some(namespace), Some(name)) = (meta.get("namespace").text(), meta.get("name").text()) else { continue };
            d.namespaces.insert(namespace.to_string());
            let key = (namespace.to_string(), name.to_string());
            let spec = svc.get("spec");
            let selector: Vec<(String, String)> = match spec.get("selector") {
                Value::Map(fields) => fields.iter().filter_map(|(k, v)| Some((k.clone(), v.text()?.to_string()))).collect(),
                _ => Vec::new(),
            };
            let mut service = Service { external: spec.get("type").text() == Some("ExternalName"), ..Service::default() };
            let chosen: Vec<&(BTreeMap<String, String>, Vec<(u64, String)>, Target)> = if selector.is_empty() { Vec::new() } else {
                by_namespace.get(namespace).map(|pods| pods.iter()
                    .filter(|(labels, _, _)| selector.iter().all(|(k, v)| labels.get(k) == Some(v))).collect()).unwrap_or_default()
            };
            service.all = chosen.iter().map(|(_, _, t)| t.clone()).collect();
            let slices = sliced.get(&key);
            service.all.extend(slices.into_iter().flat_map(|s| s.values().flatten().cloned()));
            for p in spec.get("ports").items() {
                let Some(port) = p.get("port").number().map(|n| n as u16) else { continue };
                if let Some(node_port) = p.get("nodePort").number().filter(|n| *n > 0.0 && *n < 65536.0).filter(|_| tcp(p)) {
                    d.node_ports.push((node_port as u16, namespace.to_string(), name.to_string(), port));
                }
                let target_port = p.get("targetPort");
                let serves = |ports: &Vec<(u64, String)>| match (target_port.number(), target_port.text()) {
                    (Some(n), _) => ports.iter().any(|(c, _)| *c == n as u64),
                    (None, Some(name)) if !name.is_empty() => ports.iter().any(|(_, n)| n == name),
                    _ => ports.iter().any(|(c, _)| *c == port as u64),
                };
                let mut set: HashSet<Target> = chosen.iter().filter(|(_, ports, _)| serves(ports)).map(|(_, _, t)| t.clone()).collect();
                // A EndpointSlice diz quem atende na porta do Service pelo nome dela.
                set.extend(slices.and_then(|s| s.get(p.get("name").text().unwrap_or(""))).into_iter().flatten().cloned());
                service.by_port.insert(port, set);
            }
            let mut ips: Vec<&str> = spec.get("clusterIPs").items().iter().filter_map(|i| i.text()).collect();
            ips.extend(spec.get("clusterIP").text());
            for ip in ips.into_iter().filter(|ip| !ip.is_empty() && *ip != "None") {
                d.cluster_ips.insert(ip.to_string(), key.clone());
            }
            d.services.insert(key, service);
        }
        d
    }

    /// As NodePorts do cluster, cada uma com a carga que a atende quando uma só atende.
    pub(crate) fn node_ports(&self) -> Vec<NodePort> {
        let mut out: Vec<NodePort> = self.node_ports.iter().map(|(node_port, namespace, service, port)| {
            let target = self.services.get(&(namespace.clone(), service.clone())).and_then(|s| s.target(Some(*port)));
            NodePort { port: *node_port, namespace: namespace.clone(), service: service.clone(), target }
        }).collect();
        out.sort_by(|a, b| a.port.cmp(&b.port));
        out.dedup_by(|a, b| a.port == b.port);
        out
    }

    /// A carga atende o sistema `name`? Numa porta de costume dele ou com uma imagem dele;
    /// `None` quando o sistema não é conhecido.
    fn fits(&self, t: &Target, name: &str) -> Option<bool> {
        let (ports, images) = system(name)?;
        let port = self.serves.get(t).is_some_and(|s| ports.iter().any(|p| s.contains(p)));
        let image = self.images.get(t).is_some_and(|s| s.iter().any(|i| images.iter().any(|k| i.contains(k))));
        Some(port || image)
    }

    /// A única carga, entre as candidatas, que atende na porta chamada (quando se sabe e alguma
    /// atende); entre várias, a que atende o sistema do banco ou fila (quando se sabe qual é).
    fn pick(&self, candidates: &HashSet<Target>, port: Option<u16>, system: Option<&str>) -> Option<Target> {
        let mut set: Vec<&Target> = candidates.iter().collect();
        if let Some(p) = port {
            let on_port: Vec<&Target> = set.iter().copied().filter(|t| self.serves.get(*t).is_some_and(|s| s.contains(&p))).collect();
            // A porta é o que se viu; o sistema é o que o Beyla adivinhou do protocolo (às vezes
            // errado: redis na 6379 como postgresql). Uma só na porta é ela.
            if on_port.len() == 1 {
                return Some(on_port[0].clone());
            }
            if !on_port.is_empty() {
                set = on_port;
            }
        }
        if let Some(name) = system.filter(|n| self::system(n).is_some()) {
            set.retain(|t| self.fits(t, name) == Some(true));
        }
        (set.len() == 1).then(|| set[0].clone())
    }

    /// O nome ou ClusterIP de um Service: a carga dele, se é uma só (e, para um banco ou fila,
    /// atende o sistema); senão a que atende na porta ou o sistema entre as dele e as que o Beyla
    /// chama pelo mesmo nome; senão o próprio Service.
    fn through(&self, key: &(String, String), port: Option<u16>, system: Option<&str>) -> Peer {
        let Some(service) = self.services.get(key) else { return Peer::Unknown };
        if service.external {
            return Peer::Unknown;
        }
        let single = service.target(port);
        if let Some(t) = &single {
            if system.is_none_or(|s| self.fits(t, s) != Some(false)) {
                return Peer::Workload(t.clone());
            }
        }
        let mut candidates = service.all.clone();
        candidates.extend(self.workloads.get(key).cloned());
        candidates.extend(self.names.get(key).into_iter().flatten().cloned());
        match self.pick(&candidates, port, system).or(single) {
            Some(t) => Peer::Workload(t),
            None => Peer::Service(key.0.clone(), key.1.clone()),
        }
    }

    /// O que é `host` (na porta `port`, quando se sabe), chamado por um processo do namespace
    /// `namespace`; `system` é o sistema de um banco ou fila (`redis`, `postgresql`), que
    /// escolhe entre as cargas de um nome.
    pub(crate) fn resolve(&self, namespace: &str, host: &str, port: Option<u16>, system: Option<&str>) -> Peer {
        let host = host.trim().trim_end_matches('.').trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
        let system = system.filter(|s| !s.is_empty());
        if host.is_empty() {
            return Peer::Unknown;
        }
        if host == "localhost" || host.ends_with(".localhost") {
            return Peer::Local;
        }
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            if ip.is_loopback() {
                return Peer::Local;
            }
            let ip = ip.to_string();
            if let Some(Some(t)) = self.pods.get(&ip) {
                return Peer::Workload(t.clone());
            }
            return match self.cluster_ips.get(&ip) {
                Some(key) => self.through(key, port, system),
                None => Peer::Unknown,
            };
        }
        let parts: Vec<&str> = host.split('.').collect();
        let (name, ns) = match parts.as_slice() {
            [name] => (*name, namespace),
            [name, ns] if self.namespaces.contains(*ns) => (*name, *ns),
            [name, ns, "svc", rest @ ..] if rest.is_empty() || rest.last() == Some(&"local") => (*name, *ns),
            _ => return Peer::Unknown,
        };
        let key = (ns.to_string(), name.to_string());
        if self.services.contains_key(&key) {
            return self.through(&key, port, system);
        }
        // Sem Service com o nome: o nome de uma carga, ou o que o Beyla dá aos pods dela (o IP
        // de quem atende resolvido para o nome de serviço do pod).
        let by_name = self.workloads.get(&key).cloned();
        let mut candidates: HashSet<Target> = by_name.iter().cloned().collect();
        candidates.extend(self.names.get(&key).into_iter().flatten().cloned());
        let one = (candidates.len() == 1).then(|| candidates.iter().next().cloned()).flatten();
        self.pick(&candidates, port, system).or(by_name).or(one).map(Peer::Workload).unwrap_or(Peer::Unknown)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pods e Services de um cluster de loja: frete (Deployment, dois pods), o banco
    /// (StatefulSet), um agente com `hostNetwork` (DaemonSet) e um Job.
    pub(crate) const PODS: &str = r#"{"items":[
      {"metadata":{"name":"frete-5d8f9c7b6-a1b2c","namespace":"loja","labels":{"app":"frete","pod-template-hash":"5d8f9c7b6"},
        "ownerReferences":[{"kind":"ReplicaSet","name":"frete-5d8f9c7b6","controller":true}]},"spec":{},"status":{"podIP":"10.42.0.11","podIPs":[{"ip":"10.42.0.11"}]}},
      {"metadata":{"name":"frete-5d8f9c7b6-d3e4f","namespace":"loja","labels":{"app":"frete","pod-template-hash":"5d8f9c7b6"},
        "ownerReferences":[{"kind":"ReplicaSet","name":"frete-5d8f9c7b6","controller":true}]},"spec":{},"status":{"podIP":"10.42.0.12"}},
      {"metadata":{"name":"checkout-6f7d8-x9y8z","namespace":"loja","labels":{"app":"checkout","pod-template-hash":"6f7d8"},
        "ownerReferences":[{"kind":"ReplicaSet","name":"checkout-6f7d8","controller":true}]},"spec":{},"status":{"podIP":"10.42.0.13"}},
      {"metadata":{"name":"web-7c8d9-aaaaa","namespace":"loja","labels":{"parte":"loja","pod-template-hash":"7c8d9"},
        "ownerReferences":[{"kind":"ReplicaSet","name":"web-7c8d9","controller":true}]},
        "spec":{"containers":[{"name":"web","ports":[{"name":"http","containerPort":8000}]},{"name":"api","ports":[{"containerPort":8080}]}]},"status":{"podIP":"10.42.0.14"}},
      {"metadata":{"name":"cache-0","namespace":"loja","labels":{"parte":"loja"},"ownerReferences":[{"kind":"StatefulSet","name":"cache","controller":true}]},
        "spec":{"containers":[{"name":"redis","ports":[{"containerPort":6379}]}]},"status":{"podIP":"10.42.0.15"}},
      {"metadata":{"name":"postgres-0","namespace":"dados","labels":{"app":"postgres"},
        "ownerReferences":[{"kind":"StatefulSet","name":"postgres","controller":true}]},"spec":{},"status":{"podIP":"10.42.0.20"}},
      {"metadata":{"name":"agente-q1w2e","namespace":"ops","labels":{"app":"agente"},
        "ownerReferences":[{"kind":"DaemonSet","name":"agente","controller":true}]},"spec":{"hostNetwork":true},"status":{"podIP":"192.168.0.10"}},
      {"metadata":{"name":"backup-28900000-abcde","namespace":"dados","labels":{"job-name":"backup-28900000"},
        "ownerReferences":[{"kind":"Job","name":"backup-28900000","controller":true}]},"spec":{},"status":{"podIP":"10.42.0.30"}},
      {"metadata":{"name":"solto","namespace":"loja","labels":{"app":"x"}},"spec":{},"status":{"podIP":"10.42.0.40"}}
    ]}"#;

    pub(crate) const SERVICES: &str = r#"{"items":[
      {"metadata":{"name":"frete","namespace":"loja"},"spec":{"selector":{"app":"frete"},"clusterIP":"10.43.0.50","clusterIPs":["10.43.0.50"]}},
      {"metadata":{"name":"postgres","namespace":"dados"},"spec":{"selector":{"app":"postgres"},"clusterIP":"None"}},
      {"metadata":{"name":"tudo","namespace":"loja"},"spec":{"selector":{"pod-template-hash":"5d8f9c7b6"},"clusterIP":"10.43.0.51"}},
      {"metadata":{"name":"misto","namespace":"loja"},"spec":{"selector":{},"clusterIP":"10.43.0.52"}},
      {"metadata":{"name":"loja","namespace":"loja"},"spec":{"selector":{"parte":"loja"},"clusterIP":"10.43.0.53",
        "ports":[{"name":"http","port":80,"targetPort":"http"},{"name":"cache","port":6379,"targetPort":6379},{"name":"api","port":8080}]}},
      {"metadata":{"name":"externo","namespace":"loja"},"spec":{"type":"ExternalName","externalName":"api.correios.com.br"}}
    ]}"#;

    pub(crate) fn directory() -> Directory {
        let items = |t: &str| crate::json::parse(t).unwrap().get("items").items().into_iter().cloned().collect::<Vec<_>>();
        Directory::of(&items(PODS), &items(SERVICES), &[])
    }

    fn workload(ns: &str, name: &str, kind: &'static str) -> Peer {
        Peer::Workload(Target { namespace: ns.into(), name: name.into(), kind })
    }

    #[test]
    fn service_names_in_every_spelling_reach_the_workload() {
        let d = directory();
        let frete = workload("loja", "frete", "deployments");
        for host in ["frete", "frete.loja", "frete.loja.svc", "frete.loja.svc.cluster.local", "frete.loja.svc.cluster.local.", "FRETE.loja"] {
            assert_eq!(d.resolve("loja", host, None, None), frete, "{host}");
        }
        assert_eq!(d.resolve("dados", "postgres", None, None), workload("dados", "postgres", "statefulsets"));
        assert_eq!(d.resolve("loja", "postgres.dados.svc.cluster.local", None, None), workload("dados", "postgres", "statefulsets"));
        // sem Service com o nome no namespace de quem chama
        assert_eq!(d.resolve("dados", "frete", None, None), Peer::Unknown);
        // dois pedaços com um namespace que não existe: é um nome de fora
        assert_eq!(d.resolve("loja", "frete.com", None, None), Peer::Unknown);
        assert_eq!(d.resolve("loja", "api.correios.com.br", None, None), Peer::Unknown);
    }

    #[test]
    fn the_node_ports_reach_the_workload_that_answers_them() {
        let items = |t: &str| crate::json::parse(t).unwrap().get("items").items().into_iter().cloned().collect::<Vec<_>>();
        let services = r#"{"items":[
          {"metadata":{"name":"frete-np","namespace":"loja"},"spec":{"type":"NodePort","selector":{"app":"frete"},"ports":[{"port":80,"targetPort":8080,"nodePort":31088}]}},
          {"metadata":{"name":"loja-np","namespace":"loja"},"spec":{"type":"NodePort","selector":{"parte":"loja"},"ports":[{"name":"http","port":80,"targetPort":"http","nodePort":30080},{"name":"dns","port":53,"protocol":"UDP","nodePort":30053}]}},
          {"metadata":{"name":"misto-np","namespace":"loja"},"spec":{"type":"NodePort","selector":{},"ports":[{"port":80,"nodePort":30099}]}},
          {"metadata":{"name":"frete","namespace":"loja"},"spec":{"selector":{"app":"frete"},"ports":[{"port":80}]}}
        ]}"#;
        let d = Directory::of(&items(PODS), &items(services), &[]);
        let frete = Target { namespace: "loja".into(), name: "frete".into(), kind: "deployments" };
        let web = Target { namespace: "loja".into(), name: "web".into(), kind: "deployments" };
        assert_eq!(d.node_ports(), vec![
            NodePort { port: 30080, namespace: "loja".into(), service: "loja-np".into(), target: Some(web) },
            NodePort { port: 30099, namespace: "loja".into(), service: "misto-np".into(), target: None },
            NodePort { port: 31088, namespace: "loja".into(), service: "frete-np".into(), target: Some(frete) },
        ]);
        let list = items(r#"{"items":[{"metadata":{"name":"no-1"},"status":{"addresses":[{"type":"InternalIP","address":"192.168.0.10"},{"type":"Hostname","address":"no-1"},{"type":"Hostname","address":"no-1"}]}},{"status":{}}]}"#);
        assert_eq!(nodes(&list), vec![("no-1".to_string(), vec!["192.168.0.10".to_string(), "no-1".to_string()])]);
    }

    #[test]
    fn addresses_of_pods_and_services_and_the_pod_itself() {
        let d = directory();
        assert_eq!(d.resolve("loja", "10.42.0.12", None, None), workload("loja", "frete", "deployments"));
        assert_eq!(d.resolve("loja", "10.43.0.50", None, None), workload("loja", "frete", "deployments"));
        assert_eq!(d.resolve("loja", "10.42.0.20", None, None), workload("dados", "postgres", "statefulsets"));
        assert_eq!(d.resolve("loja", "10.42.0.30", None, None), workload("dados", "backup-28900000", ""));
        assert_eq!(d.resolve("loja", "10.42.0.40", None, None), workload("loja", "solto", ""));
        for host in ["localhost", "127.0.0.1", "::1", "[::1]"] {
            assert_eq!(d.resolve("loja", host, None, None), Peer::Local, "{host}");
        }
        // o IP do nó (hostNetwork) não é de uma carga só; um IP de fora não é de ninguém
        assert_eq!(d.resolve("loja", "192.168.0.10", None, None), Peer::Unknown);
        assert_eq!(d.resolve("loja", "10.9.9.9", None, None), Peer::Unknown);
    }

    #[test]
    fn the_name_beyla_gives_a_pod_is_its_workload_and_ambiguous_services_stay_unknown() {
        let d = directory();
        // o Beyla resolveu o IP para o nome da carga, que não tem Service
        assert_eq!(d.resolve("loja", "checkout", None, None), workload("loja", "checkout", "deployments"));
        // um seletor que pega pods de uma carga só resolve; sem seletor, é o próprio Service
        assert_eq!(d.resolve("loja", "tudo", None, None), workload("loja", "frete", "deployments"));
        assert_eq!(d.resolve("loja", "misto", None, None), Peer::Service("loja".into(), "misto".into()));
        assert_eq!(d.resolve("loja", "10.43.0.52", None, None), Peer::Service("loja".into(), "misto".into()));
        assert_eq!(d.resolve("loja", "externo", None, None), Peer::Unknown);
    }

    #[test]
    fn a_service_over_several_workloads_resolves_by_the_port_called() {
        let d = directory();
        // `loja` seleciona o web e o cache: sem porta nem sistema, o Service
        assert_eq!(d.resolve("loja", "loja", None, None), Peer::Service("loja".into(), "loja".into()));
        // sem porta, o sistema escolhe: o redis é o cache (pela porta 6379 do contêiner)
        assert_eq!(d.resolve("loja", "loja", None, Some("redis")), workload("loja", "cache", "statefulsets"));
        assert_eq!(d.resolve("loja", "loja", Some(6379), None), workload("loja", "cache", "statefulsets"));
        // a targetPort pelo nome (http → 8000 no web) e, sem targetPort, a própria porta
        assert_eq!(d.resolve("loja", "loja.loja.svc.cluster.local", Some(80), None), workload("loja", "web", "deployments"));
        assert_eq!(d.resolve("loja", "10.43.0.53", Some(8080), None), workload("loja", "web", "deployments"));
        assert_eq!(d.resolve("loja", "loja", Some(9999), None), Peer::Service("loja".into(), "loja".into()));
    }
    /// Uma aplicação de um Helm chart: todos os pods com `app.kubernetes.io/name: loja` (o nome
    /// que o Beyla dá a cada um), um Service `loja` que pega só a api, o redis atrás de
    /// `loja-redis` (sem porta declarada no contêiner: só a EndpointSlice diz 6379), o mariadb de
    /// outro componente. A api chama o redis e o Beyla dá `server_address="loja"`, sem porta.
    const CHART_PODS: &str = r#"{"items":[
      {"metadata":{"name":"loja-74944c7f9d-aaaaa","namespace":"vendas","labels":{"app.kubernetes.io/name":"loja","app.kubernetes.io/component":"app","pod-template-hash":"74944c7f9d"},
        "ownerReferences":[{"kind":"ReplicaSet","name":"loja-74944c7f9d","controller":true}]},
        "spec":{"containers":[{"name":"app","image":"exemplo/api:v2","ports":[{"containerPort":8000}]},{"name":"worker","image":"exemplo/api:v2"}]},"status":{"podIP":"10.42.0.89"}},
      {"metadata":{"name":"loja-74944c7f9d-bbbbb","namespace":"vendas","labels":{"app.kubernetes.io/name":"loja","app.kubernetes.io/component":"app","pod-template-hash":"74944c7f9d"},
        "ownerReferences":[{"kind":"ReplicaSet","name":"loja-74944c7f9d","controller":true}]},
        "spec":{"containers":[{"name":"app","image":"exemplo/api:v2","ports":[{"containerPort":8000}]}]},"status":{"podIP":"10.42.0.59"}},
      {"metadata":{"name":"loja-redis-69cbc8c58c-ccccc","namespace":"vendas","labels":{"app.kubernetes.io/name":"loja","app.kubernetes.io/component":"redis","pod-template-hash":"69cbc8c58c"},
        "ownerReferences":[{"kind":"ReplicaSet","name":"loja-redis-69cbc8c58c","controller":true}]},
        "spec":{"containers":[{"name":"cache","image":"exemplo/kv:7"}]},"status":{"podIP":"10.42.0.66"}},
      {"metadata":{"name":"loja-db-6dbb969bb-ddddd","namespace":"vendas","labels":{"app.kubernetes.io/name":"loja","app.kubernetes.io/component":"db","pod-template-hash":"6dbb969bb"},
        "ownerReferences":[{"kind":"ReplicaSet","name":"loja-db-6dbb969bb","controller":true}]},
        "spec":{"containers":[{"name":"mariadb","image":"mariadb:10.11","ports":[{"containerPort":3306}]}]},"status":{"podIP":"10.42.0.86"}},
      {"metadata":{"name":"loja-web-7bbc7bd8d9-eeeee","namespace":"vendas","labels":{"app.kubernetes.io/name":"loja","app.kubernetes.io/component":"web","pod-template-hash":"7bbc7bd8d9"},
        "ownerReferences":[{"kind":"ReplicaSet","name":"loja-web-7bbc7bd8d9","controller":true}]},
        "spec":{"containers":[{"name":"web","image":"exemplo/web:v2","ports":[{"containerPort":8080}]}]},"status":{"podIP":"10.42.0.69"}}
    ]}"#;

    const CHART_SERVICES: &str = r#"{"items":[
      {"metadata":{"name":"loja","namespace":"vendas"},"spec":{"selector":{"app.kubernetes.io/name":"loja","app.kubernetes.io/component":"app"},
        "clusterIP":"10.43.137.9","ports":[{"name":"http","port":8000,"targetPort":8000},{"name":"mcp","port":8001,"targetPort":8001}]}},
      {"metadata":{"name":"loja-redis","namespace":"vendas"},"spec":{"selector":{"app.kubernetes.io/name":"loja","app.kubernetes.io/component":"redis"},
        "clusterIP":"10.43.106.244","ports":[{"port":6379,"targetPort":6379}]}},
      {"metadata":{"name":"loja-todos","namespace":"vendas"},"spec":{"selector":{"app.kubernetes.io/name":"loja"},"clusterIP":"10.43.1.9","ports":[{"port":80}]}}
    ]}"#;

    const CHART_SLICES: &str = r#"{"items":[
      {"metadata":{"name":"loja-c5zd7","namespace":"vendas","labels":{"kubernetes.io/service-name":"loja"}},
        "ports":[{"name":"mcp","port":8001,"protocol":"TCP"},{"name":"http","port":8000,"protocol":"TCP"}],
        "endpoints":[{"addresses":["10.42.0.59"],"conditions":{"ready":true}},{"addresses":["10.42.0.89"],"conditions":{"ready":true}}]},
      {"metadata":{"name":"loja-redis-bdzvp","namespace":"vendas","labels":{"kubernetes.io/service-name":"loja-redis"}},
        "ports":[{"name":"","port":6379,"protocol":"TCP"}],
        "endpoints":[{"addresses":["10.42.0.66"],"conditions":{"ready":true,"terminating":false}}]}
    ]}"#;

    fn chart() -> Directory {
        let items = |t: &str| crate::json::parse(t).unwrap().get("items").items().into_iter().cloned().collect::<Vec<_>>();
        Directory::of(&items(CHART_PODS), &items(CHART_SERVICES), &items(CHART_SLICES))
    }

    #[test]
    fn a_database_call_to_the_name_of_every_pod_of_a_chart_reaches_the_workload_of_its_system() {
        let d = chart();
        let redis = workload("vendas", "loja-redis", "deployments");
        // o Service `loja` pega só a api (quem chama): para o redis, ela não serve; entre as
        // cargas que o Beyla chama `loja`, a que atende 6379 (só pela EndpointSlice) é o redis
        assert_eq!(d.resolve("vendas", "loja", None, Some("redis")), redis);
        assert_eq!(d.resolve("vendas", "10.43.137.9", None, Some("redis")), redis);
        // o mysql pela imagem e pela porta do mariadb
        assert_eq!(d.resolve("vendas", "loja", None, Some("mysql")), workload("vendas", "loja-db", "deployments"));
        // HTTP para `loja` é a api, como antes
        assert_eq!(d.resolve("vendas", "loja", None, None), workload("vendas", "loja", "deployments"));
        assert_eq!(d.resolve("vendas", "loja-redis", None, Some("redis")), redis);
        // a porta vence o sistema que o Beyla adivinhou: tráfego da 6379 lido como postgresql
        assert_eq!(d.resolve("vendas", "loja", Some(6379), Some("postgresql")), redis);
        // um sistema que ninguém atende: fica a carga do Service (o próprio serviço vira o
        // sistema do lado de quem chama); um sistema que não se conhece não filtra
        assert_eq!(d.resolve("vendas", "loja", None, Some("kafka")), workload("vendas", "loja", "deployments"));
        assert_eq!(d.resolve("vendas", "loja", None, Some("other_sql")), workload("vendas", "loja", "deployments"));
        // um Service sobre todas as cargas, sem porta: o sistema escolhe; sem sistema, o Service
        assert_eq!(d.resolve("vendas", "loja-todos", None, Some("redis")), redis);
        assert_eq!(d.resolve("vendas", "loja-todos", None, None), Peer::Service("vendas".into(), "loja-todos".into()));
        // dois candidatos do mesmo sistema não se escolhem: o Service, nunca nada
        assert_eq!(d.resolve("vendas", "loja-todos", Some(80), Some("postgresql")), Peer::Service("vendas".into(), "loja-todos".into()));
    }

    #[test]
    fn the_endpointslice_tells_the_port_a_container_does_not_declare() {
        let d = chart();
        // sem a slice, o redis não declara porta: o Service `loja-redis` ainda resolve pelo seletor
        assert_eq!(d.resolve("vendas", "loja-redis", Some(6379), None), workload("vendas", "loja-redis", "deployments"));
        // o nome que o Beyla dá aos pods, sem Service com ele, na porta 6379: o redis
        let items = |t: &str| crate::json::parse(t).unwrap().get("items").items().into_iter().cloned().collect::<Vec<_>>();
        let services: Vec<Value> = items(CHART_SERVICES).into_iter().filter(|s| s.get("metadata").get("name").text() != Some("loja")).collect();
        let d = Directory::of(&items(CHART_PODS), &services, &items(CHART_SLICES));
        assert_eq!(d.resolve("vendas", "loja", Some(6379), None), workload("vendas", "loja-redis", "deployments"));
        assert_eq!(d.resolve("vendas", "loja", None, Some("redis")), workload("vendas", "loja-redis", "deployments"));
        // sem a slice, ninguém diz que atende 6379: fica a carga com o nome, como antes
        let d = Directory::of(&items(CHART_PODS), &services, &[]);
        assert_eq!(d.resolve("vendas", "loja", Some(6379), None), workload("vendas", "loja", "deployments"));
    }
}
