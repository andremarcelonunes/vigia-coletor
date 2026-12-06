//! Para quem vai uma chamada de cliente: o `server_address` que o Beyla põe nas métricas de
//! quem chama, resolvido pela API do cluster até a carga (Deployment, StatefulSet, DaemonSet)
//! que atende.
//!
//! O Beyla 3 não dá o grafo de serviços pelo Prometheus (`traces_service_graph_*`): a ligação
//! entre dois serviços do cluster sai daqui, do lado de quem chama. O endereço pode ser o nome
//! de um Service (`frete`, `frete.loja`, `frete.loja.svc`, `frete.loja.svc.cluster.local`, do
//! cabeçalho Host ou do DNS que o processo consultou), o ClusterIP dele, o IP de um pod, ou o
//! nome de uma carga (o Beyla resolve o IP do pod para o nome do serviço dele). `localhost` é o
//! próprio pod. O que não se resolve fica como antes: interno sem ligação, externo como
//! `external`.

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
    /// Não se sabe: um IP que não é de pod nem de Service, um nome de fora, um Service sem
    /// seletor ou com pods de mais de uma carga.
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

/// Um Service: as cargas que o seletor pega, e por porta do Service as que atendem nela (as
/// que têm a `targetPort` entre as portas dos contêineres, pelo número ou pelo nome).
#[derive(Debug, Default)]
struct Service {
    all: HashSet<Target>,
    by_port: HashMap<u16, HashSet<Target>>,
}

impl Service {
    /// A carga do Service: a única que ele seleciona; com mais de uma, a única que atende na
    /// porta chamada.
    fn target(&self, port: Option<u16>) -> Option<Target> {
        let one = |set: &HashSet<Target>| (set.len() == 1).then(|| set.iter().next().cloned()).flatten();
        one(&self.all).or_else(|| one(self.by_port.get(&port?)?))
    }
}

/// O que se sabe do cluster para resolver endereços, montado das listas de pods e Services.
#[derive(Debug, Default)]
pub(crate) struct Directory {
    /// IP de pod → a carga; `None` quando o IP é de mais de uma (pods com `hostNetwork`).
    pods: HashMap<String, Option<Target>>,
    /// (namespace, Service) → as cargas que ele seleciona (nenhuma sem seletor).
    services: HashMap<(String, String), Service>,
    /// ClusterIP → (namespace, Service).
    cluster_ips: HashMap<String, (String, String)>,
    /// (namespace, nome) das cargas com pod.
    workloads: HashMap<(String, String), Target>,
    namespaces: HashSet<String>,
}

impl Directory {
    pub(crate) fn of(pods: &[Value], services: &[Value]) -> Directory {
        let mut d = Directory::default();
        // Os pods de cada namespace, com os rótulos, para casar com o seletor dos Services.
        let mut by_namespace: HashMap<String, Vec<(BTreeMap<String, String>, Vec<(u64, String)>, Target)>> = HashMap::new();
        for pod in pods {
            let Some(target) = owner(pod) else { continue };
            d.namespaces.insert(target.namespace.clone());
            d.workloads.entry((target.namespace.clone(), target.name.clone())).or_insert_with(|| target.clone());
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
            let labels = match pod.get("metadata").get("labels") {
                Value::Map(fields) => fields.iter().filter_map(|(k, v)| Some((k.clone(), v.text()?.to_string()))).collect(),
                _ => BTreeMap::new(),
            };
            let ports = pod.get("spec").get("containers").items().iter().flat_map(|c| c.get("ports").items())
                .map(|p| (p.get("containerPort").number().unwrap_or(0.0) as u64, p.get("name").text().unwrap_or("").to_string())).collect();
            by_namespace.entry(target.namespace.clone()).or_default().push((labels, ports, target));
        }
        for svc in services {
            let meta = svc.get("metadata");
            let (Some(namespace), Some(name)) = (meta.get("namespace").text(), meta.get("name").text()) else { continue };
            d.namespaces.insert(namespace.to_string());
            let spec = svc.get("spec");
            let selector: Vec<(String, String)> = match spec.get("selector") {
                Value::Map(fields) => fields.iter().filter_map(|(k, v)| Some((k.clone(), v.text()?.to_string()))).collect(),
                _ => Vec::new(),
            };
            let mut service = Service::default();
            if !selector.is_empty() {
                let chosen: Vec<&(BTreeMap<String, String>, Vec<(u64, String)>, Target)> = by_namespace.get(namespace).map(|pods| pods.iter()
                    .filter(|(labels, _, _)| selector.iter().all(|(k, v)| labels.get(k) == Some(v))).collect()).unwrap_or_default();
                service.all = chosen.iter().map(|(_, _, t)| t.clone()).collect();
                for p in spec.get("ports").items() {
                    let Some(port) = p.get("port").number().map(|n| n as u16) else { continue };
                    let target_port = p.get("targetPort");
                    let serves = |ports: &Vec<(u64, String)>| match (target_port.number(), target_port.text()) {
                        (Some(n), _) => ports.iter().any(|(c, _)| *c == n as u64),
                        (None, Some(name)) if !name.is_empty() => ports.iter().any(|(_, n)| n == name),
                        _ => ports.iter().any(|(c, _)| *c == port as u64),
                    };
                    service.by_port.insert(port, chosen.iter().filter(|(_, ports, _)| serves(ports)).map(|(_, _, t)| t.clone()).collect());
                }
            }
            let key = (namespace.to_string(), name.to_string());
            let mut ips: Vec<&str> = spec.get("clusterIPs").items().iter().filter_map(|i| i.text()).collect();
            ips.extend(spec.get("clusterIP").text());
            for ip in ips.into_iter().filter(|ip| !ip.is_empty() && *ip != "None") {
                d.cluster_ips.insert(ip.to_string(), key.clone());
            }
            d.services.insert(key, service);
        }
        d
    }

    /// O que é `host` (na porta `port`, quando se sabe), chamado por um processo do namespace
    /// `namespace`.
    pub(crate) fn resolve(&self, namespace: &str, host: &str, port: Option<u16>) -> Peer {
        let host = host.trim().trim_end_matches('.').trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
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
            return match self.cluster_ips.get(&ip).and_then(|key| self.services.get(key)).and_then(|s| s.target(port)) {
                Some(t) => Peer::Workload(t),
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
        match self.services.get(&(ns.to_string(), name.to_string())) {
            Some(service) => service.target(port).map(Peer::Workload).unwrap_or(Peer::Unknown),
            // Sem Service com o nome: o nome de uma carga (o Beyla resolveu o IP do pod).
            None => self.workloads.get(&(ns.to_string(), name.to_string())).cloned().map(Peer::Workload).unwrap_or(Peer::Unknown),
        }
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
        Directory::of(&items(PODS), &items(SERVICES))
    }

    fn workload(ns: &str, name: &str, kind: &'static str) -> Peer {
        Peer::Workload(Target { namespace: ns.into(), name: name.into(), kind })
    }

    #[test]
    fn service_names_in_every_spelling_reach_the_workload() {
        let d = directory();
        let frete = workload("loja", "frete", "deployments");
        for host in ["frete", "frete.loja", "frete.loja.svc", "frete.loja.svc.cluster.local", "frete.loja.svc.cluster.local.", "FRETE.loja"] {
            assert_eq!(d.resolve("loja", host, None), frete, "{host}");
        }
        assert_eq!(d.resolve("dados", "postgres", None), workload("dados", "postgres", "statefulsets"));
        assert_eq!(d.resolve("loja", "postgres.dados.svc.cluster.local", None), workload("dados", "postgres", "statefulsets"));
        // sem Service com o nome no namespace de quem chama
        assert_eq!(d.resolve("dados", "frete", None), Peer::Unknown);
        // dois pedaços com um namespace que não existe: é um nome de fora
        assert_eq!(d.resolve("loja", "frete.com", None), Peer::Unknown);
        assert_eq!(d.resolve("loja", "api.correios.com.br", None), Peer::Unknown);
    }

    #[test]
    fn addresses_of_pods_and_services_and_the_pod_itself() {
        let d = directory();
        assert_eq!(d.resolve("loja", "10.42.0.12", None), workload("loja", "frete", "deployments"));
        assert_eq!(d.resolve("loja", "10.43.0.50", None), workload("loja", "frete", "deployments"));
        assert_eq!(d.resolve("loja", "10.42.0.20", None), workload("dados", "postgres", "statefulsets"));
        assert_eq!(d.resolve("loja", "10.42.0.30", None), workload("dados", "backup-28900000", ""));
        assert_eq!(d.resolve("loja", "10.42.0.40", None), workload("loja", "solto", ""));
        for host in ["localhost", "127.0.0.1", "::1", "[::1]"] {
            assert_eq!(d.resolve("loja", host, None), Peer::Local, "{host}");
        }
        // o IP do nó (hostNetwork) não é de uma carga só; um IP de fora não é de ninguém
        assert_eq!(d.resolve("loja", "192.168.0.10", None), Peer::Unknown);
        assert_eq!(d.resolve("loja", "10.9.9.9", None), Peer::Unknown);
    }

    #[test]
    fn the_name_beyla_gives_a_pod_is_its_workload_and_ambiguous_services_stay_unknown() {
        let d = directory();
        // o Beyla resolveu o IP para o nome da carga, que não tem Service
        assert_eq!(d.resolve("loja", "checkout", None), workload("loja", "checkout", "deployments"));
        // um seletor que pega pods de uma carga só resolve; sem seletor, não
        assert_eq!(d.resolve("loja", "tudo", None), workload("loja", "frete", "deployments"));
        assert_eq!(d.resolve("loja", "misto", None), Peer::Unknown);
        assert_eq!(d.resolve("loja", "10.43.0.52", None), Peer::Unknown);
        assert_eq!(d.resolve("loja", "externo", None), Peer::Unknown);
    }

    #[test]
    fn a_service_over_several_workloads_resolves_by_the_port_called() {
        let d = directory();
        // `loja` seleciona o web e o cache: sem porta não se sabe qual
        assert_eq!(d.resolve("loja", "loja", None), Peer::Unknown);
        assert_eq!(d.resolve("loja", "loja", Some(6379)), workload("loja", "cache", "statefulsets"));
        // a targetPort pelo nome (http → 8000 no web) e, sem targetPort, a própria porta
        assert_eq!(d.resolve("loja", "loja.loja.svc.cluster.local", Some(80)), workload("loja", "web", "deployments"));
        assert_eq!(d.resolve("loja", "10.43.0.53", Some(8080)), workload("loja", "web", "deployments"));
        assert_eq!(d.resolve("loja", "loja", Some(9999)), Peer::Unknown);
    }
}
