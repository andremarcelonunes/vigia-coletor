//! Os fatos do cluster, lidos das listas da API: puros, sem rede, para serem conferidos com
//! respostas de verdade guardadas.

use super::{bytes, instant, millicores};
use crate::json::{Object, Value};
use std::collections::BTreeSet;

/// O que vai igual em todo fato de um ciclo.
pub(crate) struct Header {
    pub cluster: String,
    pub observed_at: String,
    pub ttl: u64,
}

impl Header {
    fn start(&self, kind: &str, resource: &str, status: &str) -> Object {
        let mut fact = Object::new();
        fact.str("type", kind).uint("schema_version", 1).str("resource_id", &format!("k8s:{}:{resource}", self.cluster))
            .str("observed_at", &self.observed_at).uint("ttl_seconds", self.ttl).str("method", "kubernetes")
            .str("cluster", &self.cluster).str("status", status);
        fact
    }
}

/// Um número com uma casa, como vai no JSON.
fn decimal(n: f64) -> String {
    let text = format!("{n:.1}");
    text.strip_suffix(".0").map(str::to_string).unwrap_or(text)
}

fn mb(b: f64) -> u64 {
    (b / 1048576.0).round() as u64
}

/// O controlador de um objeto (`ReplicaSet/web-7d9c`), pelo `ownerReferences`.
pub(crate) fn controller(item: &Value) -> Option<String> {
    let owners = item.get("metadata").get("ownerReferences").items();
    let owner = owners.iter().find(|o| o.get("controller").bool() == Some(true)).or_else(|| owners.first())?;
    Some(format!("{}/{}", owner.get("kind").text()?, owner.get("name").text()?))
}

/// O `status` de uma condição (`Ready`, `MemoryPressure`), como sim ou não.
fn condition(item: &Value, kind: &str) -> Option<bool> {
    item.get("status").get("conditions").items().into_iter().find(|c| c.get("type").text() == Some(kind)).and_then(|c| c.get("status").text()).map(|s| s == "True")
}

/// O fato `k8s.node`.
pub(crate) fn node(node: &Value, usage: Option<&Value>, pods: u64, h: &Header) -> String {
    let name = node.get("metadata").get("name").text().unwrap_or("");
    let ready = condition(node, "Ready").unwrap_or(false);
    let pressures = ["MemoryPressure", "DiskPressure", "PIDPressure", "NetworkUnavailable"].map(|c| (c, condition(node, c)));
    let status = if !ready { "error" } else if pressures.iter().any(|(_, on)| *on == Some(true)) { "warning" } else { "ok" };
    let mut fact = h.start("k8s.node", &format!("node:{name}"), status);
    fact.str("name", name).raw("ready", if ready { "true" } else { "false" });
    let mut conditions = Object::new();
    for (kind, on) in pressures {
        if let Some(on) = on {
            conditions.raw(kind, if on { "true" } else { "false" });
        }
    }
    fact.raw("conditions", &conditions.finish());
    fact.opt("kubelet_version", node.get("status").get("nodeInfo").get("kubeletVersion").text());
    let capacity = node.get("status").get("capacity");
    if let Some(cores) = capacity.get("cpu").text().and_then(millicores) {
        fact.raw("cpu_capacity", &decimal(cores / 1000.0));
    }
    if let Some(memory) = capacity.get("memory").text().and_then(bytes) {
        fact.uint("memory_capacity_mb", mb(memory));
    }
    if let Some(usage) = usage.map(|u| u.get("usage")) {
        if let Some(cpu) = usage.get("cpu").text().and_then(millicores) {
            fact.uint("cpu_used_millicores", cpu.round() as u64);
        }
        if let Some(memory) = usage.get("memory").text().and_then(bytes) {
            fact.uint("memory_used_mb", mb(memory));
        }
    }
    fact.uint("pods", pods);
    fact.finish()
}

/// Os motivos de espera que querem dizer que o contêiner não sobe sozinho.
const BROKEN: &[&str] = &["CrashLoopBackOff", "ImagePullBackOff", "ErrImagePull", "CreateContainerConfigError", "CreateContainerError", "InvalidImageName", "RunContainerError"];

/// O fato `k8s.pod`, ou nada para um pod que terminou bem há mais de uma hora.
pub(crate) fn pod(pod: &Value, usage: Option<&Value>, owner: Option<&str>, now: i64, h: &Header) -> Option<String> {
    let meta = pod.get("metadata");
    let (namespace, name) = (meta.get("namespace").text().unwrap_or(""), meta.get("name").text().unwrap_or(""));
    let status = pod.get("status");
    let phase = status.get("phase").text().unwrap_or("Unknown");
    let created = meta.get("creationTimestamp").text().and_then(instant).map(|(s, _)| s);
    if phase == "Succeeded" {
        // Quando terminou: o fim do último contêiner, ou, sem ele, quando foi criado.
        let ended = status.get("containerStatuses").items().iter().filter_map(|c| c.get("state").get("terminated").get("finishedAt").text().and_then(instant)).map(|(s, _)| s).max().or(created);
        if ended.is_some_and(|at| now - at > 3600) {
            return None;
        }
    }
    let containers = status.get("containerStatuses").items();
    let ready = condition(pod, "Ready").unwrap_or(false);
    let restarts: u64 = containers.iter().filter_map(|c| c.get("restartCount").number()).map(|n| n as u64).sum();
    // O motivo de espera de um contêiner (o de um init que não sobe também conta).
    let waiting = containers.iter().chain(status.get("initContainerStatuses").items().iter()).filter_map(|c| c.get("state").get("waiting").get("reason").text()).max_by_key(|r| BROKEN.contains(r));
    // O último fim de contêiner, o mais recente entre todos: o anterior (`lastState`), ou o atual.
    let terminated = containers.iter().filter_map(|c| {
        let t = c.get("lastState").get("terminated");
        let t = if t.is_null() { c.get("state").get("terminated") } else { t };
        Some((t.get("reason").text()?, t.get("finishedAt").text()))
    }).max_by_key(|(_, at)| at.and_then(instant));
    let state = if phase == "Failed" || waiting.is_some_and(|r| BROKEN.contains(&r)) {
        "error"
    } else if phase == "Succeeded" || (phase == "Running" && ready) {
        if terminated.is_some_and(|(r, _)| r == "OOMKilled") { "warning" } else { "ok" }
    } else {
        "warning"
    };
    // Os contêineres cujo último fim foi por falta de memória: o Kubernetes guarda só o último
    // fim de cada um, então quem soma as mortes ao longo do tempo é quem lê os fatos (a cada
    // `last_terminated_at` novo com `OOMKilled`).
    let oomkills = containers.iter().filter(|c| {
        let t = c.get("lastState").get("terminated");
        let t = if t.is_null() { c.get("state").get("terminated") } else { t };
        t.get("reason").text() == Some("OOMKilled")
    }).count() as u64;
    let mut fact = h.start("k8s.pod", &format!("pod:{namespace}/{name}"), state);
    fact.str("namespace", namespace).str("name", name).opt("owner", owner);
    // A carga dona do pod, pelo nome (`Deployment/web` dá `web`), para somar os pods dela.
    if let Some((kind, workload)) = owner.and_then(|o| o.split_once('/')) {
        fact.str("workload", workload).str("workload_kind", kind);
    }
    fact.opt("node", pod.get("spec").get("nodeName").text()).str("phase", phase)
        .raw("ready", if ready { "true" } else { "false" }).uint("restarts", restarts).uint("oomkills", oomkills).opt("waiting_reason", waiting);
    if let Some((reason, at)) = terminated {
        fact.str("last_terminated_reason", reason).opt("last_terminated_at", at);
    }
    // Por que o contêiner reiniciou por último: o fim anterior (`lastState`), não o atual.
    let restarted = containers.iter().filter_map(|c| {
        let t = c.get("lastState").get("terminated");
        Some((t.get("reason").text()?, t.get("finishedAt").text().and_then(instant)))
    }).max_by_key(|(_, at)| *at);
    fact.opt("last_restart_reason", restarted.map(|(r, _)| r));
    // O que os contêineres usam, somado (com os nomes de antes, que as regras leem, e os curtos).
    let (mut cpu_used, mut memory_used) = (None, None);
    if let Some(usage) = usage {
        let used = usage.get("containers").items();
        let cpu: Option<f64> = used.iter().map(|c| c.get("usage").get("cpu").text().and_then(millicores)).sum();
        let memory: Option<f64> = used.iter().map(|c| c.get("usage").get("memory").text().and_then(bytes)).sum();
        if let Some(cpu) = cpu {
            fact.uint("cpu_used_millicores", cpu.round() as u64);
        }
        if let Some(memory) = memory {
            fact.uint("memory_used_mb", mb(memory));
        }
        (cpu_used, memory_used) = (cpu, memory);
    }
    // O limite do pod é a soma dos limites dos contêineres; um sem limite deixa o pod sem limite.
    let declared = pod.get("spec").get("containers").items();
    let limit = |what: &str, read: fn(&str) -> Option<f64>| -> Option<f64> {
        if declared.is_empty() {
            return None;
        }
        declared.iter().map(|c| c.get("resources").get("limits").get(what).text().and_then(read)).sum()
    };
    let memory_limit = limit("memory", bytes);
    let cpu_limit = limit("cpu", millicores);
    if let Some(memory) = memory_limit {
        fact.uint("memory_limit_mb", mb(memory));
    }
    if let Some(cpu) = cpu_limit {
        fact.uint("cpu_limit_millicores", cpu.round() as u64);
    }
    // O pedido do pod é a soma dos pedidos dos contêineres; um sem pedido entra com o limite dele
    // (o que o Kubernetes assume), ou com nada. Sem nenhum pedido nem limite, o pod não pede.
    let request = |what: &str, read: fn(&str) -> Option<f64>| -> Option<f64> {
        let each: Vec<Option<f64>> = declared.iter().map(|c| {
            let r = c.get("resources");
            r.get("requests").get(what).text().and_then(read).or_else(|| r.get("limits").get(what).text().and_then(read))
        }).collect();
        each.iter().any(Option::is_some).then(|| each.iter().flatten().sum())
    };
    let (cpu_request, memory_request) = (request("cpu", millicores), request("memory", bytes));
    if let Some(cpu) = cpu_request {
        fact.uint("cpu_request_millicores", cpu.round() as u64);
    }
    if let Some(memory) = memory_request {
        fact.uint("memory_request_mb", mb(memory));
    }
    // Os mesmos números pelos nomes curtos, que o motor prefere para os recursos de um serviço:
    // o uso, e os limites e pedidos como objetos `{cpu_millicores, memory_mb}`.
    let pair = |cpu: Option<f64>, memory: Option<f64>| -> Object {
        let mut o = Object::new();
        if let Some(cpu) = cpu {
            o.uint("cpu_millicores", cpu.round() as u64);
        }
        if let Some(memory) = memory {
            o.uint("memory_mb", mb(memory));
        }
        o
    };
    if let Some(cpu) = cpu_used {
        fact.uint("cpu_millicores", cpu.round() as u64);
    }
    if let Some(memory) = memory_used {
        fact.uint("memory_mb", mb(memory));
    }
    fact.raw("limits", &pair(cpu_limit, memory_limit).finish()).raw("requests", &pair(cpu_request, memory_request).finish());
    let used_memory = usage.and_then(|u| u.get("containers").items().iter().map(|c| c.get("usage").get("memory").text().and_then(bytes)).sum::<Option<f64>>());
    if let (Some(used), Some(limit)) = (used_memory, memory_limit.filter(|l| *l > 0.0)) {
        fact.raw("memory_used_percent_of_limit", &decimal(used * 100.0 / limit));
    }
    if let Some(created) = created {
        fact.uint("age_seconds", (now - created).max(0) as u64);
    }
    Some(fact.finish())
}

/// O fato `k8s.workload`, de um Deployment, StatefulSet ou DaemonSet.
pub(crate) fn workload(kind: &str, item: &Value, h: &Header) -> String {
    let meta = item.get("metadata");
    let (namespace, name) = (meta.get("namespace").text().unwrap_or(""), meta.get("name").text().unwrap_or(""));
    let (spec, status) = (item.get("spec"), item.get("status"));
    let count = |v: &Value| v.number().map(|n| n.max(0.0) as u64).unwrap_or(0);
    let (desired, ready, available, updated) = if kind == "DaemonSet" {
        (count(status.get("desiredNumberScheduled")), count(status.get("numberReady")), count(status.get("numberAvailable")), count(status.get("updatedNumberScheduled")))
    } else {
        // Sem `replicas` no spec, o Kubernetes entende um.
        (spec.get("replicas").number().map(|n| n.max(0.0) as u64).unwrap_or(1), count(status.get("readyReplicas")), count(status.get("availableReplicas")), count(status.get("updatedReplicas")))
    };
    let unavailable = desired.saturating_sub(available);
    let paused = spec.get("paused").bool() == Some(true);
    let state = if desired > 0 && available == 0 { "error" } else if unavailable > 0 || ready < desired { "warning" } else { "ok" };
    let mut fact = h.start("k8s.workload", &format!("{}:{namespace}/{name}", kind.to_lowercase()), state);
    fact.str("kind", kind).str("namespace", namespace).str("name", name).uint("desired", desired).uint("ready", ready)
        .uint("available", available).uint("updated", updated).uint("unavailable", unavailable).raw("paused", if paused { "true" } else { "false" });
    // As imagens dos contêineres do modelo do pod, na ordem dele e sem repetir: o vigia marca
    // a troca de uma delas como implantação.
    let mut images: Vec<&str> = Vec::new();
    for c in spec.get("template").get("spec").get("containers").items() {
        if let Some(image) = c.get("image").text().filter(|i| !i.is_empty() && !images.contains(i)) {
            images.push(image);
        }
    }
    let mut list = String::from("[");
    for (i, image) in images.iter().enumerate() {
        if i > 0 {
            list.push(',');
        }
        crate::json::text(&mut list, image);
    }
    list.push(']');
    fact.raw("images", &list);
    fact.finish()
}

/// Quando um aviso aconteceu por último: o `lastTimestamp`, ou, nos do formato novo, o
/// `series.lastObservedTime` ou o `eventTime`; no fim, quando foi criado.
fn last_seen(event: &Value) -> Option<(&str, (i64, u32))> {
    [event.get("lastTimestamp"), event.get("series").get("lastObservedTime"), event.get("eventTime"), event.get("metadata").get("creationTimestamp")]
        .into_iter().filter_map(|v| v.text()).find_map(|t| Some((t, instant(t)?)))
}

/// Até onde os avisos foram vistos: o instante do mais recente, e os que tinham esse instante
/// (o `lastTimestamp` só tem segundos, e dois avisos no mesmo segundo não podem se perder).
pub(crate) struct Events {
    mark: (i64, u32),
    at_mark: BTreeSet<String>,
}

impl Events {
    pub(crate) fn since(secs: i64) -> Events {
        Events { mark: (secs, 0), at_mark: BTreeSet::new() }
    }

    /// Os avisos novos desde a última vez: os mais recentes que a marca, e os da marca que
    /// ainda não tinham sido vistos (um aviso que se repete muda a contagem, e volta).
    pub(crate) fn fresh<'a>(&mut self, events: &'a [Value]) -> Vec<&'a Value> {
        let identity = |e: &Value| format!("{}/{}", e.get("metadata").get("uid").text().unwrap_or(""), e.get("count").number().or_else(|| e.get("series").get("count").number()).unwrap_or(1.0));
        let mut fresh: Vec<(&Value, (i64, u32))> = events.iter()
            .filter(|e| e.get("type").text() == Some("Warning"))
            .filter_map(|e| Some((e, last_seen(e)?.1)))
            .filter(|(e, at)| *at > self.mark || (*at == self.mark && !self.at_mark.contains(&identity(e))))
            .collect();
        fresh.sort_by_key(|(_, at)| *at);
        if let Some(newest) = fresh.last().map(|(_, at)| *at) {
            if newest > self.mark {
                self.mark = newest;
                self.at_mark.clear();
            }
            for (e, at) in &fresh {
                if *at == self.mark {
                    self.at_mark.insert(identity(e));
                }
            }
        }
        fresh.into_iter().map(|(e, _)| e).collect()
    }
}

/// O fato `k8s.event`, de um aviso do cluster. O `resource_id` é o do objeto envolvido.
pub(crate) fn event(event: &Value, h: &Header) -> String {
    let involved = event.get("involvedObject");
    let involved = if involved.is_null() { event.get("regarding") } else { involved };
    let (kind, name) = (involved.get("kind").text().unwrap_or("Object"), involved.get("name").text().unwrap_or(""));
    // Os avisos de um nó ficam no namespace `default`, mas o nó não é de namespace nenhum.
    let namespace = involved.get("namespace").text().unwrap_or("");
    let resource = if namespace.is_empty() { format!("{}:{name}", kind.to_lowercase()) } else { format!("{}:{namespace}/{name}", kind.to_lowercase()) };
    let message = event.get("message").text().or_else(|| event.get("note").text()).unwrap_or("");
    let count = event.get("count").number().or_else(|| event.get("series").get("count").number()).unwrap_or(1.0).max(1.0) as u64;
    let mut fact = h.start("k8s.event", &resource, "warning");
    fact.str("namespace", namespace).str("involved", &format!("{kind}/{name}")).str("reason", event.get("reason").text().unwrap_or(""))
        .str("message", &message.trim().chars().take(500).collect::<String>()).uint("count", count).opt("last_seen", last_seen(event).map(|(t, _)| t));
    fact.finish()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Respostas de verdade da API, cortadas ao que importa (o `managedFields` fica, para o
    /// leitor de JSON passar por ele).
    pub(crate) const NODES: &str = r#"{"kind":"NodeList","apiVersion":"v1","metadata":{"resourceVersion":"81234"},"items":[
      {"metadata":{"name":"worker-1","uid":"6c0f","labels":{"kubernetes.io/hostname":"worker-1"},"managedFields":[{"manager":"kubelet","operation":"Update","apiVersion":"v1","fieldsType":"FieldsV1","fieldsV1":{"f:status":{"f:conditions":{"k:{\"type\":\"Ready\"}":{".":{},"f:status":{}}}}}}]},
       "spec":{"podCIDR":"10.244.1.0/24"},
       "status":{"capacity":{"cpu":"4","ephemeral-storage":"102626232Ki","memory":"16374604Ki","pods":"110"},"allocatable":{"cpu":"3800m","memory":"15223628Ki"},
        "conditions":[{"type":"MemoryPressure","status":"False","reason":"KubeletHasSufficientMemory"},{"type":"DiskPressure","status":"True","reason":"KubeletHasDiskPressure"},
                      {"type":"PIDPressure","status":"False"},{"type":"Ready","status":"True","reason":"KubeletReady","message":"kubelet is posting ready status"}],
        "nodeInfo":{"kubeletVersion":"v1.30.4","osImage":"Ubuntu 22.04.4 LTS","containerRuntimeVersion":"containerd://1.7.12"}}},
      {"metadata":{"name":"worker-2"},
       "status":{"capacity":{"cpu":"2","memory":"8Gi"},"conditions":[{"type":"NetworkUnavailable","status":"False"},{"type":"Ready","status":"Unknown","reason":"NodeStatusUnknown"}],"nodeInfo":{"kubeletVersion":"v1.30.4"}}}]}"#;

    pub(crate) const NODE_METRICS: &str = r#"{"kind":"NodeMetricsList","apiVersion":"metrics.k8s.io/v1beta1","metadata":{},"items":[
      {"metadata":{"name":"worker-1","creationTimestamp":"2026-12-05T10:00:05Z"},"timestamp":"2026-12-05T10:00:00Z","window":"10.07s","usage":{"cpu":"1234567890n","memory":"8388608Ki"}}]}"#;

    pub(crate) const PODS: &str = r#"{"kind":"PodList","apiVersion":"v1","metadata":{"resourceVersion":"81300"},"items":[
      {"metadata":{"name":"web-7d9c5b-x2x9z","generateName":"web-7d9c5b-","namespace":"shop","uid":"a1","creationTimestamp":"2026-12-05T09:00:00Z","labels":{"app":"web"},
        "ownerReferences":[{"apiVersion":"apps/v1","kind":"ReplicaSet","name":"web-7d9c5b","uid":"r1","controller":true,"blockOwnerDeletion":true}]},
       "spec":{"nodeName":"worker-1","containers":[{"name":"web","image":"shop/web:1.4","resources":{"limits":{"cpu":"500m","memory":"256Mi"},"requests":{"cpu":"100m","memory":"128Mi"}}},
                                                   {"name":"proxy","image":"envoy:1.30","resources":{"limits":{"cpu":"0.25","memory":"128Mi"}}}]},
       "status":{"phase":"Running","startTime":"2026-12-05T09:00:01Z","conditions":[{"type":"Initialized","status":"True"},{"type":"Ready","status":"False","reason":"ContainersNotReady"},{"type":"ContainersReady","status":"False"}],
        "containerStatuses":[
         {"name":"web","ready":false,"restartCount":7,"image":"shop/web:1.4","state":{"waiting":{"reason":"CrashLoopBackOff","message":"back-off 5m0s restarting failed container=web"}},
          "lastState":{"terminated":{"exitCode":1,"reason":"Error","startedAt":"2026-12-05T09:54:00Z","finishedAt":"2026-12-05T09:54:03Z"}}},
         {"name":"proxy","ready":true,"restartCount":0,"state":{"running":{"startedAt":"2026-12-05T09:00:02Z"}},"lastState":{}}]}},
      {"metadata":{"name":"db-0","namespace":"shop","creationTimestamp":"2026-12-04T10:00:00Z","ownerReferences":[{"kind":"StatefulSet","name":"db","controller":true}]},
       "spec":{"nodeName":"worker-1","containers":[{"name":"postgres","resources":{"limits":{"memory":"512Mi"}}}]},
       "status":{"phase":"Running","conditions":[{"type":"Ready","status":"True"}],
        "containerStatuses":[{"name":"postgres","ready":true,"restartCount":2,"state":{"running":{"startedAt":"2026-12-05T09:40:00Z"}},
          "lastState":{"terminated":{"exitCode":137,"reason":"OOMKilled","startedAt":"2026-12-05T08:00:00Z","finishedAt":"2026-12-05T09:39:58Z"}}}]}},
      {"metadata":{"name":"backup-28900000-abcde","namespace":"shop","creationTimestamp":"2026-12-05T06:00:00Z","ownerReferences":[{"kind":"Job","name":"backup-28900000","controller":true}]},
       "spec":{"nodeName":"worker-2","containers":[{"name":"backup"}]},
       "status":{"phase":"Succeeded","containerStatuses":[{"name":"backup","restartCount":0,"state":{"terminated":{"exitCode":0,"reason":"Completed","finishedAt":"2026-12-05T06:02:00Z"}}}]}}]}"#;

    pub(crate) const POD_METRICS: &str = r#"{"kind":"PodMetricsList","apiVersion":"metrics.k8s.io/v1beta1","metadata":{},"items":[
      {"metadata":{"name":"db-0","namespace":"shop"},"timestamp":"2026-12-05T10:00:00Z","window":"15s","containers":[{"name":"postgres","usage":{"cpu":"31415926n","memory":"471859200"}}]},
      {"metadata":{"name":"web-7d9c5b-x2x9z","namespace":"shop"},"containers":[{"name":"web","usage":{"cpu":"0","memory":"0"}},{"name":"proxy","usage":{"cpu":"2m","memory":"20Mi"}}]}]}"#;

    pub(crate) const REPLICASETS: &str = r#"{"kind":"ReplicaSetList","items":[{"metadata":{"name":"web-7d9c5b","namespace":"shop","ownerReferences":[{"kind":"Deployment","name":"web","controller":true}]}}]}"#;

    pub(crate) const DEPLOYMENTS: &str = r#"{"kind":"DeploymentList","apiVersion":"apps/v1","metadata":{},"items":[
      {"metadata":{"name":"web","namespace":"shop","generation":4},"spec":{"replicas":3,"selector":{"matchLabels":{"app":"web"}},
       "template":{"spec":{"containers":[{"name":"web","image":"shop/web:1.4"},{"name":"proxy","image":"envoyproxy/envoy:v1.31"},{"name":"web-copy","image":"shop/web:1.4"}]}}},
       "status":{"observedGeneration":4,"replicas":3,"updatedReplicas":3,"readyReplicas":1,"availableReplicas":1,"unavailableReplicas":2,
        "conditions":[{"type":"Available","status":"False","reason":"MinimumReplicasUnavailable"}]}},
      {"metadata":{"name":"api","namespace":"shop"},"spec":{"paused":true},"status":{"replicas":1,"updatedReplicas":1,"readyReplicas":1,"availableReplicas":1}}]}"#;

    pub(crate) const EVENTS: &str = r#"{"kind":"EventList","apiVersion":"v1","metadata":{"resourceVersion":"81310"},"items":[
      {"metadata":{"name":"web-7d9c5b-x2x9z.17e3","namespace":"shop","uid":"e1"},"involvedObject":{"kind":"Pod","namespace":"shop","name":"web-7d9c5b-x2x9z","uid":"a1","fieldPath":"spec.containers{web}"},
       "reason":"BackOff","message":"Back-off restarting failed container web in pod web-7d9c5b-x2x9z_shop(a1)","source":{"component":"kubelet","host":"worker-1"},
       "firstTimestamp":"2026-12-05T09:10:00Z","lastTimestamp":"2026-12-05T09:59:00Z","count":42,"type":"Warning"},
      {"metadata":{"name":"db-0.17e4","namespace":"shop","uid":"e2"},"involvedObject":{"kind":"Pod","namespace":"shop","name":"db-0"},"reason":"Pulled","message":"Container image already present","lastTimestamp":"2026-12-05T09:59:30Z","count":1,"type":"Normal"},
      {"metadata":{"name":"worker-1.17e5","namespace":"default","uid":"e3"},"involvedObject":{"kind":"Node","name":"worker-1"},"reason":"FreeDiskSpaceFailed","message":"failed to garbage collect required amount of images. Wanted to free 4 bytes, but freed 0 bytes ","lastTimestamp":null,
       "eventTime":"2026-12-05T09:59:00.123456Z","series":{"count":3,"lastObservedTime":"2026-12-05T09:59:40.000000Z"},"type":"Warning"}]}"#;

    pub(crate) fn header() -> Header {
        Header { cluster: "prod".into(), observed_at: "2026-12-05T10:00:00.000Z".into(), ttl: 180 }
    }

    fn items(text: &str) -> Vec<Value> {
        let (items, _) = super::super::take_items(crate::json::parse(text).expect("sample is JSON"));
        items
    }

    const NOW: i64 = 1_796_464_800; // 2026-12-05T10:00:00Z

    #[test]
    fn a_node_with_its_conditions_and_usage() {
        let nodes = items(NODES);
        let usage = items(NODE_METRICS);
        assert_eq!(super::super::instant("2026-12-05T10:00:00Z"), Some((NOW, 0)));
        assert_eq!(node(&nodes[0], Some(&usage[0]), 9, &header()), concat!(
            r#"{"type":"k8s.node","schema_version":1,"resource_id":"k8s:prod:node:worker-1","observed_at":"2026-12-05T10:00:00.000Z","ttl_seconds":180,"method":"kubernetes","cluster":"prod","status":"warning","#,
            r#""name":"worker-1","ready":true,"conditions":{"MemoryPressure":false,"DiskPressure":true,"PIDPressure":false},"kubelet_version":"v1.30.4","cpu_capacity":4,"memory_capacity_mb":15991,"#,
            r#""cpu_used_millicores":1235,"memory_used_mb":8192,"pods":9}"#));
        // sem métricas, sem uso; e um nó que não responde não está pronto
        let second = node(&nodes[1], None, 0, &header());
        assert!(second.contains(r#""status":"error","name":"worker-2","ready":false,"conditions":{"NetworkUnavailable":false},"kubelet_version":"v1.30.4","cpu_capacity":2,"memory_capacity_mb":8192,"pods":0}"#), "{second}");
    }

    #[test]
    fn pods_that_crash_that_were_killed_and_that_finished() {
        let pods = items(PODS);
        let usage = items(POD_METRICS);
        let web = pod(&pods[0], Some(&usage[1]), Some("Deployment/web"), NOW, &header()).unwrap();
        assert_eq!(web, concat!(
            r#"{"type":"k8s.pod","schema_version":1,"resource_id":"k8s:prod:pod:shop/web-7d9c5b-x2x9z","observed_at":"2026-12-05T10:00:00.000Z","ttl_seconds":180,"method":"kubernetes","cluster":"prod","status":"error","#,
            r#""namespace":"shop","name":"web-7d9c5b-x2x9z","owner":"Deployment/web","workload":"web","workload_kind":"Deployment","node":"worker-1","phase":"Running","ready":false,"restarts":7,"oomkills":0,"waiting_reason":"CrashLoopBackOff","#,
            r#""last_terminated_reason":"Error","last_terminated_at":"2026-12-05T09:54:03Z","last_restart_reason":"Error","cpu_used_millicores":2,"memory_used_mb":20,"memory_limit_mb":384,"cpu_limit_millicores":750,"#,
            r#""cpu_request_millicores":350,"memory_request_mb":256,"cpu_millicores":2,"memory_mb":20,"limits":{"cpu_millicores":750,"memory_mb":384},"requests":{"cpu_millicores":350,"memory_mb":256},"#,
            r#""memory_used_percent_of_limit":5.2,"age_seconds":3600}"#));
        let db = pod(&pods[1], Some(&usage[0]), controller(&pods[1]).as_deref(), NOW, &header()).unwrap();
        assert!(db.contains(r#""status":"warning","namespace":"shop","name":"db-0","owner":"StatefulSet/db","workload":"db","workload_kind":"StatefulSet","node":"worker-1","phase":"Running","ready":true,"restarts":2,"oomkills":1,"last_terminated_reason":"OOMKilled","last_terminated_at":"2026-12-05T09:39:58Z","last_restart_reason":"OOMKilled","cpu_used_millicores":31,"memory_used_mb":450,"memory_limit_mb":512,"memory_request_mb":512,"cpu_millicores":31,"memory_mb":450,"limits":{"memory_mb":512},"requests":{"memory_mb":512},"memory_used_percent_of_limit":87.9,"age_seconds":86400}"#), "{db}");
        // sem pedido de CPU em contêiner nenhum, nem limite, o pod não pede CPU
        assert!(!db.contains("cpu_request"), "{db}");
        // sem limite de CPU nalgum contêiner, o pod não tem limite de CPU; sem métricas, sem uso
        assert!(!db.contains("cpu_limit") && !pod(&pods[1], None, None, NOW, &header()).unwrap().contains("used"));
        // o que terminou bem há quase quatro horas não é mais dito; há meia hora, é
        assert_eq!(pod(&pods[2], None, None, NOW, &header()), None);
        let recent = pod(&pods[2], None, Some("Job/backup-28900000"), NOW - 3 * 3600 - 1800, &header()).unwrap();
        assert!(recent.contains(r#""status":"ok""#) && recent.contains(r#""phase":"Succeeded","ready":false,"restarts":0,"oomkills":0,"last_terminated_reason":"Completed""#), "{recent}");
        assert!(recent.contains(r#""workload":"backup-28900000","workload_kind":"Job""#) && !recent.contains("_request_"), "{recent}");
        // um contêiner que acabou sem reiniciar não diz motivo de reinício; sem nada declarado, objetos vazios
        assert!(!recent.contains("last_restart_reason") && recent.contains(r#""limits":{},"requests":{}"#), "{recent}");
        assert_eq!(controller(&pods[0]).as_deref(), Some("ReplicaSet/web-7d9c5b"));
        assert_eq!(controller(&items(REPLICASETS)[0]).as_deref(), Some("Deployment/web"));
    }

    #[test]
    fn deployments_with_replicas_missing() {
        let deployments = items(DEPLOYMENTS);
        assert_eq!(workload("Deployment", &deployments[0], &header()), concat!(
            r#"{"type":"k8s.workload","schema_version":1,"resource_id":"k8s:prod:deployment:shop/web","observed_at":"2026-12-05T10:00:00.000Z","ttl_seconds":180,"method":"kubernetes","cluster":"prod","status":"warning","#,
            r#""kind":"Deployment","namespace":"shop","name":"web","desired":3,"ready":1,"available":1,"updated":3,"unavailable":2,"paused":false,"images":["shop/web:1.4","envoyproxy/envoy:v1.31"]}"#));
        assert!(workload("Deployment", &deployments[1], &header()).contains(r#""status":"ok","kind":"Deployment","namespace":"shop","name":"api","desired":1,"ready":1,"available":1,"updated":1,"unavailable":0,"paused":true,"images":[]}"#));
        let ds = crate::json::parse(r#"{"metadata":{"name":"agent","namespace":"ops"},"status":{"desiredNumberScheduled":3,"numberReady":0,"numberAvailable":0,"updatedNumberScheduled":3}}"#).unwrap();
        assert!(workload("DaemonSet", &ds, &header()).contains(r#""resource_id":"k8s:prod:daemonset:ops/agent""#) && workload("DaemonSet", &ds, &header()).contains(r#""status":"error""#));
    }

    #[test]
    fn warnings_once_each_since_the_previous_cycle() {
        let events = items(EVENTS);
        let mut seen = Events::since(NOW - 3600);
        let fresh = seen.fresh(&events);
        assert_eq!(fresh.len(), 2, "the Normal one stays out");
        let facts: Vec<String> = fresh.iter().map(|e| event(e, &header())).collect();
        assert_eq!(facts[0], concat!(
            r#"{"type":"k8s.event","schema_version":1,"resource_id":"k8s:prod:pod:shop/web-7d9c5b-x2x9z","observed_at":"2026-12-05T10:00:00.000Z","ttl_seconds":180,"method":"kubernetes","cluster":"prod","status":"warning","#,
            r#""namespace":"shop","involved":"Pod/web-7d9c5b-x2x9z","reason":"BackOff","message":"Back-off restarting failed container web in pod web-7d9c5b-x2x9z_shop(a1)","count":42,"last_seen":"2026-12-05T09:59:00Z"}"#));
        assert!(facts[1].contains(r#""resource_id":"k8s:prod:node:worker-1""#) && facts[1].contains(r#""namespace":"","involved":"Node/worker-1","reason":"FreeDiskSpaceFailed","#) && facts[1].contains(r#""count":3,"last_seen":"2026-12-05T09:59:40.000000Z"}"#), "{}", facts[1]);
        assert!(facts[1].contains(r#"but freed 0 bytes","#), "the message is trimmed");
        // de novo, a mesma lista: nada novo
        assert!(seen.fresh(&events).is_empty());
        // o aviso que se repete no mesmo segundo volta, com a contagem nova; um mais antigo, não
        let again = items(&EVENTS.replace(r#""count":42"#, r#""count":43"#).replace(r#""lastTimestamp":"2026-12-05T09:59:00Z""#, r#""lastTimestamp":"2026-12-05T09:59:40Z""#));
        assert_eq!(seen.fresh(&again).len(), 1);
        assert!(seen.fresh(&again).is_empty());
        // uma mensagem enorme vai cortada
        let long = crate::json::parse(&format!(r#"{{"type":"Warning","involvedObject":{{"kind":"Pod","name":"p","namespace":"n"}},"message":"{}","lastTimestamp":"2026-12-05T10:00:00Z"}}"#, "x".repeat(2000))).unwrap();
        assert!(event(&long, &header()).contains(&format!(r#""message":"{}","count":1"#, "x".repeat(500))));
    }
}
