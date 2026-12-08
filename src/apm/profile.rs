//! O perfil sob demanda: o gráfico de chamas de um serviço por N segundos.
//!
//! Quem amostra as pilhas é o perfilador eBPF do OpenTelemetry (`otelcol-ebpf-profiler`, Apache
//! 2.0), num contêiner ao lado do Beyla, com as mesmas capacidades. Ele não sabe ser ligado por
//! um pedido nem se limitar a um pod: roda o tempo todo, a poucas amostras por segundo, e manda
//! as pilhas de todos os processos do nó, em OTLP/HTTP com JSON, para `127.0.0.1` (o
//! `apm.profiles_listen` do coletor). O coletor só guarda o que um pedido aberto quer.
//!
//! A cada 5 s o coletor pergunta ao vigia (`GET /collectors/{name}/requests`) se há pedido de
//! perfil. Para cada um, lê pela API do cluster os contêineres dos pods do serviço, junta por
//! N segundos as pilhas deles numa árvore, e manda o fato `apm.profile` com a árvore
//! (`{name, value, children}`, no máximo 2 000 quadros; o resto vira "outros"); um serviço sem
//! contêiner neste nó volta como `elsewhere`, e o vigia oferece o pedido a outro coletor. Só nomes de
//! função: o perfilador não lê argumentos nem variáveis.
//!
//! Numa máquina Linux comum (sem cluster) não há contêiner nem namespace: o pedido diz só o
//! serviço, o nome que o Beyla dá ao processo, e as pilhas que valem são as dos processos com
//! esse nome de executável, esse `service.name`, ou na unidade do systemd com esse nome (lida
//! em `/proc/<pid>/cgroup`). Lá `elsewhere` nunca se aplica: o serviço é desta máquina.
//!
//! Onde o serviço espera: com a extensão `offcpu` do perfilador ligada, ele manda também, num
//! perfil à parte (o tipo de amostra `off_cpu`, em nanossegundos), as pilhas das threads no
//! momento em que saíram da CPU, cada uma com quanto tempo ficou fora (rede, disco, lock,
//! sono). O coletor junta essas numa segunda árvore, `offcpu`, com o valor em milissegundos de
//! espera, ao lado da de CPU (`flame`, em amostras), e diz `offcpu_state`: `done`, ou
//! `unsupported` com `offcpu_reason` quando nenhuma espera chegou do perfilador na janela.

use crate::json::{Object, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// O teto de quadros de uma árvore.
pub(crate) const MAX_FRAMES: usize = 2000;
/// O nome do quadro que junta o que passou do teto.
pub(crate) const OTHERS: &str = "outros";
/// A profundidade máxima de uma pilha na árvore: de uma mais funda ficam os quadros mais perto
/// da folha (onde o tempo é gasto), abaixo de um quadro `DEEPER`. O fato passa adiante como
/// objeto só até uns 240 níveis de JSON, dois por quadro.
pub(crate) const MAX_DEPTH: usize = 100;
/// O quadro no lugar dos de fora de uma pilha funda demais.
pub(crate) const DEEPER: &str = "[mais fundo]";
/// Quanto se espera, depois do fim da janela, pelas pilhas que o perfilador ainda não mandou
/// (ele manda a cada 5 s, com um desvio).
pub(crate) const LAG: Duration = Duration::from_secs(12);
/// Quantos perfis ao mesmo tempo, no máximo.
const MAX_OPEN: usize = 4;
/// O teto de um corpo recebido do perfilador.
const MAX_BODY: usize = 64 << 20;
/// O que se lê, e se joga fora, do corpo de um pedido recusado.
const DRAIN: usize = 1 << 20;
/// Os segundos de um pedido: de 5 a 300.
const SECONDS: (u64, u64) = (5, 300);

/// Um quadro da árvore: o valor (amostras) e os filhos pelo nome.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Node {
    pub value: u64,
    /// Um quadro do kernel do Linux, como o perfilador o marca (`kind: "kernel"` no JSON).
    pub kernel: bool,
    pub children: BTreeMap<String, Node>,
}

impl Node {
    /// Soma uma pilha, da raiz (o quadro mais de fora) para a folha.
    pub(crate) fn add(&mut self, frames: &[String], value: u64) {
        self.add_marked(frames, &[], value);
    }

    /// Como `add`, com `kernel[i]` dizendo se `frames[i]` é do kernel (o que falta é do usuário).
    pub(crate) fn add_marked(&mut self, frames: &[String], kernel: &[bool], value: u64) {
        self.value += value;
        let is_kernel = |i: usize| kernel.get(i).copied().unwrap_or(false);
        let mut node = self;
        let mut offset = 0;
        let frames = if frames.len() > MAX_DEPTH {
            offset = frames.len() - (MAX_DEPTH - 1);
            node = node.children.entry(DEEPER.to_string()).or_default();
            node.value += value;
            &frames[frames.len() - (MAX_DEPTH - 1)..]
        } else {
            frames
        };
        for (i, frame) in frames.iter().enumerate() {
            node = node.children.entry(frame.clone()).or_default();
            node.value += value;
            node.kernel |= is_kernel(offset + i);
        }
    }

    fn count(&self) -> usize {
        1 + self.children.values().map(Node::count).sum::<usize>()
    }

    /// A árvore em JSON, com no máximo `limit` quadros: ficam os de maior valor (um pai vale
    /// sempre ao menos o que o filho vale, e no empate fica o mais raso, então o pai de um
    /// quadro que fica também fica); os filhos que saem viram um quadro "outros" no pai.
    pub(crate) fn json(&self, name: &str, limit: usize) -> String {
        let total = self.count();
        if total <= limit {
            return self.render(name, &mut |_| true);
        }
        // Os quadros por (valor, profundidade), cada um com o seu caminho.
        let mut all: Vec<(u64, usize, Vec<String>)> = Vec::with_capacity(total);
        fn walk(node: &Node, path: &mut Vec<String>, out: &mut Vec<(u64, usize, Vec<String>)>) {
            out.push((node.value, path.len(), path.clone()));
            for (name, child) in &node.children {
                path.push(name.clone());
                walk(child, path, out);
                path.pop();
            }
        }
        walk(self, &mut Vec::new(), &mut all);
        all.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)).then(a.2.cmp(&b.2)));
        let mut keep = limit;
        loop {
            let kept: HashSet<&Vec<String>> = all.iter().take(keep).map(|(_, _, p)| p).collect();
            // Um "outros" em cada quadro que fica e perde algum filho.
            let others = all.iter().take(keep).filter(|(_, _, p)| self.at(p).is_some_and(|n| n.children.keys().any(|c| {
                let mut q = p.clone();
                q.push(c.clone());
                !kept.contains(&q)
            }))).count();
            if keep + others <= limit || keep <= 1 {
                let kept: HashSet<Vec<String>> = kept.into_iter().cloned().collect();
                return self.render(name, &mut |p| kept.contains(p));
            }
            keep -= keep + others - limit;
        }
    }

    fn at(&self, path: &[String]) -> Option<&Node> {
        let mut node = self;
        for p in path {
            node = node.children.get(p)?;
        }
        Some(node)
    }

    fn render(&self, name: &str, keep: &mut dyn FnMut(&Vec<String>) -> bool) -> String {
        fn go(node: &Node, name: &str, path: &mut Vec<String>, keep: &mut dyn FnMut(&Vec<String>) -> bool) -> String {
            let mut children: Vec<(&String, &Node)> = node.children.iter().collect();
            children.sort_by(|a, b| b.1.value.cmp(&a.1.value).then(a.0.cmp(b.0)));
            let mut parts = Vec::new();
            let mut folded = 0u64;
            for (child_name, child) in children {
                path.push(child_name.clone());
                if keep(path) {
                    parts.push(go(child, child_name, path, keep));
                } else {
                    folded += child.value;
                }
                path.pop();
            }
            if folded > 0 {
                parts.push(format!(r#"{{"name":"{OTHERS}","value":{folded},"children":[]}}"#));
            }
            let mut o = Object::new();
            o.str("name", name).uint("value", node.value);
            if node.kernel {
                o.str("kind", "kernel");
            }
            o.raw("children", &format!("[{}]", parts.join(",")));
            o.finish()
        }
        go(self, name, &mut Vec::new(), keep)
    }
}

/// Uma pilha recebida: de que contêiner e carga, quando, quantas vezes, e os quadros da raiz
/// para a folha. Uma pilha fora da CPU (`off_cpu`) traz em `values`, para cada instante, os
/// nanossegundos que a thread esperou.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Stack {
    pub container: String,
    pub namespace: String,
    /// O processo (`process.pid`, 0 sem ele) e o nome do executável dele.
    pub pid: u32,
    pub executable: String,
    /// Os nomes de carga que os atributos dizem (k8s.deployment.name, service.name, ...).
    pub workloads: Vec<String>,
    /// Os instantes de cada amostra (ns); vazio, `at` vale para `value` amostras.
    pub timestamps: Vec<u64>,
    pub at: u64,
    pub value: u64,
    pub frames: Vec<String>,
    /// Para cada quadro, se o perfilador o diz do kernel.
    pub kernel: Vec<bool>,
    /// Do perfil de tempo fora da CPU (o tipo de amostra `off_cpu`), não do de CPU.
    pub off_cpu: bool,
    /// Os valores da amostra, um por instante (no `off_cpu`, os nanossegundos de espera).
    pub values: Vec<u64>,
}

/// O tipo de amostra do perfil que diz tempo fora da CPU (a extensão `offcpu` do perfilador).
pub(crate) const OFF_CPU: &str = "off_cpu";

/// O atributo de localização que diz o tipo do quadro (`kernel`, `native`, `jvm`, `cpython`...).
const FRAME_TYPE: &str = "profile.frame.type";

/// O arquivo de mapeamento do kernel: o perfilador (0.166) o chama `vmlinux`; outros, `[kernel.kallsyms]`.
fn kernel_file(file: &str) -> bool {
    let base = file.rsplit('/').next().unwrap_or(file);
    base == "kernel" || base.starts_with("vmlinux") || base.starts_with("[kernel")
}

/// Um índice: o OTLP em JSON põe os inteiros de 64 bits como texto, e omite o zero.
fn index(v: &Value) -> usize {
    v.number().map(|n| n as usize).or_else(|| v.text().and_then(|t| t.parse().ok())).unwrap_or(0)
}

/// Um inteiro de 64 bits: do texto sem passar por `f64`, que perde os nanossegundos.
fn int(v: &Value) -> Option<u64> {
    v.text().and_then(|t| t.trim().parse().ok()).or_else(|| v.number().map(|n| n as u64))
}

/// Um campo pelo nome em camelCase ou em snake_case (os dois valem no OTLP em JSON).
fn field<'a>(v: &'a Value, camel: &str, snake: &str) -> &'a Value {
    let got = v.get(camel);
    if got.is_null() { v.get(snake) } else { got }
}

/// O texto de um `AnyValue`: o texto, o inteiro, ou (o OTLP de perfis a partir da v1.8) o
/// índice do texto no dicionário (`stringValueStrindex`).
fn any_text(v: &Value, string: &dyn Fn(usize) -> String) -> Option<String> {
    field(v, "stringValue", "string_value").text().map(str::to_string)
        .or_else(|| int(field(v, "intValue", "int_value")).map(|n| n.to_string()))
        .or_else(|| {
            let i = field(v, "stringValueStrindex", "string_value_strindex");
            (!i.is_null()).then(|| string(index(i)))
        })
}

/// Um atributo (`KeyValue`), com a chave escrita (`key`) ou pelo índice no dicionário
/// (`keyStrindex`): o perfilador põe assim também os atributos do recurso.
fn key_value(a: &Value, string: &dyn Fn(usize) -> String) -> Option<(String, String)> {
    let key = a.get("key").text().map(str::to_string).unwrap_or_else(|| string(index(field(a, "keyStrindex", "key_strindex"))));
    if key.is_empty() {
        return None;
    }
    Some((key, any_text(a.get("value"), string)?))
}

/// As pilhas de um `ExportProfilesServiceRequest` em JSON (o formato do OTLP de perfis em
/// desenvolvimento, com o dicionário e a tabela de pilhas).
pub(crate) fn stacks(request: &Value) -> Vec<Stack> {
    let dict = request.get("dictionary");
    let strings: Vec<&str> = field(dict, "stringTable", "string_table").items().iter().map(|s| s.text().unwrap_or("")).collect();
    let string = |i: usize| strings.get(i).copied().unwrap_or("");
    let owned = |i: usize| string(i).to_string();
    let functions = field(dict, "functionTable", "function_table").items();
    let locations = field(dict, "locationTable", "location_table").items();
    let mappings = field(dict, "mappingTable", "mapping_table").items();
    let stack_table = field(dict, "stackTable", "stack_table").items();
    let attributes = field(dict, "attributeTable", "attribute_table").items();
    let attribute = |i: usize| -> Option<(String, String)> { key_value(attributes.get(i)?, &owned) };
    // O nome de um quadro: a função; sem ela (código nativo sem símbolos), o arquivo.
    let frame_names = |location: usize| -> (Vec<String>, bool) {
        let Some(loc) = locations.get(location) else { return (vec!["[desconhecido]".into()], false) };
        let file = mappings.get(index(field(loc, "mappingIndex", "mapping_index"))).map(|m| string(index(field(m, "filenameStrindex", "filename_strindex")))).unwrap_or("");
        let typed = field(loc, "attributeIndices", "attribute_indices").items().iter().any(|i| attribute(index(i)).is_some_and(|(k, v)| k == FRAME_TYPE && v == "kernel"));
        let kernel = typed || kernel_file(file);
        let mut names: Vec<String> = loc.get("lines").items().iter().rev().map(|line| {
            let f = functions.get(index(field(line, "functionIndex", "function_index")));
            f.map(|f| string(index(field(f, "nameStrindex", "name_strindex"))).to_string()).unwrap_or_default()
        }).filter(|n| !n.is_empty()).collect();
        if names.is_empty() {
            let base = file.rsplit('/').next().unwrap_or("");
            names.push(if base.is_empty() { "[desconhecido]".into() } else { format!("[{base}]") });
        }
        (names, kernel)
    };
    let mut out = Vec::new();
    for rp in field(request, "resourceProfiles", "resource_profiles").items() {
        let mut resource: BTreeMap<String, String> = BTreeMap::new();
        for kv in rp.get("resource").get("attributes").items() {
            if let Some((k, v)) = key_value(kv, &owned) {
                resource.insert(k, v);
            }
        }
        for sp in field(rp, "scopeProfiles", "scope_profiles").items() {
            for profile in sp.get("profiles").items() {
                let time = int(field(profile, "timeUnixNano", "time_unix_nano")).unwrap_or(0);
                // O tipo de amostra: um objeto (o OTLP de perfis a partir da v1.8), ou uma lista
                // (antes dela), de que vale o primeiro.
                let kind = field(profile, "sampleType", "sample_type");
                let kind = kind.items().first().copied().unwrap_or(kind);
                let off_cpu = string(index(field(kind, "typeStrindex", "type_strindex"))) == OFF_CPU;
                for sample in profile.get("samples").items() {
                    let mut attrs = resource.clone();
                    for i in field(sample, "attributeIndices", "attribute_indices").items() {
                        if let Some((k, v)) = attribute(index(i)) {
                            attrs.insert(k, v);
                        }
                    }
                    let Some(stack) = stack_table.get(index(field(sample, "stackIndex", "stack_index"))) else { continue };
                    let ids = field(stack, "locationIndices", "location_indices").items();
                    if ids.is_empty() {
                        continue;
                    }
                    // A primeira localização é a folha: da raiz para a folha é de trás para a frente.
                    let (mut frames, mut kernel) = (Vec::new(), Vec::new());
                    for l in ids.iter().rev() {
                        let (names, k) = frame_names(index(l));
                        kernel.extend(std::iter::repeat(k).take(names.len()));
                        frames.extend(names);
                    }
                    let timestamps: Vec<u64> = field(sample, "timestampsUnixNano", "timestamps_unix_nano").items().iter().filter_map(|t| int(t)).collect();
                    let values: Vec<u64> = sample.get("values").items().iter().map(|v| int(v).unwrap_or(0)).collect();
                    let value = values.first().copied().unwrap_or(1).max(1);
                    let a = |k: &str| attrs.get(k).cloned().unwrap_or_default();
                    let workloads = ["k8s.deployment.name", "k8s.statefulset.name", "k8s.daemonset.name", "service.name"].iter().map(|k| a(k)).filter(|w| !w.is_empty()).collect();
                    let pid = a("process.pid").parse().unwrap_or(0);
                    out.push(Stack { container: a("container.id"), namespace: a("k8s.namespace.name"), pid, executable: a("process.executable.name"), workloads, timestamps, at: time, value, frames, kernel, off_cpu, values });
                }
            }
        }
    }
    out
}

/// Um pedido de perfil, como o vigia o entrega. Numa máquina, `pid` ou `process` pedem um
/// processo qualquer dela (também um que não atende nada que o Beyla veja), pelo pid ou pelo
/// nome do executável, em vez do serviço.
#[derive(Debug, Clone, PartialEq, Default)]
pub(crate) struct Request {
    pub id: String,
    pub cluster: String,
    pub namespace: String,
    pub service: String,
    pub seconds: u64,
    pub pid: u32,
    pub process: String,
    /// Quando o processo começou (em tiques depois do boot): outro com o mesmo pid não é ele.
    pub start: u64,
    /// O único coletor a quem o pedido se dirige, quando diz: o da máquina do processo.
    pub collector: String,
}

/// Os pedidos de perfil de uma resposta de `/collectors/{name}/requests`: os que se leem, e
/// os que não (com o id, para responder `failed`). Numa máquina sem cluster (`machine`) o
/// namespace pode faltar.
pub(crate) fn requests(body: &str, machine: bool) -> (Vec<Request>, Vec<(String, String)>) {
    let (mut ok, mut bad) = (Vec::new(), Vec::new());
    let Some(v) = crate::json::parse(body) else { return (ok, bad) };
    for r in v.get("requests").items() {
        if r.get("kind").text() != Some("profile") {
            continue;
        }
        let Some(id) = r.get("id").text().map(str::to_string).or_else(|| r.get("id").number().map(|n| (n as u64).to_string())) else { continue };
        let text = |k: &str| r.get(k).text().unwrap_or("").to_string();
        let seconds = r.get("seconds").number().unwrap_or(30.0);
        let (namespace, service) = (text("namespace"), text("service"));
        let pid = r.get("pid").number().filter(|n| *n >= 1.0 && *n <= u32::MAX as f64).map(|n| n as u32).unwrap_or(0);
        let process = text("process");
        if (pid > 0 || !process.is_empty()) && !machine {
            bad.push((id, "o perfil de um processo pelo pid ou pelo nome é só numa máquina; no Kubernetes, é por serviço".into()));
        } else if service.is_empty() || (namespace.is_empty() && !machine) {
            bad.push((id, "o pedido não diz o serviço e o namespace".into()));
        } else if !(SECONDS.0 as f64..=SECONDS.1 as f64).contains(&seconds) {
            bad.push((id, format!("{seconds} s está fora do que se pede: de {} a {} s", SECONDS.0, SECONDS.1)));
        } else {
            let start = r.get("start").number().filter(|n| *n >= 0.0).map(|n| n as u64).unwrap_or(0);
            ok.push(Request { id, cluster: text("cluster"), namespace, service, seconds: seconds as u64, pid, process, start, collector: text("collector") });
        }
    }
    (ok, bad)
}

/// Um perfil aberto: o pedido, a janela, os contêineres do serviço e a árvore até agora.
#[derive(Debug, Clone)]
pub(crate) struct Window {
    pub request: Request,
    pub start: SystemTime,
    pub end: SystemTime,
    pub containers: HashSet<String>,
    pub root: Node,
    pub samples: u64,
    /// Chegou alguma pilha do perfilador (de qualquer processo) durante a janela?
    pub heard: bool,
    /// A árvore de espera, em nanossegundos, e o total dela.
    pub offcpu: Node,
    pub waited: u64,
    /// Chegou alguma pilha fora da CPU (de qualquer processo) durante a janela?
    pub offcpu_heard: bool,
}

fn nanos(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0)
}

impl Window {
    pub(crate) fn new(request: Request, start: SystemTime, containers: HashSet<String>) -> Window {
        let end = start + Duration::from_secs(request.seconds);
        Window { request, start, end, containers, root: Node::default(), samples: 0, heard: false, offcpu: Node::default(), waited: 0, offcpu_heard: false }
    }

    /// Se a pilha é do serviço. Numa máquina sem cluster, `unit` diz a unidade do systemd de um
    /// processo.
    fn wants(&self, s: &Stack, unit: Option<&mut dyn FnMut(u32) -> Option<String>>) -> bool {
        let service = &self.request.service;
        match unit {
            // Um processo pedido pelo pid, ou pelo nome do executável.
            Some(_) if self.request.pid > 0 => s.pid == self.request.pid,
            Some(_) if !self.request.process.is_empty() => s.executable == self.request.process,
            Some(unit) => s.workloads.iter().any(|w| w == service) || s.executable == *service || (s.pid > 0 && unit(s.pid).as_deref() == Some(service.as_str())),
            None => (!s.container.is_empty() && self.containers.contains(&s.container))
                || (s.namespace == self.request.namespace && s.workloads.iter().any(|w| w == service)),
        }
    }

    fn take(&mut self, s: &Stack) {
        let (from, to) = (nanos(self.start), nanos(self.end));
        if s.off_cpu {
            // Os nanossegundos de espera dos instantes da janela (o valor de cada instante, na
            // mesma ordem); sem instantes, os do perfil inteiro, se ele é da janela.
            let waited: u64 = if s.timestamps.is_empty() {
                if (from..=to).contains(&s.at) { s.values.iter().sum() } else { 0 }
            } else {
                s.timestamps.iter().enumerate().filter(|(_, t)| (from..=to).contains(*t)).map(|(i, _)| s.values.get(i).copied().unwrap_or(0)).sum()
            };
            if waited > 0 {
                self.offcpu.add_marked(&s.frames, &s.kernel, waited);
                self.waited += waited;
            }
            return;
        }
        let n = if s.timestamps.is_empty() {
            if (from..=to).contains(&s.at) { s.value } else { 0 }
        } else {
            s.timestamps.iter().filter(|t| (from..=to).contains(*t)).count() as u64
        };
        if n > 0 {
            self.root.add_marked(&s.frames, &s.kernel, n);
            self.samples += n;
        }
    }
}

/// O que o receptor e quem pergunta ao vigia dividem: os perfis abertos.
#[derive(Debug, Default)]
pub(crate) struct Profiles {
    pub open: Vec<Window>,
    /// Numa máquina sem cluster, onde ler os processos (`/proc`): o serviço de um perfil é
    /// achado também pela unidade do systemd do processo.
    pub machine: Option<std::path::PathBuf>,
}

/// A unidade do systemd de um processo, pelo `cgroup` dele: `0::/system.slice/nginx.service`
/// dá `nginx`. Um processo fora de unidade de serviço (uma sessão, um contêiner) não tem.
pub(crate) fn unit(proc: &std::path::Path, pid: u32) -> Option<String> {
    let text = std::fs::read_to_string(proc.join(pid.to_string()).join("cgroup")).ok()?;
    text.lines().find_map(|line| {
        let path = line.splitn(3, ':').nth(2)?;
        // o cgroup v2 (`0::`), ou o hierárquico do systemd no v1 (`1:name=systemd:`)
        if !(line.starts_with("0::") || line.contains(":name=systemd:")) {
            return None;
        }
        path.rsplit('/').find_map(|part| part.strip_suffix(".service")).filter(|u| !u.is_empty()).map(|u| u.split('@').next().unwrap_or(u).to_string())
    })
}

impl Profiles {
    /// As pilhas que chegaram, em cada perfil aberto que as quer.
    pub(crate) fn ingest(&mut self, stacks: &[Stack], now: SystemTime) {
        // A unidade de cada processo, lida uma vez por pedido do perfilador.
        let mut units: HashMap<u32, Option<String>> = HashMap::new();
        let proc = self.machine.clone();
        let mut unit_of = |pid: u32| units.entry(pid).or_insert_with(|| proc.as_deref().and_then(|p| unit(p, pid))).clone();
        for w in &mut self.open {
            if now >= w.start && now <= w.end + LAG {
                w.heard = true;
                w.offcpu_heard |= stacks.iter().any(|s| s.off_cpu);
            }
            for s in stacks {
                let wanted = if self.machine.is_some() { w.wants(s, Some(&mut unit_of)) } else { w.wants(s, None) };
                if wanted {
                    w.take(s);
                }
            }
        }
    }

    /// Os perfis cuja janela acabou (e a espera depois dela).
    pub(crate) fn due(&mut self, now: SystemTime) -> Vec<Window> {
        let (done, open): (Vec<Window>, Vec<Window>) = self.open.drain(..).partition(|w| now >= w.end + LAG);
        self.open = open;
        done
    }
}

/// A parte de espera de um fato: o estado, o motivo e a árvore.
pub(crate) struct OffCpu<'a> {
    pub state: &'a str,
    pub reason: Option<&'a str>,
    pub tree: String,
}

/// O fato `apm.profile`; `hz` é a taxa de amostragem de CPU do perfilador (`apm.profiles_hz`); `offcpu` só num perfil que aconteceu (`done` ou `unsupported`).
pub(crate) fn fact(r: &Request, cluster: &str, hz: u32, at: SystemTime, samples: u64, state: &str, reason: Option<&str>, flame: &str, offcpu: Option<OffCpu>) -> String {
    let mut o = Object::new();
    o.str("type", "apm.profile").uint("schema_version", 1).str("resource_id", &format!("apm:{cluster}:{}/{}", r.namespace, r.service))
        .str("observed_at", &crate::event::rfc3339(SystemTime::now())).str("request_id", &r.id).str("cluster", cluster)
        .str("namespace", &r.namespace).str("service", &r.service).str("at", &crate::event::rfc3339(at)).uint("seconds", r.seconds)
        .uint("samples", samples).uint("hz", u64::from(hz)).str("state", state);
    if r.pid > 0 {
        o.uint("pid", u64::from(r.pid));
    }
    if let Some(reason) = reason {
        o.str("reason", reason);
    }
    o.raw("flame", flame);
    if let Some(off) = offcpu {
        o.str("offcpu_state", off.state);
        if let Some(reason) = off.reason {
            o.str("offcpu_reason", reason);
        }
        o.raw("offcpu", &off.tree);
    }
    o.finish()
}

/// A árvore vazia de um perfil que não deu nada.
fn empty(service: &str) -> String {
    Node::default().json(service, MAX_FRAMES)
}

/// A árvore de nanossegundos em milissegundos, arredondados; o quadro que fica com menos de
/// meio milissegundo sai (a raiz fica sempre).
pub(crate) fn millis(ns: &Node) -> Node {
    fn ms(v: u64) -> u64 {
        (v + 500_000) / 1_000_000
    }
    Node {
        value: ms(ns.value),
        kernel: ns.kernel,
        children: ns.children.iter().filter(|(_, c)| ms(c.value) > 0).map(|(name, c)| (name.clone(), millis(c))).collect(),
    }
}

/// Por que não há espera num perfil cujo perfilador mandou pilhas de CPU.
const NO_OFFCPU: &str = "o perfilador não mandou tempo fora da CPU nesta máquina durante o perfil: a extensão offcpu dele não está ligada (a variante apm/offcpu do manifesto, ou extensions.offcpu e probes: [offcpu] no receptor profiling), ou o kernel não a deixa prender no finish_task_switch";

/// O fato de um perfil que acabou: `done` com a árvore; `unsupported` quando o perfilador não
/// mandou nada na janela (o kernel sem eBPF, sem as capacidades, ou o contêiner dele parado).
/// A espera vai ao lado: `done` com a árvore em milissegundos, ou `unsupported` com o motivo.
pub(crate) fn finished(w: &Window, cluster: &str, hz: u32) -> String {
    let service = &w.request.service;
    if !w.heard {
        let why = "o perfilador eBPF não mandou pilhas nesta máquina durante o perfil: o kernel sem eBPF, sem as capacidades, ou o contêiner dele parado";
        return fact(&w.request, cluster, hz, w.start, 0, "unsupported", Some(why), &empty(service),
                    Some(OffCpu { state: "unsupported", reason: Some(why), tree: empty(service) }));
    }
    let reason = (w.samples == 0).then_some(
        "nenhuma amostra do serviço: ele não usou CPU nestes segundos, ou a linguagem dele não é entendida pelo perfilador");
    let offcpu = if !w.offcpu_heard {
        OffCpu { state: "unsupported", reason: Some(NO_OFFCPU), tree: empty(service) }
    } else {
        let reason = (w.waited == 0).then_some("nenhuma espera do serviço amostrada nestes segundos: o perfilador guarda só uma parte das saídas da CPU (offcpu.threshold)");
        OffCpu { state: "done", reason, tree: millis(&w.offcpu).json(service, MAX_FRAMES) }
    };
    fact(&w.request, cluster, hz, w.start, w.samples, "done", reason, &w.root.json(service, MAX_FRAMES), Some(offcpu))
}

/// Recebe do perfilador, em `listener`, os pedidos OTLP/HTTP de perfis em JSON, até `stop`.
pub(crate) fn receive(listener: TcpListener, profiles: Arc<Mutex<Profiles>>, health: Arc<super::health::Health>, stop: Arc<AtomicBool>, log: Arc<dyn Fn(&str) + Send + Sync>) {
    let _ = listener.set_nonblocking(true);
    let mut said = false;
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                let _ = stream.set_nonblocking(false);
                match one(stream, &profiles) {
                    Ok(()) => health.stacks(std::time::Instant::now()),
                    Err(e) if !said => {
                        log(&format!("apm: a request from the profiler could not be read ({e})"));
                        said = true;
                    }
                    Err(_) => {}
                }
            }
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
}

/// Um pedido HTTP: o corpo em JSON vira pilhas; responde `{}` (o OTLP sem recusa parcial).
fn one(stream: TcpStream, profiles: &Mutex<Profiles>) -> Result<(), String> {
    stream.set_read_timeout(Some(Duration::from_secs(10))).map_err(|e| e.to_string())?;
    stream.set_write_timeout(Some(Duration::from_secs(10))).map_err(|e| e.to_string())?;
    let mut reader = BufReader::new(stream);
    let mut first = String::new();
    reader.read_line(&mut first).map_err(|e| e.to_string())?;
    let (mut length, mut json, mut plain) = (None, false, true);
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).map_err(|e| e.to_string())? == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        let Some((name, value)) = line.split_once(':') else { continue };
        let (name, value) = (name.trim().to_ascii_lowercase(), value.trim().to_ascii_lowercase());
        match name.as_str() {
            "content-length" => length = value.parse::<usize>().ok(),
            "content-type" => json = value.starts_with("application/json"),
            "content-encoding" => plain = value.is_empty() || value == "identity",
            _ => {}
        }
    }
    let mut out = reader.get_ref().try_clone().map_err(|e| e.to_string())?;
    let reply = |out: &mut TcpStream, status: &str, body: &str| {
        let _ = write!(out, "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        let _ = out.flush();
    };
    // Uma recusa lê antes o corpo que veio (até 1 MiB) e só então responde e fecha: fechar com
    // dados por ler faz o sistema mandar RST no lugar do fim, e quem mandou pode perder a
    // resposta (no Windows, quase sempre).
    let refuse = |reader: &mut BufReader<TcpStream>, out: &mut TcpStream, status: &str, body: &str| {
        let _ = reader.get_ref().set_read_timeout(Some(Duration::from_secs(2)));
        let _ = std::io::copy(&mut reader.by_ref().take(length.unwrap_or(0).min(DRAIN) as u64), &mut std::io::sink());
        reply(out, status, body);
        let _ = out.shutdown(std::net::Shutdown::Write);
    };
    let path = first.split_whitespace().nth(1).unwrap_or("");
    if !first.starts_with("POST ") || !(path.ends_with("/v1development/profiles") || path.ends_with("/v1/profiles")) {
        refuse(&mut reader, &mut out, "404 Not Found", "{}");
        return Ok(());
    }
    if !json || !plain {
        refuse(&mut reader, &mut out, "415 Unsupported Media Type", r#"{"message":"only application/json without compression"}"#);
        return Err("the profiler must send JSON without compression (encoding: json, compression: none)".into());
    }
    let Some(length) = length.filter(|n| *n <= MAX_BODY) else {
        refuse(&mut reader, &mut out, "413 Payload Too Large", "{}");
        return Err("a body without Content-Length, or too large".into());
    };
    let mut body = vec![0u8; length];
    reader.read_exact(&mut body).map_err(|e| e.to_string())?;
    let parsed = std::str::from_utf8(&body).ok().and_then(crate::json::parse);
    let Some(request) = parsed else {
        reply(&mut out, "400 Bad Request", "{}");
        return Err("the body is not JSON".into());
    };
    let stacks = stacks(&request);
    profiles.lock().unwrap_or_else(|e| e.into_inner()).ingest(&stacks, SystemTime::now());
    reply(&mut out, "200 OK", "{}");
    Ok(())
}

/// Os contêineres dos pods de um serviço (a carga dona deles) num namespace, pela API do
/// cluster: o id sem o prefixo do runtime (`containerd://`).
pub(crate) fn containers(api: &crate::kubernetes::Api, namespace: &str, service: &str) -> Result<HashSet<String>, String> {
    let path = format!("/api/v1/namespaces/{}/pods", crate::kubernetes::encode(namespace));
    let pods = api.list(&path, std::time::Instant::now() + Duration::from_secs(15)).map_err(|e| format!("{path}: {e:?}"))?;
    let mut out = HashSet::new();
    for pod in pods {
        let hash = pod.get("metadata").get("labels").get("pod-template-hash").text().unwrap_or("").to_string();
        let owned = pod.get("metadata").get("ownerReferences").items().iter().any(|o| {
            let name = o.get("name").text().unwrap_or("");
            match o.get("kind").text() {
                // O ReplicaSet de um Deployment chama-se `<deployment>-<pod-template-hash>`.
                Some("ReplicaSet") => !hash.is_empty() && name == format!("{service}-{hash}"),
                _ => name == service,
            }
        });
        if !owned {
            continue;
        }
        for status in pod.get("status").get("containerStatuses").items() {
            if let Some(id) = status.get("containerID").text() {
                let id = id.split_once("://").map(|(_, id)| id).unwrap_or(id);
                if !id.is_empty() {
                    out.insert(id.to_string());
                }
            }
        }
    }
    Ok(out)
}

/// Quem pergunta ao vigia pelos pedidos, abre os perfis e manda os que acabaram.
pub(crate) struct Poller {
    pub name: String,
    pub key: String,
    pub cluster: String,
    /// A taxa de amostragem de CPU do perfilador (`apm.profiles_hz`), dita em cada fato.
    pub hz: u32,
    pub sink: Arc<dyn crate::sink::Sink>,
    pub profiles: Arc<Mutex<Profiles>>,
    /// Os serviços (namespace, nome) que o Beyla viu neste nó na última leitura.
    pub local: Arc<Mutex<BTreeSet<(String, String)>>>,
    pub api: Option<crate::kubernetes::Api>,
    pub log: Arc<dyn Fn(&str) + Send + Sync>,
    pub said: Option<String>,
    /// Numa máquina sem cluster: o serviço é sempre daqui.
    pub machine: bool,
}

impl Poller {
    /// Um ciclo: os perfis que acabaram saem; os pedidos novos abrem perfis.
    pub(crate) fn cycle(&mut self, now: SystemTime, emit: &mut dyn FnMut(String)) {
        let done = self.profiles.lock().unwrap_or_else(|e| e.into_inner()).due(now);
        for w in done {
            let fact = finished(&w, &self.cluster, self.hz);
            (self.log)(&format!("apm: profile {} of {}/{} finished: {} samples and {} ms waiting from {} containers, {} bytes",
                                w.request.id, w.request.namespace, w.request.service, w.samples, w.waited / 1_000_000, w.containers.len(), fact.len()));
            emit(fact);
        }
        let path = format!("/collectors/{}/requests", crate::kubernetes::encode(&self.name));
        let body = match self.sink.ask(&path, &self.key) {
            Ok(body) => {
                self.said = None;
                body
            }
            Err(e) => {
                let why = format!("apm: the profile requests could not be asked ({e})");
                if self.said.as_deref() != Some(why.as_str()) {
                    (self.log)(&why);
                    self.said = Some(why);
                }
                return;
            }
        };
        let (asked, bad) = requests(&body, self.machine);
        for (id, why) in bad {
            let r = Request { id, cluster: self.cluster.clone(), ..Request::default() };
            emit(fact(&r, &self.cluster, self.hz, now, 0, "failed", Some(&why), &empty(""), None));
        }
        for r in asked {
            // O serviço roda noutro nó: o vigia oferece o pedido a outro coletor do cluster.
            if self.elsewhere(&r) {
                emit(fact(&r, &self.cluster, self.hz, now, 0, "elsewhere", Some("não roda neste nó"), &empty(&r.service), None));
                continue;
            }
            if let Some(why) = self.refusal(&r) {
                emit(fact(&r, &self.cluster, self.hz, now, 0, "failed", Some(&why), &empty(&r.service), None));
                continue;
            }
            let containers = match &self.api {
                Some(api) => match containers(api, &r.namespace, &r.service) {
                    Ok(c) => c,
                    Err(e) => {
                        emit(fact(&r, &self.cluster, self.hz, now, 0, "failed", Some(&format!("os pods do serviço não puderam ser lidos pela API do cluster ({e})")), &empty(&r.service), None));
                        continue;
                    }
                },
                None => HashSet::new(),
            };
            self.profiles.lock().unwrap_or_else(|e| e.into_inner()).open.push(Window::new(r, now, containers));
        }
    }

    /// O Beyla deste nó já leu e não viu o serviço: nenhum contêiner dele roda aqui.
    fn elsewhere(&self, r: &Request) -> bool {
        if self.machine {
            return false;
        }
        let local = self.local.lock().unwrap_or_else(|e| e.into_inner());
        !local.is_empty() && !local.contains(&(r.namespace.clone(), r.service.clone()))
    }

    fn refusal(&self, r: &Request) -> Option<String> {
        // Um pedido de outro coletor (o de outra máquina do mesmo cluster) não é para este.
        if !r.collector.is_empty() && r.collector != self.name {
            return Some(format!("o pedido é do coletor {}, e este é o {}", r.collector, self.name));
        }
        let mine = !r.collector.is_empty();
        if !mine && !r.cluster.is_empty() && r.cluster != self.cluster {
            return Some(format!("o pedido é do cluster {}, e este coletor é do {}", r.cluster, self.cluster));
        }
        let profiles = self.profiles.lock().unwrap_or_else(|e| e.into_inner());
        if profiles.open.len() >= MAX_OPEN {
            return Some(format!("já há {MAX_OPEN} perfis abertos neste coletor"));
        }
        // O pid ainda é o processo pedido? Um que acabou, ou outro que ganhou o pid, não.
        if let (true, Some(proc)) = (r.pid > 0, profiles.machine.as_deref()) {
            match super::processes::started(proc, r.pid) {
                None => return Some(format!("o processo {} não roda mais nesta máquina", r.pid)),
                Some(start) if r.start > 0 && start != r.start => {
                    return Some(format!("o pid {} é agora de outro processo: o pedido era de um que já acabou", r.pid))
                }
                _ => {}
            }
        }
        None
    }
}

#[cfg(test)]
#[path = "profile_tests.rs"]
mod tests;
