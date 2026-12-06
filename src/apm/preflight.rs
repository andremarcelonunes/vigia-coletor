//! O diagnóstico do nó para o APM: o fato `node.preflight`, que diz ao vigia o que o nó é e de
//! que nível de permissão o Beyla e o perfilador precisam nele, para a console instalar sempre
//! com o nível 0 e, se o nó pedir mais, dizer qual e por quê.
//!
//! O coletor das aplicações o manda ao subir, a cada hora, e quando o que ele diz muda (a falta
//! de resposta do Beyla e o silêncio do perfilador só se veem minutos depois de subir). Num pod
//! do Kubernetes os arquivos que contam são do nó, mesmo sem permissão nenhuma no contêiner:
//! `/proc/sys/kernel/*`, `/sys/kernel/btf/vmlinux` e `/sys/fs/selinux` são os do kernel, que é
//! um só; o tracefs do nó vem montado só para ler. O nome do nó vem de `NODE_NAME` (a API
//! descendente), e o sistema do nó (`osImage`), da API do cluster: o `/etc/os-release` do
//! contêiner é o da imagem. Numa máquina comum, tudo vem dela mesma.
//!
//! Os níveis (os de `packaging/kubernetes/apm` e de `packaging/linux`): 1 para Bottlerocket ou
//! SELinux em enforcing; 2 para kernel anterior ao 5.8 (sem CAP_BPF nem CAP_PERFMON), ou quando o
//! Beyla ou o perfilador calados dizem, no log ou na saída, que lhes falta permissão (EPERM,
//! `operation not permitted`, `permission denied`). Só o silêncio não sobe o nível: o Beyla pode
//! levar minutos instrumentando ao subir pela primeira vez, e isso é "aguardando o Beyla". O 3
//! (privilegiado) não sai daqui: só quem viu o 2 falhar o pede.

use super::health::Health;
use crate::json::{Object, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

/// De quanto em quanto tempo o fato sai, mesmo sem mudar nada.
pub(crate) const EVERY: Duration = Duration::from_secs(3600);
/// De quanto em quanto tempo se olha o nó (e se o que ele diz mudou).
pub(crate) const CHECK: u64 = 60;
/// Quanto vale um fato: duas horas, para o de cada hora nunca vencer antes do próximo.
const TTL: u64 = 2 * 3600;

/// O nome desta máquina.
pub(crate) fn hostname() -> String {
    let from_proc = std::fs::read_to_string("/proc/sys/kernel/hostname").ok().map(|t| t.trim().to_string()).filter(|t| !t.is_empty());
    from_proc.or_else(system_hostname).or_else(|| std::env::var("COMPUTERNAME").ok()).unwrap_or_else(|| "localhost".into())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn system_hostname() -> Option<String> {
    let mut buf = [0u8; 256];
    let ok = unsafe { libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len()) } == 0;
    let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
    ok.then(|| String::from_utf8_lossy(&buf[..end]).trim().to_string()).filter(|t| !t.is_empty())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn system_hostname() -> Option<String> {
    None
}

/// Se um diretório é um tracefs montado (o tipo do sistema de arquivos, sem precisar ler o
/// diretório, que é só do root).
#[cfg(target_os = "linux")]
fn is_tracefs(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    const TRACEFS_MAGIC: i64 = 0x7472_6163;
    let Ok(c) = std::ffi::CString::new(path.as_os_str().as_bytes()) else { return false };
    let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
    (unsafe { libc::statfs(c.as_ptr(), &mut fs) }) == 0 && fs.f_type as i64 == TRACEFS_MAGIC
}

#[cfg(not(target_os = "linux"))]
fn is_tracefs(_: &Path) -> bool {
    false
}

/// Onde se leem os arquivos do nó: a raiz de verdade, ou uma árvore de mentira nos testes.
pub(crate) struct Host {
    pub root: PathBuf,
    /// Se um diretório é um tracefs montado.
    pub tracefs: fn(&Path) -> bool,
}

impl Host {
    pub(crate) fn real() -> Host {
        Host { root: PathBuf::from("/"), tracefs: is_tracefs }
    }

    fn read(&self, path: &str) -> Option<String> {
        std::fs::read_to_string(self.root.join(path)).ok().map(|t| t.trim().to_string())
    }

    fn number(&self, path: &str) -> Option<i64> {
        self.read(path)?.parse().ok()
    }
}

/// O que o nó diz de si pela API do cluster (`status.nodeInfo`).
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct NodeInfo {
    pub os: String,
    pub os_image: String,
    pub kernel: String,
    pub arch: String,
}

impl NodeInfo {
    pub(crate) fn of(node: &Value) -> NodeInfo {
        let info = node.get("status").get("nodeInfo");
        let text = |k: &str| info.get(k).text().unwrap_or("").to_string();
        NodeInfo { os: text("operatingSystem"), os_image: text("osImage"), kernel: text("kernelVersion"), arch: text("architecture") }
    }
}

/// O que se viu do nó.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Seen {
    pub node: String,
    pub os: String,
    pub os_image: String,
    pub kernel: String,
    pub arch: String,
    pub btf: bool,
    /// "enforcing", "permissive" ou "off".
    pub selinux: &'static str,
    /// O modo do SELinux não se leu (o contêiner não vê `/sys/fs/selinux`): ele está ligado,
    /// pelo rótulo do processo, e é tomado como enforcing.
    pub selinux_guessed: bool,
    pub perf_event_paranoid: Option<i64>,
    pub kptr_restrict: Option<i64>,
    pub cap_bpf: bool,
    pub tracefs: bool,
    pub bottlerocket: bool,
}

/// A arquitetura como os arquivos de uma versão a nomeiam (`x86_64`, `arm64`).
fn arch_name(arch: &str) -> String {
    match arch {
        "amd64" => "x86_64".into(),
        "aarch64" => "arm64".into(),
        other => other.into(),
    }
}

/// O número maior e o menor de uma versão do kernel: `7.0.0-44-generic` dá (7, 0).
pub(crate) fn kernel_version(release: &str) -> Option<(u32, u32)> {
    let mut parts = release.split('.').map(|p| p.chars().take_while(char::is_ascii_digit).collect::<String>().parse::<u32>());
    match (parts.next(), parts.next()) {
        (Some(Ok(major)), Some(Ok(minor))) => Some((major, minor)),
        _ => None,
    }
}

/// Um campo do `/etc/os-release`, sem as aspas.
fn os_release(text: &str, key: &str) -> Option<String> {
    text.lines().filter_map(|l| l.split_once('=')).find(|(k, _)| k.trim() == key).map(|(_, v)| v.trim().trim_matches('"').trim_matches('\'').to_string()).filter(|v| !v.is_empty())
}

/// Um rótulo do SELinux (`system_u:system_r:container_t:s0:c1,c2`): o AppArmor dá outra coisa
/// (`cri-containerd.apparmor.d (enforce)`, `unconfined`).
fn selinux_label(label: &str) -> bool {
    let parts: Vec<&str> = label.trim_end_matches('\0').trim().split(':').collect();
    parts.len() >= 3 && parts[0].ends_with("_u") && parts[1].ends_with("_r") && parts[2].ends_with("_t")
}

/// Olha o nó: os arquivos do kernel em `host` e, no Kubernetes, o que a API diz dele.
pub(crate) fn look(host: &Host, node: &str, info: Option<&NodeInfo>) -> Seen {
    let release = host.read("etc/os-release").unwrap_or_default();
    let info = info.cloned().unwrap_or_default();
    let os_image = Some(info.os_image.clone()).filter(|i| !i.is_empty())
        .or_else(|| os_release(&release, "PRETTY_NAME")).or_else(|| os_release(&release, "NAME")).unwrap_or_default();
    let kernel = host.read("proc/sys/kernel/osrelease").filter(|k| !k.is_empty()).unwrap_or(info.kernel.clone());
    let arch = if info.arch.is_empty() { crate::manage::platform().1.to_string() } else { arch_name(&info.arch) };
    let os = if info.os.is_empty() { std::env::consts::OS.to_string() } else { info.os.clone() };
    let bottlerocket = os_image.to_ascii_lowercase().contains("bottlerocket") || os_release(&release, "ID").as_deref() == Some("bottlerocket");
    let (selinux, selinux_guessed) = match host.read("sys/fs/selinux/enforce").as_deref() {
        Some("1") => ("enforcing", false),
        Some("0") => ("permissive", false),
        _ if host.read("proc/self/attr/current").is_some_and(|l| selinux_label(&l)) => ("enforcing", true),
        _ => ("off", false),
    };
    Seen {
        node: node.to_string(),
        os,
        os_image,
        cap_bpf: kernel_version(&kernel).is_some_and(|v| v >= (5, 8)),
        kernel,
        arch,
        btf: host.root.join("sys/kernel/btf/vmlinux").exists(),
        selinux,
        selinux_guessed,
        perf_event_paranoid: host.number("proc/sys/kernel/perf_event_paranoid"),
        kptr_restrict: host.number("proc/sys/kernel/kptr_restrict"),
        tracefs: (host.tracefs)(&host.root.join("sys/kernel/tracing")) || (host.tracefs)(&host.root.join("sys/kernel/debug/tracing")),
        bottlerocket,
    }
}

/// O que se viu do Beyla e do perfilador que não sobem: o motivo, quando é falta de permissão;
/// e o que só está calado, sem dizer por quê (aguardando: não sobe o nível).
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Evidence {
    pub beyla: Option<String>,
    pub profiler: Option<String>,
    pub waiting: Vec<String>,
}

/// O que o contêiner `name` do pod diz do seu estado: o motivo da espera (`CrashLoopBackOff`,
/// `ImagePullBackOff`) e o da última saída, com a mensagem (o fim do log, pelo
/// `FallbackToLogsOnError` do manifesto). `None` quando ele roda sem ter caído.
pub(crate) fn container_said(pod: &Value, name: &str) -> Option<String> {
    let status = pod.get("status").get("containerStatuses").items().into_iter().find(|c| c.get("name").text() == Some(name))?;
    let waiting = status.get("state").get("waiting").get("reason").text().unwrap_or("");
    let last = status.get("lastState").get("terminated");
    let (reason, message) = (last.get("reason").text().unwrap_or(""), last.get("message").text().unwrap_or(""));
    let message: String = message.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("").chars().take(300).collect();
    let parts: Vec<&str> = [waiting, reason, message.trim()].into_iter().filter(|p| !p.is_empty()).collect();
    (!parts.is_empty()).then(|| parts.join(": "))
}

/// Se o que o contêiner disse é falta de permissão.
fn permission(said: &str) -> bool {
    let said = said.to_ascii_lowercase();
    ["permission", "not permitted", "eperm", "capabilit", "cap_bpf", "cap_perfmon"].iter().any(|w| said.contains(w))
}

/// A evidência de falta de permissão: o Beyla que nunca respondeu desde a subida e o
/// perfilador calado, quando o que eles dizem (o contêiner no Kubernetes, o journal da unidade
/// numa máquina) é falta de permissão. Calado sem dizer nada, ou dizendo outra coisa (memória,
/// imagem, ainda instrumentando), não é permissão: é aguardar, e o nível não sobe.
pub(crate) fn evidence(beyla: Option<String>, profiler: bool, said: &dyn Fn(&str) -> Option<String>) -> Evidence {
    let mut waiting = Vec::new();
    let mut judged = |container: &str, what: String, wait: String| -> Option<String> {
        match said(container) {
            Some(s) if permission(&s) => Some(format!("{what}; o {container} diz: {s}")),
            Some(s) => {
                waiting.push(format!("{wait}; o {container} diz: {s}"));
                None
            }
            None => {
                waiting.push(wait);
                None
            }
        }
    };
    let beyla = beyla.and_then(|why| judged("beyla", format!("o Beyla não respondeu desde a subida ({why}): sem permissão para o eBPF neste nível"),
                                            format!("aguardando o Beyla: ainda não respondeu desde a subida ({why})")));
    let profiler = if profiler {
        judged("profiler", "o perfilador não mandou pilhas em 5 min: sem permissão para o eBPF neste nível".into(), "aguardando o perfilador: ainda sem pilhas".into())
    } else { None };
    Evidence { beyla, profiler, waiting }
}

/// Numa máquina, o que a unidade do systemd do Beyla ou do perfilador diz por último no journal:
/// a linha de falta de permissão, se há, ou a última. `None` quando o journal não se lê (o
/// usuário do coletor sem o grupo `systemd-journal` ou `adm`) ou está vazio.
pub(crate) fn unit_journal(container: &str) -> Option<String> {
    let unit = match container {
        "beyla" => "vigia-beyla.service",
        "profiler" => "vigia-perfilador.service",
        _ => return None,
    };
    let out = std::process::Command::new("journalctl").args(["-u", unit, "-n", "50", "--no-pager", "-o", "cat", "-q"])
        .stdin(std::process::Stdio::null()).stderr(std::process::Stdio::null()).output().ok()?;
    last_said(&String::from_utf8_lossy(&out.stdout))
}

/// Do fim de um log: a última linha de erro por falta de permissão, ou a última linha. Uma
/// linha que só informa (`level=INFO msg="... disabled due to missing capability CAP_SYS_ADMIN"`,
/// o Beyla dizendo que segue sem um recurso) não é erro: não sobe o nível.
fn last_said(log: &str) -> Option<String> {
    let lines: Vec<&str> = log.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    let error = |l: &str| {
        let l = l.to_ascii_lowercase();
        !l.contains("level=info") && !l.contains("level=warn") && !l.contains("level=debug")
            && ["error", "fatal", "failed", "cannot", "can't", "panic"].iter().any(|w| l.contains(w))
    };
    let line = lines.iter().rev().find(|l| permission(l) && error(l)).or(lines.iter().rev().find(|l| error(l))).or(lines.last())?;
    Some(line.chars().take(300).collect())
}

/// O nível de que o nó precisa (0 a 2) e por quê.
pub(crate) fn level(seen: &Seen, evidence: &Evidence) -> (u8, Vec<String>) {
    let mut reasons: Vec<(u8, String)> = Vec::new();
    if seen.bottlerocket {
        reasons.push((1, "Bottlerocket: o SELinux do nó barra o rótulo padrão dos contêineres (container_t)".into()));
    } else if seen.selinux == "enforcing" {
        let how = if seen.selinux_guessed { " (o processo tem rótulo do SELinux; o modo não se lê daqui e é tomado como enforcing)" } else { "" };
        reasons.push((1, format!("SELinux em enforcing{how}")));
    }
    if let Some((major, minor)) = kernel_version(&seen.kernel).filter(|v| *v < (5, 8)) {
        reasons.push((2, format!("kernel {major}.{minor}, anterior ao 5.8: não conhece CAP_BPF nem CAP_PERFMON, só SYS_ADMIN")));
    }
    for why in [&evidence.beyla, &evidence.profiler].into_iter().flatten() {
        reasons.push((2, why.clone()));
    }
    (reasons.iter().map(|(l, _)| *l).max().unwrap_or(0), reasons.into_iter().map(|(_, r)| r).collect())
}

/// O fato `node.preflight`. `cluster` só no Kubernetes.
pub(crate) fn fact(cluster: Option<&str>, seen: &Seen, level: u8, reasons: &[String], at: SystemTime) -> String {
    let id = match cluster {
        Some(c) => format!("preflight:{c}/{}", seen.node),
        None => format!("preflight:{}", seen.node),
    };
    let number = |n: Option<i64>| n.map(|n| n.to_string()).unwrap_or_else(|| "null".into());
    let flag = |b: bool| if b { "true" } else { "false" };
    let mut o = Object::new();
    o.str("type", "node.preflight").uint("schema_version", 1).str("resource_id", &id).str("observed_at", &crate::event::rfc3339(at)).uint("ttl_seconds", TTL);
    if let Some(c) = cluster {
        o.str("cluster", c);
    }
    o.str("node", &seen.node).str("os", &seen.os).str("os_image", &seen.os_image).str("kernel", &seen.kernel).str("arch", &seen.arch)
        .raw("btf", flag(seen.btf)).str("selinux", seen.selinux).raw("perf_event_paranoid", &number(seen.perf_event_paranoid))
        .raw("kptr_restrict", &number(seen.kptr_restrict)).raw("cap_bpf", flag(seen.cap_bpf)).raw("tracefs", flag(seen.tracefs))
        .uint("level_needed", level as u64);
    let reasons: Vec<String> = reasons.iter().map(|r| {
        let mut t = String::new();
        crate::json::text(&mut t, r);
        t
    }).collect();
    o.raw("reasons", &format!("[{}]", reasons.join(",")));
    o.finish()
}

/// Quem olha o nó a cada minuto e manda o fato ao subir, a cada hora e quando ele muda.
pub(crate) struct Preflight {
    pub host: Host,
    /// O nome do cluster, no Kubernetes.
    pub cluster: Option<String>,
    pub node: String,
    pub api: Option<crate::kubernetes::Api>,
    /// O pod deste coletor (namespace e nome), para ler o estado dos contêineres ao lado.
    pub pod: Option<(String, String)>,
    pub health: Arc<Health>,
    pub log: Arc<dyn Fn(&str) + Send + Sync>,
    /// Numa máquina, quem lê o que o Beyla e o perfilador disseram (o journal das unidades).
    pub machine_log: Option<fn(&str) -> Option<String>>,
    info: Option<(Instant, Option<NodeInfo>)>,
    last: Option<(Instant, Seen, u8, Vec<String>)>,
    said: bool,
    waiting: Vec<String>,
}

impl Preflight {
    pub(crate) fn new(host: Host, cluster: Option<String>, node: String, api: Option<crate::kubernetes::Api>, pod: Option<(String, String)>, health: Arc<Health>, log: Arc<dyn Fn(&str) + Send + Sync>) -> Preflight {
        Preflight { host, cluster, node, api, pod, health, log, machine_log: None, info: None, last: None, said: false, waiting: Vec::new() }
    }

    /// O nó pela API, relido a cada hora.
    fn info(&mut self, now: Instant) -> Option<NodeInfo> {
        let api = self.api.as_ref()?;
        if self.info.as_ref().is_none_or(|(at, _)| now.saturating_duration_since(*at) >= EVERY) {
            let path = format!("/api/v1/nodes/{}", crate::kubernetes::encode(&self.node));
            let info = match api.get(&path) {
                Ok(node) => Some(NodeInfo::of(&node)),
                Err(e) => {
                    if !self.said {
                        (self.log)(&format!("apm: {path} could not be read ({e:?}); the node's system is told from this container (is NODE_NAME set from spec.nodeName?)"));
                        self.said = true;
                    }
                    None
                }
            };
            self.info = Some((now, info));
        }
        self.info.as_ref().and_then(|(_, i)| i.clone())
    }

    pub(crate) fn cycle(&mut self, now: Instant, at: SystemTime, emit: &mut dyn FnMut(String)) {
        let info = self.info(now);
        let seen = look(&self.host, &self.node, info.as_ref());
        let (beyla, profiler) = self.health.silent(now);
        // O pod só é lido quando há silêncio a julgar.
        let pod = match (&self.api, &self.pod) {
            (Some(api), Some((ns, name))) if beyla.is_some() || profiler => {
                api.get(&format!("/api/v1/namespaces/{}/pods/{}", crate::kubernetes::encode(ns), crate::kubernetes::encode(name))).ok()
            }
            _ => None,
        };
        let machine_log = if self.pod.is_none() && (beyla.is_some() || profiler) { self.machine_log } else { None };
        let evidence = evidence(beyla, profiler, &|c| pod.as_ref().and_then(|p| container_said(p, c)).or_else(|| machine_log.and_then(|read| read(c))));
        if evidence.waiting != self.waiting {
            if !evidence.waiting.is_empty() {
                (self.log)(&format!("apm: {}", evidence.waiting.join("; ")));
            }
            self.waiting = evidence.waiting.clone();
        }
        let (level, reasons) = level(&seen, &evidence);
        let due = match &self.last {
            None => true,
            Some((sent, s, l, r)) => now.saturating_duration_since(*sent) >= EVERY || *s != seen || *l != level || *r != reasons,
        };
        if !due {
            return;
        }
        if self.last.as_ref().is_none_or(|(_, _, l, r)| *l != level || *r != reasons) {
            if level > 0 {
                (self.log)(&format!("apm: this node needs level {level}: {}", reasons.join("; ")));
            } else {
                (self.log)(&format!("apm: this node needs level 0 (kernel {}, SELinux {}, BTF {})", seen.kernel, seen.selinux, if seen.btf { "yes" } else { "no" }));
            }
        }
        emit(fact(self.cluster.as_deref(), &seen, level, &reasons, at));
        self.last = Some((now, seen, level, reasons));
    }
}

#[cfg(test)]
#[path = "preflight_tests.rs"]
mod tests;
