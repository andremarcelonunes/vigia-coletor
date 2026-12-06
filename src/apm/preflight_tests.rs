use super::*;
use crate::kubernetes::tests::{cluster, fake_api, Answer};
use std::sync::Mutex;

/// Uma árvore de arquivos de mentira com o que um nó mostra, apagada no fim.
struct Tree(PathBuf);

impl Tree {
    fn new(name: &str, files: &[(&str, &str)]) -> Tree {
        let root = std::env::temp_dir().join(format!("vigia-preflight-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for (path, text) in files {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        Tree(root)
    }

    /// O tracefs de mentira: um diretório com `available_events`.
    fn host(&self) -> Host {
        Host { root: self.0.clone(), tracefs: |p| p.join("available_events").exists() }
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// O nó do lab: Ubuntu 24.04 com kernel 7.0, sem SELinux, perf_event_paranoid = 4.
const LAB: &[(&str, &str)] = &[
    ("proc/sys/kernel/osrelease", "7.0.0-44-generic\n"),
    ("proc/sys/kernel/hostname", "node-1\n"),
    ("proc/sys/kernel/perf_event_paranoid", "4\n"),
    ("proc/sys/kernel/kptr_restrict", "1\n"),
    ("proc/self/attr/current", "unconfined"),
    ("sys/kernel/btf/vmlinux", "BTF"),
    ("sys/kernel/tracing/available_events", ""),
    ("etc/os-release", "PRETTY_NAME=\"Ubuntu 24.04.4 LTS\"\nNAME=\"Ubuntu\"\nID=ubuntu\n"),
];

fn with(base: &[(&'static str, &'static str)], changes: &[(&'static str, &'static str)]) -> Vec<(&'static str, &'static str)> {
    let mut out: Vec<(&str, &str)> = base.iter().filter(|(p, _)| !changes.iter().any(|(q, _)| q == p)).copied().collect();
    out.extend(changes.iter().filter(|(_, t)| *t != "-"));
    out
}

#[test]
fn the_lab_node_needs_level_0_and_says_what_it_is() {
    let tree = Tree::new("lab", LAB);
    let seen = look(&tree.host(), "node-1", None);
    assert_eq!((seen.os_image.as_str(), seen.kernel.as_str(), seen.btf, seen.selinux, seen.perf_event_paranoid, seen.kptr_restrict, seen.cap_bpf, seen.tracefs, seen.bottlerocket),
               ("Ubuntu 24.04.4 LTS", "7.0.0-44-generic", true, "off", Some(4), Some(1), true, true, false));
    let (level, reasons) = level(&seen, &Evidence::default());
    assert_eq!((level, reasons.len()), (0, 0));
    let f = crate::json::parse(&fact(None, &seen, level, &reasons, SystemTime::UNIX_EPOCH)).unwrap();
    assert_eq!((f.get("type").text(), f.get("resource_id").text(), f.get("node").text()), (Some("node.preflight"), Some("preflight:node-1"), Some("node-1")));
    assert!(f.get("cluster").is_null());
    assert_eq!((f.get("btf").bool(), f.get("cap_bpf").bool(), f.get("tracefs").bool(), f.get("perf_event_paranoid").number(), f.get("level_needed").number()),
               (Some(true), Some(true), Some(true), Some(4.0), Some(0.0)));
    assert_eq!((f.get("selinux").text(), f.get("ttl_seconds").number()), (Some("off"), Some(7200.0)));
    assert!(f.get("reasons").items().is_empty());
}

#[test]
fn bottlerocket_and_selinux_enforcing_need_level_1() {
    // Bottlerocket, pela API do cluster (o /etc/os-release do contêiner é o da imagem)
    let tree = Tree::new("bottlerocket", &with(LAB, &[("etc/os-release", "-"), ("sys/fs/selinux/enforce", "1\n")]));
    let info = NodeInfo { os: "linux".into(), os_image: "Bottlerocket OS 1.26.1 (aws-k8s-1.31)".into(), kernel: "6.1.115".into(), arch: "amd64".into() };
    let seen = look(&tree.host(), "ip-10-0-1-5", Some(&info));
    assert_eq!((seen.os_image.as_str(), seen.arch.as_str(), seen.bottlerocket, seen.selinux), ("Bottlerocket OS 1.26.1 (aws-k8s-1.31)", "x86_64", true, "enforcing"));
    let (l, reasons) = level(&seen, &Evidence::default());
    assert_eq!(l, 1);
    assert_eq!(reasons.len(), 1, "Bottlerocket já diz o SELinux: {reasons:?}");
    assert!(reasons[0].starts_with("Bottlerocket"));
    // RHEL com SELinux em enforcing, visto da máquina
    let tree = Tree::new("rhel", &with(LAB, &[("etc/os-release", "NAME=\"Red Hat Enterprise Linux\"\nID=\"rhel\"\n"), ("sys/fs/selinux/enforce", "1\n"), ("proc/sys/kernel/osrelease", "5.14.0-427.el9.x86_64\n")]));
    let seen = look(&tree.host(), "rhel-1", None);
    assert_eq!((seen.os_image.as_str(), seen.selinux, seen.selinux_guessed), ("Red Hat Enterprise Linux", "enforcing", false));
    assert_eq!(level(&seen, &Evidence::default()), (1, vec!["SELinux em enforcing".to_string()]));
    // em permissive, nada
    let tree = Tree::new("permissive", &with(LAB, &[("sys/fs/selinux/enforce", "0\n")]));
    let seen = look(&tree.host(), "n", None);
    assert_eq!((seen.selinux, level(&seen, &Evidence::default()).0), ("permissive", 0));
    // de dentro de um contêiner que não vê /sys/fs/selinux, pelo rótulo do processo
    let tree = Tree::new("label", &with(LAB, &[("proc/self/attr/current", "system_u:system_r:container_t:s0:c12,c345\0")]));
    let seen = look(&tree.host(), "n", None);
    assert_eq!((seen.selinux, seen.selinux_guessed), ("enforcing", true));
    let (l, reasons) = level(&seen, &Evidence::default());
    assert!(l == 1 && reasons[0].contains("tomado como enforcing"), "{reasons:?}");
    // o AppArmor não é SELinux
    let tree = Tree::new("apparmor", &with(LAB, &[("proc/self/attr/current", "cri-containerd.apparmor.d (enforce)\n")]));
    assert_eq!(look(&tree.host(), "n", None).selinux, "off");
}

#[test]
fn an_old_kernel_needs_level_2_and_missing_files_are_said_as_unknown() {
    let tree = Tree::new("old", &with(LAB, &[("proc/sys/kernel/osrelease", "5.4.0-1103-aws\n"), ("sys/kernel/btf/vmlinux", "-"), ("sys/kernel/tracing/available_events", "-"),
                                            ("proc/sys/kernel/perf_event_paranoid", "-"), ("proc/sys/kernel/kptr_restrict", "-")]));
    let seen = look(&tree.host(), "velho", None);
    assert_eq!((seen.cap_bpf, seen.btf, seen.tracefs, seen.perf_event_paranoid, seen.kptr_restrict), (false, false, false, None, None));
    let (l, reasons) = level(&seen, &Evidence::default());
    assert_eq!(l, 2);
    assert!(reasons[0].contains("kernel 5.4, anterior ao 5.8"), "{reasons:?}");
    let f = crate::json::parse(&fact(Some("prd"), &seen, l, &reasons, SystemTime::UNIX_EPOCH)).unwrap();
    assert_eq!((f.get("cluster").text(), f.get("resource_id").text()), (Some("prd"), Some("preflight:prd/velho")));
    assert!(f.get("perf_event_paranoid").is_null() && f.get("kptr_restrict").is_null());
    assert_eq!(f.get("reasons").items().len(), 1);
    // o tracefs também se acha no debugfs
    let tree = Tree::new("debugfs", &with(LAB, &[("sys/kernel/tracing/available_events", "-"), ("sys/kernel/debug/tracing/available_events", "")]));
    assert!(look(&tree.host(), "n", None).tracefs);
    assert_eq!(kernel_version("4.19.0+"), Some((4, 19)));
    assert_eq!(kernel_version("unknown"), None);
}

#[test]
fn beyla_and_the_profiler_silent_by_permission_need_level_2_and_other_failures_do_not() {
    let tree = Tree::new("evidence", LAB);
    let seen = look(&tree.host(), "n", None);
    let refused = Some("Beyla sem resposta em http://127.0.0.1:9400/metrics (connection refused)".to_string());
    // o silêncio sozinho não sobe o nível: o Beyla pode levar minutos instrumentando ao subir
    let e = evidence(refused.clone(), true, &|_| None);
    assert_eq!(level(&seen, &e), (0, vec![]));
    assert_eq!(e.waiting.len(), 2);
    assert!(e.waiting[0].starts_with("aguardando o Beyla") && e.waiting[0].contains("connection refused"), "{e:?}");
    assert!(e.waiting[1].starts_with("aguardando o perfilador"), "{e:?}");
    // numa máquina, o journal da unidade que diz falta de permissão sobe o nível
    let journal = |c: &str| (c == "beyla").then(|| "level=ERROR msg=\"can't start\" error=\"loading eBPF: operation not permitted\"".to_string());
    let e = evidence(refused.clone(), false, &journal);
    let (l, reasons) = level(&seen, &e);
    assert_eq!((l, reasons.len()), (2, 1));
    assert!(reasons[0].contains("o Beyla não respondeu desde a subida") && reasons[0].contains("o beyla diz:") && reasons[0].contains("operation not permitted"), "{reasons:?}");
    // e um journal que diz outra coisa (ainda instrumentando) é aguardar
    let e = evidence(refused.clone(), false, &|_| Some("level=INFO msg=\"instrumenting process\" pid=812".into()));
    assert_eq!(level(&seen, &e).0, 0);
    assert!(e.waiting[0].contains("instrumenting process"), "{e:?}");
    // do fim do log, a linha da permissão, mesmo que não seja a última
    assert_eq!(last_said("a\nb: error: permission denied\nc\n\n").as_deref(), Some("b: error: permission denied"));
    // o lab: o Beyla avisa, em INFO, que segue sem CAP_SYS_ADMIN; isso não é falta de permissão
    let info = "time=2026-12-06T16:00:18.423-03:00 level=INFO msg=\"Go context propagation at library level disabled due to missing capability CAP_SYS_ADMIN\" component=go.Tracer\n\
                time=2026-12-06T16:00:19.001-03:00 level=INFO msg=\"instrumenting process\" pid=812\n";
    let said = last_said(info);
    assert_eq!(said.as_deref(), Some("time=2026-12-06T16:00:19.001-03:00 level=INFO msg=\"instrumenting process\" pid=812"));
    let e = evidence(refused.clone(), false, &|_| said.clone());
    assert_eq!(level(&seen, &e).0, 0, "{e:?}");
    assert_eq!(last_said("a\nb\n").as_deref(), Some("b"));
    assert_eq!(last_said("\n"), None);
    // no Kubernetes, o que o contêiner diz: a falta de permissão vai junto ao motivo
    let pod = crate::json::parse(r#"{"status":{"containerStatuses":[
        {"name":"beyla","state":{"waiting":{"reason":"CrashLoopBackOff"}},"lastState":{"terminated":{"reason":"Error","message":"time=... level=INFO msg=starting\nError: failed to load eBPF tracer: creating map: map create: operation not permitted\n"}}},
        {"name":"profiler","state":{"waiting":{"reason":"CrashLoopBackOff"}},"lastState":{"terminated":{"reason":"OOMKilled","message":""}}},
        {"name":"vigia-coletor","state":{"running":{}}}]}}"#).unwrap();
    assert_eq!(container_said(&pod, "vigia-coletor"), None);
    assert_eq!(container_said(&pod, "profiler").as_deref(), Some("CrashLoopBackOff: OOMKilled"));
    let e = evidence(refused, true, &|c| container_said(&pod, c));
    assert!(e.beyla.as_deref().unwrap().ends_with("o beyla diz: CrashLoopBackOff: Error: Error: failed to load eBPF tracer: creating map: map create: operation not permitted"), "{e:?}");
    // morto por memória não é permissão: o nível não sobe por ele
    assert_eq!(e.profiler, None);
    assert_eq!(level(&seen, &e).0, 2);
    let e = evidence(None, true, &|c| container_said(&pod, c));
    assert_eq!(level(&seen, &e), (0, vec![]));
}

#[test]
fn the_fact_goes_at_start_when_it_changes_and_every_hour() {
    let tree = Tree::new("cycle", &with(LAB, &[("etc/os-release", "-")]));
    let node = r#"{"metadata":{"name":"node-1"},"status":{"nodeInfo":{"operatingSystem":"linux","osImage":"Ubuntu 24.04.4 LTS","kernelVersion":"7.0.0-44-generic","architecture":"amd64"}}}"#;
    let pod = r#"{"status":{"containerStatuses":[{"name":"beyla","state":{"running":{}},"lastState":{}}]}}"#;
    let (url, asked) = fake_api(vec![("/api/v1/nodes/node-1", Answer::Json(node.into())), ("/api/v1/namespaces/vigia/pods/vigia-coletor-apm-x7k2p", Answer::Json(pod.into()))]);
    let t0 = Instant::now();
    let health = Arc::new(Health::new(false, t0));
    let logged: Arc<Mutex<Vec<String>>> = Arc::default();
    let into = logged.clone();
    let mut p = Preflight::new(tree.host(), Some("lab".into()), "node-1".into(), Some(crate::kubernetes::Api::new(&cluster(&url)).unwrap()),
                               Some(("vigia".into(), "vigia-coletor-apm-x7k2p".into())), health.clone(), Arc::new(move |l: &str| into.lock().unwrap().push(l.to_string())));
    let mut out = Vec::new();
    p.cycle(t0, SystemTime::UNIX_EPOCH, &mut |f| out.push(f));
    assert_eq!(out.len(), 1);
    let f = crate::json::parse(&out[0]).unwrap();
    assert_eq!((f.get("cluster").text(), f.get("node").text(), f.get("os_image").text(), f.get("arch").text(), f.get("os").text(), f.get("level_needed").number()),
               (Some("lab"), Some("node-1"), Some("Ubuntu 24.04.4 LTS"), Some("x86_64"), Some("linux"), Some(0.0)));
    // nada mudou: nada sai, e a API do nó não é lida de novo
    p.cycle(t0 + Duration::from_secs(60), SystemTime::UNIX_EPOCH, &mut |f| out.push(f));
    assert_eq!(out.len(), 1);
    assert_eq!(asked.lock().unwrap().len(), 1);
    // o Beyla ainda não respondeu e o contêiner roda sem cair: aguardando, o nível fica em 0
    health.beyla(Err("Beyla sem resposta em http://127.0.0.1:9400/metrics (connection refused)".into()), t0 + Duration::from_secs(30));
    p.cycle(t0 + Duration::from_secs(150), SystemTime::UNIX_EPOCH, &mut |f| out.push(f));
    assert_eq!(out.len(), 1);
    assert!(asked.lock().unwrap().iter().any(|a| a == "/api/v1/namespaces/vigia/pods/vigia-coletor-apm-x7k2p"));
    assert!(logged.lock().unwrap().iter().any(|l| l.starts_with("apm: aguardando o Beyla")), "{:?}", logged.lock().unwrap());
    assert!(!logged.lock().unwrap().iter().any(|l| l.contains("needs level 2")), "{:?}", logged.lock().unwrap());
    // ele respondeu: nada muda, e a cada hora o fato sai de novo
    health.beyla(Ok(()), t0 + Duration::from_secs(200));
    p.cycle(t0 + Duration::from_secs(210), SystemTime::UNIX_EPOCH, &mut |f| out.push(f));
    assert_eq!(out.len(), 1);
    p.cycle(t0 + Duration::from_secs(210) + EVERY, SystemTime::UNIX_EPOCH, &mut |f| out.push(f));
    assert_eq!((out.len(), crate::json::parse(&out[1]).unwrap().get("level_needed").number()), (2, Some(0.0)));
}
