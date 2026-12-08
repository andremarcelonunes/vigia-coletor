use super::*;

/// Um `ExportProfilesServiceRequest` como o `otelcol-ebpf-profiler` o manda pelo exportador
/// otlphttp com `encoding: json`: o dicionário compartilhado, um recurso por contêiner, e as
/// amostras com a pilha e os instantes. O frete é Python (CPython 3.12) num contêiner; o
/// outro recurso é um processo de outro pod. A primeira localização de uma pilha é a folha.
pub(crate) fn recorded(t0: u64) -> String {
    format!(r#"{{
  "resourceProfiles": [
    {{
      "resource": {{"attributes": [
        {{"key": "telemetry.distro.name", "value": {{"stringValue": "opentelemetry-ebpf-profiler"}}}},
        {{"key": "container.id", "value": {{"stringValue": "4f2a9c1be0d7a8f3c6e5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a392817060"}}}},
        {{"key": "process.pid", "value": {{"intValue": "48213"}}}},
        {{"key": "process.executable.name", "value": {{"stringValue": "python3.12"}}}}
      ]}},
      "scopeProfiles": [{{
        "scope": {{"name": "go.opentelemetry.io/ebpf-profiler"}},
        "profiles": [{{
          "sampleType": {{"typeStrindex": 1, "unitStrindex": 2}},
          "timeUnixNano": "{t0}",
          "durationNano": "5000000000",
          "periodType": {{"typeStrindex": 3, "unitStrindex": 4}},
          "period": "50000000",
          "samples": [
            {{"stackIndex": 1, "attributeIndices": [1], "timestampsUnixNano": ["{a}", "{b}", "{c}"]}},
            {{"stackIndex": 2, "attributeIndices": [1], "timestampsUnixNano": ["{a}"]}},
            {{"stackIndex": 3, "attributeIndices": [1], "timestampsUnixNano": ["{late}"]}}
          ]
        }}]
      }}]
    }},
    {{
      "resource": {{"attributes": [
        {{"key": "container.id", "value": {{"stringValue": "aaaabbbbccccddddeeeeffff0000111122223333444455556666777788889999"}}}},
        {{"key": "process.executable.name", "value": {{"stringValue": "java"}}}}
      ]}},
      "scopeProfiles": [{{"profiles": [{{"timeUnixNano": "{t0}", "samples": [{{"stackIndex": 2, "timestampsUnixNano": ["{a}"]}}]}}]}}]
    }}
  ],
  "dictionary": {{
    "mappingTable": [{{}}, {{"filenameStrindex": 13}}, {{"filenameStrindex": 14}}],
    "locationTable": [
      {{}},
      {{"mappingIndex": 1, "address": "1234567", "lines": [{{"functionIndex": 1, "line": "12"}}]}},
      {{"mappingIndex": 1, "lines": [{{"functionIndex": 2, "line": "88"}}]}},
      {{"mappingIndex": 1, "lines": [{{"functionIndex": 3, "line": "40"}}, {{"functionIndex": 4, "line": "17"}}]}},
      {{"mappingIndex": 2, "address": "991234"}},
      {{"lines": [{{"functionIndex": 5}}]}}
    ],
    "functionTable": [
      {{}},
      {{"nameStrindex": 5, "filenameStrindex": 10}},
      {{"nameStrindex": 6, "filenameStrindex": 11}},
      {{"nameStrindex": 7, "filenameStrindex": 12}},
      {{"nameStrindex": 8, "filenameStrindex": 12}},
      {{"nameStrindex": 9}}
    ],
    "stackTable": [
      {{}},
      {{"locationIndices": [3, 2, 1]}},
      {{"locationIndices": [5, 4, 2, 1]}},
      {{"locationIndices": [2, 1]}}
    ],
    "attributeTable": [
      {{}},
      {{"keyStrindex": 15, "value": {{"stringValue": "gunicorn"}}}}
    ],
    "stringTable": ["", "samples", "count", "cpu", "nanoseconds",
      "<module>", "handle_request", "consulta_correios", "calcular_frete", "do_syscall_64",
      "/app/main.py", "/app/frete/views.py", "/app/frete/calculo.py",
      "/usr/local/lib/libpython3.12.so.1.0", "/usr/lib/x86_64-linux-gnu/libc.so.6", "thread.name"]
  }}
}}"#, a = t0 + 1_000_000_000, b = t0 + 2_000_000_000, c = t0 + 3_000_000_000, late = t0 + 60_000_000_000)
}

const FRETE: &str = "4f2a9c1be0d7a8f3c6e5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a392817060";

fn t(secs: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(secs)
}

fn window(containers: &[&str], start: u64, seconds: u64) -> Window {
    Window::new(Request { id: "p-1".into(), cluster: "lab".into(), namespace: "loja".into(), service: "frete".into(), seconds, ..Default::default() },
                t(start), containers.iter().map(|c| c.to_string()).collect())
}

#[test]
fn recorded_stacks_read_root_to_leaf() {
    let v = crate::json::parse(&recorded(1_000_000_000_000)).unwrap();
    let s = stacks(&v);
    assert_eq!(s.len(), 4);
    assert_eq!(s[0].container, FRETE);
    // a localização 3 tem uma função posta dentro de outra: a de fora (a última linha) primeiro
    assert_eq!(s[0].frames, ["<module>", "handle_request", "calcular_frete", "consulta_correios"]);
    // sem símbolo, o nome do arquivo; o kernel, pelo nome
    assert_eq!(s[1].frames, ["<module>", "handle_request", "[libc.so.6]", "do_syscall_64"]);
    assert_eq!((s[0].timestamps.len(), s[0].at, s[0].value), (3, 1_000_000_000_000, 1));
    assert_eq!(s[3].container, "aaaabbbbccccddddeeeeffff0000111122223333444455556666777788889999");
}

/// Um pedido real do `otelcol-ebpf-profiler` 0.166.0 (OTLP de perfis v1development, como o
/// exportador otlphttp o manda com `encoding: json`), capturado num k3s e reduzido a dois
/// recursos: o coredns (Go, duas amostras) e um redis-server (C, uma). Os atributos do recurso
/// vêm com a chave e o texto pelo índice no dicionário (`keyStrindex`, `stringValueStrindex`),
/// e não com `key` e `stringValue`: era por isso que nenhuma pilha casava com o contêiner.
const PROFILER_0_166: &str = include_str!("fixtures/profiler-0.166.json");
const COREDNS: &str = "aaaa0000bbbb1111cccc2222dddd3333eeee4444ffff5555aaaa6666bbbb7777";

#[test]
fn the_profiler_0_166_puts_resource_attributes_in_the_dictionary() {
    let v = crate::json::parse(PROFILER_0_166).unwrap();
    let s = stacks(&v);
    assert_eq!(s.len(), 3);
    assert_eq!(s.iter().filter(|s| s.container == COREDNS).count(), 2);
    assert_eq!(s[2].container, "1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd1234abcd");
    // Go: da raiz (runtime.goexit) à folha no kernel
    assert_eq!(s[0].frames.first().map(String::as_str), Some("runtime.goexit"));
    assert!(s[0].frames.iter().any(|f| f == "github.com/miekg/dns.(*Server).serveUDP"), "{:?}", s[0].frames);
    assert_eq!((s[0].timestamps.as_slice(), s[0].value), (&[1_796_565_755_659_130_273u64][..], 1));
    // um perfil do coredns pelo id do contêiner leva as duas amostras, com quadros de verdade
    let mut p = Profiles::default();
    let start = 1_796_565_750;
    p.open.push(Window::new(Request { id: "p-2".into(), cluster: "lab".into(), namespace: "kube-system".into(), service: "coredns".into(), seconds: 30, ..Default::default() },
                            t(start), [COREDNS.to_string()].into()));
    p.ingest(&s, t(start + 10));
    let done = p.due(t(start + 30) + LAG);
    let fact = finished(&done[0], "lab", 19);
    assert!(fact.contains(r#""samples":2,"hz":19,"state":"done""#), "{fact}");
    // (fundo demais para o `parse` do coletor, que só lê respostas rasas: lê-se o texto)
    assert!(fact.contains(r#""samples":2,"hz":19,"state":"done","flame":{"name":"coredns","value":2,"children":[{"name":"runtime.goexit","value":2,"#), "{fact}");
    assert!(fact.contains(r#""name":"github.com/coredns/coredns/core/dnsserver.(*Server).ServePacket""#));
    // e o fato vai como objeto, não como texto, dentro do evento
    assert!(crate::json::is_object(&fact));
}

#[test]
fn a_stack_too_deep_keeps_the_leaf_and_still_goes_as_an_object() {
    let mut root = Node::default();
    let frames: Vec<String> = (0..300).map(|i| format!("f{i}")).collect();
    root.add(&frames, 2);
    let mut node = &root;
    let mut depth = 0;
    while let Some((name, child)) = node.children.iter().next() {
        if depth == 0 {
            assert_eq!(name, DEEPER);
        }
        node = child;
        depth += 1;
    }
    assert_eq!(depth, MAX_DEPTH);
    assert_eq!(node.value, 2);
    let r = Request { id: "p".into(), cluster: "lab".into(), namespace: "loja".into(), service: "frete".into(), seconds: 30, ..Default::default() };
    let fact = fact(&r, "lab", 19, t(0), 2, "done", None, &root.json("frete", MAX_FRAMES), None);
    // ficam os 99 quadros mais perto da folha: f201 a f299
    assert!(fact.contains(r#""name":"f299""#) && fact.contains(r#""name":"f201""#) && !fact.contains(r#""name":"f200""#));
    assert!(crate::json::is_object(&fact), "a deep flame must still pass as an object");
}

#[test]
fn a_window_takes_only_its_service_and_its_seconds() {
    let mut p = Profiles::default();
    p.open.push(window(&[FRETE], 1000, 30));
    let v = crate::json::parse(&recorded(1_000_000_000_000)).unwrap();
    p.ingest(&stacks(&v), t(1010));
    let w = &p.open[0];
    // 3 + 1 amostras do frete dentro da janela; a de 60 s depois e a do outro contêiner, não
    assert_eq!((w.samples, w.root.value, w.heard), (4, 4, true));
    assert_eq!(w.root.children["<module>"].children["handle_request"].value, 4);
    assert_eq!(w.root.children["<module>"].children["handle_request"].children["calcular_frete"].value, 3);
    // ainda aberta antes do fim mais a espera; depois, sai
    assert!(p.due(t(1035)).is_empty());
    let done = p.due(t(1030) + LAG);
    assert_eq!(done.len(), 1);
    let f = crate::json::parse(&finished(&done[0], "lab", 19)).unwrap();
    assert_eq!((f.get("type").text(), f.get("state").text(), f.get("samples").number(), f.get("request_id").text()), (Some("apm.profile"), Some("done"), Some(4.0), Some("p-1")));
    assert_eq!((f.get("resource_id").text(), f.get("seconds").number(), f.get("at").text()), (Some("apm:lab:loja/frete"), Some(30.0), Some("1970-01-01T00:16:40.000Z")));
    assert!(f.get("reason").is_null());
    let flame = f.get("flame");
    assert_eq!((flame.get("name").text(), flame.get("value").number()), (Some("frete"), Some(4.0)));
    let module = &flame.get("children").items()[0];
    assert_eq!((module.get("name").text(), module.get("value").number()), (Some("<module>"), Some(4.0)));
    // pelos atributos do Kubernetes também casa, sem o contêiner
    let mut by_name = window(&[], 1000, 30);
    let mut s = stacks(&v);
    s[0].namespace = "loja".into();
    s[0].workloads = vec!["frete".into()];
    s[0].container.clear();
    by_name.take(&s[0]);
    assert!(by_name.wants(&s[0], None) && by_name.samples == 3);
}

#[test]
fn nothing_from_the_profiler_is_unsupported_and_an_idle_service_is_done_with_a_reason() {
    let mut p = Profiles::default();
    p.open.push(window(&[FRETE], 1000, 10));
    let f = crate::json::parse(&finished(&p.due(t(1100)).remove(0), "lab", 19)).unwrap();
    assert_eq!((f.get("state").text(), f.get("samples").number()), (Some("unsupported"), Some(0.0)));
    assert!(f.get("reason").text().unwrap().contains("perfilador eBPF não mandou"));
    assert_eq!(f.get("flame").get("children").items().len(), 0);
    let mut w = window(&["outro"], 1000, 10);
    w.heard = true;
    let f = crate::json::parse(&finished(&w, "lab", 19)).unwrap();
    assert_eq!(f.get("state").text(), Some("done"));
    assert!(f.get("reason").text().unwrap().contains("não usou CPU"));
}

fn count(v: &crate::json::Value) -> usize {
    1 + v.get("children").items().iter().map(|c| count(c)).sum::<usize>()
}

#[test]
fn the_tree_keeps_the_heaviest_frames_and_folds_the_rest() {
    let mut root = Node::default();
    let f = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<Vec<_>>();
    root.add(&f(&["main", "serve", "a"]), 50);
    root.add(&f(&["main", "serve", "b"]), 30);
    root.add(&f(&["main", "serve", "c"]), 3);
    root.add(&f(&["main", "serve", "d"]), 2);
    root.add(&f(&["main", "gc"]), 15);
    let whole = crate::json::parse(&root.json("svc", 100)).unwrap();
    assert_eq!(count(&whole), 8);
    assert_eq!(whole.get("value").number(), Some(100.0));
    let small = crate::json::parse(&root.json("svc", 6)).unwrap();
    assert!(count(&small) <= 6, "{small:?}");
    let main = &small.get("children").items()[0];
    let serve = &main.get("children").items()[0];
    let names: Vec<_> = serve.get("children").items().iter().map(|c| (c.get("name").text().unwrap().to_string(), c.get("value").number().unwrap())).collect();
    assert_eq!(names[0], ("a".to_string(), 50.0));
    // o que saiu soma no "outros" do pai: os valores fecham
    let sum: f64 = serve.get("children").items().iter().map(|c| c.get("value").number().unwrap()).sum();
    assert_eq!(sum, 85.0);
    assert!(names.iter().any(|(n, _)| n == OTHERS));
    // muitos quadros: nunca mais que o teto
    let mut big = Node::default();
    for i in 0..3000 {
        big.add(&[format!("f{}", i % 97), format!("g{i}")], 1 + (i % 7) as u64);
    }
    let v = crate::json::parse(&big.json("svc", MAX_FRAMES)).unwrap();
    assert!(count(&v) <= MAX_FRAMES);
    assert_eq!(v.get("value").number(), Some(big.value as f64));
}

#[test]
fn requests_are_read_and_bad_ones_answered() {
    let (ok, bad) = requests(r#"{"requests":[
        {"id":"p-1","kind":"profile","cluster":"lab","namespace":"loja","service":"frete","seconds":30},
        {"id":"x","kind":"other"},
        {"id":"p-2","kind":"profile","cluster":"lab","namespace":"loja","seconds":30},
        {"id":"p-3","kind":"profile","cluster":"lab","namespace":"loja","service":"frete","seconds":3600}]}"#, false);
    assert_eq!(ok, [Request { id: "p-1".into(), cluster: "lab".into(), namespace: "loja".into(), service: "frete".into(), seconds: 30, ..Default::default() }]);
    assert_eq!(bad.iter().map(|(id, _)| id.as_str()).collect::<Vec<_>>(), ["p-2", "p-3"]);
    assert_eq!(requests("", false).0.len() + requests("{}", false).0.len(), 0);
}

/// O vigia de mentira: responde aos pedidos o texto dado, e aceita o resto.
struct Vigia(Mutex<Vec<String>>, Mutex<Vec<String>>);

impl crate::sink::Sink for Vigia {
    fn send(&self, _: &str, _: &str, _: &[u8]) -> crate::sink::Outcome {
        crate::sink::Outcome::Accepted
    }
    fn ask(&self, path: &str, key: &str) -> Result<String, String> {
        self.1.lock().unwrap().push(format!("{path} {key}"));
        let mut answers = self.0.lock().unwrap();
        if answers.is_empty() { Ok(r#"{"requests":[]}"#.into()) } else { Ok(answers.remove(0)) }
    }
}

#[test]
fn the_poller_opens_profiles_from_the_requests_and_sends_them_when_done() {
    use crate::kubernetes::tests::{cluster, fake_api, Answer};
    let pods = format!(r#"{{"items":[
        {{"metadata":{{"name":"frete-7c9f8d6b5-x2k4q","labels":{{"pod-template-hash":"7c9f8d6b5"}},"ownerReferences":[{{"kind":"ReplicaSet","name":"frete-7c9f8d6b5"}}]}},
          "status":{{"containerStatuses":[{{"name":"frete","containerID":"containerd://{FRETE}"}}]}}}},
        {{"metadata":{{"name":"fretex-1","labels":{{"pod-template-hash":"1"}},"ownerReferences":[{{"kind":"ReplicaSet","name":"fretex-1"}}]}},
          "status":{{"containerStatuses":[{{"name":"x","containerID":"containerd://outro"}}]}}}}],"metadata":{{}}}}"#);
    let (url, _) = fake_api(vec![("/api/v1/namespaces/loja/pods", Answer::Json(pods))]);
    let vigia = Arc::new(Vigia(Mutex::new(vec![
        r#"{"requests":[{"id":"p-1","kind":"profile","cluster":"lab","namespace":"loja","service":"frete","seconds":10},
                        {"id":"p-2","kind":"profile","cluster":"outro","namespace":"loja","service":"frete","seconds":10},
                        {"id":"p-3","kind":"profile","cluster":"lab","namespace":"loja","service":"catalogo","seconds":10}]}"#.into()]), Mutex::new(Vec::new())));
    let profiles = Arc::new(Mutex::new(Profiles::default()));
    let local: Arc<Mutex<BTreeSet<(String, String)>>> = Arc::new(Mutex::new([("loja".to_string(), "frete".to_string())].into()));
    let mut poller = Poller { name: "k8s lab".into(), key: "k".into(), cluster: "lab".into(), hz: 19, sink: vigia.clone(), profiles: profiles.clone(), local,
                              api: Some(crate::kubernetes::Api::new(&cluster(&url)).unwrap()), log: Arc::new(|_: &str| {}), said: None, machine: false };
    let mut out = Vec::new();
    poller.cycle(t(1000), &mut |f| out.push(f));
    assert_eq!(vigia.1.lock().unwrap()[0], "/collectors/k8s%20lab/requests k");
    let answered: Vec<_> = out.iter().map(|f| crate::json::parse(f).unwrap()).collect();
    assert_eq!(answered.len(), 2, "another cluster, and a service not on this node");
    assert_eq!((answered[0].get("request_id").text(), answered[0].get("state").text()), (Some("p-2"), Some("failed")));
    // sem contêiner neste nó não é falha: o vigia oferece o pedido a outro coletor
    assert_eq!((answered[1].get("request_id").text(), answered[1].get("state").text(), answered[1].get("reason").text()),
               (Some("p-3"), Some("elsewhere"), Some("não roda neste nó")));
    assert_eq!(profiles.lock().unwrap().open[0].containers, [FRETE.to_string()].into_iter().collect());
    // as pilhas chegam, e o perfil sai depois da janela e da espera
    let v = crate::json::parse(&recorded(1_000_000_000_000)).unwrap();
    profiles.lock().unwrap().ingest(&stacks(&v), t(1005));
    out.clear();
    poller.cycle(t(1005), &mut |f| out.push(f));
    assert!(out.is_empty());
    poller.cycle(t(1010) + LAG, &mut |f| out.push(f));
    let f = crate::json::parse(&out[0]).unwrap();
    assert_eq!((f.get("state").text(), f.get("samples").number()), (Some("done"), Some(4.0)));
}

#[test]
fn the_receiver_takes_otlp_json_and_refuses_compressed_bodies() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let profiles = Arc::new(Mutex::new(Profiles::default()));
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    profiles.lock().unwrap().open.push(window(&[FRETE], now - 5, 60));
    let stop = Arc::new(AtomicBool::new(false));
    let (p, s) = (profiles.clone(), stop.clone());
    // o perfilador calado desde muito antes: a primeira pilha que chega o tira do estado
    let long_ago = std::time::Instant::now().checked_sub(std::time::Duration::from_secs(3600)).unwrap();
    let health = Arc::new(crate::apm::health::Health::new(true, long_ago));
    let h = health.clone();
    assert!(health.problem(std::time::Instant::now()).is_some());
    let thread = std::thread::spawn(move || receive(listener, p, h, s, Arc::new(|_: &str| {})));
    let post = |headers: &str, body: &str| -> String {
        let mut c = TcpStream::connect(address).unwrap();
        write!(c, "POST /v1development/profiles HTTP/1.1\r\nHost: x\r\n{headers}Content-Length: {}\r\n\r\n{body}", body.len()).unwrap();
        let mut answer = String::new();
        c.read_to_string(&mut answer).unwrap();
        answer
    };
    let body = recorded((now - 3) * 1_000_000_000);
    assert!(post("Content-Type: application/json\r\n", &body).starts_with("HTTP/1.1 200"));
    assert!(post("Content-Type: application/json\r\nContent-Encoding: gzip\r\n", "x").starts_with("HTTP/1.1 415"));
    assert!(post("Content-Type: application/x-protobuf\r\n", "x").starts_with("HTTP/1.1 415"));
    stop.store(true, Ordering::Relaxed);
    thread.join().unwrap();
    let w = &profiles.lock().unwrap().open[0];
    assert_eq!((w.samples, w.heard), (4, true));
    assert_eq!(health.problem(std::time::Instant::now()), None);
}

#[test]
fn on_a_machine_the_service_is_found_by_its_systemd_unit_or_executable_and_never_elsewhere() {
    // o /proc de mentira: o python do frete na unidade frete.service; um outro processo numa sessão
    let proc = std::env::temp_dir().join(format!("vigia-proc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&proc);
    for (pid, cgroup) in [(48213, "0::/system.slice/frete.service\n"), (7, "0::/user.slice/user-1000.slice/session-3.scope\n"), (9, "12:pids:/system.slice/x.service\n1:name=systemd:/system.slice/getty@tty1.service\n")] {
        std::fs::create_dir_all(proc.join(pid.to_string())).unwrap();
        std::fs::write(proc.join(pid.to_string()).join("cgroup"), cgroup).unwrap();
    }
    assert_eq!(unit(&proc, 48213).as_deref(), Some("frete"));
    assert_eq!(unit(&proc, 7), None);
    assert_eq!(unit(&proc, 9).as_deref(), Some("getty"));
    assert_eq!(unit(&proc, 404), None);
    // os pedidos de uma máquina não dizem namespace
    let body = r#"{"requests":[{"id":"p-1","kind":"profile","cluster":"vm-1","service":"frete","seconds":10},{"id":"p-2","kind":"profile","cluster":"vm-1","service":"java","seconds":10}]}"#;
    assert_eq!(requests(body, false).1.len(), 2);
    let (asked, bad) = requests(body, true);
    assert_eq!((asked.len(), bad.len(), asked[0].namespace.as_str()), (2, 0, ""));
    // pela unidade (o python do frete) e pelo executável (o java): nenhum contêiner na conta
    let mut p = Profiles { open: Vec::new(), machine: Some(proc.clone()) };
    for r in asked {
        p.open.push(Window::new(r, t(1000), HashSet::new()));
    }
    let v = crate::json::parse(&recorded(1_000_000_000_000)).unwrap();
    p.ingest(&stacks(&v), t(1005));
    assert_eq!((p.open[0].samples, p.open[1].samples), (4, 1));
    // sem o /proc da máquina (no Kubernetes), o mesmo pedido não acha nada sem namespace e contêiner
    let mut k = Profiles { open: vec![window(&[], 1000, 10)], machine: None };
    k.open[0].request.namespace = String::new();
    k.ingest(&stacks(&v), t(1005));
    assert_eq!(k.open[0].samples, 0);
    std::fs::remove_dir_all(proc).unwrap();
    // e uma máquina nunca diz `elsewhere`, mesmo sem o serviço na última leitura do Beyla
    struct Quiet;
    impl crate::sink::Sink for Quiet {
        fn send(&self, _: &str, _: &str, _: &[u8]) -> crate::sink::Outcome {
            crate::sink::Outcome::Accepted
        }
        fn ask(&self, _: &str, _: &str) -> Result<String, String> {
            Ok(r#"{"requests":[{"id":"p-9","kind":"profile","cluster":"vm-1","service":"nginx","seconds":10}]}"#.into())
        }
    }
    let local: Arc<Mutex<BTreeSet<(String, String)>>> = Arc::new(Mutex::new([(String::new(), "frete".to_string())].into()));
    let profiles = Arc::new(Mutex::new(Profiles::default()));
    let mut poller = Poller { name: "vm-1".into(), key: "k".into(), cluster: "vm-1".into(), hz: 19, sink: Arc::new(Quiet), profiles: profiles.clone(), local,
                              api: None, log: Arc::new(|_: &str| {}), said: None, machine: true };
    let mut out = Vec::new();
    poller.cycle(t(1000), &mut |f| out.push(f));
    assert!(out.is_empty(), "{out:?}");
    assert_eq!(profiles.lock().unwrap().open[0].request.service, "nginx");
}

#[test]
fn the_wait_tree_is_in_milliseconds_and_without_the_extension_it_is_unsupported() {
    let stack = |frames: &[&str], at: &[u64], ns: &[u64]| Stack {
        container: FRETE.into(), namespace: String::new(), pid: 1, executable: "python3.12".into(), workloads: Vec::new(),
        timestamps: at.to_vec(), at: 0, value: 1, frames: frames.iter().map(|f| f.to_string()).collect(), kernel: Vec::new(), off_cpu: true, values: ns.to_vec(),
    };
    let s = 1_000_000_000u64;
    let mut p = Profiles::default();
    p.open.push(window(&[FRETE], 1000, 10));
    p.ingest(&[
        // 40 ms + 2,4 ms dentro da janela, e 900 ms depois dela (fica de fora)
        stack(&["main", "consulta", "recv"], &[1001 * s, 1002 * s, 1020 * s], &[40_000_000, 2_400_000, 900_000_000]),
        // 0,2 ms: some da árvore em milissegundos, mas conta no total
        stack(&["main", "lock"], &[1003 * s], &[200_000]),
    ], t(1005));
    let w = &p.open[0];
    assert_eq!((w.waited, w.samples, w.offcpu_heard), (42_600_000, 0, true));
    let ms = millis(&w.offcpu);
    assert_eq!((ms.value, ms.children["main"].value, ms.children["main"].children["consulta"].value), (43, 43, 42));
    assert!(!ms.children["main"].children.contains_key("lock"));
    let done = finished(&p.due(t(1100)).remove(0), "lab", 19);
    let f = crate::json::parse(&done).unwrap();
    assert_eq!((f.get("state").text(), f.get("offcpu_state").text()), (Some("done"), Some("done")));
    assert!(f.get("offcpu_reason").is_null());
    assert_eq!((f.get("offcpu").get("name").text(), f.get("offcpu").get("value").number()), (Some("frete"), Some(43.0)));
    // pilhas de CPU sem nenhuma de espera: o perfilador sem a extensão offcpu
    let mut w = window(&[FRETE], 1000, 10);
    w.heard = true;
    let f = crate::json::parse(&finished(&w, "lab", 19)).unwrap();
    assert_eq!((f.get("state").text(), f.get("offcpu_state").text()), (Some("done"), Some("unsupported")));
    assert!(f.get("offcpu_reason").text().unwrap().contains("extensão offcpu"));
    assert_eq!(f.get("offcpu").get("children").items().len(), 0);
    // e nada do perfilador: os dois sem suporte
    let f = crate::json::parse(&finished(&window(&[FRETE], 1000, 10), "lab", 19)).unwrap();
    assert_eq!((f.get("state").text(), f.get("offcpu_state").text()), (Some("unsupported"), Some("unsupported")));
    // um pedido recusado não diz espera nenhuma
    let r = Request { id: "p".into(), cluster: "lab".into(), namespace: "loja".into(), service: "frete".into(), seconds: 30, ..Default::default() };
    assert!(!fact(&r, "lab", 19, t(0), 0, "failed", Some("x"), &empty("frete"), None).contains("offcpu"));
}

/// Um pedido real do `otelcol-ebpf-profiler` 0.166.0 com a extensão `offcpu` ligada
/// (`threshold: 0.005`), capturado num k3s e reduzido a um recurso, o coredns: no mesmo escopo,
/// um perfil de espera (o tipo de amostra `off_cpu`, em nanossegundos, um valor por instante:
/// 33,5 ms num futex, 0,44 ms no epoll, e dois sonos de 0,07 ms) e um de CPU (`samples`, duas
/// amostras). A pilha de espera termina no kernel, em `finish_task_switch`.
const PROFILER_0_166_OFFCPU: &str = include_str!("fixtures/profiler-0.166-offcpu.json");
const COREDNS_OFFCPU: &str = "5e6f7a8b5e6f7a8b5e6f7a8b5e6f7a8b5e6f7a8b5e6f7a8b5e6f7a8b5e6f7a8b";

#[test]
fn the_profiler_0_166_with_offcpu_gives_a_second_tree_in_milliseconds() {
    let v = crate::json::parse(PROFILER_0_166_OFFCPU).unwrap();
    let s = stacks(&v);
    assert_eq!((s.len(), s.iter().filter(|s| s.off_cpu).count()), (6, 4));
    let epoll = s.iter().find(|s| s.off_cpu && s.values == [443_710]).unwrap();
    assert_eq!(epoll.frames.first().map(String::as_str), Some("runtime.mcall"));
    assert!(epoll.frames.ends_with(&["do_epoll_wait", "ep_poll", "schedule_hrtimeout_range", "schedule_hrtimeout_range_clock", "schedule", "finish_task_switch.isra.0"].map(String::from)), "{:?}", epoll.frames);
    assert!(s.iter().filter(|s| !s.off_cpu).all(|s| s.values.is_empty() && s.container == COREDNS_OFFCPU));
    let mut p = Profiles::default();
    let start = 1_796_594_345;
    p.open.push(Window::new(Request { id: "p-3".into(), cluster: "lab".into(), namespace: "kube-system".into(), service: "coredns".into(), seconds: 30, ..Default::default() },
                            t(start), [COREDNS_OFFCPU.to_string()].into()));
    p.ingest(&s, t(start + 10));
    let w = p.due(t(start + 30) + LAG).remove(0);
    assert_eq!((w.samples, w.waited), (2, 33_514_744 + 443_710 + 72_404 + 71_563));
    let fact = finished(&w, "lab", 19);
    assert!(fact.contains(r#""samples":2,"hz":19,"state":"done","flame":{"name":"coredns","value":2,"children":[{"name":"runtime.goexit","value":2,"#), "{fact}");
    // a espera: 34,1 ms ao todo; o futex (33,5) e o epoll (0,4, que arredonda a zero e sai)
    assert!(fact.contains(r#""offcpu_state":"done","offcpu":{"name":"coredns","value":34,"children":[{"name":"runtime.mstart","value":34,"#), "{fact}");
    assert!(fact.contains(r#""name":"futex_wait","value":34,"#) && !fact.contains(r#""name":"ep_poll""#), "{fact}");
    assert!(crate::json::is_object(&fact));
}

#[test]
fn on_a_machine_a_process_is_profiled_by_its_pid_or_its_executable() {
    let body = r#"{"requests":[
        {"id":"p-1","kind":"profile","cluster":"vm-1","service":"python3.12","seconds":10,"pid":48213,"process":"python3.12"},
        {"id":"p-2","kind":"profile","cluster":"vm-1","service":"java","seconds":10,"process":"java"},
        {"id":"p-3","kind":"profile","cluster":"vm-1","service":"pid 1","seconds":10,"pid":1}]}"#;
    // No Kubernetes, o perfil de um processo é recusado: lá é por serviço.
    let (asked, bad) = requests(body, false);
    assert!(asked.is_empty());
    assert!(bad.iter().all(|(_, why)| why.contains("só numa máquina")), "{bad:?}");
    let (asked, bad) = requests(body, true);
    assert!(bad.is_empty());
    assert_eq!((asked[0].pid, asked[0].process.as_str(), asked[1].pid, asked[2].pid), (48213, "python3.12", 0, 1));
    let proc = std::env::temp_dir().join(format!("vigia-proc-pid-{}", std::process::id()));
    std::fs::create_dir_all(&proc).unwrap();
    let mut p = Profiles { open: Vec::new(), machine: Some(proc.clone()) };
    for r in asked {
        p.open.push(Window::new(r, t(1000), HashSet::new()));
    }
    let v = crate::json::parse(&recorded(1_000_000_000_000)).unwrap();
    p.ingest(&stacks(&v), t(1005));
    // o python pelo pid, o java pelo executável, o pid 1 sem pilha nenhuma
    assert_eq!((p.open[0].samples, p.open[1].samples, p.open[2].samples), (4, 1, 0));
    let f = crate::json::parse(&finished(&p.open[0], "vm-1", 19)).unwrap();
    assert_eq!((f.get("pid").number(), f.get("service").text()), (Some(48213.0), Some("python3.12")));
    assert!(crate::json::parse(&finished(&p.open[1], "vm-1", 19)).unwrap().get("pid").is_null());
    std::fs::remove_dir_all(proc).ok();
}

#[test]
fn a_request_of_a_process_is_of_its_collector_and_of_that_very_process() {
    let proc = std::env::temp_dir().join(format!("vigia-proc-start-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&proc);
    std::fs::create_dir_all(proc.join("4242")).unwrap();
    // starttime (campo 22) 5000
    std::fs::write(proc.join("4242").join("stat"), "4242 (python3) S 1 4242 4242 0 -1 0 0 0 0 0 30 20 0 0 20 0 1 0 5000 1 1 1").unwrap();
    struct Asks;
    impl crate::sink::Sink for Asks {
        fn send(&self, _: &str, _: &str, _: &[u8]) -> crate::sink::Outcome {
            crate::sink::Outcome::Accepted
        }
        fn ask(&self, _: &str, _: &str) -> Result<String, String> {
            Ok(r#"{"requests":[
              {"id":"p-1","kind":"profile","cluster":"vm","service":"python3","seconds":10,"pid":4242,"start":5000,"collector":"vm-1"},
              {"id":"p-2","kind":"profile","cluster":"vm","service":"python3","seconds":10,"pid":4242,"start":5000,"collector":"vm-2"},
              {"id":"p-3","kind":"profile","cluster":"vm","service":"python3","seconds":10,"pid":4242,"start":4999,"collector":"vm-1"},
              {"id":"p-4","kind":"profile","cluster":"vm","service":"pid 99","seconds":10,"pid":99,"collector":"vm-1"},
              {"id":"p-5","kind":"profile","cluster":"outro","service":"python3","seconds":10,"pid":4242,"collector":"vm-1"}]}"#.into())
        }
    }
    let profiles = Arc::new(Mutex::new(Profiles { open: Vec::new(), machine: Some(proc.clone()) }));
    let mut poller = Poller { name: "vm-1".into(), key: "k".into(), cluster: "vm".into(), hz: 19, sink: Arc::new(Asks), profiles: profiles.clone(), local: Arc::default(),
                              api: None, log: Arc::new(|_: &str| {}), said: None, machine: true };
    let mut out = Vec::new();
    poller.cycle(t(1000), &mut |f| out.push(f));
    let open: Vec<String> = profiles.lock().unwrap().open.iter().map(|w| w.request.id.clone()).collect();
    // o seu, e o seu de um cluster dito de outro jeito: é dele pelo nome
    assert_eq!(open, ["p-1", "p-5"]);
    let failed: Vec<(String, String)> = out.iter().map(|f| crate::json::parse(f).unwrap())
        .map(|v| (v.get("request_id").text().unwrap().to_string(), v.get("reason").text().unwrap_or("").to_string())).collect();
    assert_eq!(failed.len(), 3, "{failed:?}");
    assert!(failed[0].0 == "p-2" && failed[0].1.contains("do coletor vm-2"), "{failed:?}");
    assert!(failed[1].0 == "p-3" && failed[1].1.contains("outro processo"), "{failed:?}");
    assert!(failed[2].0 == "p-4" && failed[2].1.contains("não roda mais"), "{failed:?}");
    std::fs::remove_dir_all(proc).ok();
}

#[test]
fn beylas_instance_outside_kubernetes_is_the_machine_and_the_pid() {
    // Uma série como o Beyla 3.46 a expõe numa máquina (nomes trocados).
    let line = r#"http_client_request_duration_seconds_count{container_name="",error_type="",http_request_method="GET",http_response_status_code="200",instance="maquina:4242",job="tunel",server_address="localhost",server_port="30088",service_name="tunel",service_namespace="",url_scheme="http"} 46"#;
    let lines = crate::apm::expo::parse(line);
    assert_eq!(crate::apm::containers::pid_of(&lines[0].labels), Some(4242));
}

#[test]
fn kernel_frames_carry_their_kind_into_the_tree() {
    // O perfilador 0.166 mapeia as funções do kernel no arquivo `vmlinux`.
    let v = crate::json::parse(PROFILER_0_166_OFFCPU).unwrap();
    let s = stacks(&v);
    let epoll = s.iter().find(|s| s.off_cpu && s.values == [443_710]).unwrap();
    assert_eq!(epoll.kernel.len(), epoll.frames.len());
    for (f, k) in epoll.frames.iter().zip(&epoll.kernel) {
        assert_eq!(*k, ["do_epoll_wait", "ep_poll", "schedule", "x64_sys_call", "finish_task_switch.isra.0"].contains(&f.as_str()) || (*k && !f.contains('/') && !f.starts_with("runtime.")), "{f}");
    }
    assert!(epoll.frames.iter().zip(&epoll.kernel).any(|(f, k)| *k && f == "x64_sys_call"));
    assert!(epoll.frames.iter().zip(&epoll.kernel).any(|(f, k)| !*k && f == "runtime.mcall"));
    let mut root = Node::default();
    root.add_marked(&epoll.frames, &epoll.kernel, 3);
    let json = root.json("coredns", MAX_FRAMES);
    assert!(json.contains(r#""name":"x64_sys_call","value":3,"kind":"kernel""#), "{json}");
    assert!(!json.contains(r#""name":"runtime.mcall","value":3,"kind""#), "{json}");
}

#[test]
fn the_frame_type_attribute_marks_kernel_frames_and_the_marks_survive_deep_stacks() {
    let v = crate::json::parse(r#"{"resourceProfiles":[{"scopeProfiles":[{"profiles":[{"samples":[{"stackIndex":1}]}]}]}],
      "dictionary":{"stringTable":["","exc_int3","main","profile.frame.type","kernel","native"],
        "functionTable":[{},{"nameStrindex":1},{"nameStrindex":2}],
        "attributeTable":[{},{"keyStrindex":3,"value":{"stringValue":"kernel"}},{"keyStrindex":3,"value":{"stringValue":"native"}}],
        "locationTable":[{},{"lines":[{"functionIndex":1}],"attributeIndices":[1]},{"lines":[{"functionIndex":2}],"attributeIndices":[2]}],
        "stackTable":[{},{"locationIndices":[1,2]}]}}"#).unwrap();
    let s = stacks(&v);
    assert_eq!((s[0].frames.clone(), s[0].kernel.clone()), (vec!["main".to_string(), "exc_int3".to_string()], vec![false, true]));
    let mut frames: Vec<String> = (0..300).map(|i| format!("f{i}")).collect();
    frames.push("rb_next".into());
    let mut kernel = vec![false; 300];
    kernel.push(true);
    let mut root = Node::default();
    root.add_marked(&frames, &kernel, 1);
    let json = root.json("x", MAX_FRAMES);
    assert!(json.contains(r#""name":"rb_next","value":1,"kind":"kernel""#), "{json}");
    assert_eq!(json.matches(r#""kind":"kernel""#).count(), 1);
}
