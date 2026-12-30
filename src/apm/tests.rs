use super::*;
use crate::config::Input;
use crate::json::Value;

/// As faixas que o Beyla usa por omissão (as da convenção do OpenTelemetry), em segundos.
const LE: [&str; 16] = ["0", "0.005", "0.01", "0.025", "0.05", "0.075", "0.1", "0.25", "0.5", "0.75", "1", "2.5", "5", "7.5", "10", "+Inf"];

/// Um histograma como o Beyla o escreve: `_bucket` acumulado por `le`, `_sum` e `_count`.
fn hist(name: &str, labels: &str, cumulative: [u64; 16], sum: f64) -> String {
    let mut out = String::new();
    for (le, n) in LE.iter().zip(cumulative) {
        out.push_str(&format!("{name}_bucket{{{labels},le=\"{le}\"}} {n}\n"));
    }
    out.push_str(&format!("{name}_sum{{{labels}}} {sum}\n{name}_count{{{labels}}} {}\n", cumulative[15]));
    out
}

/// Os rótulos de um pod com os metadados do Kubernetes, como o Beyla 2.x os põe.
fn pod(deployment: &str, namespace: &str, part_of: &str) -> String {
    format!("instance=\"{deployment}-7c9f8d6b5-x2k4q:4318\",job=\"{namespace}/{deployment}\",k8s_cluster_name=\"lab\",k8s_container_name=\"{deployment}\",\
k8s_deployment_name=\"{deployment}\",k8s_kind=\"Deployment\",k8s_namespace_name=\"{namespace}\",k8s_node_name=\"lab-node-1\",k8s_owner_name=\"{deployment}\",\
k8s_pod_name=\"{deployment}-7c9f8d6b5-x2k4q\",k8s_pod_start_time=\"2026-12-06 09:12:44 +0000 UTC\",k8s_pod_uid=\"0b1e6f5c-3c1a-4a43-9d0e-5f2c7a8b9e10\",\
k8s_replicaset_name=\"{deployment}-7c9f8d6b5\",service_name=\"{deployment}\",service_namespace=\"{part_of}\",telemetry_sdk_language=\"python\"")
}

const HEAD: &str = "# HELP http_server_request_duration_seconds duration of HTTP service calls from the server side, in seconds\n\
# TYPE http_server_request_duration_seconds histogram\n";

/// Duas leituras do Beyla de uma loja: `frete` (Python, em `loja`), `checkout` (part-of
/// `loja-online`), o coredns de sistema, o grafo e as chamadas de cliente.
fn first_scrape() -> String {
    let frete = pod("frete", "loja", "loja");
    let checkout = pod("checkout", "loja", "loja-online");
    let mut t = String::from(HEAD);
    t += &hist("http_server_request_duration_seconds", &format!("{frete},http_request_method=\"GET\",http_response_status_code=\"200\",http_route=\"/frete/*\""),
               [0, 10, 30, 60, 80, 90, 95, 98, 100, 100, 100, 100, 100, 100, 100, 100], 4.2);
    t += &hist("http_server_request_duration_seconds", &format!("{checkout},http_request_method=\"POST\",http_response_status_code=\"201\",http_route=\"/checkout\""),
               [0, 0, 0, 5, 10, 20, 30, 40, 50, 50, 50, 50, 50, 50, 50, 50], 7.5);
    t += &hist("http_server_request_duration_seconds", &format!("{},http_request_method=\"GET\",http_response_status_code=\"200\",http_route=\"/health\"", pod("coredns", "kube-system", "kube-system")),
               [0, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5], 0.01);
    t += "# TYPE traces_service_graph_request_server_seconds histogram\n";
    let graph = "client=\"checkout\",client_service_namespace=\"loja-online\",server=\"frete\",server_service_namespace=\"loja\",source=\"beyla\"";
    t += &hist("traces_service_graph_request_server_seconds", graph, [0, 0, 10, 20, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30], 0.9);
    t += &format!("traces_service_graph_request_total{{{graph}}} 30\ntraces_service_graph_request_failed_total{{{graph}}} 2\n");
    t += &hist("db_client_operation_duration_seconds", &format!("{frete},db_operation_name=\"SELECT\",db_system_name=\"postgresql\",error_type=\"\",server_address=\"postgres.loja.svc.cluster.local\",server_port=\"5432\""),
               [0, 50, 90, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100], 0.6);
    t += &hist("http_client_request_duration_seconds", &format!("{frete},http_request_method=\"GET\",http_response_status_code=\"200\",server_address=\"api.correios.com.br\",server_port=\"443\""),
               [0, 0, 0, 0, 0, 0, 0, 10, 40, 60, 70, 70, 70, 70, 70, 70], 35.0);
    t += &hist("http_client_request_duration_seconds", &format!("{checkout},http_request_method=\"GET\",http_response_status_code=\"200\",server_address=\"frete\",server_port=\"8080\""),
               [0, 0, 10, 20, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30], 1.0);
    t += "process_cpu_time_seconds_total{service_name=\"frete\"} 12.5\n";
    t
}

/// A segunda: mais chamadas em cada série, uma série nova de 503, um caminho que escapou da
/// heurística (`/frete/01310-100`), um timeout para os Correios e uma publicação no RabbitMQ.
fn second_scrape() -> String {
    let frete = pod("frete", "loja", "loja");
    let checkout = pod("checkout", "loja", "loja-online");
    let mut t = String::from(HEAD);
    t += &hist("http_server_request_duration_seconds", &format!("{frete},http_request_method=\"GET\",http_response_status_code=\"200\",http_route=\"/frete/*\""),
               [0, 12, 35, 70, 95, 105, 112, 117, 120, 120, 120, 120, 120, 120, 120, 120], 5.0);
    t += &hist("http_server_request_duration_seconds", &format!("{frete},http_request_method=\"GET\",http_response_status_code=\"503\",http_route=\"/frete/*\""),
               [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 3, 3, 3], 9.0);
    t += &hist("http_server_request_duration_seconds", &format!("{frete},http_request_method=\"get\",http_response_status_code=\"200\",http_route=\"/frete/01310-100\""),
               [0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1], 0.004);
    t += &hist("http_server_request_duration_seconds", &format!("{checkout},http_request_method=\"POST\",http_response_status_code=\"201\",http_route=\"/checkout\""),
               [0, 0, 0, 5, 10, 20, 30, 40, 50, 50, 50, 50, 50, 50, 50, 50], 7.5);
    t += &hist("http_server_request_duration_seconds", &format!("{},http_request_method=\"GET\",http_response_status_code=\"200\",http_route=\"/health\"", pod("coredns", "kube-system", "kube-system")),
               [0, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9], 0.02);
    let graph = "client=\"checkout\",client_service_namespace=\"loja-online\",server=\"frete\",server_service_namespace=\"loja\",source=\"beyla\"";
    t += &hist("traces_service_graph_request_server_seconds", graph, [0, 0, 12, 25, 38, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40], 1.3);
    t += &format!("traces_service_graph_request_total{{{graph}}} 40\ntraces_service_graph_request_failed_total{{{graph}}} 3\n");
    t += &hist("db_client_operation_duration_seconds", &format!("{frete},db_operation_name=\"SELECT\",db_system_name=\"postgresql\",error_type=\"\",server_address=\"postgres.loja.svc.cluster.local\",server_port=\"5432\""),
               [0, 60, 105, 120, 120, 120, 120, 120, 120, 120, 120, 120, 120, 120, 120, 120], 0.75);
    t += &hist("http_client_request_duration_seconds", &format!("{frete},http_request_method=\"GET\",http_response_status_code=\"200\",server_address=\"api.correios.com.br\",server_port=\"443\""),
               [0, 0, 0, 0, 0, 0, 0, 10, 40, 60, 75, 85, 85, 85, 85, 85], 48.0);
    t += &hist("http_client_request_duration_seconds", &format!("{frete},http_request_method=\"GET\",http_response_status_code=\"504\",server_address=\"api.correios.com.br\",server_port=\"443\""),
               [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1], 10.0);
    t += &hist("http_client_request_duration_seconds", &format!("{checkout},http_request_method=\"GET\",http_response_status_code=\"200\",server_address=\"frete\",server_port=\"8080\""),
               [0, 0, 12, 25, 38, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40, 40], 1.4);
    t += &hist("messaging_publish_duration_seconds", &format!("{checkout},messaging_destination_name=\"pedidos\",messaging_system=\"rabbitmq\",server_address=\"rabbitmq.filas.svc.cluster.local\""),
               [0, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4], 0.008);
    t += "process_cpu_time_seconds_total{service_name=\"frete\"} 13.1\n";
    t
}

pub(crate) fn apm() -> Apm {
    Apm { every: 60, metrics_url: "http://127.0.0.1:9400/metrics".into(), namespaces: vec![], exclude_namespaces: vec![], cluster: "lab".into(), application: None, include_containers: false, docker_only: false, docker_socket: "/var/run/docker.sock".into(), profiles: None, profiles_hz: 19,
          input: Input { udp: None, tcp: None, source: "observacao".into(), key: "k".into() } }
}

fn scrape(text: &str) -> Scrape {
    Scrape::of(expo::parse(text))
}

fn run(apm: &Apm, a: &str, b: &str) -> Vec<Value> {
    let w = aggregate(apm, &scrape(b), &scrape(a), &mut NoCluster);
    facts(apm, &w, SystemTime::UNIX_EPOCH, 60).iter().map(|f| crate::json::parse(f).unwrap()).collect()
}

fn find<'a>(facts: &'a [Value], kind: &str, id: &str, route: Option<&str>) -> &'a Value {
    facts.iter().find(|f| f.get("type").text() == Some(kind) && f.get("resource_id").text() == Some(id) && route.is_none_or(|r| f.get("route").text() == Some(r)))
        .unwrap_or_else(|| panic!("{kind} {id} {route:?} in {facts:#?}"))
}

fn buckets(f: &Value) -> Vec<(Option<f64>, u64)> {
    f.get("buckets").items().iter().map(|b| (b.get("le_ms").number(), b.get("count").number().unwrap() as u64)).collect()
}

#[test]
fn the_first_scrape_only_primes_and_the_second_gives_the_window() {
    let apm = apm();
    let mut m = Monitor::new(apm.clone(), Some(crate::kubernetes::tests::cluster("http://127.0.0.1:9")), Arc::new(|_: &str| {}));
    let (url, body) = serve();
    m.apm.metrics_url = url;
    *body.lock().unwrap() = first_scrape();
    let mut got = Vec::new();
    m.cycle(SystemTime::UNIX_EPOCH, &mut |f| got.push(f));
    assert!(got.is_empty(), "the first scrape only primes: {got:?}");
    *body.lock().unwrap() = second_scrape();
    m.cycle(SystemTime::UNIX_EPOCH + Duration::from_secs(61), &mut |f| got.push(f));
    let facts: Vec<Value> = got.iter().map(|f| crate::json::parse(f).unwrap()).collect();
    assert!(facts.iter().all(|f| f.get("window_seconds").number() == Some(61.0) && f.get("cluster").text() == Some("lab")));
    assert_eq!(facts.iter().filter(|f| f.get("type").text() == Some("apm.red")).count(), 1, "checkout had no call in the window, coredns is a system namespace");
}

#[test]
fn red_facts_per_service_route_and_method() {
    let facts = run(&apm(), &first_scrape(), &second_scrape());
    let frete = find(&facts, "apm.red", "apm:lab:loja/frete", Some("/frete/{id}"));
    // 20 de 200, 3 de 503 (série nova, conta inteira), 1 do caminho cru (método em minúsculas)
    assert_eq!((frete.get("calls").number(), frete.get("errors").number()), (Some(24.0), Some(3.0)));
    assert_eq!((frete.get("method").text(), frete.get("namespace").text(), frete.get("application").text(), frete.get("service").text(), frete.get("kind").text()),
               (Some("GET"), Some("loja"), Some("loja"), Some("frete"), Some("service")));
    assert_eq!((frete.get("schema_version").number(), frete.get("ttl_seconds").number(), frete.get("observed_at").text()), (Some(1.0), Some(180.0), Some("1970-01-01T00:00:00.000Z")));
    // 0.8 + 9 + 0.004 s
    assert_eq!(frete.get("sum_ms").number(), Some(9804.0));
    let b = buckets(frete);
    assert_eq!(b.len(), 16);
    assert_eq!(b[0], (Some(0.0), 0));
    assert_eq!(b[1], (Some(5.0), 3), "2 + 1 from the raw path");
    assert_eq!(b[2], (Some(10.0), 3));
    assert_eq!(b[11], (Some(2500.0), 2));
    assert_eq!(b[12], (Some(5000.0), 1));
    assert_eq!(b[15], (None, 0));
    assert_eq!(b.iter().map(|x| x.1).sum::<u64>(), 24, "non-cumulative: the counts add up to the calls");
    // sem chamada na janela, sem fato; o de sistema, fora
    assert!(!facts.iter().any(|f| f.get("resource_id").text() == Some("apm:lab:loja/checkout") && f.get("type").text() == Some("apm.red")));
    assert!(!facts.iter().any(|f| f.get("resource_id").text().unwrap().contains("coredns")));
    // nada do que não é chamada: o CPU do processo não vira fato
    assert_eq!(facts.iter().filter(|f| f.get("type").text() == Some("apm.red")).count(), 1);
}

#[test]
fn edges_from_the_graph_and_from_client_calls() {
    let facts = run(&apm(), &first_scrape(), &second_scrape());
    // o grafo, do lado de quem atende: checkout (part-of loja-online, mas namespace loja) -> frete
    let graph = find(&facts, "apm.edge", "apm-edge:lab:loja/checkout->loja/frete", None);
    assert_eq!((graph.get("calls").number(), graph.get("errors").number(), graph.get("sum_ms").number()), (Some(10.0), Some(1.0), Some(400.0)));
    assert_eq!((graph.get("from").get("service").text(), graph.get("to").get("service").text(), graph.get("to").get("kind").text()), (Some("checkout"), Some("frete"), Some("service")));
    assert_eq!((graph.get("to").get("namespace").text(), graph.get("to").get("application").text()), (Some("loja"), Some("loja")));
    assert_eq!((graph.get("from").get("namespace").text(), graph.get("from").get("application").text()), (Some("loja"), Some("loja-online")));
    // o banco: o nome do serviço do Kubernetes vira o destino, com o namespace
    let db = find(&facts, "apm.edge", "apm-edge:lab:loja/frete->loja/postgres", None);
    assert_eq!((db.get("calls").number(), db.get("errors").number(), db.get("to").get("kind").text()), (Some(20.0), Some(0.0), Some("database")));
    assert_eq!(db.get("from").get("application").text(), Some("loja"));
    // o externo: 15 a mais com 200 e um 504 novo, que é erro
    let correios = find(&facts, "apm.edge", "apm-edge:lab:loja/frete->api.correios.com.br", None);
    assert_eq!((correios.get("calls").number(), correios.get("errors").number(), correios.get("to").get("kind").text()), (Some(16.0), Some(1.0), Some("external")));
    assert!(correios.get("to").get("namespace").is_null() && correios.get("to").get("application").is_null());
    // a fila: série nova, conta inteira
    let fila = find(&facts, "apm.edge", "apm-edge:lab:loja/checkout->filas/rabbitmq", None);
    assert_eq!((fila.get("calls").number(), fila.get("to").get("kind").text()), (Some(4.0), Some("queue")));
    // o HTTP de cliente para dentro do cluster não se conta duas vezes: vem pelo grafo
    assert!(!facts.iter().any(|f| f.get("resource_id").text() == Some("apm-edge:lab:loja/checkout->frete")));
    assert_eq!(facts.iter().filter(|f| f.get("type").text() == Some("apm.edge")).count(), 4, "{facts:#?}");
}

#[test]
fn the_checkout_application_comes_from_part_of() {
    let a = first_scrape();
    let b = a.replace("http_route=\"/checkout\"} 7.5", "http_route=\"/checkout\"} 8").replace("http_route=\"/checkout\"} 50", "http_route=\"/checkout\"} 52");
    let facts = run(&apm(), &a, &b);
    let checkout = find(&facts, "apm.red", "apm:lab:loja/checkout", Some("/checkout"));
    assert_eq!((checkout.get("application").text(), checkout.get("namespace").text(), checkout.get("calls").number(), checkout.get("method").text()),
               (Some("loja-online"), Some("loja"), Some(2.0), Some("POST")));
}

#[test]
fn without_service_namespace_the_workload_label_is_read_once() {
    use crate::kubernetes::tests::{cluster, fake_api, Answer};
    let (url, seen) = fake_api(vec![("/apis/apps/v1/namespaces/loja/deployments/frete",
        Answer::Json(r#"{"metadata":{"name":"frete","labels":{"app":"frete"}},"spec":{"template":{"metadata":{"labels":{"app.kubernetes.io/part-of":"loja-online"}}}}}"#.into()))]);
    let mut workloads = Workloads::new(&cluster(&url), Arc::new(|_: &str| {})).unwrap();
    let labels = |ns: &str| -> String { pod("frete", "loja", "x").replace(",service_namespace=\"x\"", ns) };
    for _ in 0..3 {
        let parsed = expo::parse(&format!("m{{{}}} 1", labels("")));
        let me = who(&parsed[0].labels, &mut workloads).unwrap();
        assert_eq!((me.service.as_str(), me.namespace.as_str(), me.application.as_str()), ("frete", "loja", "loja-online"));
    }
    assert_eq!(seen.lock().unwrap().len(), 1, "cached");
    // um workload que não existe: o namespace
    let parsed = expo::parse(&format!("m{{{}}} 1", labels("").replace("\"frete\"", "\"sumiu\"")));
    assert_eq!(who(&parsed[0].labels, &mut workloads).unwrap().application, "loja");
}

#[test]
fn windows_handle_resets_new_series_and_vanished_ones() {
    let h = |b: [f64; 3], sum: f64| Histogram { buckets: vec![(0.1, b[0]), (1.0, b[1]), (f64::INFINITY, b[2])], sum, count: b[2] };
    let before = h([5.0, 8.0, 10.0], 3.0);
    // o normal: a diferença
    assert_eq!(window(&h([7.0, 11.0, 14.0], 4.5), Some(&before)), h([2.0, 3.0, 4.0], 1.5));
    // o Beyla reiniciou: o que há agora é a janela inteira
    assert_eq!(window(&h([1.0, 2.0, 2.0], 0.4), Some(&before)), h([1.0, 2.0, 2.0], 0.4));
    // uma faixa voltou para trás e a contagem não (reinício com tráfego): também do zero
    assert_eq!(window(&h([4.0, 12.0, 12.0], 3.5), Some(&before)), h([4.0, 12.0, 12.0], 3.5));
    // série nova: conta inteira
    assert_eq!(window(&h([1.0, 1.0, 1.0], 0.05), None), h([1.0, 1.0, 1.0], 0.05));
    assert_eq!((counter_window(12.0, Some(10.0)), counter_window(3.0, Some(10.0)), counter_window(4.0, None)), (2.0, 3.0, 4.0));
    // a série que some não dá fato nem fica guardada: a leitura seguinte é a base
    let a = first_scrape();
    let gone = a.lines().filter(|l| !l.contains("checkout")).collect::<Vec<_>>().join("\n");
    let facts = run(&apm(), &a, &gone);
    assert!(facts.is_empty(), "{facts:#?}");
    let facts = run(&apm(), &gone, &a);
    // as do checkout voltam como novas e contam inteiras
    assert_eq!(find(&facts, "apm.red", "apm:lab:loja/checkout", None).get("calls").number(), Some(50.0));
}

#[test]
fn a_reset_scrape_counts_from_zero() {
    let reset = second_scrape().replace(" 120\n", " 7\n");
    let w = aggregate(&apm(), &scrape(&reset), &scrape(&second_scrape()), &mut NoCluster);
    let ((_, route, _), totals) = w.red.iter().find(|((who, r, _), _)| who.service == "frete" && r == "/frete/{id}").unwrap();
    assert_eq!(route, "/frete/{id}");
    // a série de 200 caiu de 120 para 7 nas faixas de cima: reinício, conta 7... e as outras não mudaram
    assert_eq!(totals.calls, 7.0, "{totals:?}");
}

#[test]
fn buckets_become_non_cumulative_with_null_for_infinity() {
    let mut t = Totals::default();
    t.add(&Histogram { buckets: vec![(0.005, 2.0), (0.25, 5.0), (f64::INFINITY, 6.0)], sum: 1.25, count: 6.0 }, true);
    t.add(&Histogram { buckets: vec![(0.005, 1.0), (0.25, 1.0), (f64::INFINITY, 1.0)], sum: 0.001, count: 1.0 }, false);
    assert_eq!(t.buckets_json(), r#"[{"le_ms":5,"count":3},{"le_ms":250,"count":3},{"le_ms":null,"count":1}]"#);
    assert_eq!((t.calls, t.errors), (7.0, 6.0));
    let mut o = Object::new();
    t.put(&mut o);
    assert_eq!(o.finish(), r#"{"calls":7,"errors":6,"sum_ms":1251,"buckets":[{"le_ms":5,"count":3},{"le_ms":250,"count":3},{"le_ms":null,"count":1}]}"#);
}

#[test]
fn namespaces_are_filtered_with_system_ones_out_by_default() {
    let mut a = apm();
    for (ns, want) in [("loja", true), ("kube-system", false), ("kube-public", false), ("kube-node-lease", false), ("cert-manager-system", false), ("gatekeeper-system", false)] {
        assert_eq!(watched(&a, ns), want, "{ns}");
    }
    a.namespaces = vec!["loja".into(), "kube-system".into(), "pag*".into()];
    assert!(watched(&a, "loja") && watched(&a, "kube-system") && watched(&a, "pagamento") && !watched(&a, "outra"));
    a.exclude_namespaces = vec!["pagamento".into()];
    assert!(!watched(&a, "pagamento") && watched(&a, "pagamentos"));
    let mut only = apm();
    only.exclude_namespaces = vec!["loja".into()];
    let facts = run(&only, &first_scrape(), &second_scrape());
    // sem loja, sobra só o que ninguém do namespace chama... nada
    assert!(facts.is_empty(), "{facts:#?}");
}

#[test]
fn edge_kinds_and_destinations() {
    assert!(internal("frete") && internal("frete.loja") && internal("frete.loja.svc.cluster.local") && internal("10.43.0.12") && internal("[fd00::1]") && internal("100.64.1.1"));
    assert!(!internal("api.correios.com.br") && !internal("gateway.pagamento.io") && !internal("8.8.8.8") && !internal("correios.com"));
    assert_eq!(destination("postgres.loja.svc.cluster.local", "postgresql"), ("postgres".into(), Some("loja".into())));
    assert_eq!(destination("", "postgresql"), ("postgresql".into(), None));
    assert_eq!(destination("10.0.0.5", "redis"), ("10.0.0.5".into(), None));
    let grpc = |code: &str| expo::parse(&format!("m{{rpc_grpc_status_code=\"{code}\"}} 1")).remove(0).labels;
    assert!(grpc_error(&grpc("14"), false) && !grpc_error(&grpc("5"), false) && grpc_error(&grpc("5"), true) && !grpc_error(&grpc("0"), true));
    let http = |code: &str| expo::parse(&format!("m{{http_response_status_code=\"{code}\"}} 1")).remove(0).labels;
    assert!(http_error(&http("503"), false) && !http_error(&http("404"), false) && http_error(&http("0"), true) && !http_error(&http("0"), false));
}

/// Uma leitura real do Beyla 3.46 num k3s (cinco séries, com os nomes trocados): o Beyla 3 não
/// expõe o grafo de serviços pelo Prometheus, põe `service_name` igual em todos os pods de uma
/// aplicação (o rótulo dela) e, nas chamadas de cliente, o destino como o processo o chamou: o
/// nome do Service (`app-b`), o IP do pod (`10.42.0.59`), ou o próprio pod (`127.0.0.1`).
const BEYLA_3_46: &str = include_str!("fixtures/beyla-3.46.prom");

/// O cluster daquela leitura, pela API: o app-b atrás do Service `app-b` e no pod 10.42.0.59;
/// o banco do app-d num StatefulSet atrás do Service `app-d-db`; o redis no pod do app-a.
struct Lab(peers::Directory);

impl PartOf for Lab {
    fn part_of(&mut self, _: &str, _: &str, _: &str) -> Option<String> {
        None
    }

    fn peer(&mut self, namespace: &str, host: &str, port: Option<u16>, system: Option<&str>) -> Peer {
        self.0.resolve(namespace, host, port, system)
    }
}

fn lab() -> Lab {
    let items = |t: &str| crate::json::parse(t).unwrap().get("items").items().into_iter().cloned().collect::<Vec<_>>();
    let pods = items(r#"{"items":[
      {"metadata":{"name":"app-b-5f6679c7c4-v8cj4","namespace":"loja","labels":{"app":"app-b","pod-template-hash":"5f6679c7c4"},
        "ownerReferences":[{"kind":"ReplicaSet","name":"app-b-5f6679c7c4","controller":true}]},"spec":{},"status":{"podIP":"10.42.0.59"}},
      {"metadata":{"name":"app-a-86c9d95bdd-n7574","namespace":"loja","labels":{"app":"app-a","pod-template-hash":"86c9d95bdd"},
        "ownerReferences":[{"kind":"ReplicaSet","name":"app-a-86c9d95bdd","controller":true}]},"spec":{},"status":{"podIP":"10.42.0.60"}},
      {"metadata":{"name":"app-d-db-0","namespace":"loja","labels":{"app":"app-d-db"},
        "ownerReferences":[{"kind":"StatefulSet","name":"app-d-db","controller":true}]},"spec":{},"status":{"podIP":"10.42.0.61"}}]}"#);
    let services = items(r#"{"items":[
      {"metadata":{"name":"app-b","namespace":"loja"},"spec":{"selector":{"app":"app-b"},"clusterIP":"10.43.1.1"}},
      {"metadata":{"name":"app-d-db","namespace":"loja"},"spec":{"selector":{"app":"app-d-db"},"clusterIP":"10.43.1.2"}}]}"#);
    Lab(peers::Directory::of(&pods, &services, &[]))
}

#[test]
fn beyla_3_client_calls_become_edges_through_the_cluster_api() {
    let w = aggregate(&apm(), &scrape(BEYLA_3_46), &Scrape::default(), &mut lab());
    let facts: Vec<Value> = facts(&apm(), &w, SystemTime::UNIX_EPOCH, 60).iter().map(|f| crate::json::parse(f).unwrap()).collect();
    // o serviço é a carga, não o service_name (que é "shop" em todos); a aplicação, o
    // service_namespace
    let red = find(&facts, "apm.red", "apm:lab:loja/app-b", Some("/"));
    assert_eq!((red.get("application").text(), red.get("method").text()), (Some("loja"), Some("GET")));
    // pelo nome do Service e pelo IP do pod: o app-b
    let by_name = find(&facts, "apm.edge", "apm-edge:lab:loja/app-a->loja/app-b", None);
    assert_eq!((by_name.get("to").get("kind").text(), by_name.get("to").get("application").text()), (Some("service"), Some("loja")));
    assert!(by_name.get("calls").number().unwrap() > 0.0);
    let by_ip = find(&facts, "apm.edge", "apm-edge:lab:loja/app-c->loja/app-b", None);
    assert_eq!(by_ip.get("to").get("kind").text(), Some("service"));
    // o banco: o StatefulSet atrás do Service, com o namespace
    let db = find(&facts, "apm.edge", "apm-edge:lab:loja/app-d->loja/app-d-db", None);
    assert_eq!(db.get("to").get("kind").text(), Some("database"));
    // o gRPC para 127.0.0.1 é o próprio pod: não é ligação
    assert!(!facts.iter().any(|f| f.get("from").get("service").text() == Some("app-e")), "{facts:#?}");
    assert_eq!(facts.iter().filter(|f| f.get("type").text() == Some("apm.edge")).count(), 3, "{facts:#?}");
    // sem a API do cluster, o mesmo texto não dá ligação de serviço nenhuma (só o banco, pelo nome)
    let w = aggregate(&apm(), &scrape(BEYLA_3_46), &Scrape::default(), &mut NoCluster);
    assert!(w.edges.keys().all(|e| e.kind != "service"), "{:?}", w.edges.keys().collect::<Vec<_>>());
}

#[test]
fn a_database_beside_the_service_is_its_system_and_client_edges_win_over_the_graph() {
    let redis = |host: &str| format!("{},db_operation_name=\"GET\",db_system_name=\"redis\",error_type=\"\",server_address=\"{host}\",server_port=\"6379\"", pod("app-a", "loja", "loja"));
    let mut t = hist("db_client_operation_duration_seconds", &redis("localhost"), [0, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5], 0.01);
    // o Beyla resolveu o IP do redis para o nome da carga de quem chama: o mesmo
    t += &hist("db_client_operation_duration_seconds", &redis("app-a"), [0, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2], 0.01);
    // e uma chamada ao app-b que vem também pelo grafo (Beyla 2): conta só a de quem chama
    t += &hist("http_client_request_duration_seconds", &format!("{},http_request_method=\"GET\",http_response_status_code=\"200\",server_address=\"app-b\",server_port=\"80\"", pod("app-a", "loja", "loja")),
               [0, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7], 0.02);
    let graph = "client=\"app-a\",client_service_namespace=\"loja\",server=\"app-b\",server_service_namespace=\"loja\",source=\"beyla\"";
    t += &hist("traces_service_graph_request_server_seconds", graph, [0, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9], 0.02);
    let mut cluster = lab();
    let w = aggregate(&apm(), &scrape(&t), &Scrape::default(), &mut cluster);
    let edges: Vec<(String, Option<String>, &str, f64)> = w.edges.iter().map(|(e, t)| (e.to_service.clone(), e.to_namespace.clone(), e.kind, t.calls)).collect();
    assert_eq!(edges, vec![("app-b".to_string(), Some("loja".to_string()), "service", 7.0), ("redis".to_string(), None, "database", 7.0)], "{edges:?}");
}

/// Um endpoint `/metrics` de mentira: responde o texto de agora.
fn serve() -> (String, Arc<std::sync::Mutex<String>>) {
    use std::io::{BufRead, BufReader, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/metrics", listener.local_addr().unwrap());
    let body = Arc::new(std::sync::Mutex::new(String::new()));
    let now = body.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream);
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
            }
            let text = now.lock().unwrap().clone();
            let _ = write!(reader.into_inner(), "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}", text.len());
        }
    });
    (url, body)
}

#[test]
#[cfg(windows)]
fn on_windows_apm_says_it_is_for_linux() {
    let e = crate::config::parse("vigia = https://v.exemplo\ndir = c:/vigia\napm.key = k\napm.enabled = yes\n", &|_: &str| None).unwrap_err();
    assert!(e.0.contains("not on Windows"), "{e}");
}

#[test]
#[cfg(not(windows))]
fn config_reads_and_validates_apm() {
    let base = "vigia = https://vigia.exemplo\ndir = /var/lib/vigia-coletor\nname = k8s-lab\napm.key = k\n";
    let none = |_: &str| None;
    let c = crate::config::parse(&format!("{base}apm.enabled = yes\n"), &none).unwrap();
    let a = c.apm.unwrap();
    assert_eq!((a.every, a.metrics_url.as_str(), a.cluster.as_str(), a.input.source.as_str()), (60, "http://127.0.0.1:9400/metrics", "k8s-lab", "observacao"));
    assert_eq!(a.profiles, Some("127.0.0.1:9401".parse().unwrap()));
    assert_eq!(a.profiles_hz, 19, "the manifests sample at 19 samples per second");
    let hz = crate::config::parse(&format!("{base}apm.enabled = yes\napm.profiles_hz = 97\n"), &none).unwrap();
    assert_eq!(hz.apm.unwrap().profiles_hz, 97);
    let off = crate::config::parse(&format!("{base}apm.enabled = yes\napm.profiles = no\n"), &none).unwrap();
    assert_eq!(off.apm.unwrap().profiles, None);
    let c = crate::config::parse(&format!("{base}site = loja-42\napm.enabled = yes\napm.every = 15\napm.namespaces = loja, pag*\napm.exclude_namespaces = *-test\napm.metrics_url = http://[::1]:9400/metrics\n"), &none).unwrap();
    let a = c.apm.unwrap();
    assert_eq!((a.every, a.cluster.as_str(), a.namespaces.clone(), a.exclude_namespaces.clone()), (15, "loja-42", vec!["loja".to_string(), "pag*".into()], vec!["*-test".to_string()]));
    // desligado, nada; e só apm basta para subir
    assert!(crate::config::parse(&format!("{base}apm.enabled = no\nhost_metrics.every = 60\nhost_metrics.key = k\n"), &none).unwrap().apm.is_none());
    for (bad, says) in [
        ("apm.enabled = talvez", "yes or no"),
        ("apm.enabled = yes\napm.every = 10", "between 15 and 600"),
        ("apm.enabled = yes\napm.every = 601", "between 15 and 600"),
        ("apm.enabled = yes\napm.metrics_url = http://10.0.0.5:9400/metrics", "not on this machine"),
        ("apm.enabled = yes\napm.metrics_url = http://127.0.0.1@evil.example:9400/metrics", "not on this machine"),
        ("apm.enabled = yes\napm.metrics_url = ftp://127.0.0.1/metrics", "starting with http://"),
        ("apm.enabled = yes\napm.namespaces = Loja", "not the name of a namespace"),
        ("apm.enabled = yes\napm.exclude_namespaces = a*b", "not the name of a namespace"),
        ("apm.enabled = yes\napm.cluster = um cluster", "not a name"),
        ("apm.enabled = yes\napm.bogus = 1", "not a setting"),
        ("apm.enabled = yes\napm.profiles_listen = 0.0.0.0:9401", "loopback"),
        ("apm.enabled = yes\napm.profiles_listen = 9401", "not an address"),
        ("apm.enabled = yes\napm.profiles = talvez", "yes or no"),
        ("apm.enabled = yes\napm.profiles_hz = 0", "samples per second"),
        ("apm.enabled = yes\napm.profiles_hz = muito", "samples per second"),
    ] {
        let e = crate::config::parse(&format!("{base}{bad}\n"), &none).unwrap_err();
        assert!(e.0.contains(says), "{bad}: {e}");
    }
    // outro endereço, só com a licença do arquivo da máquina
    let c = crate::config::parse(&format!("{base}apm.enabled = yes\napm.allow_remote = yes\napm.metrics_url = http://10.0.0.5:9400/metrics\n"), &none).unwrap();
    assert_eq!(c.apm.unwrap().metrics_url, "http://10.0.0.5:9400/metrics");
    let remote = crate::config::Remote { key: "k".into(), every: 30, allow_file: false, allow_exec: false, allow_update: false };
    assert!(crate::manage::refusal("apm.enabled = yes\napm.allow_remote = yes\n", &remote).is_some());
    assert_eq!(crate::manage::refusal("apm.enabled = yes\napm.namespaces = loja\n", &remote), None);
    assert!(crate::manage::effective("collector.key = k\napm.allow_remote = yes\n", "apm.enabled = yes\n").contains("apm.allow_remote = yes"));
}

/// Um cluster em que todo destino é um Service cuja carga não se sabe.
struct Ambiguous;

impl PartOf for Ambiguous {
    fn part_of(&mut self, _: &str, _: &str, _: &str) -> Option<String> {
        None
    }

    fn peer(&mut self, namespace: &str, host: &str, _: Option<u16>, _: Option<&str>) -> Peer {
        Peer::Service(namespace.to_string(), host.to_string())
    }
}

#[test]
fn a_service_whose_workload_is_unknown_is_an_edge_to_its_name_never_dropped() {
    let call = |host: &str| format!("{},db_operation_name=\"GET\",db_system_name=\"redis\",error_type=\"\",server_address=\"{host}\",server_port=\"\"", pod("app-a", "loja", "loja"));
    let mut t = hist("db_client_operation_duration_seconds", &call("cache"), [0, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4], 0.01);
    // o Service com o nome de quem chama: num banco, o sistema
    t += &hist("db_client_operation_duration_seconds", &call("app-a"), [0, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3], 0.01);
    t += &hist("http_client_request_duration_seconds", &format!("{},http_request_method=\"GET\",http_response_status_code=\"200\",server_address=\"web\",server_port=\"\"", pod("app-a", "loja", "loja")),
               [0, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2], 0.02);
    let w = aggregate(&apm(), &scrape(&t), &Scrape::default(), &mut Ambiguous);
    let edges: Vec<(String, Option<String>, &str, f64)> = w.edges.iter().map(|(e, t)| (e.to_service.clone(), e.to_namespace.clone(), e.kind, t.calls)).collect();
    assert_eq!(edges, vec![
        ("cache".to_string(), Some("loja".to_string()), "database", 4.0),
        ("redis".to_string(), None, "database", 3.0),
        ("web".to_string(), Some("loja".to_string()), "service", 2.0),
    ], "{edges:?}");
}

/// Os rótulos de um processo numa máquina sem Kubernetes, como o Beyla os põe: só o
/// `service_name` (o executável, ou o OTEL_SERVICE_NAME dele).
fn process(service: &str) -> String {
    format!("instance=\"vm-1:{service}\",job=\"{service}\",service_name=\"{service}\",service_namespace=\"\",telemetry_sdk_language=\"go\"")
}

#[test]
fn on_a_machine_the_service_is_the_process_the_application_the_machine_and_peers_go_by_address() {
    let mut t = hist("http_server_request_duration_seconds", &format!("{},http_request_method=\"GET\",http_response_status_code=\"200\",http_route=\"/pedidos/123\"", process("loja")),
                     [0, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10], 0.05);
    let client = |host: &str, port: &str| format!("{},http_request_method=\"GET\",http_response_status_code=\"200\",server_address=\"{host}\",server_port=\"{port}\"", process("loja"));
    t += &hist("http_client_request_duration_seconds", &client("127.0.0.1", "8081"), [0, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3], 0.01);
    t += &hist("http_client_request_duration_seconds", &client("10.0.0.7", "8080"), [0, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2], 0.01);
    t += &hist("http_client_request_duration_seconds", &client("api.correios.com.br", "443"), [0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1], 0.2);
    t += &hist("db_client_operation_duration_seconds", &format!("{},db_operation_name=\"SELECT\",db_system_name=\"postgresql\",error_type=\"\",server_address=\"db.interno\",server_port=\"5432\"", process("loja")),
               [0, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5], 0.02);
    t += &hist("db_client_operation_duration_seconds", &format!("{},db_operation_name=\"GET\",db_system_name=\"redis\",error_type=\"\",server_address=\"localhost\",server_port=\"6379\"", process("loja")),
               [0, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4], 0.01);
    // `apm.namespaces` não vale numa máquina: lá não há namespace
    let mut a = apm();
    a.namespaces = vec!["loja".into()];
    a.cluster = "vm-1".into();
    let mut machine = Machine::plain("vm-1", "vm-1");
    let w = aggregate(&a, &scrape(&t), &Scrape::default(), &mut machine);
    let facts: Vec<Value> = facts(&a, &w, SystemTime::UNIX_EPOCH, 60).iter().map(|f| crate::json::parse(f).unwrap()).collect();
    let red = find(&facts, "apm.red", "apm:vm-1:/loja", Some("/pedidos/{id}"));
    assert_eq!((red.get("service").text(), red.get("namespace").text(), red.get("application").text(), red.get("calls").number()), (Some("loja"), Some(""), Some("vm-1"), Some(10.0)));
    let edges: Vec<(String, Option<String>, &str, f64)> = w.edges.iter().map(|(e, t)| (e.to_service.clone(), e.to_namespace.clone(), e.kind, t.calls)).collect();
    assert_eq!(edges, vec![
        ("10.0.0.7:8080".to_string(), None, "service", 2.0),
        ("api.correios.com.br".to_string(), None, "external", 1.0),
        ("db.interno:5432".to_string(), None, "database", 5.0),
        ("vm-1:6379".to_string(), None, "database", 4.0),
        ("vm-1:8081".to_string(), None, "service", 3.0),
    ], "{edges:?}");
    assert!(w.edges.keys().all(|e| e.from.application == "vm-1" && e.from.namespace.is_empty()));
    // a aplicação dita pelo operador
    let mut named = Machine::plain("vm-1", "erp");
    let w = aggregate(&a, &scrape(&t), &Scrape::default(), &mut named);
    assert!(w.red.keys().all(|(who, _, _)| who.application == "erp"));
    let c = crate::config::parse("vigia = https://v\ndir = /q\napm.key = k\napm.enabled = yes\napm.application = erp\n", &|_: &str| None);
    #[cfg(not(windows))]
    assert_eq!(c.unwrap().apm.unwrap().application.as_deref(), Some("erp"));
    #[cfg(windows)]
    assert!(c.is_err());
    #[cfg(not(windows))]
    assert!(crate::config::parse("vigia = https://v\ndir = /q\napm.key = k\napm.enabled = yes\napm.application = um erp\n", &|_: &str| None).unwrap_err().0.contains("`apm.application`"));
}

#[test]
fn a_machine_skips_containerised_series_unless_asked() {
    let mut lines = String::new();
    for (labels, calls) in [("service_name=\"loja\"", 10), ("service_name=\"pod\",k8s_namespace_name=\"x\",k8s_pod_name=\"p\"", 7), ("service_name=\"dock\",container_id=\"abc\"", 5)] {
        for (le, n) in [("0.1", calls), ("+Inf", calls)] {
            lines.push_str(&format!("http_server_request_duration_seconds_bucket{{{labels},http_route=\"/a\",http_request_method=\"GET\",http_response_status_code=\"200\",le=\"{le}\"}} {n}\n"));
        }
        lines.push_str(&format!("http_server_request_duration_seconds_sum{{{labels},http_route=\"/a\",http_request_method=\"GET\",http_response_status_code=\"200\"}} 1\n"));
        lines.push_str(&format!("http_server_request_duration_seconds_count{{{labels},http_route=\"/a\",http_request_method=\"GET\",http_response_status_code=\"200\"}} {calls}\n"));
    }
    let services = |include: bool| {
        let mut a = apm();
        a.include_containers = include;
        let mut machine = Machine::plain("vm-1", "vm-1");
        let w = aggregate(&a, &scrape(&lines), &Scrape::default(), &mut machine);
        w.red.keys().map(|(who, _, _)| who.service.clone()).collect::<Vec<_>>()
    };
    assert_eq!(services(false), vec!["loja"]);
    assert_eq!(services(true), vec!["dock", "loja", "pod"]);
    let c = |extra: &str| crate::config::parse(&format!("vigia = https://v\ndir = /q\napm.key = k\napm.enabled = yes\n{extra}"), &|_: &str| None);
    #[cfg(not(windows))]
    {
        assert!(!c("").unwrap().apm.unwrap().include_containers);
        assert!(c("apm.include_containers = yes\n").unwrap().apm.unwrap().include_containers);
        assert!(c("apm.include_containers = talvez\n").unwrap_err().0.contains("`apm.include_containers`"));
    }
}

#[cfg(unix)]
#[test]
fn a_machine_with_docker_names_its_containers_and_leaves_the_pods_out() {
    use std::io::{Read, Write};
    let dir = std::env::temp_dir().join(format!("vigia-apm-docker-{}", std::process::id()));
    let id = "abcdefabcdef0123456789abcdef0123456789abcdef0123456789abcdef0123";
    for (pid, cgroup) in [("10", "0::/system.slice/tunel.service\n".to_string()), ("20", "0::/kubepods.slice/kubepods-pod1.slice/cri-containerd-0123456789abcdef.scope\n".into()),
                          ("30", format!("0::/system.slice/docker-{id}.scope\n"))] {
        std::fs::create_dir_all(dir.join("proc").join(pid)).unwrap();
        std::fs::write(dir.join("proc").join(pid).join("cgroup"), cgroup).unwrap();
    }
    let socket = dir.join("docker.sock");
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let answer = format!("HTTP/1.0 200 OK\r\n\r\n[{{\"Id\":\"{id}\",\"Names\":[\"/projeto-web-1\"],\"Labels\":{{\"com.docker.compose.service\":\"web\"}},\"Ports\":[{{\"PrivatePort\":80,\"PublicPort\":8110,\"Type\":\"tcp\"}}]}}]");
    let server = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut buf = [0u8; 512];
        let _ = s.read(&mut buf).unwrap();
        s.write_all(answer.as_bytes()).unwrap();
    });
    let mut lines = String::new();
    let mut series = |name: &str, labels: &str, calls: u64| {
        for (le, n) in [("0.1", calls), ("+Inf", calls)] {
            lines.push_str(&format!("{name}_bucket{{{labels},le=\"{le}\"}} {n}\n"));
        }
        lines.push_str(&format!("{name}_sum{{{labels}}} 1\n{name}_count{{{labels}}} {calls}\n"));
    };
    let server_labels = |svc: &str, pid: u32| format!("service_name=\"{svc}\",instance=\"vm-1:{pid}\",http_route=\"/a\",http_request_method=\"GET\",http_response_status_code=\"200\"");
    series("http_server_request_duration_seconds", &server_labels("api", 10), 10);
    series("http_server_request_duration_seconds", &server_labels("glpi", 20), 7);
    series("http_server_request_duration_seconds", &server_labels("uvicorn", 30), 5);
    series("http_client_request_duration_seconds", "service_name=\"cloudflared\",instance=\"vm-1:10\",http_request_method=\"GET\",http_response_status_code=\"200\",server_address=\"localhost\",server_port=\"8110\"", 4);
    series("http_client_request_duration_seconds", "service_name=\"cloudflared\",instance=\"vm-1:10\",http_request_method=\"GET\",http_response_status_code=\"200\",server_address=\"localhost\",server_port=\"31088\"", 3);
    let mut a = apm();
    a.include_containers = true;
    a.docker_only = true;
    a.docker_socket = socket.clone();
    let mut machine = Machine::plain("vm-1", "vm-1");
    machine.containers = Some(super::containers::Containers::new(&dir.join("proc"), &socket));
    let w = aggregate(&a, &scrape(&lines), &Scrape::default(), &mut machine);
    let services: Vec<String> = w.red.keys().map(|(who, _, _)| who.service.clone()).collect();
    assert_eq!(services, vec!["api", "web"], "the pod is left out, the container named by Compose");
    let edges: Vec<String> = w.edges.keys().map(|e| e.to_service.clone()).collect();
    assert_eq!(edges, vec!["vm-1:31088", "web"]);
    assert!(machine.said().is_none());
    server.join().unwrap();
    std::fs::remove_dir_all(&dir).ok();
    let c = |extra: &str| crate::config::parse(&format!("vigia = https://v\ndir = /q\napm.key = k\napm.enabled = yes\n{extra}"), &|_: &str| None);
    let docker = c("apm.include_containers = docker\napm.docker_socket = /run/docker.sock\n").unwrap().apm.unwrap();
    assert!(docker.include_containers && docker.docker_only && docker.docker_socket == std::path::Path::new("/run/docker.sock"));
    assert!(!c("apm.include_containers = yes\n").unwrap().apm.unwrap().docker_only);
    assert!(c("apm.include_containers = docker\napm.docker_socket = docker.sock\n").unwrap_err().0.contains("`apm.docker_socket`"));
}

#[test]
fn the_fact_of_the_node_ports() {
    let mut a = apm();
    a.cluster = "k3s".into();
    let ports = [super::peers::NodePort { port: 31088, namespace: "loja".into(), service: "glpi-np".into(), target: Some(super::peers::Target { namespace: "loja".into(), name: "glpi".into(), kind: "deployments" }) },
                 super::peers::NodePort { port: 30099, namespace: "lab".into(), service: "misto".into(), target: None }];
    let nodes = [("no-1".to_string(), vec!["192.168.0.10".to_string(), "no-1".to_string()])];
    assert_eq!(nodeports_fact(&a, SystemTime::UNIX_EPOCH, &nodes, &ports),
        r#"{"type":"apm.nodeports","schema_version":1,"resource_id":"apm-nodeports:k3s","observed_at":"1970-01-01T00:00:00.000Z","ttl_seconds":360,"cluster":"k3s","nodes":[{"name":"no-1","addresses":["192.168.0.10","no-1"]}],"ports":[{"port":31088,"protocol":"TCP","namespace":"loja","service":"glpi-np","workload_namespace":"loja","workload":"glpi"},{"port":30099,"protocol":"TCP","namespace":"lab","service":"misto"}]}"#);
}

#[test]
fn the_fact_of_the_node_ports_is_bounded() {
    let a = apm();
    let nodes: Vec<(String, Vec<String>)> = (0..80).map(|i| (format!("n{i}"), (0..20).map(|j| format!("10.0.{i}.{j}")).collect())).collect();
    let ports: Vec<super::peers::NodePort> = (0..300).map(|i| super::peers::NodePort { port: 30000 + i, namespace: "x".into(), service: format!("s{i}"), target: None }).collect();
    let v = crate::json::parse(&nodeports_fact(&a, SystemTime::UNIX_EPOCH, &nodes, &ports)).unwrap();
    assert_eq!((v.get("nodes").items().len(), v.get("ports").items().len()), (MAX_NODES, MAX_NODE_PORTS));
    assert_eq!(v.get("nodes").items()[0].get("addresses").items().len(), MAX_NODE_ADDRESSES);
}

/// O Docker da máquina do exemplo `beyla-3.46-docker.prom`: o projeto `loja` com a API (que
/// publica a 8100), o receptor, o banco e o cache. O `traefik` do exemplo é de um pod: o
/// Docker não o lista.
#[cfg(unix)]
const LOJA: &str = r#"[
  {"Id":"1111aaaa2222bbbb3333cccc4444dddd5555eeee6666ffff7777aaaa8888bbbb","Names":["/loja-api-1"],"Image":"ghcr.io/exemplo/api:1.4",
   "Labels":{"com.docker.compose.project":"loja","com.docker.compose.service":"api"},"Ports":[{"IP":"0.0.0.0","PrivatePort":8000,"PublicPort":8100,"Type":"tcp"}]},
  {"Id":"2222aaaa2222bbbb3333cccc4444dddd5555eeee6666ffff7777aaaa8888bbbb","Names":["/loja-receiver-1"],"Image":"ghcr.io/exemplo/receiver:2",
   "Labels":{"com.docker.compose.project":"loja","com.docker.compose.service":"receiver"},"Ports":[]},
  {"Id":"3333aaaa2222bbbb3333cccc4444dddd5555eeee6666ffff7777aaaa8888bbbb","Names":["/loja-db-1"],"Image":"postgres:16",
   "Labels":{"com.docker.compose.project":"loja","com.docker.compose.service":"db"},"Ports":[{"PrivatePort":5432,"Type":"tcp"}]},
  {"Id":"4444aaaa2222bbbb3333cccc4444dddd5555eeee6666ffff7777aaaa8888bbbb","Names":["/loja-cache-1"],"Image":"redis:7",
   "Labels":{"com.docker.compose.project":"loja","com.docker.compose.service":"cache"},"Ports":[{"PrivatePort":6379,"Type":"tcp"}]}
]"#;

#[cfg(unix)]
#[test]
fn beyla_in_docker_mode_names_containers_without_a_pid_by_compose_service_and_project() {
    let dir = std::env::temp_dir().join(format!("vigia-apm-docker-mode-{}", std::process::id()));
    let (socket, server) = crate::docker::tests::fake(&dir, LOJA.to_string(), 1);
    let mut a = apm();
    a.cluster = "host-1".into();
    a.include_containers = true;
    a.docker_only = true;
    a.docker_socket = socket.clone();
    let mut machine = Machine::plain("host-1", "host-1");
    machine.containers = Some(super::containers::Containers::new(&dir.join("proc"), &socket));
    let now = scrape(include_str!("fixtures/beyla-3.46-docker.prom"));
    let w = aggregate(&a, &now, &Scrape::default(), &mut machine);
    let red: Vec<(String, String, String, f64)> = w.red.iter().map(|((who, route, _), t)| (who.service.clone(), who.application.clone(), route.clone(), t.calls)).collect();
    assert_eq!(red, vec![
        ("api".to_string(), "loja".to_string(), "/pedidos".to_string(), 4.0),
        ("api".to_string(), "loja".to_string(), "/pedidos/{id}".to_string(), 40.0),
        ("nginx".to_string(), "host-1".to_string(), "/".to_string(), 8.0),
        ("receiver".to_string(), "loja".to_string(), "/eventos".to_string(), 20.0),
    ], "the pod (traefik, which Docker does not list) is left out");
    let api = w.red.iter().find(|((who, route, _), _)| who.service == "api" && route == "/pedidos").unwrap();
    assert_eq!(api.1.errors, 4.0);
    let edges: Vec<(String, String, Option<String>, &str)> = w.edges.keys().map(|e| (e.from.service.clone(), e.to_service.clone(), e.to_application.clone(), e.kind)).collect();
    assert_eq!(edges, vec![
        ("api".to_string(), "db".to_string(), Some("loja".to_string()), "database"),
        ("cloudflared".to_string(), "api".to_string(), Some("loja".to_string()), "service"),
        ("receiver".to_string(), "api".to_string(), Some("loja".to_string()), "service"),
        ("receiver".to_string(), "cache".to_string(), Some("loja".to_string()), "database"),
    ]);
    // Os fatos levam a aplicação do projeto, e o perfil de um contêiner se acha pelo nome dele.
    let facts: Vec<Value> = facts(&a, &w, SystemTime::UNIX_EPOCH, 60).iter().map(|f| crate::json::parse(f).unwrap()).collect();
    let red = find(&facts, "apm.red", "apm:host-1:/receiver", Some("/eventos"));
    assert_eq!(red.get("application").text(), Some("loja"));
    let local = local_services(&a, &now, &mut machine);
    assert!(local.contains(&(String::new(), "api".to_string())) && !local.contains(&(String::new(), "traefik".to_string())), "{local:?}");
    assert!(machine.said().is_none());
    assert_eq!(server.join().unwrap().len(), 1, "Docker is asked once a minute");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn without_docker_mode_the_containers_of_beyla_in_docker_mode_stay_out() {
    let now = scrape(include_str!("fixtures/beyla-3.46-docker.prom"));
    let mut a = apm();
    a.cluster = "host-1".into();
    let w = aggregate(&a, &now, &Scrape::default(), &mut Machine::plain("host-1", "host-1"));
    let services: std::collections::BTreeSet<String> = w.red.keys().map(|(who, _, _)| who.service.clone()).collect();
    assert_eq!(services.into_iter().collect::<Vec<_>>(), vec!["nginx"]);
}

#[test]
fn the_state_of_docker_says_what_is_missing_to_see_the_containers() {
    use crate::docker::Access;
    assert_eq!(docker_status("docker", &Access::Denied, Some(true)), "sem acesso ao Docker: reinstale com Docker");
    assert_eq!(docker_status("docker", &Access::Ok, Some(false)), "o Beyla não vê os contêineres: reinstale com Docker");
    assert_eq!(docker_status("docker", &Access::Ok, Some(true)), "ok");
    assert_eq!(docker_status("docker", &Access::Ok, None), "ok");
    assert_eq!(docker_status("docker", &Access::Absent, None), "sem Docker nesta máquina");
    assert_eq!(docker_status("no", &Access::Denied, Some(false)), "ok", "nothing is missing for what was not asked");
    // No Windows o git entrega o arquivo com CRLF: a comparação abaixo é sobre linhas, não sobre o fim delas.
    let host = &include_str!("../../packaging/linux/vigia-beyla.yaml").replace("\r\n", "\n");
    assert!(!beyla_sees_containers(host));
    assert!(beyla_sees_containers(&host.replace("      containers_only: true\n", "")));
    assert!(beyla_sees_containers("discovery:\n  # containers_only: true\n"));
}

#[cfg(unix)]
#[test]
fn the_fact_of_docker_is_said_when_it_changes_and_every_ten_minutes() {
    let dir = std::env::temp_dir().join(format!("vigia-apm-docker-fact-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut a = apm();
    a.cluster = "host-1".into();
    a.include_containers = true;
    a.docker_only = true;
    a.docker_socket = dir.join("sem-docker.sock");
    std::fs::write(dir.join("beyla.yaml"), "discovery:\n  instrument:\n    - exe_path: \"*\"\n").unwrap();
    let mut machine = Machine::plain("host-1", "host-1");
    machine.beyla_config = Some(dir.join("beyla.yaml"));
    machine.containers = Some(super::containers::Containers::new(&dir, &a.docker_socket));
    let facts = machine.more_facts(&a, SystemTime::UNIX_EPOCH);
    assert_eq!(facts.len(), 1);
    let f = crate::json::parse(&facts[0]).unwrap();
    assert_eq!((f.get("type").text(), f.get("resource_id").text(), f.get("mode").text(), f.get("docker").text()), (Some("apm.docker"), Some("apm-docker:host-1"), Some("docker"), Some("absent")));
    assert_eq!((f.get("present").bool(), f.get("beyla_sees_containers").bool(), f.get("ok").bool(), f.get("status").text()), (Some(false), Some(true), Some(false), Some("sem Docker nesta máquina")));
    assert!(f.get("containers").is_null());
    assert!(machine.more_facts(&a, SystemTime::UNIX_EPOCH).is_empty(), "the same state is not said again within ten minutes");
    machine.docker_said.as_mut().unwrap().0 -= DOCKER_EVERY;
    assert_eq!(machine.more_facts(&a, SystemTime::UNIX_EPOCH).len(), 1);
    // Sem pedir os contêineres, o estado ainda diz se há Docker, para a tela oferecê-lo.
    a.include_containers = false;
    a.docker_only = false;
    let mut plain = Machine::plain("host-1", "host-1");
    let f = crate::json::parse(&plain.more_facts(&a, SystemTime::UNIX_EPOCH)[0]).unwrap();
    assert_eq!((f.get("mode").text(), f.get("status").text(), f.get("beyla_sees_containers").is_null()), (Some("no"), Some("ok"), true));
    std::fs::remove_dir_all(&dir).ok();
}
