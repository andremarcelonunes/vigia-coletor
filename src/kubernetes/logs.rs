//! As linhas de log dos pods: um fio por contêiner acompanhado (`follow=true`), com o
//! carimbo de tempo de cada linha (`timestamps=true`). Quando a conexão cai, retoma do
//! instante da última linha lida (`sinceTime`), e descarta o que já tinha sido lido: nem perde
//! nem repete. A lista de pods é refeita a cada ciclo: os fios começam e param com os pods.

use super::{encode, Api, Failure, REQUEST};
use crate::config::{Kubernetes, PodLogs};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// O prazo de cada leitura de um log que se acompanha: de quanto em quanto tempo, no máximo,
/// o fio olha se ainda deve seguir. Um log quieto não derruba a conexão: a leitura recomeça.
pub(crate) const READ: Duration = Duration::from_secs(5);
/// Quantos logs se acompanham ao mesmo tempo, no máximo.
pub(crate) const MAX_STREAMS: usize = 20;
const MAX_LINE: usize = 64 * 1024;
const TICK: Duration = Duration::from_millis(200);

/// Até onde um log foi lido: o instante da última linha, e quantas linhas tinham esse instante.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Mark {
    pub at: (i64, u32),
    pub count: usize,
}

/// Uma linha como a API a entrega com `timestamps=true`: o instante, o texto dele, e a linha.
pub(crate) fn split(line: &str) -> (Option<(i64, u32)>, &str, &str) {
    match line.split_once(' ') {
        Some((stamp, rest)) => match super::instant(stamp) {
            Some(at) => (Some(at), stamp, rest),
            None => (None, "", line),
        },
        // Uma linha vazia do contêiner vem só com o instante.
        None => match super::instant(line) {
            Some(at) => (Some(at), line, ""),
            None => (None, "", line),
        },
    }
}

/// Se uma linha com o instante `at` é nova. `replay` conta, na conexão atual, as linhas com o
/// instante da marca: ao retomar, as primeiras `count` delas já tinham sido lidas.
pub(crate) fn fresh(mark: &mut Option<Mark>, replay: &mut usize, at: (i64, u32)) -> bool {
    match mark {
        None => {
            *mark = Some(Mark { at, count: 1 });
            *replay = 1;
            true
        }
        Some(m) if at < m.at => false,
        Some(m) if at == m.at => {
            if *replay < m.count {
                *replay += 1;
                false
            } else {
                m.count += 1;
                *replay = m.count;
                true
            }
        }
        Some(m) => {
            *m = Mark { at, count: 1 };
            *replay = 1;
            true
        }
    }
}

/// O pedido do log de um contêiner: de onde a marca parou, ou dos últimos `since` segundos.
pub(crate) fn query(container: &str, mark: Option<Mark>, since: u64) -> String {
    let from = match mark {
        // A API só lê o `sinceTime` em segundos: pede-se do segundo da marca, e o que já foi
        // lido é descartado pela marca.
        Some(m) => format!("sinceTime={}", encode(&rfc3339_secs(m.at.0))),
        None => format!("sinceSeconds={}", since.max(1)),
    };
    format!("follow=true&timestamps=true&container={}&{from}", encode(container))
}

fn rfc3339_secs(secs: i64) -> String {
    let text = crate::event::rfc3339(std::time::UNIX_EPOCH + Duration::from_secs(secs.max(0) as u64));
    // Sem os milissegundos: `2026-12-05T10:00:00Z`.
    format!("{}Z", &text[..19])
}

/// As marcas guardadas em disco: `n namespace pod contêiner segundos nanossegundos quantas`.
pub(crate) fn load(path: &Path) -> BTreeMap<String, Mark> {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    text.lines().filter_map(|line| {
        let parts: Vec<&str> = line.split_whitespace().collect();
        let [n, ns, pod, container, secs, nanos, count] = parts.as_slice() else { return None };
        Some((format!("{n} {ns} {pod} {container}"), Mark { at: (secs.parse().ok()?, nanos.parse().ok()?), count: count.parse().ok()? }))
    }).collect()
}

pub(crate) fn save(path: &Path, marks: &BTreeMap<String, Mark>) -> std::io::Result<()> {
    let text: String = marks.iter().map(|(key, m)| format!("{key} {} {} {}\n", m.at.0, m.at.1, m.count)).collect();
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, text)?;
    std::fs::rename(tmp, path)
}

/// O que se faz com cada linha lida: o número do log (`kubernetes.logs.N`, contado de zero) e o
/// evento, ou nada quando a linha ficou de fora pelas palavras.
pub(crate) type Emit = Arc<dyn Fn(usize, Option<String>) + Send + Sync>;
pub(crate) type Log = Arc<dyn Fn(&str) + Send + Sync>;

/// Um contêiner de um pod, num dos logs pedidos.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Target {
    pub n: usize,
    pub namespace: String,
    pub pod: String,
    pub container: String,
    /// O controlador do pod (`Deployment`, `web`): o do ReplicaSet, quando é um Deployment.
    pub owner: Option<(String, String)>,
}

impl Target {
    fn key(&self) -> String {
        format!("{} {} {} {}", self.n, self.namespace, self.pod, self.container)
    }
}

/// O que todos os fios dividem.
struct Context {
    collector: String,
    cluster: String,
    logs: Vec<PodLogs>,
    marks: Mutex<BTreeMap<String, Mark>>,
    stop: Arc<AtomicBool>,
    emit: Emit,
    log: Log,
    /// O que já foi dito no log, uma vez cada.
    said: Mutex<BTreeSet<String>>,
}

impl Context {
    fn say_once(&self, what: &str) {
        if self.said.lock().unwrap_or_else(|e| e.into_inner()).insert(what.to_string()) {
            (self.log)(what);
        }
    }

    /// Uma linha lida: descartada se já tinha sido lida, filtrada pelas palavras, e entregue.
    /// Diz se a linha era nova.
    fn line(&self, target: &Target, key: &str, raw: &str, replay: &mut usize) -> bool {
        let (at, stamp, text) = split(raw);
        if let Some(at) = at {
            let mut marks = self.marks.lock().unwrap_or_else(|e| e.into_inner());
            let mut mark = marks.get(key).copied();
            if !fresh(&mut mark, replay, at) {
                return false;
            }
            if let Some(mark) = mark {
                marks.insert(key.to_string(), mark);
            }
        }
        let cfg = &self.logs[target.n];
        if text.trim().is_empty() || crate::tail::excluded(text, &cfg.excludes) {
            (self.emit)(target.n, None);
            return true;
        }
        let Some(word) = crate::tail::matches(text, &cfg.matches) else {
            (self.emit)(target.n, None);
            return true;
        };
        let at = if stamp.is_empty() { crate::event::rfc3339(std::time::SystemTime::now()) } else { stamp.to_string() };
        let owner = target.owner.as_ref().map(|(kind, name)| (kind.as_str(), name.as_str()));
        (self.emit)(target.n, Some(crate::event::kubernetes(&self.collector, &self.cluster, &target.namespace, &target.pod, owner, &target.container, text, word, &cfg.severity, &at)));
        true
    }
}

/// Lê uma conexão de log até ela acabar ou o fio não dever mais seguir. Devolve quantas linhas
/// novas leu: um contêiner que terminou devolve sempre as mesmas, e não conta.
fn read_stream(ctx: &Context, target: &Target, key: &str, mut reader: impl Read, live: &dyn Fn() -> bool) -> usize {
    let (mut buffer, mut chunk) = (Vec::new(), vec![0u8; 16 * 1024]);
    let (mut replay, mut lines, mut skipping) = (0usize, 0usize, false);
    while live() {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buffer.extend_from_slice(&chunk[..n]);
                while let Some(end) = buffer.iter().position(|b| *b == b'\n') {
                    let line: Vec<u8> = buffer.drain(..=end).collect();
                    // O resto de uma linha longa demais, que já foi largada.
                    if std::mem::take(&mut skipping) {
                        continue;
                    }
                    let line = String::from_utf8_lossy(&line[..line.len() - 1]);
                    if ctx.line(target, key, line.trim_end_matches('\r'), &mut replay) {
                        lines += 1;
                    }
                }
                if buffer.len() > MAX_LINE {
                    buffer.clear();
                    skipping = true;
                }
            }
            // Um log quieto: a leitura passou do prazo, e recomeça.
            Err(e) if matches!(e.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted) => continue,
            Err(_) => break,
        }
    }
    // Uma linha pela metade, quando a conexão cai, volta inteira na próxima.
    lines
}

/// O fio de um contêiner: acompanha o log, e retoma quando a conexão cai, enquanto deve seguir.
fn follow(ctx: Arc<Context>, api: Arc<Api>, target: Target, since: u64, wanted: Arc<AtomicBool>) {
    let key = target.key();
    let live = || wanted.load(Ordering::Relaxed) && !ctx.stop.load(Ordering::Relaxed);
    let started = Instant::now();
    let mut pause = Duration::from_secs(1);
    while live() {
        let mark = ctx.marks.lock().unwrap_or_else(|e| e.into_inner()).get(&key).copied();
        // Sem marca, desde o último ciclo antes de o pod aparecer, mais o tempo que já passou.
        let path = format!("/api/v1/namespaces/{}/pods/{}/log?{}", target.namespace, target.pod, query(&target.container, mark, since + started.elapsed().as_secs()));
        match api.follow(&path) {
            Ok(reader) => {
                if read_stream(&ctx, &target, &key, reader, &live) > 0 {
                    pause = Duration::from_secs(1);
                }
            }
            Err(Failure::Forbidden) => {
                ctx.say_once("kubernetes: the service account may not read the logs of pods: the ClusterRole needs get on pods/log in the API group \"\" (core)");
                pause = Duration::from_secs(60);
            }
            // O pod que sumiu, ou o contêiner que ainda não subiu: tenta de novo, cada vez mais devagar.
            Err(_) => {}
        }
        let until = Instant::now() + pause;
        while Instant::now() < until && live() {
            thread::sleep(TICK);
        }
        pause = (pause * 2).min(Duration::from_secs(30));
    }
}

/// Os contêineres a acompanhar de uma lista de pods: os dos pods que estão rodando. `owners`
/// diz o dono de cada ReplicaSet do namespace (`web-7d9c5b` -> `Deployment/web`).
pub(crate) fn targets(n: usize, cfg: &PodLogs, pods: &[crate::json::Value], owners: &BTreeMap<String, String>) -> Vec<Target> {
    let mut out = Vec::new();
    for pod in pods {
        if pod.get("status").get("phase").text() != Some("Running") {
            continue;
        }
        let name = pod.get("metadata").get("name").text().unwrap_or("");
        let owner = super::facts::controller(pod).map(|owner| match owner.strip_prefix("ReplicaSet/").and_then(|rs| owners.get(rs)) {
            Some(deployment) if deployment.starts_with("Deployment/") => deployment.clone(),
            _ => owner,
        });
        let owner = owner.and_then(|o| o.split_once('/').map(|(kind, name)| (kind.to_string(), name.to_string())));
        for container in pod.get("spec").get("containers").items() {
            let Some(container) = container.get("name").text() else { continue };
            if cfg.container.as_deref().is_some_and(|wanted| wanted != container) {
                continue;
            }
            out.push(Target { n, namespace: cfg.namespace.clone(), pod: name.to_string(), container: container.to_string(), owner: owner.clone() });
        }
    }
    out
}

/// Acompanha os logs pedidos até o coletor parar: refaz a lista de pods a cada ciclo, começa
/// os fios dos pods novos e para os dos que se foram. As marcas ficam em `state`, para um
/// coletor que reinicia retomar de onde parou.
pub(crate) fn run(k: Kubernetes, collector: String, state: PathBuf, stop: Arc<AtomicBool>, emit: Emit, log: Log) {
    run_with(k, collector, state, stop, emit, log, READ)
}

pub(crate) fn run_with(k: Kubernetes, collector: String, state: PathBuf, stop: Arc<AtomicBool>, emit: Emit, log: Log, read: Duration) {
    let ctx = Arc::new(Context { collector, cluster: k.cluster.clone(), logs: k.logs.clone(), marks: Mutex::new(load(&state)), stop: stop.clone(), emit, log, said: Mutex::new(BTreeSet::new()) });
    let every = Duration::from_secs(if k.every == 0 { 60 } else { k.every });
    let mut streams: BTreeMap<String, (Arc<AtomicBool>, JoinHandle<()>)> = BTreeMap::new();
    let mut last_list: Option<Instant> = None;
    let mut down = String::new();
    while !stop.load(Ordering::Relaxed) {
        let api = match Api::with_read_timeout(&k, read) {
            Ok(api) => Some(Arc::new(api)),
            Err(why) => {
                if why != down {
                    (ctx.log)(&format!("kubernetes logs: {why}"));
                    down = why;
                }
                None
            }
        };
        if let Some(api) = api {
            // Um pod novo é lido desde a lista anterior, em que ele ainda não estava.
            let since = last_list.map(|at| at.elapsed().as_secs() + 5).unwrap_or(every.as_secs());
            last_list = Some(Instant::now());
            let mut wanted: Vec<Target> = Vec::new();
            let mut failed: BTreeSet<usize> = BTreeSet::new();
            for (n, cfg) in k.logs.iter().enumerate() {
                let mut path = format!("/api/v1/namespaces/{}/pods", cfg.namespace);
                if !cfg.selector.is_empty() {
                    path.push_str(&format!("?labelSelector={}", encode(&cfg.selector)));
                }
                match api.list(&path, Instant::now() + REQUEST * 3) {
                    Ok(pods) => {
                        // Os donos dos ReplicaSets, para o pod de um Deployment dizer o Deployment.
                        // Sem a permissão, o dono fica o ReplicaSet.
                        let owners: BTreeMap<String, String> = match api.list(&format!("/apis/apps/v1/namespaces/{}/replicasets", cfg.namespace), Instant::now() + REQUEST * 3) {
                            Ok(sets) => sets.iter().filter_map(|rs| Some((rs.get("metadata").get("name").text()?.to_string(), super::facts::controller(rs)?))).collect(),
                            Err(_) => BTreeMap::new(),
                        };
                        wanted.extend(targets(n, cfg, &pods, &owners))
                    }
                    Err(failure) => {
                        failed.insert(n);
                        match failure {
                            Failure::Forbidden => ctx.say_once(&format!("kubernetes: the service account may not list the pods of {}: the ClusterRole needs get and list on pods in the API group \"\" (core)", cfg.namespace)),
                            Failure::Missing => {}
                            Failure::Other(why) => ctx.say_once(&format!("kubernetes logs: the pods of {} could not be listed: {why}", cfg.namespace)),
                        }
                    }
                }
            }
            if wanted.len() > MAX_STREAMS {
                ctx.say_once(&format!("kubernetes logs: {} containers match, and only {MAX_STREAMS} are followed at a time", wanted.len()));
                wanted.truncate(MAX_STREAMS);
            }
            let keys: BTreeSet<String> = wanted.iter().map(Target::key).collect();
            // Os que se foram param (os de uma lista que falhou seguem como estavam).
            for (key, (flag, _)) in &streams {
                let n: usize = key.split(' ').next().and_then(|n| n.parse().ok()).unwrap_or(0);
                if !keys.contains(key) && !failed.contains(&n) {
                    flag.store(false, Ordering::Relaxed);
                }
            }
            let finished: Vec<String> = streams.iter().filter(|(_, (_, h))| h.is_finished()).map(|(k, _)| k.clone()).collect();
            for key in finished {
                if let Some((_, handle)) = streams.remove(&key) {
                    let _ = handle.join();
                }
            }
            for target in wanted {
                let key = target.key();
                if streams.contains_key(&key) || streams.len() >= MAX_STREAMS {
                    continue;
                }
                let flag = Arc::new(AtomicBool::new(true));
                let (shared, api, wanted) = (ctx.clone(), api.clone(), flag.clone());
                match thread::Builder::new().name("kubernetes-log".into()).spawn(move || follow(shared, api, target, since, wanted)) {
                    Ok(handle) => {
                        streams.insert(key, (flag, handle));
                    }
                    Err(e) => ctx.say_once(&format!("kubernetes logs: a thread could not be started: {e}")),
                }
            }
            // As marcas dos que não existem mais saem, quando se sabe que não existem.
            let mut marks = ctx.marks.lock().unwrap_or_else(|e| e.into_inner());
            if failed.is_empty() {
                marks.retain(|key, _| keys.contains(key));
            }
            if let Err(e) = save(&state, &marks) {
                ctx.say_once(&format!("kubernetes logs: the marks could not be saved in {}: {e}", state.display()));
            }
        }
        let until = Instant::now() + every;
        while Instant::now() < until && !stop.load(Ordering::Relaxed) {
            thread::sleep(TICK);
        }
    }
    for (flag, _) in streams.values() {
        flag.store(false, Ordering::Relaxed);
    }
    for (_, (_, handle)) in streams {
        let _ = handle.join();
    }
    let _ = save(&state, &ctx.marks.lock().unwrap_or_else(|e| e.into_inner()));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kubernetes::tests::{fake_api, Answer};

    #[test]
    fn reads_the_time_of_each_line_and_drops_what_was_already_read() {
        let (at, stamp, text) = split("2026-12-05T10:00:00.123456789Z ERROR disk full");
        assert_eq!((at, stamp, text), (Some((1_796_464_800, 123_456_789)), "2026-12-05T10:00:00.123456789Z", "ERROR disk full"));
        assert_eq!(split("2026-12-05T10:00:01Z"), (Some((1_796_464_801, 0)), "2026-12-05T10:00:01Z", ""));
        assert_eq!(split("no time here"), (None, "", "no time here"));
        // a primeira leitura: tudo é novo, também duas linhas no mesmo instante
        let (mut mark, mut replay) = (None, 0);
        let t = |s: i64, n: u32| (s, n);
        assert!(fresh(&mut mark, &mut replay, t(10, 0)));
        assert!(fresh(&mut mark, &mut replay, t(10, 0)));
        assert!(fresh(&mut mark, &mut replay, t(11, 5)));
        assert!(fresh(&mut mark, &mut replay, t(11, 5)));
        assert_eq!(mark, Some(Mark { at: (11, 5), count: 2 }));
        // a conexão cai e retoma do segundo 11: o que já foi lido volta, e é descartado
        let mut replay = 0;
        assert!(!fresh(&mut mark, &mut replay, t(10, 0)));
        assert!(!fresh(&mut mark, &mut replay, t(11, 5)));
        assert!(!fresh(&mut mark, &mut replay, t(11, 5)));
        assert!(fresh(&mut mark, &mut replay, t(11, 5)), "a third line in the same instant is new");
        assert!(fresh(&mut mark, &mut replay, t(12, 0)));
        assert_eq!(mark, Some(Mark { at: (12, 0), count: 1 }));
        // o pedido: da marca, ou dos últimos segundos
        assert_eq!(query("web", None, 60), "follow=true&timestamps=true&container=web&sinceSeconds=60");
        assert_eq!(query("web", None, 0), "follow=true&timestamps=true&container=web&sinceSeconds=1");
        assert_eq!(query("web", Some(Mark { at: (1_796_464_800, 9), count: 1 }), 60), "follow=true&timestamps=true&container=web&sinceTime=2026-12-05T10%3A00%3A00Z");
    }

    #[test]
    fn the_marks_survive_a_restart() {
        let dir = std::env::temp_dir().join(format!("vigia-coletor-k8s-marks-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("marks");
        assert!(load(&path).is_empty());
        let marks: BTreeMap<String, Mark> = [("0 shop web-1 web".to_string(), Mark { at: (1_796_464_800, 7), count: 3 })].into();
        save(&path, &marks).unwrap();
        assert_eq!(load(&path), marks);
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn pod_logs(container: Option<&str>) -> PodLogs {
        PodLogs { name: "kubernetes-logs-1".into(), namespace: "shop".into(), selector: "app=web".into(), container: container.map(String::from), matches: vec!["error".into(), "fatal".into()],
                  excludes: vec!["healthz".into()], severity: "err".into(), input: crate::config::Input { udp: None, tcp: None, source: "kubernetes".into(), key: "k".into() } }
    }

    #[test]
    fn follows_the_running_containers_only() {
        let pods = crate::json::parse(super::super::facts::tests::PODS).unwrap();
        let pods: Vec<crate::json::Value> = pods.get("items").items().into_iter().cloned().collect();
        let owners: BTreeMap<String, String> = [("web-7d9c5b".to_string(), "Deployment/web".to_string())].into();
        let all = targets(0, &pod_logs(None), &pods, &owners);
        let names: Vec<String> = all.iter().map(|t| format!("{}/{} {:?}", t.pod, t.container, t.owner)).collect();
        assert_eq!(names, [r#"web-7d9c5b-x2x9z/web Some(("Deployment", "web"))"#, r#"web-7d9c5b-x2x9z/proxy Some(("Deployment", "web"))"#, r#"db-0/postgres Some(("StatefulSet", "db"))"#], "the finished pod is not followed");
        assert_eq!(targets(0, &pod_logs(Some("proxy")), &pods, &BTreeMap::new())[0].owner, Some(("ReplicaSet".into(), "web-7d9c5b".into())));
    }

    #[test]
    fn a_stream_that_goes_quiet_and_drops_is_resumed_without_repeating() {
        // Duas conexões: a primeira dá duas linhas, fica quieta além do prazo de leitura, dá
        // mais uma e cai; a segunda devolve tudo desde o segundo da última, e mais uma.
        let first = vec![(0, "2026-12-05T10:00:00.1Z error one\n2026-12-05T10:00:00.2Z GET /healthz error\n".to_string()), (700, "2026-12-05T10:00:01.5Z fatal two\n".to_string())];
        let second = vec![(0, "2026-12-05T10:00:01.5Z fatal two\n2026-12-05T10:00:02Z all good\n2026-12-05T10:00:03Z error three\n".to_string())];
        let (url, seen) = fake_api(vec![
            ("/api/v1/namespaces/shop/pods/web-1/log", Answer::Streams(vec![first, second])),
            ("/apis/apps/v1/namespaces/shop/replicasets", Answer::Json(r#"{"items":[{"metadata":{"name":"web-5f6","ownerReferences":[{"kind":"Deployment","name":"web","controller":true}]}}]}"#.into())),
            ("/api/v1/namespaces/shop/pods", Answer::Json(r#"{"items":[{"metadata":{"name":"web-1","ownerReferences":[{"kind":"ReplicaSet","name":"web-5f6","controller":true}]},"spec":{"containers":[{"name":"web"}]},"status":{"phase":"Running"}}]}"#.into())),
        ]);
        let k = Kubernetes { every: 60, api: url, token_file: None, ca_file: None, namespaces: vec![], cluster: "prod".into(),
                             input: crate::config::Input { udp: None, tcp: None, source: "observacao".into(), key: "k".into() }, logs: vec![pod_logs(None)] };
        let dir = std::env::temp_dir().join(format!("vigia-coletor-k8s-logs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let state = dir.join("marks");
        let got: Arc<Mutex<Vec<(usize, Option<String>)>>> = Arc::default();
        let (into, stop) = (got.clone(), Arc::new(AtomicBool::new(false)));
        let emit: Emit = Arc::new(move |n, event| into.lock().unwrap().push((n, event)));
        let (runner, state_file) = (stop.clone(), state.clone());
        let handle = thread::spawn(move || run_with(k, "teste".into(), state_file, runner, emit, Arc::new(|_: &str| {}), Duration::from_millis(250)));
        let deadline = Instant::now() + Duration::from_secs(20);
        while got.lock().unwrap().iter().filter(|(_, e)| e.is_some()).count() < 3 {
            assert!(Instant::now() < deadline, "never got the three lines: {:?}", got.lock().unwrap());
            thread::sleep(Duration::from_millis(20));
        }
        stop.store(true, Ordering::Relaxed);
        handle.join().unwrap();
        let got = got.lock().unwrap().clone();
        let kept: Vec<&String> = got.iter().filter_map(|(_, e)| e.as_ref()).collect();
        assert_eq!(kept.len(), 3, "{kept:?}");
        assert_eq!(kept[0].as_str(), r#"{"kind":"kubernetes","collector":"teste","cluster":"prod","namespace":"shop","pod":"web-1","owner":{"kind":"Deployment","name":"web"},"container":"web","severity":"err","match":"error","line":"error one","ts":"2026-12-05T10:00:00.1Z"}"#);
        assert!(kept[1].contains(r#""match":"fatal","line":"fatal two""#) && kept[2].contains(r#""line":"error three""#), "{kept:?}");
        // a de /healthz e a que não diz nada ficam de fora, contadas
        assert_eq!(got.iter().filter(|(_, e)| e.is_none()).count(), 2);
        let asked = seen.lock().unwrap().clone();
        let logs: Vec<&String> = asked.iter().filter(|p| p.contains("/log?")).collect();
        assert!(logs[0].ends_with("follow=true&timestamps=true&container=web&sinceSeconds=60"), "{logs:?}");
        assert!(logs[1].ends_with("sinceTime=2026-12-05T10%3A00%3A01Z"), "resumed from the second of the last line: {logs:?}");
        assert!(asked.iter().any(|p| p == "/api/v1/namespaces/shop/pods?labelSelector=app%3Dweb&limit=250"), "{asked:?}");
        // e a marca ficou em disco
        assert_eq!(load(&state).get("0 shop web-1 web"), Some(&Mark { at: (1_796_464_803, 0), count: 1 }));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
