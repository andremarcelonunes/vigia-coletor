//! As verificações sintéticas: de dentro da filial, o coletor confere o que a filial usa — um
//! site, a porta do ERP, um certificado, o DNS, o ping até o roteador, o servidor de e-mail.
//!
//! Cada verificação roda no seu ritmo (`check.N.every`), com um pequeno desvio aleatório para
//! não baterem todas juntas, e no máximo 16 ao mesmo tempo; quem demora não segura as outras,
//! nem as demais entradas do coletor (este laço tem o seu fio, a sua fila e o seu envio).
//!
//! Cada vez que uma roda sai um fato `check.result` para a fonte de observação. O coletor não
//! decide o que é incidente: guarda o último estado de cada uma em `<dir>/checks.state.json`
//! e põe no fato `previous_state` e `changed`, para as regras do vigia decidirem.

pub(crate) mod db;
pub(crate) mod dns;
pub(crate) mod http;
pub(crate) mod mail;
pub(crate) mod ping;
pub(crate) mod tcp;
pub(crate) mod tls;

use crate::config::{Check, CheckKind};
use crate::event::rfc3339;
use crate::json::Object;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

/// Quantas verificações rodam ao mesmo tempo, no máximo.
pub(crate) const MAX_IN_FLIGHT: usize = 16;
/// De quanto em quanto o laço olha o relógio e o pedido de parar.
const TICK: Duration = Duration::from_millis(200);
/// O começo do motivo de quem não pôde medir.
pub(crate) const UNMEASURED: &str = "não deu para medir";
/// O nome do arquivo com o último estado de cada verificação.
pub(crate) const STATE_FILE: &str = "checks.state.json";

/// O estado de uma verificação, do melhor para o pior. `Unknown` é o de quem não conseguiu
/// medir (a falha foi da máquina do coletor, não do alvo): não é queda do alvo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum State {
    Ok,
    Warning,
    Critical,
    Unknown,
}

impl State {
    pub(crate) fn name(self) -> &'static str {
        match self {
            State::Ok => "ok",
            State::Warning => "warning",
            State::Critical => "critical",
            State::Unknown => "unknown",
        }
    }

    fn parse(text: &str) -> Option<State> {
        [State::Ok, State::Warning, State::Critical, State::Unknown].into_iter().find(|s| s.name() == text)
    }
}

/// O resultado de uma vez: o estado, o motivo quando não está ok, o tempo de resposta e os
/// campos do tipo (já em JSON).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Outcome {
    pub state: State,
    pub reason: String,
    pub response_ms: Option<u64>,
    pub fields: Vec<(&'static str, String)>,
}

impl Outcome {
    pub(crate) fn ok() -> Outcome {
        Outcome { state: State::Ok, reason: String::new(), response_ms: None, fields: Vec::new() }
    }

    pub(crate) fn critical(reason: impl Into<String>) -> Outcome {
        let mut out = Outcome::ok();
        out.fail(State::Critical, reason);
        out
    }

    /// A verificação não pôde ser feita nesta máquina (sem permissão, sem o programa, sem
    /// resolvedor...): não diz nada do alvo. O motivo começa com "não deu para medir".
    pub(crate) fn unknown(reason: impl Into<String>) -> Outcome {
        let mut out = Outcome::ok();
        out.fail(State::Unknown, format!("{UNMEASURED}: {}", reason.into()));
        out
    }

    /// Piora o estado, se `state` é pior que o de agora; o primeiro motivo do pior fica.
    pub(crate) fn fail(&mut self, state: State, reason: impl Into<String>) {
        if state > self.state {
            self.state = state;
            self.reason = reason.into();
        }
    }

    pub(crate) fn str(&mut self, name: &'static str, value: &str) {
        let mut text = String::new();
        crate::json::text(&mut text, value);
        self.fields.push((name, text));
    }

    pub(crate) fn int(&mut self, name: &'static str, value: i64) {
        self.fields.push((name, value.to_string()));
    }

    pub(crate) fn bool(&mut self, name: &'static str, value: bool) {
        self.fields.push((name, value.to_string()));
    }

    pub(crate) fn list(&mut self, name: &'static str, values: &[String]) {
        let mut text = String::from("[");
        for (i, v) in values.iter().enumerate() {
            if i > 0 {
                text.push(',');
            }
            crate::json::text(&mut text, v);
        }
        text.push(']');
        self.fields.push((name, text));
    }

    /// Um campo já posto, em JSON (para os testes).
    #[cfg(test)]
    pub(crate) fn field(&self, name: &str) -> Option<&str> {
        self.fields.iter().find(|(k, _)| *k == name).map(|(_, v)| v.as_str())
    }
}

/// Um número em JSON: inteiro quando é, senão com até três casas.
pub(crate) fn number(v: f64) -> String {
    if v.fract() == 0.0 && v.abs() < 1e15 { format!("{}", v as i64) } else { format!("{}", (v * 1000.0).round() / 1000.0) }
}

/// Milissegundos desde `since`.
pub(crate) fn elapsed_ms(since: Instant) -> u64 {
    since.elapsed().as_millis() as u64
}

/// Roda uma verificação uma vez, até o fim ou até o prazo dela.
pub(crate) fn run(check: &Check) -> Outcome {
    match check.kind {
        CheckKind::Http => http::check(check),
        CheckKind::Tcp => tcp::check(check),
        CheckKind::Dns => dns::check(check),
        CheckKind::Ping => ping::check(check),
        CheckKind::Tls => tls::check(check),
        CheckKind::Smtp | CheckKind::Imap | CheckKind::Pop3 => mail::check(check),
        CheckKind::Db => db::check(check),
    }
}

/// Mudou? Com o anterior, quando é outro; sem anterior (a primeira vez), quando não está ok.
pub(crate) fn changed(previous: Option<State>, now: State) -> bool {
    match previous {
        Some(p) => p != now,
        None => now != State::Ok,
    }
}

/// O fato `check.result` de uma vez.
pub(crate) fn fact(check: &Check, out: &Outcome, previous: Option<State>, at: SystemTime) -> String {
    let mut o = Object::new();
    o.str("type", "check.result").uint("schema_version", 1).str("resource_id", &format!("check:{}", check.name))
        .str("observed_at", &rfc3339(at)).uint("ttl_seconds", check.every * 3)
        .str("name", &check.name).str("check_type", check.kind.name()).str("target", &check.target)
        .raw("ok", if out.state == State::Ok { "true" } else { "false" }).str("state", out.state.name());
    if out.state != State::Ok {
        o.str("reason", &out.reason);
    }
    if let Some(ms) = out.response_ms {
        o.uint("response_ms", ms);
    }
    if let Some(p) = previous {
        o.str("previous_state", p.name());
    }
    o.raw("changed", if changed(previous, out.state) { "true" } else { "false" });
    for (name, json) in &out.fields {
        o.raw(name, json);
    }
    o.finish()
}

/// O último estado de cada verificação, em `<dir>/checks.state.json`: sobrevive a um reinício,
/// para a primeira vez depois dele não parecer uma mudança.
pub(crate) struct Memory {
    path: PathBuf,
    states: BTreeMap<String, State>,
}

impl Memory {
    pub(crate) fn load(dir: &Path) -> Memory {
        Memory::load_from(dir.join(STATE_FILE))
    }

    /// O mesmo, de outro arquivo (o das verificações dos bancos achados no Docker).
    pub(crate) fn load_from(path: PathBuf) -> Memory {
        let mut states = BTreeMap::new();
        if let Some(crate::json::Value::Map(pairs)) = std::fs::read_to_string(&path).ok().and_then(|t| crate::json::parse(&t)) {
            for (name, v) in pairs {
                if let Some(state) = v.text().and_then(State::parse) {
                    states.insert(name, state);
                }
            }
        }
        Memory { path, states }
    }

    /// Se a verificação já tem um estado guardado.
    pub(crate) fn has(&self, name: &str) -> bool {
        self.states.contains_key(name)
    }

    /// Guarda o estado novo e devolve o anterior.
    pub(crate) fn record(&mut self, name: &str, state: State) -> Option<State> {
        self.states.insert(name.to_string(), state)
    }

    /// Esquece as verificações que saíram da configuração.
    pub(crate) fn keep_only(&mut self, names: &[&str]) {
        self.states.retain(|k, _| names.contains(&k.as_str()));
    }

    /// Grava no disco, por um arquivo ao lado e uma troca de nome: nunca pela metade.
    pub(crate) fn save(&self) -> std::io::Result<()> {
        let mut o = Object::new();
        for (name, state) in &self.states {
            o.str(name, state.name());
        }
        let tmp = self.path.with_extension("json.tmp");
        std::fs::write(&tmp, o.finish())?;
        std::fs::rename(&tmp, &self.path)
    }
}

/// Um desvio aleatório entre zero e `max`, sem dependência nova: o `RandomState` da biblioteca
/// padrão já é semeado ao acaso.
fn jitter(seed: usize, max: Duration) -> Duration {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_usize(seed);
    h.write_u128(SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_nanos());
    let ms = max.as_millis() as u64;
    if ms == 0 { Duration::ZERO } else { Duration::from_millis(h.finish() % ms) }
}

/// Quem põe as verificações para rodar, cada uma no seu ritmo, até `stop`.
pub(crate) struct Scheduler {
    checks: Arc<Vec<Check>>,
    memory: Memory,
    log: Arc<dyn Fn(&str) + Send + Sync>,
}

impl Scheduler {
    pub(crate) fn new(checks: Vec<Check>, dir: &Path, log: Arc<dyn Fn(&str) + Send + Sync>) -> Scheduler {
        let mut memory = Memory::load(dir);
        memory.keep_only(&checks.iter().map(|c| c.name.as_str()).collect::<Vec<_>>());
        Scheduler { checks: Arc::new(checks), memory, log }
    }

    /// O laço: entrega a quem trabalha o que venceu e emite o fato de cada resultado. Os que
    /// trabalham são no máximo 16; uma verificação não entra de novo enquanto roda.
    pub(crate) fn run(mut self, stop: &AtomicBool, emit: &mut dyn FnMut(String)) {
        let n = self.checks.len();
        let (jobs, inbox) = mpsc::channel::<usize>();
        let inbox = Arc::new(Mutex::new(inbox));
        let (results, done) = mpsc::channel::<(usize, Outcome)>();
        let mut workers = 0usize;
        for _ in 0..n.min(MAX_IN_FLIGHT) {
            let (inbox, results, checks) = (inbox.clone(), results.clone(), self.checks.clone());
            // Não são esperados ao parar: cada um sai ao fim da verificação que tem nas mãos,
            // que tem prazo; esperar seria segurar a troca de configuração.
            let spawned = std::thread::Builder::new().name("check".into()).spawn(move || loop {
                let job = inbox.lock().unwrap_or_else(|e| e.into_inner()).recv();
                let Ok(i) = job else { break };
                let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(&checks[i])))
                    .unwrap_or_else(|_| Outcome::unknown("a verificação falhou por dentro (pânico do coletor)"));
                if results.send((i, out)).is_err() {
                    break;
                }
            });
            match spawned {
                Ok(_) => workers += 1,
                Err(e) => (self.log)(&format!("a thread for the checks could not be started: {e}")),
            }
        }
        let result_tx = results;
        // A primeira vez de cada uma espalhada nos primeiros segundos (até 15 s, ou o ritmo dela).
        let start = Instant::now();
        let mut due: Vec<Instant> = self.checks.iter().enumerate()
            .map(|(i, c)| start + jitter(i, Duration::from_secs(c.every.min(15)))).collect();
        let mut busy = vec![false; n];
        let mut said_save = false;
        while !stop.load(Ordering::Relaxed) {
            while let Ok((i, out)) = done.try_recv() {
                busy[i] = false;
                let check = &self.checks[i];
                let previous = self.memory.record(&check.name, out.state);
                if let Err(e) = self.memory.save() {
                    if !said_save {
                        (self.log)(&format!("the state of the checks could not be written: {e}"));
                        said_save = true;
                    }
                }
                emit(fact(check, &out, previous, SystemTime::now()));
            }
            let now = Instant::now();
            for i in 0..n {
                if !busy[i] && due[i] <= now {
                    busy[i] = true;
                    due[i] = now + Duration::from_secs(self.checks[i].every) + jitter(i, Duration::from_secs(1));
                    if workers == 0 {
                        // Ninguém para rodar: é falha da máquina, não do alvo.
                        let _ = result_tx.send((i, Outcome::unknown("sem threads para rodar a verificação")));
                    } else {
                        let _ = jobs.send(i);
                    }
                }
            }
            std::thread::sleep(TICK);
        }
    }
}

/// Test support: probe a port that nobody listens on.
///
/// A port freed by dropping a listener can be grabbed by a concurrently
/// running test before the probe lands, so the probe is retried on a fresh
/// port until it is refused; the race cannot repeat 20 times in a row.
#[cfg(test)]
pub(crate) fn probe_closed_port<T>(probe: impl Fn(u16) -> T, refused: impl Fn(&T) -> bool) -> T {
    let mut last = None;
    for _ in 0..20 {
        let port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().port()
        };
        let out = probe(port);
        if refused(&out) {
            return out;
        }
        last = Some(out);
    }
    last.unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fact_says_the_state_and_whether_it_changed() {
        let check = Check::new("site", CheckKind::Http, "https://site.exemplo");
        let mut out = Outcome::critical("status 503");
        out.response_ms = Some(42);
        out.int("status", 503);
        out.list("names", &["a".into(), "b\"".into()]);
        let fact = fact(&check, &out, Some(State::Ok), SystemTime::UNIX_EPOCH);
        assert_eq!(fact, concat!(r#"{"type":"check.result","schema_version":1,"resource_id":"check:site","observed_at":"1970-01-01T00:00:00.000Z","ttl_seconds":180,"#,
            r#""name":"site","check_type":"http","target":"https://site.exemplo","ok":false,"state":"critical","reason":"status 503","response_ms":42,"#,
            r#""previous_state":"ok","changed":true,"status":503,"names":["a","b\""]}"#));
        let v = crate::json::parse(&fact).unwrap();
        assert_eq!(v.get("changed").bool(), Some(true));
        // ok, sem motivo; sem anterior e ok, não mudou; sem anterior e mal, mudou
        let ok = super::fact(&check, &Outcome::ok(), None, SystemTime::UNIX_EPOCH);
        let ok = crate::json::parse(&ok).unwrap();
        assert!(ok.get("reason").is_null() && ok.get("previous_state").is_null());
        assert_eq!((ok.get("ok").bool(), ok.get("changed").bool()), (Some(true), Some(false)));
        assert!(changed(None, State::Warning) && !changed(Some(State::Warning), State::Warning));
        // unknown é um estado próprio: critical -> unknown muda, e a primeira vez já é mudança
        assert!(changed(Some(State::Critical), State::Unknown) && changed(None, State::Unknown) && !changed(Some(State::Unknown), State::Unknown));
        let out = Outcome::unknown("ping sem permissão (CAP_NET_RAW)");
        let v = crate::json::parse(&super::fact(&check, &out, Some(State::Ok), SystemTime::UNIX_EPOCH)).unwrap();
        assert_eq!((v.get("ok").bool(), v.get("state").text(), v.get("previous_state").text(), v.get("changed").bool()), (Some(false), Some("unknown"), Some("ok"), Some(true)));
        assert_eq!(v.get("reason").text(), Some("não deu para medir: ping sem permissão (CAP_NET_RAW)"));
        assert_eq!(State::parse("unknown"), Some(State::Unknown));
    }

    #[test]
    fn the_worst_state_and_its_first_reason_stay() {
        let mut out = Outcome::ok();
        out.fail(State::Warning, "certificado vence em 10 dias");
        out.fail(State::Warning, "outro");
        assert_eq!((out.state, out.reason.as_str()), (State::Warning, "certificado vence em 10 dias"));
        out.fail(State::Critical, "status 503");
        out.fail(State::Warning, "de novo");
        assert_eq!((out.state, out.reason.as_str()), (State::Critical, "status 503"));
    }

    #[test]
    fn the_last_state_survives_a_restart_and_forgets_removed_checks() {
        let dir = std::env::temp_dir().join(format!("vigia-checks-{}-{:?}", std::process::id(), std::thread::current().id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut m = Memory::load(&dir);
        assert_eq!(m.record("a", State::Critical), None);
        m.record("b", State::Ok);
        m.save().unwrap();
        let mut m = Memory::load(&dir);
        m.keep_only(&["a"]);
        assert_eq!(m.record("a", State::Ok), Some(State::Critical));
        assert_eq!(m.record("b", State::Ok), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn checks_run_on_their_own_schedule_and_emit_facts() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let dir = std::env::temp_dir().join(format!("vigia-sched-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut open = Check::new("porta", CheckKind::Tcp, &format!("127.0.0.1:{port}"));
        open.every = 30;
        open.timeout = 2;
        let scheduler = Scheduler::new(vec![open], &dir, Arc::new(|_: &str| {}));
        let stop = Arc::new(AtomicBool::new(false));
        let facts = Arc::new(Mutex::new(Vec::new()));
        let (s, f) = (stop.clone(), facts.clone());
        let t = std::thread::spawn(move || scheduler.run(&s, &mut |fact| f.lock().unwrap().push(fact)));
        let until = Instant::now() + Duration::from_secs(25);
        while facts.lock().unwrap().is_empty() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(50));
        }
        stop.store(true, Ordering::Relaxed);
        t.join().unwrap();
        let facts = facts.lock().unwrap();
        assert_eq!(facts.len(), 1, "one run in the first seconds, the next only after `every`");
        let v = crate::json::parse(&facts[0]).unwrap();
        assert_eq!((v.get("state").text(), v.get("resource_id").text()), (Some("ok"), Some("check:porta")));
        assert!(std::fs::read_to_string(dir.join(STATE_FILE)).unwrap().contains("\"porta\":\"ok\""));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
