//! As ferramentas de monitoramento que o cliente já tem (Zabbix, PRTG, Prometheus, Datadog),
//! lidas pela API com uma conta de só leitura: o coletor pergunta, e nada muda na ferramenta.
//!
//! Três ciclos, cada um no seu ritmo:
//! - os problemas abertos (`state_every`): o conjunto dos abertos fica em
//!   `<dir>/pull-N.state.json`, e só o que muda sai: um problema novo vira um alerta, um que
//!   sumiu vira uma recuperação. O corpo é o que o webhook da ferramenta mandaria, para a fonte
//!   da biblioteca do vigia (zabbix, prtg, alertmanager, datadog) lhe dar forma;
//! - as medidas essenciais (`metrics_every`): um fato `metric.sample` por host e medida, com
//!   os nomes normalizados (`cpu_percent`, `memory_used_percent`, `disk_used_percent`, ...);
//! - o inventário (`inventory_every`): o fato `tool.inventory`, os hosts que a ferramenta vê.
//!
//! Cada pedido tem 15 s de prazo e cada ciclo também tem o seu; uma ferramenta fora do ar é
//! dita uma vez no log por motivo, e o coletor segue.

pub(crate) mod datadog;
pub(crate) mod prometheus;
pub(crate) mod prtg;
pub(crate) mod zabbix;

use crate::config::{Pull, Tool};
use crate::event::rfc3339;
use crate::json::{Object, Value};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

/// O prazo de cada pedido.
const REQUEST: Duration = Duration::from_secs(15);
/// O teto de uma resposta: uma ferramenta grande não enche a memória do coletor.
const MAX_BODY: u64 = 32 << 20;
/// Quantas páginas um ciclo lê, no máximo, de uma lista.
pub(crate) const MAX_PAGES: usize = 200;
/// Quantos hosts vão em cada fato de inventário: um fato não fica enorme.
const INVENTORY_PART: usize = 200;

/// Um problema aberto na ferramenta: o que o identifica, o nível (uma mudança dele sai de
/// novo como alerta) e os campos com que o corpo do webhook se refaz, também na recuperação
/// depois de o coletor reiniciar.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Problem {
    pub id: String,
    pub level: String,
    pub fields: Vec<(String, String)>,
}

impl Problem {
    pub(crate) fn new(id: impl Into<String>, level: impl Into<String>) -> Problem {
        Problem { id: id.into(), level: level.into(), fields: Vec::new() }
    }

    pub(crate) fn set(&mut self, name: impl Into<String>, value: impl Into<String>) -> &mut Problem {
        self.fields.push((name.into(), value.into()));
        self
    }

    /// Um campo; vazio quando não há.
    pub(crate) fn get(&self, name: &str) -> &str {
        self.fields.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str()).unwrap_or("")
    }

    /// Os campos que começam por `prefix.` (os rótulos de um alerta do Prometheus).
    pub(crate) fn with_prefix<'a>(&'a self, prefix: &'a str) -> impl Iterator<Item = (&'a str, &'a str)> + 'a {
        self.fields.iter().filter_map(move |(k, v)| Some((k.strip_prefix(prefix)?.strip_prefix('.')?, v.as_str())))
    }
}

/// Uma leitura: um número ou um sim/não.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Reading {
    Number(f64),
    Flag(bool),
}

/// Uma medida de um host, já com o nome normalizado.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Sample {
    pub host: String,
    pub metric: &'static str,
    pub value: Reading,
    pub unit: &'static str,
    /// O ponto de montagem de um disco (`mount`) ou a interface (`interface`).
    pub label: Option<(&'static str, String)>,
}

impl Sample {
    pub(crate) fn number(host: &str, metric: &'static str, value: f64, unit: &'static str) -> Option<Sample> {
        value.is_finite().then(|| Sample { host: host.to_string(), metric, value: Reading::Number(value), unit, label: None })
    }

    pub(crate) fn flag(host: &str, metric: &'static str, value: bool) -> Sample {
        Sample { host: host.to_string(), metric, value: Reading::Flag(value), unit: "", label: None }
    }

    pub(crate) fn labeled(mut self, name: &'static str, value: &str) -> Sample {
        self.label = Some((name, value.to_string()));
        self
    }
}

/// Um host (ou alvo) do inventário da ferramenta.
#[derive(Debug, Clone, PartialEq, Default)]
pub(crate) struct Item {
    pub host: String,
    pub ip: String,
    pub groups: Vec<String>,
    pub tags: Vec<String>,
    /// Os modelos (Zabbix), os tipos de sensor (PRTG) ou as aplicações (Datadog).
    pub kinds: Vec<String>,
    pub status: String,
}

/// O que um ciclo entrega: um alerta (o corpo do webhook) ou um fato.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Out {
    Alert(String),
    Fact(String),
}

/// O cliente HTTP de uma ferramenta: o endereço, as credenciais e o prazo do ciclo.
pub(crate) struct Client {
    pub base: String,
    agent: ureq::Agent,
    headers: Vec<(String, String)>,
    /// O que vai em cada URL (o `apitoken` do PRTG).
    query: Vec<(String, String)>,
    /// O que nunca aparece no log, nem dentro de uma mensagem de erro.
    secrets: Vec<String>,
    /// O token do Zabbix, que as versões antes da 6.4 só leem no corpo (`auth`).
    pub token: Option<String>,
    /// O Zabbix que não aceitou o token no cabeçalho: daí em diante, no corpo.
    pub legacy: Cell<bool>,
    deadline: Cell<Instant>,
}

impl Client {
    pub(crate) fn new(p: &Pull) -> Result<Client, String> {
        let ua = concat!("vigia-coletor/", env!("CARGO_PKG_VERSION"));
        let mut builder = ureq::AgentBuilder::new().timeout_connect(REQUEST).timeout(REQUEST).user_agent(ua);
        if let (Some(pem), true) = (&p.ca_pem, p.url.starts_with("https://")) {
            builder = crate::sink::with_authorities(builder, pem)?;
        }
        let (mut headers, mut query) = (Vec::new(), Vec::new());
        match p.tool {
            Tool::Zabbix | Tool::Prometheus => {
                if let Some(token) = &p.token {
                    headers.push(("Authorization".to_string(), format!("Bearer {token}")));
                }
            }
            Tool::Prtg => match (&p.token, &p.user, &p.passhash) {
                (Some(token), _, _) => query.push(("apitoken".to_string(), token.clone())),
                (None, Some(user), Some(hash)) => {
                    query.push(("username".to_string(), user.clone()));
                    query.push(("passhash".to_string(), hash.clone()));
                }
                _ => {}
            },
            Tool::Datadog => {
                headers.push(("DD-API-KEY".to_string(), p.api_key.clone().unwrap_or_default()));
                headers.push(("DD-APPLICATION-KEY".to_string(), p.app_key.clone().unwrap_or_default()));
            }
        }
        let secrets = [&p.token, &p.passhash, &p.api_key, &p.app_key].into_iter().flatten().filter(|s| !s.is_empty()).cloned().collect();
        Ok(Client { base: p.url.clone(), agent: builder.build(), headers, query, secrets, token: p.token.clone(), legacy: Cell::new(false),
                    deadline: Cell::new(Instant::now() + Duration::from_secs(120)) })
    }

    /// Dá ao ciclo que começa o seu prazo.
    pub(crate) fn start(&self, budget: Duration) {
        self.deadline.set(Instant::now() + budget);
    }

    /// Tira os segredos de um texto (o ureq põe a URL nas mensagens de erro).
    pub(crate) fn redact(&self, text: &str) -> String {
        let mut out = text.to_string();
        for secret in &self.secrets {
            out = out.replace(secret.as_str(), "***");
            let encoded = crate::kubernetes::encode(secret);
            if encoded != *secret {
                out = out.replace(&encoded, "***");
            }
        }
        out
    }

    fn url(&self, path: &str) -> String {
        let mut url = format!("{}{path}", self.base);
        for (n, (name, value)) in self.query.iter().enumerate() {
            let join = if n == 0 && !path.contains('?') { '?' } else { '&' };
            url.push(join);
            url.push_str(name);
            url.push('=');
            url.push_str(&crate::kubernetes::encode(value));
        }
        url
    }

    /// GET de um caminho, lido como JSON.
    pub(crate) fn get(&self, path: &str) -> Result<Value, String> {
        self.call(path, None)
    }

    /// POST de um corpo JSON (o JSON-RPC do Zabbix), lido como JSON.
    pub(crate) fn post(&self, path: &str, body: &str) -> Result<Value, String> {
        self.call(path, Some(body))
    }

    fn call(&self, path: &str, body: Option<&str>) -> Result<Value, String> {
        if Instant::now() >= self.deadline.get() {
            return Err("the cycle ran out of time".into());
        }
        let url = self.url(path);
        let mut request = match body {
            Some(_) => self.agent.post(&url).set("Content-Type", "application/json-rpc"),
            None => self.agent.get(&url),
        };
        request = request.set("Accept", "application/json");
        for (name, value) in &self.headers {
            request = request.set(name, value);
        }
        let answer = match body {
            Some(body) => request.send_string(body),
            None => request.call(),
        };
        // O caminho sem a consulta: o que vai no log diz onde, sem os parâmetros.
        let short = path.split('?').next().unwrap_or(path);
        let response = match answer {
            Ok(response) => response,
            Err(ureq::Error::Status(code @ (401 | 403), _)) => {
                return Err(format!("{short}: HTTP {code}: the tool does not accept the credentials, or the user may not read this"));
            }
            Err(ureq::Error::Status(code, response)) => {
                let said = response.into_string().unwrap_or_default();
                return Err(self.redact(&format!("{short}: HTTP {code}: {}", said.trim().chars().take(200).collect::<String>())));
            }
            Err(e) => return Err(self.redact(&format!("{short}: {e}"))),
        };
        let mut text = String::new();
        response.into_reader().take(MAX_BODY).read_to_string(&mut text).map_err(|e| self.redact(&format!("{short}: {e}")))?;
        crate::json::parse(&text).ok_or_else(|| format!("{short}: the answer is not JSON"))
    }
}

/// Um valor posto numa URL.
pub(crate) fn encode(value: &str) -> String {
    crate::kubernetes::encode(value)
}

/// Um número como vai num fato: até três casas, sem zeros à direita.
pub(crate) fn number(value: f64) -> String {
    let rounded = (value * 1000.0).round() / 1000.0;
    if rounded.fract() == 0.0 && rounded.abs() < 1e15 {
        format!("{}", rounded as i64)
    } else {
        format!("{rounded}")
    }
}

/// Um texto de um campo, também quando a ferramenta o deu como número (`"objid": 2031`).
pub(crate) fn text_of(value: &Value) -> String {
    match value {
        Value::Text(t) => t.clone(),
        Value::Number(n) => number(*n),
        Value::Bool(b) => b.to_string(),
        _ => String::new(),
    }
}

/// O servidor de uma URL, sem esquema, porta e caminho: `zabbix.cliente.com`.
pub(crate) fn server(url: &str) -> String {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let host = rest.split(['/', '?']).next().unwrap_or(rest);
    let host = host.rsplit_once('@').map(|(_, h)| h).unwrap_or(host);
    if let Some(inside) = host.strip_prefix('[') {
        return inside.split(']').next().unwrap_or(inside).to_string();
    }
    host.split(':').next().unwrap_or(host).to_string()
}

/// O fato de uma medida, com o envelope do `host.metrics`.
pub(crate) fn sample_fact(tool: Tool, s: &Sample, every: u64, at: SystemTime) -> String {
    let mut o = Object::new();
    o.str("type", "metric.sample").uint("schema_version", 1).str("resource_id", &format!("{}:{}", tool.name(), s.host))
        .str("observed_at", &rfc3339(at)).uint("ttl_seconds", every * 3).str("method", "pull").str("device", &s.host)
        .str("tool", tool.name()).str("host", &s.host).str("metric", s.metric);
    if let Some((name, value)) = &s.label {
        o.str(name, value);
    }
    match s.value {
        Reading::Number(v) => o.raw("value", &number(v)),
        Reading::Flag(b) => o.raw("value", if b { "true" } else { "false" }),
    };
    if !s.unit.is_empty() {
        o.str("unit", s.unit);
    }
    o.finish()
}

fn list(items: &[String]) -> String {
    let mut out = String::from("[");
    for (n, item) in items.iter().enumerate() {
        if n > 0 {
            out.push(',');
        }
        crate::json::text(&mut out, item);
    }
    out.push(']');
    out
}

/// Os fatos do inventário: um por pedaço de até 200 hosts, com `part` e `parts`.
pub(crate) fn inventory_facts(tool: Tool, url: &str, items: &[Item], every: u64, at: SystemTime) -> Vec<String> {
    let kinds = match tool {
        Tool::Zabbix => "templates",
        Tool::Prtg => "sensor_types",
        Tool::Prometheus => "jobs",
        Tool::Datadog => "apps",
    };
    let server = server(url);
    let parts = items.len().div_ceil(INVENTORY_PART).max(1);
    let mut out = Vec::new();
    for part in 0..parts {
        let chunk = items.iter().skip(part * INVENTORY_PART).take(INVENTORY_PART);
        let mut hosts = String::from("[");
        for (n, item) in chunk.enumerate() {
            if n > 0 {
                hosts.push(',');
            }
            let mut h = Object::new();
            h.str("host", &item.host).str("ip", &item.ip).raw("groups", &list(&item.groups)).raw("tags", &list(&item.tags))
                .raw(kinds, &list(&item.kinds)).str("status", &item.status);
            hosts.push_str(&h.finish());
        }
        hosts.push(']');
        let mut o = Object::new();
        o.str("type", "tool.inventory").uint("schema_version", 1).str("resource_id", &format!("{}:{server}:{}", tool.name(), part + 1))
            .str("observed_at", &rfc3339(at)).uint("ttl_seconds", every * 3).str("method", "pull").str("tool", tool.name())
            .str("server", &server).uint("part", part as u64 + 1).uint("parts", parts as u64).uint("count", items.len() as u64)
            .raw("hosts", &hosts);
        out.push(o.finish());
    }
    out
}

/// O conjunto dos problemas abertos guardado em disco; `None` quando não há (a primeira vez)
/// ou quando é de outra ferramenta.
fn load(path: &Path, tool: Tool) -> Option<Vec<Problem>> {
    let text = std::fs::read_to_string(path).ok()?;
    let saved = crate::json::parse(&text)?;
    if saved.get("tool").text() != Some(tool.name()) {
        return None;
    }
    let mut open = Vec::new();
    for item in saved.get("open").items() {
        let id = item.get("id").text()?.to_string();
        let mut p = Problem::new(id, item.get("level").text().unwrap_or(""));
        if let Value::Map(fields) = item.get("fields") {
            for (k, v) in fields {
                p.set(k.clone(), v.text().unwrap_or(""));
            }
        }
        open.push(p);
    }
    Some(open)
}

/// Grava o conjunto dos abertos: num arquivo ao lado, e depois no lugar, para nunca ficar pela metade.
fn save(path: &Path, tool: Tool, open: &BTreeMap<String, Problem>) -> std::io::Result<()> {
    let mut items = String::from("[");
    for (n, p) in open.values().enumerate() {
        if n > 0 {
            items.push(',');
        }
        let mut fields = Object::new();
        for (k, v) in &p.fields {
            fields.str(k, v);
        }
        let mut o = Object::new();
        o.str("id", &p.id).str("level", &p.level).raw("fields", &fields.finish());
        items.push_str(&o.finish());
    }
    items.push(']');
    let mut o = Object::new();
    o.str("tool", tool.name()).raw("open", &items);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let partial = path.with_extension("json.partial");
    std::fs::write(&partial, o.finish())?;
    std::fs::rename(&partial, path)
}

/// O que muda entre o que estava aberto e o que está: as recuperações primeiro, depois os
/// alertas novos (e os que mudaram de nível). Sem estado guardado, os abertos saem como
/// alertas e nada sai como recuperação.
pub(crate) fn changes(saved: Option<&[Problem]>, now: &BTreeMap<String, Problem>) -> (Vec<Problem>, Vec<Problem>) {
    let Some(saved) = saved else { return (now.values().cloned().collect(), Vec::new()) };
    let before: BTreeMap<&str, &Problem> = saved.iter().map(|p| (p.id.as_str(), p)).collect();
    let opened = now.values().filter(|p| before.get(p.id.as_str()).is_none_or(|old| old.level != p.level)).cloned().collect();
    let gone = saved.iter().filter(|p| !now.contains_key(&p.id)).cloned().collect();
    (opened, gone)
}

/// Quem lê uma ferramenta de ciclo em ciclo.
pub(crate) struct Puller {
    pull: Pull,
    state_file: PathBuf,
    client: Option<Client>,
    /// Quando cada ciclo roda de novo: problemas, medidas, inventário.
    next: [Instant; 3],
    /// Por que cada ciclo falhou por último, dito uma vez por motivo.
    said: [String; 3],
    log: Arc<dyn Fn(&str) + Send + Sync>,
}

const WHAT: [&str; 3] = ["the problems", "the metrics", "the inventory"];

impl Puller {
    pub(crate) fn new(pull: Pull, dir: &Path, log: Arc<dyn Fn(&str) + Send + Sync>) -> Puller {
        let now = Instant::now();
        Puller { state_file: dir.join(format!("{}.state.json", pull.name)), pull, client: None, next: [now; 3], said: Default::default(), log }
    }

    /// Roda o que está na hora. Chamado a cada fração de segundo pelo fio da ferramenta.
    pub(crate) fn tick(&mut self, stop: &AtomicBool, emit: &mut dyn FnMut(Out)) {
        let every = [self.pull.state_every, self.pull.metrics_every, self.pull.inventory_every];
        for phase in 0..3 {
            if every[phase] == 0 || Instant::now() < self.next[phase] || stop.load(Ordering::Relaxed) {
                continue;
            }
            self.next[phase] = Instant::now() + Duration::from_secs(every[phase]);
            match phase {
                0 => self.state(emit),
                1 => self.metrics(emit),
                _ => self.inventory(emit),
            }
        }
    }

    fn failed(&mut self, phase: usize, why: String) {
        if self.said[phase] != why {
            (self.log)(&format!("{} ({}): {} could not be read: {why}", self.pull.name, self.pull.tool.name(), WHAT[phase]));
            self.said[phase] = why;
        }
    }

    fn answered(&mut self, phase: usize) {
        if !self.said[phase].is_empty() {
            (self.log)(&format!("{} ({}): {} are read again", self.pull.name, self.pull.tool.name(), WHAT[phase]));
            self.said[phase].clear();
        }
    }

    /// O cliente, feito uma vez; o que o impede (as autoridades) é dito como falha do ciclo.
    fn client(&mut self, phase: usize, budget: Duration) -> Option<&Client> {
        if self.client.is_none() {
            match Client::new(&self.pull) {
                Ok(client) => self.client = Some(client),
                Err(why) => {
                    self.failed(phase, why);
                    return None;
                }
            }
        }
        let client = self.client.as_ref()?;
        client.start(budget);
        Some(client)
    }

    /// Os problemas abertos: só o que mudou desde o ciclo anterior sai.
    pub(crate) fn state(&mut self, emit: &mut dyn FnMut(Out)) {
        let tool = self.pull.tool;
        let budget = Duration::from_secs(self.pull.state_every.clamp(30, 60));
        let Some(client) = self.client(0, budget) else { return };
        let read = match tool {
            Tool::Zabbix => zabbix::problems(client),
            Tool::Prtg => prtg::problems(client),
            Tool::Prometheus => prometheus::problems(client),
            Tool::Datadog => datadog::problems(client),
        };
        // Uma leitura que falha não diz que os problemas sumiram: nada sai, e o estado fica.
        let found = match read {
            Ok(found) => found,
            Err(why) => return self.failed(0, why),
        };
        self.answered(0);
        let now: BTreeMap<String, Problem> = found.into_iter().map(|p| (p.id.clone(), p)).collect();
        let saved = load(&self.state_file, tool);
        let (opened, gone) = changes(saved.as_deref(), &now);
        let at = SystemTime::now();
        let body = |p: &Problem, open: bool| match tool {
            Tool::Zabbix => zabbix::body(p, open),
            Tool::Prtg => prtg::body(p, open),
            Tool::Prometheus => prometheus::body(p, open, &self.pull.url, at),
            Tool::Datadog => datadog::body(p, open),
        };
        for p in &gone {
            emit(Out::Alert(body(p, false)));
        }
        for p in &opened {
            emit(Out::Alert(body(p, true)));
        }
        if saved.is_none() || !opened.is_empty() || !gone.is_empty() {
            if let Err(e) = save(&self.state_file, tool, &now) {
                self.failed(0, format!("the state could not be written to {}: {e}", self.state_file.display()));
            }
        }
    }

    /// As medidas essenciais, um fato por host e medida.
    pub(crate) fn metrics(&mut self, emit: &mut dyn FnMut(Out)) {
        let (tool, every) = (self.pull.tool, self.pull.metrics_every);
        let Some(client) = self.client(1, Duration::from_secs(120)) else { return };
        let read = match tool {
            Tool::Zabbix => zabbix::metrics(client),
            Tool::Prtg => prtg::metrics(client),
            Tool::Prometheus => prometheus::metrics(client),
            Tool::Datadog => datadog::metrics(client),
        };
        match read {
            Ok(samples) => {
                self.answered(1);
                let at = SystemTime::now();
                for s in &samples {
                    emit(Out::Fact(sample_fact(tool, s, every, at)));
                }
            }
            Err(why) => self.failed(1, why),
        }
    }

    /// O inventário: os hosts que a ferramenta vê.
    pub(crate) fn inventory(&mut self, emit: &mut dyn FnMut(Out)) {
        let (tool, every) = (self.pull.tool, self.pull.inventory_every);
        let Some(client) = self.client(2, Duration::from_secs(120)) else { return };
        let read = match tool {
            Tool::Zabbix => zabbix::inventory(client),
            Tool::Prtg => prtg::inventory(client),
            Tool::Prometheus => prometheus::inventory(client),
            Tool::Datadog => datadog::inventory(client),
        };
        match read {
            Ok(items) => {
                self.answered(2);
                for fact in inventory_facts(tool, &self.pull.url, &items, every, SystemTime::now()) {
                    emit(Out::Fact(fact));
                }
            }
            Err(why) => self.failed(2, why),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::sync::Mutex;

    /// O que o servidor de mentira responde: dado o método, o caminho com a consulta e o corpo,
    /// o código e o corpo da resposta.
    pub(crate) type Route = Arc<dyn Fn(&str, &str, &str) -> (u16, String) + Send + Sync>;

    /// Um servidor HTTP de mentira em 127.0.0.1: guarda o que pediram (método, alvo,
    /// cabeçalhos em minúsculas e corpo) e responde pela rota.
    pub(crate) fn fake(route: Route) -> (String, Arc<Mutex<Vec<(String, String, String, String)>>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let seen: Arc<Mutex<Vec<(String, String, String, String)>>> = Arc::default();
        let asked = seen.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (route, asked) = (route.clone(), asked.clone());
                std::thread::spawn(move || {
                    let mut reader = BufReader::new(stream);
                    let mut first = String::new();
                    let _ = reader.read_line(&mut first);
                    let (mut headers, mut length) = (String::new(), 0usize);
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                            break;
                        }
                        let lower = line.to_lowercase();
                        if let Some(n) = lower.strip_prefix("content-length:") {
                            length = n.trim().parse().unwrap_or(0);
                        }
                        headers.push_str(&lower);
                    }
                    let mut body = vec![0; length];
                    let _ = reader.read_exact(&mut body);
                    let body = String::from_utf8_lossy(&body).to_string();
                    let mut parts = first.split(' ');
                    let (method, target) = (parts.next().unwrap_or("").to_string(), parts.next().unwrap_or("").to_string());
                    asked.lock().unwrap().push((method.clone(), target.clone(), headers, body.clone()));
                    let (code, answer) = route(&method, &target, &body);
                    let mut out = reader.into_inner();
                    let _ = write!(out, "HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}", answer.len());
                });
            }
        });
        (url, seen)
    }

    /// Uma ferramenta como a configuração a daria, apontada para o servidor de mentira.
    pub(crate) fn pull(tool: Tool, url: &str) -> Pull {
        let input = |source: &str| crate::config::Input { udp: None, tcp: None, source: source.into(), key: "k".into() };
        Pull { name: "pull-1".into(), tool, url: url.into(), token: Some("s3cr3t-token".into()), user: None, passhash: None,
               api_key: Some("dd-api".into()), app_key: Some("dd-app".into()), ca_pem: None, state_every: 60, metrics_every: 300,
               inventory_every: 3600, alerts: input(tool.source()), facts: input("observacao") }
    }

    /// Um diretório novo para o estado de um teste.
    pub(crate) fn dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("vigia-pull-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    /// Um ciclo de problemas: o que saiu, já lido como JSON.
    pub(crate) fn cycle(puller: &mut Puller) -> Vec<Value> {
        let mut out = Vec::new();
        puller.state(&mut |o| match o {
            Out::Alert(body) => out.push(crate::json::parse(&body).expect("the body is JSON")),
            Out::Fact(_) => panic!("a fact from the problems"),
        });
        out
    }

    /// Os fatos de um ciclo de medidas, lidos como JSON.
    pub(crate) fn samples(puller: &mut Puller) -> Vec<Value> {
        let mut out = Vec::new();
        puller.metrics(&mut |o| match o {
            Out::Fact(f) => out.push(crate::json::parse(&f).expect("the fact is JSON")),
            Out::Alert(_) => panic!("an alert from the metrics"),
        });
        out
    }

    pub(crate) fn inventory(puller: &mut Puller) -> Vec<Value> {
        let mut out = Vec::new();
        puller.inventory(&mut |o| if let Out::Fact(f) = o { out.push(crate::json::parse(&f).unwrap()) });
        out
    }

    /// O registro do que foi dito no log.
    pub(crate) fn logger() -> (Arc<dyn Fn(&str) + Send + Sync>, Arc<Mutex<Vec<String>>>) {
        let lines: Arc<Mutex<Vec<String>>> = Arc::default();
        let into = lines.clone();
        (Arc::new(move |line: &str| into.lock().unwrap().push(line.to_string())), lines)
    }

    /// A medida `metric` de `host` (e do rótulo, se dado) entre os fatos.
    pub(crate) fn find<'a>(facts: &'a [Value], host: &str, metric: &str, label: Option<(&str, &str)>) -> &'a Value {
        facts.iter().find(|f| f.get("host").text() == Some(host) && f.get("metric").text() == Some(metric)
            && label.is_none_or(|(k, v)| f.get(k).text() == Some(v)))
            .unwrap_or_else(|| panic!("no {metric} of {host} {label:?} in {facts:?}"))
    }

    #[test]
    fn only_changes_leave_and_a_first_run_never_recovers() {
        let p = |id: &str, level: &str| Problem::new(id, level);
        let now: BTreeMap<String, Problem> = [p("a", "4"), p("b", "2")].into_iter().map(|p| (p.id.clone(), p)).collect();
        // a primeira vez: os abertos, sem recuperação
        let (opened, gone) = changes(None, &now);
        assert_eq!((opened.len(), gone.len()), (2, 0));
        // igual: nada
        let saved = vec![p("a", "4"), p("b", "2")];
        assert_eq!(changes(Some(&saved), &now), (vec![], vec![]));
        // um sumiu, um mudou de nível, um é novo
        let saved = vec![p("a", "3"), p("c", "5")];
        let (opened, gone) = changes(Some(&saved), &now);
        assert_eq!(opened.iter().map(|p| p.id.as_str()).collect::<Vec<_>>(), ["a", "b"]);
        assert_eq!(gone.iter().map(|p| p.id.as_str()).collect::<Vec<_>>(), ["c"]);
    }

    #[test]
    fn the_state_survives_on_disk_and_belongs_to_one_tool() {
        let dir = dir("state");
        let path = dir.join("pull-1.state.json");
        let mut a = Problem::new("48213", "4");
        a.set("host", "APP-0").set("name", "CPU \"alta\"");
        let open: BTreeMap<String, Problem> = [("48213".to_string(), a.clone())].into();
        save(&path, Tool::Zabbix, &open).unwrap();
        assert_eq!(load(&path, Tool::Zabbix), Some(vec![a]));
        assert_eq!(load(&path, Tool::Prtg), None);
        assert_eq!(load(&dir.join("nada.json"), Tool::Zabbix), None);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn facts_say_numbers_short_and_servers_bare() {
        assert_eq!((number(12.0), number(12.34567), number(-0.5)), ("12".to_string(), "12.346".to_string(), "-0.5".to_string()));
        assert_eq!(server("https://user@zabbix.cliente.com:8443/zabbix/api_jsonrpc.php"), "zabbix.cliente.com");
        assert_eq!(server("http://[::1]:9090"), "::1");
        let s = Sample::number("app-0", "disk_used_percent", 71.25, "%").unwrap().labeled("mount", "/var");
        let fact = sample_fact(Tool::Zabbix, &s, 300, std::time::UNIX_EPOCH);
        assert_eq!(fact, concat!(r#"{"type":"metric.sample","schema_version":1,"resource_id":"zabbix:app-0","observed_at":"1970-01-01T00:00:00.000Z","ttl_seconds":900,"#,
                                 r#""method":"pull","device":"app-0","tool":"zabbix","host":"app-0","metric":"disk_used_percent","mount":"/var","value":71.25,"unit":"%"}"#));
        assert!(sample_fact(Tool::Prtg, &Sample::flag("sw", "ping_ok", false), 60, std::time::UNIX_EPOCH).contains(r#""metric":"ping_ok","value":false}"#));
        // o inventário em pedaços de 200
        let items: Vec<Item> = (0..450).map(|n| Item { host: format!("h{n}"), ..Default::default() }).collect();
        let facts = inventory_facts(Tool::Prtg, "https://prtg.cliente", &items, 3600, std::time::UNIX_EPOCH);
        assert_eq!(facts.len(), 3);
        let last = crate::json::parse(&facts[2]).unwrap();
        assert_eq!((last.get("part").number(), last.get("parts").number(), last.get("count").number(), last.get("hosts").items().len()), (Some(3.0), Some(3.0), Some(450.0), 50));
        assert_eq!(last.get("resource_id").text(), Some("prtg:prtg.cliente:3"));
        assert!(last.get("hosts").items()[0].get("sensor_types").items().is_empty());
    }

    #[test]
    fn a_tool_out_of_the_air_is_said_once_and_changes_nothing() {
        let route: Route = Arc::new(|_, _, _| (503, "{\"error\":\"maintenance s3cr3t-token\"}".into()));
        let (url, _) = fake(route);
        let dir = dir("down");
        let (log, lines) = logger();
        let mut puller = Puller::new(pull(Tool::Prometheus, &url), &dir, log);
        assert!(cycle(&mut puller).is_empty());
        assert!(cycle(&mut puller).is_empty());
        assert!(samples(&mut puller).is_empty());
        let lines = lines.lock().unwrap();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[0].contains("pull-1 (prometheus): the problems could not be read") && lines[0].contains("HTTP 503"), "{lines:?}");
        // o segredo não vai ao log
        assert!(!lines.iter().any(|l| l.contains("s3cr3t")), "{lines:?}");
        // sem leitura, o estado não é escrito
        assert!(!dir.join("pull-1.state.json").exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn unreachable_tool_is_said_without_the_secret() {
        let mut p = pull(Tool::Prtg, "http://127.0.0.1:1");
        p.token = Some("tok/en+1".into());
        let client = Client::new(&p).unwrap();
        let why = client.get("/api/table.json?content=sensors").unwrap_err();
        assert!(why.contains("apitoken=***") && !why.contains("tok/en") && !why.contains("tok%2Fen"), "{why}");
    }
}
