//! Os bancos de dados que rodam em contêineres do Docker da máquina (`db.discover = yes`).
//!
//! A cada `db.every` o coletor pergunta ao Docker, pelo socket, os contêineres (também os
//! parados) e acha os bancos pela imagem (`postgres`, `pgvector`, `redis`, `valkey`, `mongo`,
//! `mysql`, `mariadb`, `minio`...) ou, numa imagem própria, por publicar na máquina a porta de
//! um (5432, 6379, 27017, 3306). Diz o que achou no fato `docker.databases` (ao mudar, e de 10 em
//! 10 minutos), para a tela mostrar e oferecer; e verifica cada um no protocolo dele, sem senha
//! (`checks::db`), pelo endereço do contêiner na rede do Docker e, se não conecta, pela porta
//! publicada: um `check.result` com o nome `db-<contêiner>`, como uma verificação dita à mão.
//!
//! Um contêiner de banco que parou depois de ter sido verificado é crítico ("contêiner parado");
//! um que já estava parado quando foi achado só aparece no fato. `db.exclude` deixa um de fora das
//! verificações (continua no fato, marcado).

use crate::checks::db::{probe, Engine};
use crate::checks::{self, Memory, Outcome};
use crate::config::{Check, CheckKind, Databases};
use crate::docker::{Access, Container};
use crate::event::rfc3339;
use crate::json::Object;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

/// O arquivo com o último estado de cada banco verificado.
pub(crate) const STATE_FILE: &str = "db.state.json";
/// De quanto em quanto tempo o fato é dito, se nada mudou.
const FACT_EVERY: Duration = Duration::from_secs(600);
/// Quantos bancos, no máximo, entram no fato e nas verificações.
const MAX: usize = 64;
/// Quantas verificações ao mesmo tempo.
const AT_ONCE: usize = 8;

/// Um banco achado num contêiner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Found {
    pub container: String,
    pub image: String,
    pub project: Option<String>,
    pub service: Option<String>,
    pub engine: Engine,
    /// `image` ou `port`: como foi achado.
    pub by: &'static str,
    /// Os endereços a tentar, nesta ordem: o do contêiner, ou o da máquina (rede `host`), e a
    /// porta publicada.
    pub addresses: Vec<String>,
    pub published: Option<u16>,
    pub running: bool,
    pub status: String,
    /// O id do contêiner, para perguntar ao Docker o que a lista não diz.
    pub id: String,
    /// O que o estado do Docker diz dele; `Restarting` ganha o número de reinícios em `restarts`.
    pub health: Health,
    pub restarts: Option<u64>,
}

/// A saúde de um contêiner pelo estado que o Docker diz, antes de se falar com o banco.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Health {
    /// No ar: o banco responde ou não.
    Up,
    /// `restarting`: caiu e o Docker o levanta de novo, em laço.
    Restarting,
    /// Saiu com um código diferente de zero (`Exited (137)`): caiu.
    Crashed,
    /// Saiu com zero: parado de propósito.
    StoppedClean,
    /// Outro (`created`, `paused`, `dead`, `exited` sem código): só conta se já era verificado.
    Other,
}

impl Health {
    fn of(state: &str, status: &str) -> Health {
        match state {
            "" | "running" => Health::Up,
            "restarting" => Health::Restarting,
            "exited" => match exit_code(status) {
                Some(0) => Health::StoppedClean,
                Some(_) => Health::Crashed,
                None => Health::Other,
            },
            _ => Health::Other,
        }
    }
}

/// O código de `Exited (137) 5 seconds ago`.
fn exit_code(status: &str) -> Option<i64> {
    status.strip_prefix("Exited (")?.split_once(')')?.0.trim().parse().ok()
}

impl Found {
    /// O nome da verificação: `db-<contêiner>`.
    pub(crate) fn check_name(&self) -> String {
        format!("db-{}", self.container)
    }
}

/// Os bancos entre os contêineres que o Docker lista; os de um pod ficam de fora.
pub(crate) fn found(list: &[Container]) -> Vec<Found> {
    let mut out: Vec<Found> = list.iter().filter(|c| !c.kube).filter_map(|c| {
        let (engine, by) = match Engine::of_image(&c.image) {
            Some(e) => (e, "image"),
            None => (c.ports.iter().filter(|p| p.public.is_some()).find_map(|p| Engine::of_port(p.private))?, "port"),
        };
        // A porta: a de costume, se o contêiner a tem (ou não diz nenhuma); senão a única dele.
        let port = if c.ports.is_empty() || c.ports.iter().any(|p| p.private == engine.port()) || c.ports.len() > 1 { engine.port() } else { c.ports[0].private };
        let published = c.ports.iter().find(|p| p.private == port).and_then(|p| p.public);
        let mut addresses: Vec<String> = if c.host_network {
            vec![format!("127.0.0.1:{port}")]
        } else {
            c.addresses.iter().map(|ip| std::net::SocketAddr::new(*ip, port).to_string()).collect()
        };
        if let Some(p) = published {
            addresses.push(format!("127.0.0.1:{p}"));
        }
        addresses.dedup();
        Some(Found { container: c.name.clone(), image: c.image.clone(), project: c.project.clone(), service: c.service.clone(), engine, by, addresses, published,
                     running: c.state.is_empty() || c.state == "running", status: c.status.clone(),
                     id: c.id.clone(), health: Health::of(&c.state, &c.status), restarts: None })
    }).collect();
    out.sort_by(|a, b| a.container.cmp(&b.container));
    out.truncate(MAX);
    out
}

/// O que a tela mostra do acesso ao Docker.
pub(crate) fn status(access: &Access) -> String {
    match access {
        Access::Ok => "ok".into(),
        Access::Denied => "sem acesso ao Docker: reinstale com Docker".into(),
        Access::Absent => "sem Docker nesta máquina".into(),
        Access::Failed(e) => format!("o Docker não respondeu: {e}"),
    }
}

/// O fato `docker.databases`: o que se achou, e se o coletor fala com o Docker.
pub(crate) fn fact(node: &str, access: &Access, found: &[Found], config: &Databases, at: SystemTime) -> String {
    let list: Vec<String> = found.iter().map(|f| {
        let mut o = Object::new();
        o.str("container", &f.container).str("engine", f.engine.name()).str("image", &f.image).opt("project", f.project.as_deref()).opt("service", f.service.as_deref())
            .str("found_by", f.by).raw("addresses", &format!("[{}]", f.addresses.iter().map(|a| { let mut s = String::new(); crate::json::text(&mut s, a); s }).collect::<Vec<_>>().join(",")));
        match f.published {
            Some(p) => o.uint("published_port", u64::from(p)),
            None => o.raw("published_port", "null"),
        };
        o.raw("running", if f.running { "true" } else { "false" }).str("check", &f.check_name())
            .raw("checked", if excluded(&config.exclude, &f.container) { "false" } else { "true" })
            .uint("every", if f.engine == Engine::Mongo { config.mongo_every } else { config.every });
        o.finish()
    }).collect();
    let status = status(access);
    let mut o = Object::new();
    o.str("type", "docker.databases").uint("schema_version", 1).str("resource_id", &format!("docker-databases:{node}")).str("observed_at", &rfc3339(at))
        .uint("ttl_seconds", FACT_EVERY.as_secs() * 3).str("node", node).str("docker", access.word())
        .raw("ok", if status == "ok" { "true" } else { "false" }).str("status", &status).raw("databases", &format!("[{}]", list.join(",")));
    o.finish()
}

/// Um contêiner que `db.exclude` deixa de fora.
pub(crate) fn excluded(patterns: &[String], container: &str) -> bool {
    patterns.iter().any(|p| crate::apm::matches(p, container))
}

/// A verificação de um banco achado, como as ditas à mão: para o fato `check.result`.
fn as_check(f: &Found, config: &Databases) -> Check {
    let address = f.addresses.first().cloned().unwrap_or_else(|| format!("127.0.0.1:{}", f.engine.port()));
    let mut check = Check::new(&f.check_name(), CheckKind::Db, &format!("{}://{address}", f.engine.name()));
    check.every = if f.engine == Engine::Mongo { config.mongo_every } else { config.every };
    check.timeout = config.timeout;
    check
}

/// Verifica um banco: parado é crítico; no ar, o ping do protocolo dele.
fn verify(f: &Found, timeout: Duration) -> Outcome {
    let mut out = if f.running {
        probe(f.engine, &f.addresses, timeout)
    } else if f.health == Health::Restarting {
        let mut out = Outcome::critical(match f.restarts {
            Some(n) => format!("contêiner reiniciando em laço ({n} reinícios)"),
            None => "contêiner reiniciando em laço".to_string(),
        });
        out.str("engine", f.engine.name());
        out
    } else {
        let mut out = Outcome::critical(format!("contêiner parado: {}", if f.status.is_empty() { "sem estado" } else { &f.status }));
        out.str("engine", f.engine.name());
        out
    };
    out.str("container", &f.container);
    if let Some(p) = &f.project {
        out.str("project", p);
    }
    if let Some(s) = &f.service {
        out.str("service", s);
    }
    out.str("image", &f.image);
    out
}

/// Quem acha os bancos e os verifica, cada um no seu ritmo.
pub(crate) struct Monitor {
    config: Databases,
    node: String,
    memory: Memory,
    listed: Option<Instant>,
    access: Access,
    found: Vec<Found>,
    due: HashMap<String, Instant>,
    said: Option<(Instant, String)>,
    said_access: bool,
    log: Arc<dyn Fn(&str) + Send + Sync>,
}

impl Monitor {
    pub(crate) fn new(config: Databases, dir: &Path, log: Arc<dyn Fn(&str) + Send + Sync>) -> Monitor {
        Monitor::named(config, dir, crate::apm::preflight::hostname(), log)
    }

    fn named(config: Databases, dir: &Path, node: String, log: Arc<dyn Fn(&str) + Send + Sync>) -> Monitor {
        Monitor { config, node, memory: Memory::load_from(dir.join(STATE_FILE)), listed: None, access: Access::Failed("not asked yet".into()), found: Vec::new(), due: HashMap::new(), said: None, said_access: false, log }
    }

    /// Relê a lista do Docker, a cada `db.every`.
    fn refresh(&mut self) {
        if self.listed.is_some_and(|at| at.elapsed() < Duration::from_secs(self.config.every)) {
            return;
        }
        self.listed = Some(Instant::now());
        match crate::docker::list_all(&self.config.docker_socket) {
            Ok(list) => {
                if self.said_access {
                    (self.log)("db: Docker answers again");
                    self.said_access = false;
                }
                self.access = Access::Ok;
                self.found = found(&list);
                for f in self.found.iter_mut().filter(|f| f.health == Health::Restarting) {
                    f.restarts = crate::docker::restart_count(&self.config.docker_socket, &f.id);
                }
                let names: Vec<String> = self.found.iter().map(Found::check_name).collect();
                self.memory.keep_only(&names.iter().map(String::as_str).collect::<Vec<_>>());
            }
            Err(access) => {
                if !self.said_access {
                    (self.log)(&format!("db: Docker could not be asked the containers at {} ({}); no database is checked until it can", self.config.docker_socket.display(), status(&access)));
                    self.said_access = true;
                }
                self.access = access;
                self.found.clear();
            }
        }
    }

    /// Um ciclo: relê o Docker se é hora, diz o fato se mudou, e verifica os que venceram.
    pub(crate) fn cycle(&mut self, at: SystemTime, emit: &mut dyn FnMut(String)) {
        self.refresh();
        let shape = format!("{:?}{:?}", self.access, self.found.iter().map(|f| (&f.container, f.engine, &f.addresses, f.running, f.health, f.restarts)).collect::<Vec<_>>());
        if self.said.as_ref().is_none_or(|(when, s)| *s != shape || when.elapsed() >= FACT_EVERY) {
            emit(fact(&self.node, &self.access, &self.found, &self.config, at));
            self.said = Some((Instant::now(), shape));
        }
        let now = Instant::now();
        let config = &self.config;
        let memory = &self.memory;
        let due: Vec<&Found> = self.found.iter()
            .filter(|f| !excluded(&config.exclude, &f.container))
            // Um que caiu (reiniciando em laço, ou saído com código diferente de zero) é crítico
            // mesmo se já estava assim ao ser achado; um parado de propósito (código 0) fica
            // listado e sem verificação; os outros só contam se já foram verificados.
            .filter(|f| match f.health {
                Health::Up | Health::Restarting | Health::Crashed => true,
                Health::StoppedClean => false,
                Health::Other => memory.has(&f.check_name()),
            })
            .filter(|f| self.due.get(&f.container).is_none_or(|d| *d <= now)).collect();
        if due.is_empty() {
            return;
        }
        let timeout = Duration::from_secs(config.timeout);
        let mut results: Vec<(Check, Outcome)> = Vec::with_capacity(due.len());
        for chunk in due.chunks(AT_ONCE) {
            std::thread::scope(|scope| {
                let handles: Vec<_> = chunk.iter().map(|f| scope.spawn(move || verify(f, timeout))).collect();
                for (f, h) in chunk.iter().zip(handles) {
                    let out = h.join().unwrap_or_else(|_| Outcome::unknown("a verificação falhou por dentro (pânico do coletor)"));
                    results.push((as_check(f, config), out));
                }
            });
        }
        for (check, out) in results {
            let container = check.name.trim_start_matches("db-").to_string();
            self.due.insert(container, now + Duration::from_secs(check.every));
            let previous = self.memory.record(&check.name, out.state);
            emit(checks::fact(&check, &out, previous, at));
        }
        if let Err(e) = self.memory.save() {
            (self.log)(&format!("db: the state of the checks could not be written: {e}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Input;

    fn config(socket: &Path) -> Databases {
        Databases { every: 60, mongo_every: 180, timeout: 2, exclude: Vec::new(), docker_socket: socket.to_path_buf(), input: Input { udp: None, tcp: None, source: "observacao".into(), key: "k".into() } }
    }

    #[test]
    fn databases_are_found_by_image_or_by_the_port_they_publish() {
        let list = crate::docker::containers(r#"[
          {"Id":"aaaaaaaaaaaa0001","Names":["/loja-db-1"],"Image":"pgvector/pgvector:pg16","State":"running","Labels":{"com.docker.compose.project":"loja","com.docker.compose.service":"db"},
           "Ports":[{"PrivatePort":5432,"PublicPort":15432,"Type":"tcp"}],"NetworkSettings":{"Networks":{"loja_default":{"IPAddress":"172.18.0.2"}}}},
          {"Id":"aaaaaaaaaaaa0002","Names":["/cache"],"Image":"redis:7-alpine","State":"running","Labels":{},"Ports":[],"HostConfig":{"NetworkMode":"host"}},
          {"Id":"aaaaaaaaaaaa0003","Names":["/legado"],"Image":"empresa/banco-legado:3","State":"running","Labels":{},"Ports":[{"PrivatePort":3306,"PublicPort":3306,"Type":"tcp"}],
           "NetworkSettings":{"Networks":{"bridge":{"IPAddress":"172.17.0.4"}}}},
          {"Id":"aaaaaaaaaaaa0004","Names":["/interno"],"Image":"empresa/outro:1","State":"running","Labels":{},"Ports":[{"PrivatePort":5432,"Type":"tcp"}]},
          {"Id":"aaaaaaaaaaaa0005","Names":["/arquivos"],"Image":"minio/minio","State":"exited","Status":"Exited (0) 3 days ago","Labels":{},"Ports":[{"PrivatePort":9000,"Type":"tcp"},{"PrivatePort":9001,"Type":"tcp"}],
           "NetworkSettings":{"Networks":{"bridge":{"IPAddress":""}}}},
          {"Id":"aaaaaaaaaaaa0006","Names":["/k8s_redis_x"],"Image":"redis:7","State":"running","Labels":{"io.kubernetes.pod.name":"x"}},
          {"Id":"aaaaaaaaaaaa0007","Names":["/api"],"Image":"ghcr.io/exemplo/api","State":"running","Labels":{},"Ports":[{"PrivatePort":8000,"PublicPort":8000,"Type":"tcp"}]}
        ]"#);
        let found = found(&list);
        let short: Vec<(&str, Engine, &str, Vec<&str>, bool)> = found.iter().map(|f| (f.container.as_str(), f.engine, f.by, f.addresses.iter().map(String::as_str).collect(), f.running)).collect();
        assert_eq!(short, vec![
            ("arquivos", Engine::Minio, "image", vec![], false),
            ("cache", Engine::Redis, "image", vec!["127.0.0.1:6379"], true),
            ("legado", Engine::Mysql, "port", vec!["172.17.0.4:3306", "127.0.0.1:3306"], true),
            ("loja-db-1", Engine::Postgres, "image", vec!["172.18.0.2:5432", "127.0.0.1:15432"], true),
        ], "an own image that publishes no port of a database, the container of a pod and an api are not databases");
        assert_eq!(found[3].check_name(), "db-loja-db-1");
        let f = crate::json::parse(&fact("host-1", &Access::Ok, &found, &Databases { exclude: vec!["arq*".into()], ..config(Path::new("/s")) }, SystemTime::UNIX_EPOCH)).unwrap();
        assert_eq!((f.get("type").text(), f.get("resource_id").text(), f.get("status").text(), f.get("ok").bool()), (Some("docker.databases"), Some("docker-databases:host-1"), Some("ok"), Some(true)));
        let dbs = f.get("databases").items();
        assert_eq!(dbs.len(), 4);
        assert_eq!((dbs[0].get("checked").bool(), dbs[0].get("running").bool(), dbs[1].get("published_port").is_null()), (Some(false), Some(false), true));
        assert_eq!((dbs[3].get("project").text(), dbs[3].get("service").text(), dbs[3].get("published_port").number(), dbs[3].get("every").number()), (Some("loja"), Some("db"), Some(15432.0), Some(60.0)));
        let denied = crate::json::parse(&fact("host-1", &Access::Denied, &[], &config(Path::new("/s")), SystemTime::UNIX_EPOCH)).unwrap();
        assert_eq!((denied.get("ok").bool(), denied.get("docker").text(), denied.get("status").text()), (Some(false), Some("denied"), Some("sem acesso ao Docker: reinstale com Docker")));
    }

    #[cfg(unix)]
    #[test]
    fn found_databases_are_checked_in_their_own_rhythm_and_one_that_stops_is_critical() {
        use std::io::{Read, Write};
        // Um Redis de mentira, na porta "publicada": responde quantas vezes for perguntado.
        let redis = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = redis.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for s in redis.incoming() {
                let Ok(mut s) = s else { break };
                let mut buf = [0u8; 256];
                let _ = s.read(&mut buf);
                let _ = s.write_all(b"+PONG\r\n$30\r\n# Clients\r\nconnected_clients:3\r\n$0\r\n\r\n");
            }
        });
        let dir = std::env::temp_dir().join(format!("vigia-db-monitor-{}", std::process::id()));
        let running = format!(r#"[{{"Id":"aaaaaaaaaaaa0001","Names":["/loja-cache-1"],"Image":"redis:7","State":"running","Labels":{{"com.docker.compose.project":"loja","com.docker.compose.service":"cache"}},
            "Ports":[{{"PrivatePort":6379,"PublicPort":{port},"Type":"tcp"}}]}},
            {{"Id":"aaaaaaaaaaaa0002","Names":["/velho"],"Image":"postgres:12","State":"exited","Status":"Exited (0) 9 months ago","Labels":{{}}}}]"#);
        let (socket, server) = crate::docker::tests::fake(&dir, running, 1);
        let mut m = Monitor::named(config(&socket), &dir, "host-1".into(), Arc::new(|_: &str| {}));
        let mut facts = Vec::new();
        m.cycle(SystemTime::UNIX_EPOCH, &mut |f| facts.push(crate::json::parse(&f).unwrap()));
        assert_eq!(server.join().unwrap(), vec!["GET /containers/json?all=1 HTTP/1.0"]);
        assert_eq!(facts.len(), 2, "the fact of the databases and one check: the one stopped before it was found is not checked");
        assert_eq!(facts[0].get("databases").items().len(), 2);
        let check = &facts[1];
        assert_eq!((check.get("type").text(), check.get("name").text(), check.get("check_type").text(), check.get("state").text()), (Some("check.result"), Some("db-loja-cache-1"), Some("db"), Some("ok")));
        assert_eq!((check.get("engine").text(), check.get("project").text(), check.get("connections").number(), check.get("auth_required").bool()), (Some("redis"), Some("loja"), Some(3.0), Some(false)));
        assert_eq!(check.get("target").text(), Some(format!("redis://127.0.0.1:{port}").as_str()));
        // Na volta seguinte, antes do minuto: nada (nem o fato, que não mudou).
        let mut more = Vec::new();
        m.cycle(SystemTime::UNIX_EPOCH, &mut |f| more.push(f));
        assert!(more.is_empty());
        // O cache para: na relida seguinte do Docker, é crítico.
        let stopped = r#"[{"Id":"aaaaaaaaaaaa0001","Names":["/loja-cache-1"],"Image":"redis:7","State":"exited","Status":"Exited (137) 5 seconds ago","Labels":{}}]"#.to_string();
        let (socket, server) = crate::docker::tests::fake(&dir, stopped, 1);
        m.config.docker_socket = socket;
        m.listed = Some(Instant::now() - Duration::from_secs(60));
        m.due.clear();
        let mut after = Vec::new();
        m.cycle(SystemTime::UNIX_EPOCH, &mut |f| after.push(crate::json::parse(&f).unwrap()));
        server.join().unwrap();
        assert_eq!(after.len(), 2, "the fact changed, and the check");
        assert_eq!((after[1].get("state").text(), after[1].get("reason").text(), after[1].get("previous_state").text()), (Some("critical"), Some("contêiner parado: Exited (137) 5 seconds ago"), Some("ok")));
        assert!(std::fs::read_to_string(dir.join(STATE_FILE)).unwrap().contains("\"db-loja-cache-1\":\"critical\""));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_health_of_a_container_by_the_state_docker_says() {
        let h = |state: &str, status: &str| Health::of(state, status);
        assert_eq!((h("", ""), h("running", "Up 2 hours"), h("restarting", "Restarting (1) 3 seconds ago")), (Health::Up, Health::Up, Health::Restarting));
        assert_eq!((h("exited", "Exited (137) 5 seconds ago"), h("exited", "Exited (0) 9 months ago"), h("exited", "")), (Health::Crashed, Health::StoppedClean, Health::Other));
        assert_eq!((h("paused", "Up 1 hour (Paused)"), h("created", ""), h("dead", "")), (Health::Other, Health::Other, Health::Other));
    }

    /// A database that is restarting in a loop, or exited with a code, is critical even if it was
    /// already so when first found; one stopped with exit 0 is listed and not checked.
    #[cfg(unix)]
    #[test]
    fn a_database_down_when_found_is_critical_unless_it_was_stopped_cleanly() {
        let dir = std::env::temp_dir().join(format!("vigia-db-down-{}", std::process::id()));
        let list = r#"[
            {"Id":"aaaaaaaaaaaa0001","Names":["/loja-pg-1"],"Image":"postgres:16","State":"restarting","Status":"Restarting (1) 3 seconds ago","Labels":{}},
            {"Id":"aaaaaaaaaaaa0002","Names":["/loja-my-1"],"Image":"mysql:8","State":"exited","Status":"Exited (1) 2 hours ago","Labels":{}},
            {"Id":"aaaaaaaaaaaa0003","Names":["/velho"],"Image":"postgres:12","State":"exited","Status":"Exited (0) 9 months ago","Labels":{}},
            {"Id":"aaaaaaaaaaaa0004","Names":["/pausado"],"Image":"redis:7","State":"paused","Status":"Up 1 hour (Paused)","Labels":{}}]"#.to_string();
        let routes = vec![("/containers/aaaaaaaaaaaa0001/json".to_string(), r#"{"Id":"aaaaaaaaaaaa0001","RestartCount":42}"#.to_string()), ("all=1".to_string(), list)];
        let (socket, server) = crate::docker::tests::fake_routes(&dir, routes, 2);
        let mut m = Monitor::named(config(&socket), &dir, "host-1".into(), Arc::new(|_: &str| {}));
        let mut facts = Vec::new();
        m.cycle(SystemTime::UNIX_EPOCH, &mut |f| facts.push(crate::json::parse(&f).unwrap()));
        assert_eq!(server.join().unwrap().len(), 2, "the list, and the restarts of the one restarting");
        assert_eq!(facts.len(), 3, "the fact, and the two that are down; the one stopped cleanly and the paused one are not checked");
        assert_eq!(facts[0].get("databases").items().len(), 4);
        let mut checks: Vec<_> = facts[1..].iter().map(|c| (c.get("name").text().unwrap().to_string(), c.get("state").text().unwrap().to_string(), c.get("reason").text().unwrap().to_string())).collect();
        checks.sort();
        assert_eq!(checks, vec![
            ("db-loja-my-1".to_string(), "critical".to_string(), "contêiner parado: Exited (1) 2 hours ago".to_string()),
            ("db-loja-pg-1".to_string(), "critical".to_string(), "contêiner reiniciando em laço (42 reinícios)".to_string()),
        ]);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn without_access_to_docker_the_fact_says_so_once() {
        let dir = std::env::temp_dir().join(format!("vigia-db-nodocker-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let said = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let into = said.clone();
        let mut m = Monitor::named(config(&dir.join("sem.sock")), &dir, "host-1".into(), Arc::new(move |l: &str| into.lock().unwrap().push(l.to_string())));
        let mut facts = Vec::new();
        m.cycle(SystemTime::UNIX_EPOCH, &mut |f| facts.push(crate::json::parse(&f).unwrap()));
        assert_eq!(facts.len(), 1);
        assert_eq!((facts[0].get("docker").text(), facts[0].get("status").text()), (Some("absent"), Some("sem Docker nesta máquina")));
        m.listed = None;
        m.cycle(SystemTime::UNIX_EPOCH, &mut |_| {});
        assert_eq!(said.lock().unwrap().len(), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_configuration_of_the_databases() {
        let c = |extra: &str| crate::config::parse(&format!("vigia = https://v\ndir = /q\ndb.key = k\n{extra}"), &|_: &str| None);
        #[cfg(unix)]
        {
            let d = c("db.discover = yes\n").unwrap().databases.unwrap();
            assert_eq!((d.every, d.mongo_every, d.timeout, d.input.source.as_str(), d.docker_socket.as_path()), (60, 180, 5, "observacao", Path::new("/var/run/docker.sock")));
            let d = c("db.discover = yes\ndb.every = 120\ndb.exclude = legado, teste-*\napm.docker_socket = /run/docker.sock\n").unwrap().databases.unwrap();
            assert_eq!((d.every, d.exclude.clone(), d.docker_socket.as_path()), (120, vec!["legado".to_string(), "teste-*".to_string()], Path::new("/run/docker.sock")));
            assert!(c("db.discover = yes\ndb.every = 10\n").unwrap_err().0.contains("`db.every`"));
            assert!(c("db.discover = yes\ndb.timeout = 60\n").unwrap_err().0.contains("`db.timeout`"));
            assert!(c("db.discover = yes\ndb.exclude = a b\n").unwrap_err().0.contains("`db.exclude`"));
            assert!(c("db.discover = talvez\n").unwrap_err().0.contains("`db.discover`"));
        }
        assert!(c("").is_err(), "the key alone listens to nothing");
        assert!(c("db.every = 60\n").unwrap_err().0.contains("needs `db.discover = yes`"));
        // A verificação de um banco dita à mão.
        let k = crate::config::parse("vigia = https://v\ndir = /q\ncheck.key = k\ncheck.1.type = db\ncheck.1.name = erp\ncheck.1.target = postgresql://10.0.0.5\n", &|_: &str| None).unwrap();
        assert_eq!(k.checks.unwrap().list[0].target, "postgres://10.0.0.5:5432");
        assert!(crate::config::parse("vigia = https://v\ndir = /q\ncheck.key = k\ncheck.1.type = db\ncheck.1.name = erp\ncheck.1.target = postgres://u:p@10.0.0.5\n", &|_: &str| None).unwrap_err().0.contains("without user or password"));
    }
}
