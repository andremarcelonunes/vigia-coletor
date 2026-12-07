//! Os contêineres de uma máquina fora do Kubernetes, com `apm.include_containers = docker`.
//!
//! O Beyla da máquina vê todos os processos, também os dos contêineres; numa máquina que também
//! roda um cluster (k3s, kubeadm), os pods dele já são vistos pelo APM do cluster e contariam duas
//! vezes. O Beyla não sabe separar um contêiner do Docker de um pod; o coletor sabe: o rótulo
//! `instance` de cada série é `<máquina>:<pid>`, e o cgroup do processo (`/proc/<pid>/cgroup`,
//! que qualquer usuário lê) diz onde ele roda:
//!
//! - debaixo de `kubepods` (`/kubepods.slice/...`, `/kubepods/...`): um pod, que fica de fora;
//! - num escopo de contêiner (`docker-<id>.scope`, `/docker/<id>`, `cri-containerd-<id>.scope`,
//!   `libpod-<id>.scope`, `nerdctl-<id>.scope`): um contêiner, com o id dele;
//! - o resto: um processo da máquina, como antes.
//!
//! O nome de um contêiner é o do serviço do Compose (`com.docker.compose.service`), senão o nome
//! dele, que o coletor pergunta ao Docker pelo socket (`GET /containers/json`, a cada minuto); sem
//! acesso ao socket (o coletor fora do grupo `docker`), `container-<id curto>`. A mesma lista diz
//! as portas que cada contêiner publica na máquina: uma chamada a `localhost:8100` que o
//! `docker-proxy` leva ao contêiner vira a ligação para o contêiner, pelo nome dele.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// De quanto em quanto tempo se pergunta de novo ao Docker, e se relê o cgroup de um pid.
const TTL: Duration = Duration::from_secs(60);
#[cfg(unix)]
/// O prazo de uma pergunta ao Docker: curto, que ela corre no ciclo do APM e um Docker
/// travado não pode segurá-lo; depois de uma falha, só se pergunta de novo no minuto seguinte.
const ASK: Duration = Duration::from_secs(2);
#[cfg(unix)]
/// O teto da resposta do Docker.
const MAX_ANSWER: u64 = 8 << 20;

/// Onde um processo roda, pelo cgroup dele.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Place {
    /// Na máquina mesmo (um serviço do systemd, uma sessão).
    Host,
    /// Num pod de um cluster da máquina.
    Pod,
    /// Num contêiner fora do Kubernetes, com o id dele.
    Container(String),
}

/// O pid do processo de uma série: o rótulo `instance` do Beyla, `<máquina>:<pid>`.
pub(crate) fn pid_of(labels: &BTreeMap<String, String>) -> Option<u32> {
    labels.get("instance")?.rsplit_once(':')?.1.parse().ok().filter(|p| *p > 0)
}

fn hex_id(text: &str) -> Option<String> {
    (text.len() >= 12 && text.len() <= 128 && text.chars().all(|c| c.is_ascii_hexdigit())).then(|| text.to_ascii_lowercase())
}

/// Onde roda um processo, pelo texto do `/proc/<pid>/cgroup` dele.
pub(crate) fn place(cgroup: &str) -> Place {
    for line in cgroup.lines() {
        let Some(path) = line.splitn(3, ':').nth(2) else { continue };
        if path.split('/').any(|part| part.starts_with("kubepods")) {
            return Place::Pod;
        }
        let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
        for (i, part) in parts.iter().enumerate() {
            let scoped = ["docker-", "cri-containerd-", "libpod-", "nerdctl-", "crio-"].iter()
                .find_map(|prefix| part.strip_prefix(prefix)).and_then(|rest| rest.strip_suffix(".scope")).and_then(hex_id);
            if let Some(id) = scoped {
                return Place::Container(id);
            }
            // O cgroupfs do Docker (cgroup v1, ou v2 sem systemd): `/docker/<id>`.
            if *part == "docker" {
                if let Some(id) = parts.get(i + 1).and_then(|p| hex_id(p)) {
                    return Place::Container(id);
                }
            }
        }
    }
    Place::Host
}

/// Um contêiner como o Docker o lista: o id, o nome a usar e as portas TCP que publica.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Listed {
    pub id: String,
    pub name: String,
    pub ports: Vec<u16>,
}

/// Os contêineres da resposta de `GET /containers/json`.
pub(crate) fn listed(answer: &str) -> Vec<Listed> {
    let Some(v) = crate::json::parse(answer) else { return Vec::new() };
    v.items().iter().filter_map(|c| {
        let id = c.get("Id").text().and_then(hex_id)?;
        let compose = c.get("Labels").get("com.docker.compose.service").text().filter(|s| !s.is_empty());
        let named = c.get("Names").items().first().and_then(|v| v.text()).map(|n| n.trim_start_matches('/').to_string()).filter(|n| !n.is_empty());
        let name = compose.map(str::to_string).or(named).unwrap_or_else(|| short(&id));
        let mut ports: Vec<u16> = c.get("Ports").items().iter()
            .filter(|p| p.get("Type").text().is_none_or(|t| t.eq_ignore_ascii_case("tcp")))
            .filter_map(|p| p.get("PublicPort").number()).filter(|n| *n > 0.0 && *n < 65536.0).map(|n| n as u16).collect();
        ports.sort_unstable();
        ports.dedup();
        Some(Listed { id, name, ports })
    }).collect()
}

/// O nome de um contêiner que o Docker não disse.
pub(crate) fn short(id: &str) -> String {
    format!("container-{}", &id[..id.len().min(12)])
}

/// Quem diz onde roda cada processo da máquina e como se chama cada contêiner.
pub(crate) struct Containers {
    proc: PathBuf,
    socket: PathBuf,
    places: HashMap<u32, (Instant, Place)>,
    names: HashMap<String, String>,
    published: HashMap<u16, String>,
    asked: Option<Instant>,
    /// Por que o Docker não respondeu, dito uma vez.
    pub(crate) said: Option<String>,
}

impl Containers {
    pub(crate) fn new(proc: &Path, socket: &Path) -> Containers {
        Containers { proc: proc.to_path_buf(), socket: socket.to_path_buf(), places: HashMap::new(), names: HashMap::new(), published: HashMap::new(), asked: None, said: None }
    }

    /// Onde roda o processo; um que já acabou (sem cgroup) conta como da máquina.
    pub(crate) fn place_of(&mut self, pid: u32) -> Place {
        if let Some((at, p)) = self.places.get(&pid) {
            if at.elapsed() < TTL {
                return p.clone();
            }
        }
        let p = std::fs::read_to_string(self.proc.join(pid.to_string()).join("cgroup")).map(|t| place(&t)).unwrap_or(Place::Host);
        if self.places.len() > 4096 {
            self.places.clear();
        }
        self.places.insert(pid, (Instant::now(), p.clone()));
        p
    }

    /// Relê a lista do Docker, no máximo uma vez por minuto.
    fn refresh(&mut self) {
        if self.asked.is_some_and(|at| at.elapsed() < TTL) {
            return;
        }
        self.asked = Some(Instant::now());
        match ask(&self.socket, "/containers/json") {
            Ok(answer) => {
                self.said = None;
                self.names.clear();
                self.published.clear();
                for c in listed(&answer) {
                    for p in &c.ports {
                        self.published.insert(*p, c.name.clone());
                    }
                    self.names.insert(c.id, c.name);
                }
            }
            Err(e) => {
                if self.said.is_none() {
                    self.said = Some(format!("apm: Docker could not be asked the names of the containers at {} ({e}); they are named by their short id", self.socket.display()));
                }
            }
        }
    }

    /// O nome de um contêiner, pelo id.
    pub(crate) fn name(&mut self, id: &str) -> String {
        self.refresh();
        self.names.get(id).cloned().unwrap_or_else(|| short(id))
    }

    /// O contêiner que publica uma porta da máquina, pelo nome.
    pub(crate) fn published(&mut self, port: u16) -> Option<String> {
        self.refresh();
        self.published.get(&port).cloned()
    }
}

/// Um GET à API do Docker pelo socket Unix, em HTTP/1.0 (sem pedaços): o corpo da resposta 200.
#[cfg(unix)]
fn ask(socket: &Path, path: &str) -> Result<String, String> {
    use std::io::{Read, Write};
    let mut stream = std::os::unix::net::UnixStream::connect(socket).map_err(|e| e.to_string())?;
    stream.set_read_timeout(Some(ASK)).ok();
    stream.set_write_timeout(Some(ASK)).ok();
    stream.write_all(format!("GET {path} HTTP/1.0\r\nHost: docker\r\n\r\n").as_bytes()).map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    stream.take(MAX_ANSWER).read_to_end(&mut raw).map_err(|e| e.to_string())?;
    body(&String::from_utf8_lossy(&raw))
}

#[cfg(not(unix))]
fn ask(_: &Path, _: &str) -> Result<String, String> {
    Err("no Unix socket here".into())
}

#[cfg(unix)]
/// O corpo de uma resposta HTTP/1.x inteira, se o status é 200.
pub(crate) fn body(raw: &str) -> Result<String, String> {
    let (head, rest) = raw.split_once("\r\n\r\n").ok_or("no answer")?;
    let status = head.lines().next().unwrap_or("");
    if status.split_whitespace().nth(1) != Some("200") {
        return Err(format!("Docker answered {status:?}"));
    }
    Ok(rest.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const DOCKER_V2: &str = "0::/system.slice/docker-1111aaaa2222bbbb3333cccc4444dddd5555eeee6666ffff7777aaaa8888bbbb.scope\n";
    const POD_V2: &str = "0::/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod00000000_0000_4000_8000_000000000001.slice/cri-containerd-9999eeee8888dddd7777cccc6666bbbb5555aaaa4444ffff3333eeee2222dddd.scope\n";

    #[test]
    fn where_a_process_runs_by_its_cgroup() {
        assert_eq!(place(DOCKER_V2), Place::Container("1111aaaa2222bbbb3333cccc4444dddd5555eeee6666ffff7777aaaa8888bbbb".into()));
        assert_eq!(place(POD_V2), Place::Pod);
        // O cgroupfs de um k8s sem systemd, e o de um Docker em cgroup v1.
        assert_eq!(place("11:memory:/kubepods/burstable/pod1234/abcdefabcdef1234\n"), Place::Pod);
        assert_eq!(place("12:pids:/docker/abcdefabcdef0123456789\n0::/\n"), Place::Container("abcdefabcdef0123456789".into()));
        assert_eq!(place("0::/system.slice/libpod-0123456789abcdef.scope\n"), Place::Container("0123456789abcdef".into()));
        // Um containerd sem Kubernetes (nerdctl) é contêiner; o serviço do containerd, não.
        assert_eq!(place("0::/system.slice/nerdctl-0123456789abcdef0123.scope\n"), Place::Container("0123456789abcdef0123".into()));
        assert_eq!(place("0::/system.slice/containerd.service\n"), Place::Host);
        assert_eq!(place("0::/system.slice/cloudflared.service\n"), Place::Host);
        assert_eq!(place("0::/user.slice/user-1000.slice/session-3.scope\n"), Place::Host);
        assert_eq!(place("0::/system.slice/docker-notanid.scope\n"), Place::Host);
        assert_eq!(place(""), Place::Host);
    }

    #[test]
    fn the_pid_of_a_series() {
        let labels = |v: &str| BTreeMap::from([("instance".to_string(), v.to_string())]);
        assert_eq!(pid_of(&labels("maquina:4242")), Some(4242));
        assert_eq!(pid_of(&labels("maquina")), None);
        assert_eq!(pid_of(&labels("maquina:0")), None);
        assert_eq!(pid_of(&BTreeMap::new()), None);
    }

    #[test]
    fn the_containers_docker_lists_by_their_names() {
        let answer = r#"[
          {"Id":"1111aaaa2222bbbb3333cccc4444dddd5555eeee6666ffff7777aaaa8888bbbb","Names":["/projeto-api-1"],
           "Labels":{"com.docker.compose.service":"api","com.docker.compose.project":"projeto"},
           "Ports":[{"IP":"127.0.0.1","PrivatePort":8000,"PublicPort":8100,"Type":"tcp"},{"PrivatePort":9000,"Type":"tcp"},{"PrivatePort":53,"PublicPort":5353,"Type":"udp"}]},
          {"Id":"abcdefabcdef0000","Names":["/avulso"],"Labels":{},"Ports":[{"IP":"0.0.0.0","PrivatePort":80,"PublicPort":8110,"Type":"tcp"},{"IP":"::","PrivatePort":80,"PublicPort":8110,"Type":"tcp"}]},
          {"Id":"0123456789ab0000","Names":[],"Labels":null},
          {"Id":"nada"}
        ]"#;
        assert_eq!(listed(answer), vec![
            Listed { id: "1111aaaa2222bbbb3333cccc4444dddd5555eeee6666ffff7777aaaa8888bbbb".into(), name: "api".into(), ports: vec![8100] },
            Listed { id: "abcdefabcdef0000".into(), name: "avulso".into(), ports: vec![8110] },
            Listed { id: "0123456789ab0000".into(), name: "container-0123456789ab".into(), ports: vec![] },
        ]);
        assert!(listed("not json").is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn the_body_of_an_answer_of_docker() {
        assert_eq!(body("HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n[]"), Ok("[]".into()));
        assert!(body("HTTP/1.0 403 Forbidden\r\n\r\nno").unwrap_err().contains("403"));
        assert!(body("garbage").is_err());
    }

    #[test]
    fn a_process_is_placed_once_a_minute_and_docker_unreachable_names_by_the_short_id() {
        let dir = std::env::temp_dir().join(format!("vigia-containers-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("41")).unwrap();
        std::fs::write(dir.join("41").join("cgroup"), DOCKER_V2).unwrap();
        let mut c = Containers::new(&dir, &dir.join("sem-socket"));
        assert_eq!(c.place_of(41), Place::Container("1111aaaa2222bbbb3333cccc4444dddd5555eeee6666ffff7777aaaa8888bbbb".into()));
        std::fs::write(dir.join("41").join("cgroup"), POD_V2).unwrap();
        assert!(matches!(c.place_of(41), Place::Container(_)), "read again within the minute");
        assert_eq!(c.place_of(99), Place::Host, "a process gone");
        assert_eq!(c.name("1111aaaa2222bbbb3333cccc4444dddd5555eeee6666ffff7777aaaa8888bbbb"), "container-1111aaaa2222");
        assert!(c.said.as_deref().is_some_and(|s| s.contains("short id")));
        assert_eq!(c.published(8100), None);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn docker_is_asked_by_its_socket() {
        use std::io::{Read, Write};
        let dir = std::env::temp_dir().join(format!("vigia-docker-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("docker.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 1024];
            let n = s.read(&mut buf).unwrap();
            assert!(String::from_utf8_lossy(&buf[..n]).starts_with("GET /containers/json HTTP/1.0\r\n"));
            s.write_all(b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n[{\"Id\":\"abcdefabcdef0000\",\"Names\":[\"/web\"],\"Ports\":[{\"PrivatePort\":80,\"PublicPort\":8110,\"Type\":\"tcp\"}]}]").unwrap();
        });
        let mut c = Containers::new(&dir, &socket);
        assert_eq!(c.name("abcdefabcdef0000"), "web");
        assert_eq!(c.published(8110).as_deref(), Some("web"), "the same answer, within the minute");
        assert!(c.said.is_none());
        server.join().unwrap();
        std::fs::remove_dir_all(&dir).ok();
    }
}
