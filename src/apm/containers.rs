//! Os contêineres de uma máquina fora do Kubernetes, com `apm.include_containers = docker`.
//!
//! O Beyla da máquina vê todos os processos, também os dos contêineres; numa máquina que também
//! roda um cluster (k3s, kubeadm), os pods dele já são vistos pelo APM do cluster e contariam duas
//! vezes. O coletor separa um contêiner do Docker de um pod de dois jeitos, conforme a série:
//!
//! - com o pid (o rótulo `instance` é `<máquina>:<pid>`, como o Beyla põe num processo da
//!   máquina), pelo cgroup do processo (`/proc/<pid>/cgroup`, que qualquer usuário lê):
//!   debaixo de `kubepods` é um pod, que fica de fora; num escopo de contêiner
//!   (`docker-<id>.scope`, `/docker/<id>`, `cri-containerd-<id>.scope`, `libpod-<id>.scope`,
//!   `nerdctl-<id>.scope`), um contêiner, com o id dele; o resto, um processo da máquina;
//! - sem o pid (o Beyla 3 com os contêineres à vista põe `instance="<serviço>.<contêiner>"` e
//!   `container_name="projeto-servico-1"`), pelo nome: o contêiner que o Docker lista com esse
//!   nome; um que o Docker não conhece (o de um pod, de outro runtime) fica de fora.
//!
//! O nome de um contêiner é o do serviço do Compose (`com.docker.compose.service`), com o projeto
//! (`com.docker.compose.project`) como aplicação; sem Compose, o nome dele. O coletor pergunta ao
//! Docker pelo socket (`GET /containers/json`, a cada minuto, e de novo em 10 s quando aparece um
//! que não estava); sem acesso ao socket (o coletor fora do grupo `docker`), `container-<id
//! curto>` ou o nome que o Beyla deu. A mesma lista diz as portas que cada contêiner publica na
//! máquina: uma chamada a `localhost:8100` que o `docker-proxy` leva ao contêiner vira a ligação
//! para o contêiner, pelo nome dele.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// De quanto em quanto tempo se pergunta de novo ao Docker, e se relê o cgroup de um pid.
const TTL: Duration = Duration::from_secs(60);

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

use crate::docker::hex_id;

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

/// O nome de um contêiner no APM: o serviço e, quando é do Compose, a aplicação (o projeto).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Named {
    pub service: String,
    pub application: Option<String>,
}

/// O nome de cada contêiner da lista: o serviço do Compose, com o projeto como aplicação; o
/// mesmo serviço em dois projetos da máquina vira `<projeto>-<serviço>` nos dois, para um não
/// tomar o lugar do outro. Sem Compose, o nome do contêiner. Os de um pod ficam de fora.
pub(crate) fn names(list: &[crate::docker::Container]) -> Vec<(&crate::docker::Container, Named)> {
    let mut projects: HashMap<&str, std::collections::BTreeSet<&str>> = HashMap::new();
    for c in list {
        if let (Some(p), Some(s)) = (&c.project, &c.service) {
            projects.entry(s.as_str()).or_default().insert(p.as_str());
        }
    }
    list.iter().filter(|c| !c.kube).map(|c| {
        let named = match (&c.project, &c.service) {
            (Some(p), Some(s)) if projects.get(s.as_str()).is_some_and(|ps| ps.len() > 1) => Named { service: format!("{p}-{s}"), application: Some(p.clone()) },
            (p, Some(s)) => Named { service: s.clone(), application: p.clone() },
            (p, None) => Named { service: c.name.clone(), application: p.clone() },
        };
        (c, named)
    }).collect()
}

/// De quanto em quanto tempo, no mínimo, um nome que não está na lista faz perguntar de novo.
const MISS: Duration = Duration::from_secs(10);

/// Quem diz onde roda cada processo da máquina e como se chama cada contêiner.
pub(crate) struct Containers {
    proc: PathBuf,
    socket: PathBuf,
    places: HashMap<u32, (Instant, Place)>,
    by_id: HashMap<String, Named>,
    by_name: HashMap<String, Named>,
    /// Pelo serviço do Compose dentro do projeto: o nome que os contêineres do mesmo projeto
    /// chamam (`db:5432`).
    by_service: HashMap<(String, String), Named>,
    published: HashMap<u16, Named>,
    asked: Option<Instant>,
    /// Se o Docker respondeu da última vez, e quantos contêineres listou.
    pub(crate) access: crate::docker::Access,
    pub(crate) listed: usize,
    /// Por que o Docker não respondeu, dito uma vez.
    pub(crate) said: Option<String>,
}

impl Containers {
    pub(crate) fn new(proc: &Path, socket: &Path) -> Containers {
        Containers {
            proc: proc.to_path_buf(), socket: socket.to_path_buf(), places: HashMap::new(), by_id: HashMap::new(), by_name: HashMap::new(), by_service: HashMap::new(), published: HashMap::new(),
            asked: None, access: crate::docker::Access::Failed("not asked yet".into()), listed: 0, said: None,
        }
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

    /// Relê a lista do Docker, no máximo uma vez a cada `every`.
    fn refresh(&mut self, every: Duration) {
        if self.asked.is_some_and(|at| at.elapsed() < every) {
            return;
        }
        self.asked = Some(Instant::now());
        match crate::docker::list(&self.socket) {
            Ok(list) => {
                self.said = None;
                self.access = crate::docker::Access::Ok;
                self.listed = list.len();
                self.by_id.clear();
                self.by_name.clear();
                self.by_service.clear();
                self.published.clear();
                for (c, named) in names(&list) {
                    for p in c.ports.iter().filter_map(|p| p.public) {
                        self.published.insert(p, named.clone());
                    }
                    if let (Some(p), Some(s)) = (&c.project, &c.service) {
                        self.by_service.insert((p.clone(), s.clone()), named.clone());
                    }
                    self.by_name.insert(c.name.clone(), named.clone());
                    self.by_id.insert(c.id.clone(), named);
                }
            }
            Err(access) => {
                if self.said.is_none() {
                    let why = match &access {
                        crate::docker::Access::Denied => "permission denied: the collector is not in the group docker".to_string(),
                        crate::docker::Access::Absent => "there is no Docker socket".to_string(),
                        crate::docker::Access::Failed(e) => e.clone(),
                        crate::docker::Access::Ok => String::new(),
                    };
                    self.said = Some(format!("apm: Docker could not be asked the names of the containers at {} ({why}); they are named by their short id or the name Beyla gives", self.socket.display()));
                }
                self.access = access;
            }
        }
    }

    /// O nome de um contêiner, pelo id.
    pub(crate) fn name(&mut self, id: &str) -> Named {
        self.refresh(TTL);
        if !self.by_id.contains_key(id) {
            self.refresh(MISS);
        }
        self.by_id.get(id).cloned().unwrap_or_else(|| Named { service: crate::docker::short(id), application: None })
    }

    /// O nome de um contêiner pelo nome que o Docker dá (`projeto-servico-1`), que o Beyla põe
    /// em `container_name`. `None` quando o Docker respondeu e não o conhece (o contêiner de um
    /// pod, de outro runtime); sem resposta do Docker, o próprio nome.
    pub(crate) fn by_name(&mut self, name: &str) -> Option<Named> {
        self.refresh(TTL);
        if !self.by_name.contains_key(name) {
            self.refresh(MISS);
        }
        match self.by_name.get(name) {
            Some(n) => Some(n.clone()),
            None if self.access != crate::docker::Access::Ok => Some(Named { service: name.to_string(), application: None }),
            None => None,
        }
    }

    /// O contêiner que um processo de `application` chama por `host`: o serviço do Compose do
    /// mesmo projeto (`db`), ou o nome de um contêiner (`loja-db-1`).
    pub(crate) fn called(&mut self, application: &str, host: &str) -> Option<Named> {
        self.refresh(TTL);
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        self.by_service.get(&(application.to_string(), host.clone())).or_else(|| self.by_name.get(&host)).cloned()
    }

    /// O contêiner que publica uma porta da máquina.
    pub(crate) fn published(&mut self, port: u16) -> Option<Named> {
        self.refresh(TTL);
        self.published.get(&port).cloned()
    }

    /// Pergunta ao Docker, se já passou o minuto: para o estado dito ao vigia.
    pub(crate) fn touch(&mut self) {
        self.refresh(TTL);
    }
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
        // O Beyla com os contêineres à vista: `<serviço>.<contêiner>`, sem pid.
        assert_eq!(pid_of(&labels("api.loja-api-1")), None);
        assert_eq!(pid_of(&BTreeMap::new()), None);
    }

    #[test]
    fn containers_are_named_by_compose_and_a_shared_service_by_its_project_too() {
        let list = crate::docker::containers(crate::docker::tests::LIST);
        let named: Vec<(String, Named)> = names(&list).into_iter().map(|(c, n)| (c.name.clone(), n)).collect();
        assert_eq!(named, vec![
            ("loja-api-1".into(), Named { service: "api".into(), application: Some("loja".into()) }),
            ("loja-db-1".into(), Named { service: "db".into(), application: Some("loja".into()) }),
            ("avulso".into(), Named { service: "avulso".into(), application: None }),
        ], "the container of a pod is left out");
        let two = crate::docker::containers(r#"[
          {"Id":"aaaaaaaaaaaa0001","Names":["/loja-api-1"],"Labels":{"com.docker.compose.project":"loja","com.docker.compose.service":"api"}},
          {"Id":"aaaaaaaaaaaa0002","Names":["/blog-api-1"],"Labels":{"com.docker.compose.project":"blog","com.docker.compose.service":"api"}},
          {"Id":"aaaaaaaaaaaa0003","Names":["/blog-web-1"],"Labels":{"com.docker.compose.project":"blog","com.docker.compose.service":"web"}}]"#);
        let services: Vec<String> = names(&two).into_iter().map(|(_, n)| n.service).collect();
        assert_eq!(services, vec!["loja-api", "blog-api", "web"]);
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
        assert_eq!(c.name("1111aaaa2222bbbb3333cccc4444dddd5555eeee6666ffff7777aaaa8888bbbb").service, "container-1111aaaa2222");
        assert!(c.said.as_deref().is_some_and(|s| s.contains("short id")));
        assert_eq!(c.access, crate::docker::Access::Absent);
        // Sem Docker, o nome que o Beyla deu fica.
        assert_eq!(c.by_name("loja-api-1"), Some(Named { service: "loja-api-1".into(), application: None }));
        assert_eq!(c.published(8100), None);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn docker_is_asked_by_its_socket_once_and_again_for_a_name_it_did_not_list() {
        let dir = std::env::temp_dir().join(format!("vigia-docker-{}", std::process::id()));
        let (socket, server) = crate::docker::tests::fake(&dir, crate::docker::tests::LIST.to_string(), 2);
        let mut c = Containers::new(&dir, &socket);
        assert_eq!(c.name("1111aaaa2222bbbb3333cccc4444dddd5555eeee6666ffff7777aaaa8888bbbb"), Named { service: "api".into(), application: Some("loja".into()) });
        assert_eq!(c.published(8100).map(|n| n.service).as_deref(), Some("api"), "the same answer, within the minute");
        assert_eq!(c.by_name("loja-db-1").map(|n| n.service).as_deref(), Some("db"));
        assert!(c.said.is_none() && c.access == crate::docker::Access::Ok && c.listed == 4);
        // Um nome que o Docker não lista: pergunta de novo (passados 10 s), e fica de fora.
        c.asked = Some(Instant::now() - MISS);
        assert_eq!(c.by_name("web-0-pod"), None);
        let asked = server.join().unwrap();
        assert_eq!(asked, vec!["GET /containers/json HTTP/1.0"; 2]);
        std::fs::remove_dir_all(&dir).ok();
    }
}
