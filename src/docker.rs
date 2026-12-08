//! O Docker da máquina, perguntado pelo socket dele (`GET /containers/json`): os contêineres no
//! ar, com o nome, a imagem, o projeto e o serviço do Compose, as portas e os endereços. É o
//! que nomeia os contêineres no APM (`apm.include_containers = docker`) e o que acha os bancos
//! de dados para as verificações deles (`db.discover`).
//!
//! Só leitura, e só pelo socket: o coletor precisa estar no grupo `docker` (o instalador do
//! vigia põe, quando pedido) e poder abrir um socket Unix (`AF_UNIX` na unidade). Sem isso, o
//! que se diz é `Access::Denied`, e quem pergunta segue sem os nomes.

use std::net::IpAddr;
use std::path::Path;

/// O socket do Docker quando nada diz outro.
pub(crate) const SOCKET: &str = "/var/run/docker.sock";

#[cfg(unix)]
/// O prazo de uma pergunta ao Docker: curto, que ela corre no ciclo de quem pergunta e um
/// Docker travado não pode segurá-lo.
const ASK: std::time::Duration = std::time::Duration::from_secs(2);
#[cfg(unix)]
/// O teto da resposta do Docker.
const MAX_ANSWER: u64 = 8 << 20;

/// Uma porta TCP de um contêiner: a de dentro e, se ele a publica na máquina, a de fora.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Port {
    pub private: u16,
    pub public: Option<u16>,
}

/// Um contêiner como o Docker o lista.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Container {
    pub id: String,
    /// O nome (`projeto-servico-1`), sem a barra do começo; o id curto quando não há.
    pub name: String,
    /// A imagem (`postgres:16`, `ghcr.io/org/api:1.2`).
    pub image: String,
    /// O projeto e o serviço do Compose (`com.docker.compose.project`, `.service`).
    pub project: Option<String>,
    pub service: Option<String>,
    /// Um contêiner de um pod (rótulos `io.kubernetes.*`): é do cluster, não da máquina.
    pub kube: bool,
    /// As portas TCP, uma vez cada (a de dentro, com a de fora quando publicada).
    pub ports: Vec<Port>,
    /// Os endereços nas redes do Docker.
    pub addresses: Vec<IpAddr>,
    /// Na rede da própria máquina (`network_mode: host`).
    pub host_network: bool,
    /// O estado (`running`, `exited`, `restarting`...) e o que o Docker diz dele
    /// (`Exited (1) 2 hours ago`).
    pub state: String,
    pub status: String,
}

/// O id hexadecimal de um contêiner, em minúsculas.
pub(crate) fn hex_id(text: &str) -> Option<String> {
    (text.len() >= 12 && text.len() <= 128 && text.chars().all(|c| c.is_ascii_hexdigit())).then(|| text.to_ascii_lowercase())
}

/// O nome de um contêiner que o Docker não disse.
pub(crate) fn short(id: &str) -> String {
    format!("container-{}", &id[..id.len().min(12)])
}

/// Os contêineres da resposta de `GET /containers/json`.
pub(crate) fn containers(answer: &str) -> Vec<Container> {
    let Some(v) = crate::json::parse(answer) else { return Vec::new() };
    v.items().iter().filter_map(|c| {
        let id = c.get("Id").text().and_then(hex_id)?;
        let label = |name: &str| c.get("Labels").get(name).text().filter(|s| !s.is_empty()).map(str::to_string);
        let kube = matches!(c.get("Labels"), crate::json::Value::Map(pairs) if pairs.iter().any(|(k, _)| k.starts_with("io.kubernetes.")));
        let name = c.get("Names").items().first().and_then(|v| v.text()).map(|n| n.trim_start_matches('/').to_string()).filter(|n| !n.is_empty()).unwrap_or_else(|| short(&id));
        let mut ports: Vec<Port> = Vec::new();
        for p in c.get("Ports").items() {
            if !p.get("Type").text().is_none_or(|t| t.eq_ignore_ascii_case("tcp")) {
                continue;
            }
            let port = |key: &str| p.get(key).number().filter(|n| *n > 0.0 && *n < 65536.0).map(|n| n as u16);
            let Some(private) = port("PrivatePort") else { continue };
            let public = port("PublicPort");
            // A mesma porta publicada em IPv4 e IPv6 vem duas vezes.
            match ports.iter_mut().find(|q| q.private == private) {
                Some(q) => q.public = q.public.or(public),
                None => ports.push(Port { private, public }),
            }
        }
        ports.sort_by_key(|p| p.private);
        let mut addresses: Vec<IpAddr> = match c.get("NetworkSettings").get("Networks") {
            crate::json::Value::Map(networks) => networks.iter().filter_map(|(_, n)| n.get("IPAddress").text()?.parse().ok()).collect(),
            _ => Vec::new(),
        };
        addresses.dedup();
        let host_network = c.get("HostConfig").get("NetworkMode").text() == Some("host");
        let text = |key: &str| c.get(key).text().unwrap_or("").to_string();
        Some(Container { id, name, image: text("Image"), project: label("com.docker.compose.project"), service: label("com.docker.compose.service"), kube, ports, addresses, host_network, state: text("State"), status: text("Status") })
    }).collect()
}

/// Se o coletor fala com o Docker.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) enum Access {
    /// Respondeu.
    Ok,
    /// Não há Docker nesta máquina (o socket não existe).
    Absent,
    /// Há, mas o coletor não pode abrir o socket (fora do grupo `docker`, ou sem `AF_UNIX`).
    Denied,
    /// Há, e não respondeu como devia.
    Failed(String),
}

impl Access {
    /// A palavra no fato.
    pub(crate) fn word(&self) -> &'static str {
        match self {
            Access::Ok => "ok",
            Access::Absent => "absent",
            Access::Denied => "denied",
            Access::Failed(_) => "error",
        }
    }
}

/// Lista os contêineres no ar; o erro diz se o Docker não existe ou não deixa.
pub(crate) fn list(socket: &Path) -> Result<Vec<Container>, Access> {
    ask(socket, "/containers/json").map(|answer| containers(&answer))
}

/// Lista também os parados.
pub(crate) fn list_all(socket: &Path) -> Result<Vec<Container>, Access> {
    ask(socket, "/containers/json?all=1").map(|answer| containers(&answer))
}

/// Quantas vezes o Docker reergueu um contêiner (`RestartCount` de `GET /containers/{id}/json`);
/// a lista não o diz. `None` se o Docker não responde ou não diz.
pub(crate) fn restart_count(socket: &Path, id: &str) -> Option<u64> {
    let answer = ask(socket, &format!("/containers/{id}/json")).ok()?;
    let n = crate::json::parse(&answer)?.get("RestartCount").number()?;
    (n >= 0.0).then_some(n as u64)
}

/// Um GET à API do Docker pelo socket Unix, em HTTP/1.0 (sem pedaços): o corpo da resposta 200.
#[cfg(unix)]
pub(crate) fn ask(socket: &Path, path: &str) -> Result<String, Access> {
    use std::io::{ErrorKind, Read, Write};
    let mut stream = std::os::unix::net::UnixStream::connect(socket).map_err(|e| match e.kind() {
        ErrorKind::NotFound => Access::Absent,
        ErrorKind::PermissionDenied => Access::Denied,
        // Sem AF_UNIX na unidade do systemd (RestrictAddressFamilies), o socket nem se cria.
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        _ if e.raw_os_error() == Some(libc::EAFNOSUPPORT) => Access::Denied,
        _ => Access::Failed(e.to_string()),
    })?;
    let failed = |e: std::io::Error| Access::Failed(e.to_string());
    stream.set_read_timeout(Some(ASK)).ok();
    stream.set_write_timeout(Some(ASK)).ok();
    stream.write_all(format!("GET {path} HTTP/1.0\r\nHost: docker\r\n\r\n").as_bytes()).map_err(failed)?;
    let mut raw = Vec::new();
    stream.take(MAX_ANSWER).read_to_end(&mut raw).map_err(failed)?;
    body(&String::from_utf8_lossy(&raw)).map_err(Access::Failed)
}

#[cfg(not(unix))]
pub(crate) fn ask(_: &Path, _: &str) -> Result<String, Access> {
    Err(Access::Absent)
}

/// O corpo de uma resposta HTTP/1.x inteira, se o status é 200.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn body(raw: &str) -> Result<String, String> {
    let (head, rest) = raw.split_once("\r\n\r\n").ok_or("no answer")?;
    let status = head.lines().next().unwrap_or("");
    if status.split_whitespace().nth(1) != Some("200") {
        return Err(format!("Docker answered {status:?}"));
    }
    Ok(rest.to_string())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Uma resposta de `GET /containers/json` com a forma da do Docker 27: um projeto do
    /// Compose com um banco e uma API, um contêiner avulso na rede da máquina, e o de um pod.
    pub(crate) const LIST: &str = r#"[
      {"Id":"1111aaaa2222bbbb3333cccc4444dddd5555eeee6666ffff7777aaaa8888bbbb","Names":["/loja-api-1"],"Image":"ghcr.io/exemplo/api:1.4",
       "Labels":{"com.docker.compose.project":"loja","com.docker.compose.service":"api"},"State":"running",
       "Ports":[{"IP":"0.0.0.0","PrivatePort":8000,"PublicPort":8100,"Type":"tcp"},{"IP":"::","PrivatePort":8000,"PublicPort":8100,"Type":"tcp"},{"PrivatePort":9000,"Type":"tcp"},{"PrivatePort":53,"PublicPort":5353,"Type":"udp"}],
       "HostConfig":{"NetworkMode":"loja_default"},"NetworkSettings":{"Networks":{"loja_default":{"IPAddress":"172.18.0.3"}}}},
      {"Id":"2222aaaa2222bbbb3333cccc4444dddd5555eeee6666ffff7777aaaa8888bbbb","Names":["/loja-db-1"],"Image":"pgvector/pgvector:pg16",
       "Labels":{"com.docker.compose.project":"loja","com.docker.compose.service":"db"},"State":"running",
       "Ports":[{"PrivatePort":5432,"Type":"tcp"}],"HostConfig":{"NetworkMode":"loja_default"},"NetworkSettings":{"Networks":{"loja_default":{"IPAddress":"172.18.0.2"}}}},
      {"Id":"abcdefabcdef0000","Names":["/avulso"],"Image":"redis:7-alpine","Labels":{},"Ports":[],"HostConfig":{"NetworkMode":"host"},"NetworkSettings":{"Networks":{"host":{"IPAddress":""}}}},
      {"Id":"0123456789ab0000","Names":[],"Image":"registry.k8s.io/pause:3.9","Labels":{"io.kubernetes.pod.name":"web-0"}},
      {"Id":"nada"}
    ]"#;

    #[test]
    fn the_containers_docker_lists() {
        let found = containers(LIST);
        assert_eq!(found.len(), 4);
        assert_eq!(found[0], Container {
            id: "1111aaaa2222bbbb3333cccc4444dddd5555eeee6666ffff7777aaaa8888bbbb".into(), name: "loja-api-1".into(), image: "ghcr.io/exemplo/api:1.4".into(),
            project: Some("loja".into()), service: Some("api".into()), kube: false,
            ports: vec![Port { private: 8000, public: Some(8100) }, Port { private: 9000, public: None }],
            addresses: vec!["172.18.0.3".parse().unwrap()], host_network: false, state: "running".into(), status: String::new(),
        });
        assert!(found[2].host_network && found[2].addresses.is_empty() && found[2].project.is_none());
        assert_eq!((found[3].name.as_str(), found[3].kube), ("container-0123456789ab", true));
        assert!(containers("not json").is_empty());
    }

    #[test]
    fn the_body_of_an_answer_of_docker() {
        assert_eq!(body("HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n[]"), Ok("[]".into()));
        assert!(body("HTTP/1.0 403 Forbidden\r\n\r\nno").unwrap_err().contains("403"));
        assert!(body("garbage").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn no_socket_is_no_docker() {
        let dir = std::env::temp_dir().join(format!("vigia-docker-none-{}", std::process::id()));
        assert_eq!(list(&dir.join("docker.sock")), Err(Access::Absent));
        assert_eq!(Access::Denied.word(), "denied");
    }

    /// Um Docker de mentira num socket Unix: responde `answer` a cada pergunta, `times` vezes.
    #[cfg(unix)]
    pub(crate) fn fake(dir: &Path, answer: String, times: usize) -> (std::path::PathBuf, std::thread::JoinHandle<Vec<String>>) {
        fake_routes(dir, vec![(String::new(), answer)], times)
    }

    /// O mesmo, com uma resposta por pergunta: a do primeiro trecho que a linha do pedido contém.
    #[cfg(unix)]
    pub(crate) fn fake_routes(dir: &Path, routes: Vec<(String, String)>, times: usize) -> (std::path::PathBuf, std::thread::JoinHandle<Vec<String>>) {
        use std::io::{Read, Write};
        std::fs::create_dir_all(dir).unwrap();
        let socket = dir.join("docker.sock");
        let _ = std::fs::remove_file(&socket);
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let server = std::thread::spawn(move || {
            let mut asked = Vec::new();
            for _ in 0..times {
                let (mut s, _) = listener.accept().unwrap();
                let mut buf = [0u8; 1024];
                let n = s.read(&mut buf).unwrap();
                let line = String::from_utf8_lossy(&buf[..n]).lines().next().unwrap_or("").to_string();
                let answer = routes.iter().find(|(part, _)| line.contains(part.as_str())).map(|(_, a)| a.clone()).unwrap_or_default();
                asked.push(line);
                s.write_all(format!("HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n{answer}").as_bytes()).unwrap();
            }
            asked
        });
        (socket, server)
    }
}
