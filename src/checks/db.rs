//! O banco de dados atende? Um ping no protocolo de cada um, sem senha e só de leitura, pela
//! rede (nada de `docker exec`, que sobe um processo a cada vez):
//!
//! - **Postgres**: a mensagem de início (usuário `postgres`, banco `postgres`), como o
//!   `pg_isready`: um pedido de senha (ou a entrada direta) é vivo; o erro 57P03 ("the database
//!   system is starting up", "shutting down", "in recovery") não aceita conexões; 53300 é
//!   conexões esgotadas. Desligar no pedido de senha não deixa linha no log do Postgres.
//! - **Redis** (e Valkey, KeyDB): `PING`; sem senha, também `INFO clients` e `INFO memory`
//!   (conexões e memória usada). `NOAUTH` é vivo, com senha.
//! - **MongoDB**: `hello` num OP_MSG (o que todo driver manda ao conectar, sem senha): o papel
//!   no replica set.
//! - **MySQL e MariaDB**: a saudação do servidor (a versão) e uma resposta com o usuário
//!   `vigia-coletor` sem senha, até o "acesso negado". Fechar logo depois da saudação contaria
//!   como erro de conexão e, depois de `max_connect_errors` vezes, o MySQL bloquearia a máquina
//!   do coletor; o acesso negado não conta.
//! - **MinIO**: `GET /minio/health/live`.

use super::{elapsed_ms, tcp, Outcome, State};
use crate::config::Check;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

/// O tamanho máximo de uma mensagem lida de um banco.
const MAX_MESSAGE: usize = 1 << 20;

/// O banco de dados de um alvo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Engine {
    Postgres,
    Redis,
    Mongo,
    Mysql,
    Minio,
}

impl Engine {
    pub(crate) const ALL: [Engine; 5] = [Engine::Postgres, Engine::Redis, Engine::Mongo, Engine::Mysql, Engine::Minio];

    /// O nome no alvo (`postgres://...`) e no fato.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Engine::Postgres => "postgres",
            Engine::Redis => "redis",
            Engine::Mongo => "mongodb",
            Engine::Mysql => "mysql",
            Engine::Minio => "minio",
        }
    }

    /// O banco pelo esquema do alvo, também pelos outros nomes de costume.
    pub(crate) fn parse(scheme: &str) -> Option<Engine> {
        match scheme.to_ascii_lowercase().as_str() {
            "postgres" | "postgresql" => Some(Engine::Postgres),
            "redis" | "valkey" => Some(Engine::Redis),
            "mongodb" | "mongo" => Some(Engine::Mongo),
            "mysql" | "mariadb" => Some(Engine::Mysql),
            "minio" => Some(Engine::Minio),
            _ => None,
        }
    }

    /// A porta de costume.
    pub(crate) fn port(self) -> u16 {
        match self {
            Engine::Postgres => 5432,
            Engine::Redis => 6379,
            Engine::Mongo => 27017,
            Engine::Mysql => 3306,
            Engine::Minio => 9000,
        }
    }

    /// O banco de uma imagem de contêiner, pelo último pedaço do nome, sem a etiqueta:
    /// `postgres:16`, `pgvector/pgvector:pg16`, `bitnami/redis`, `quay.io/minio/minio`.
    pub(crate) fn of_image(image: &str) -> Option<Engine> {
        let image = image.split('@').next().unwrap_or("");
        let last = image.rsplit('/').next().unwrap_or("");
        let name = last.split(':').next().unwrap_or("").to_ascii_lowercase();
        match name.as_str() {
            "postgres" | "postgresql" | "pgvector" | "postgis" | "timescaledb" | "timescaledb-ha" | "supabase-postgres" | "postgresql-repmgr" => Some(Engine::Postgres),
            "redis" | "redis-stack" | "redis-stack-server" | "valkey" | "keydb" | "redis-cluster" => Some(Engine::Redis),
            "mongo" | "mongodb" | "mongodb-community-server" | "mongodb-enterprise-server" => Some(Engine::Mongo),
            "mysql" | "mysql-server" | "mariadb" | "percona-server" | "percona" => Some(Engine::Mysql),
            "minio" => Some(Engine::Minio),
            _ => None,
        }
    }

    /// O banco que costuma atender numa porta: para um contêiner de imagem própria que a publica.
    pub(crate) fn of_port(port: u16) -> Option<Engine> {
        Engine::ALL.into_iter().find(|e| e.port() == port && *e != Engine::Minio)
    }
}

/// `engine://host[:porta]` em (banco, `host:porta`), com a porta de costume quando falta.
pub(crate) fn split_target(target: &str) -> Option<(Engine, String)> {
    let (scheme, rest) = target.split_once("://")?;
    let engine = Engine::parse(scheme)?;
    let rest = rest.trim_end_matches('/');
    let (host, port) = crate::config::split_host_port(rest)?;
    if host.is_empty() || host.contains(['/', '@', '?', ' ']) {
        return None;
    }
    let port = port.unwrap_or(engine.port());
    (port != 0).then(|| (engine, if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") }))
}

/// A verificação `db` dita na configuração (`check.N.type = db`, `check.N.target = postgres://...`).
pub(crate) fn check(check: &Check) -> Outcome {
    match split_target(&check.target) {
        Some((engine, address)) => probe(engine, &[address], Duration::from_secs(check.timeout)),
        None => Outcome::unknown(format!("alvo {:?} não é banco://host:porta", check.target)),
    }
}

/// Pinga o banco no primeiro endereço que conecta (o do contêiner, depois a porta publicada).
pub(crate) fn probe(engine: Engine, addresses: &[String], timeout: Duration) -> Outcome {
    let started = Instant::now();
    let deadline = started + timeout;
    let mut last = String::from("sem endereço");
    let mut out = None;
    for address in addresses {
        if engine == Engine::Minio {
            match minio(address, deadline) {
                Err(reason) => last = reason,
                Ok(done) => {
                    out = Some(done);
                    break;
                }
            }
            continue;
        }
        let stream = match tcp::connect(address, deadline) {
            Ok(s) => s,
            Err(reason) => {
                last = reason;
                continue;
            }
        };
        let result = match engine {
            Engine::Postgres => postgres(stream),
            Engine::Redis => redis(stream),
            Engine::Mongo => mongo(stream),
            Engine::Mysql => mysql(stream),
            Engine::Minio => unreachable!(),
        };
        out = Some(result.unwrap_or_else(Outcome::critical));
        break;
    }
    let mut out = out.unwrap_or_else(|| Outcome::critical(last));
    out.response_ms = Some(elapsed_ms(started));
    out.str("engine", engine.name());
    out
}

fn io_reason(e: std::io::Error) -> String {
    if matches!(e.kind(), std::io::ErrorKind::UnexpectedEof) {
        "o servidor fechou a conexão sem responder".into()
    } else {
        tcp::reason_of(&e)
    }
}

/// Postgres: a mensagem de início, e a primeira resposta.
fn postgres(mut stream: TcpStream) -> Result<Outcome, String> {
    let mut body = Vec::new();
    body.extend_from_slice(&196_608u32.to_be_bytes());
    for (k, v) in [("user", "postgres"), ("database", "postgres"), ("application_name", "vigia-coletor")] {
        body.extend_from_slice(k.as_bytes());
        body.push(0);
        body.extend_from_slice(v.as_bytes());
        body.push(0);
    }
    body.push(0);
    let mut message = ((body.len() + 4) as u32).to_be_bytes().to_vec();
    message.extend_from_slice(&body);
    stream.write_all(&message).map_err(io_reason)?;
    let mut out = Outcome::ok();
    let mut reader = BufReader::new(&stream);
    for _ in 0..32 {
        let (kind, body) = pg_message(&mut reader)?;
        match kind {
            b'R' => {
                let code = body.get(..4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]])).ok_or("resposta do Postgres truncada")?;
                if code != 0 {
                    // Pede senha: vivo. Sair aqui não deixa linha no log dele.
                    out.bool("auth_required", true);
                    return Ok(out);
                }
                out.bool("auth_required", false);
            }
            // Os parâmetros do servidor, depois da entrada direta: a versão.
            b'S' => {
                let mut parts = body.split(|b| *b == 0);
                if parts.next() == Some(b"server_version") {
                    if let Some(v) = parts.next() {
                        out.str("version", &String::from_utf8_lossy(v));
                    }
                }
            }
            b'Z' => {
                // Entrou (confiança, sem senha): sai com Terminate, sem fazer nada.
                let _ = (&stream).write_all(&[b'X', 0, 0, 0, 4]);
                return Ok(out);
            }
            b'E' => {
                let fields = pg_fields(&body);
                let code = fields.iter().find(|(k, _)| *k == b'C').map(|(_, v)| v.as_str()).unwrap_or("");
                let text = fields.iter().find(|(k, _)| *k == b'M').map(|(_, v)| v.as_str()).unwrap_or("");
                out.str("answer", code);
                match code {
                    "57P03" => out.fail(State::Critical, format!("não aceita conexões: {text}")),
                    "53300" => out.fail(State::Warning, format!("conexões esgotadas: {text}")),
                    _ => out.bool("auth_required", true),
                }
                return Ok(out);
            }
            // Avisos e a negociação da versão do protocolo: segue lendo.
            b'N' | b'v' | b'K' => {}
            _ => return Err("não responde como Postgres".into()),
        }
    }
    Ok(out)
}

/// Uma mensagem do Postgres: o tipo e o corpo.
fn pg_message(reader: &mut impl Read) -> Result<(u8, Vec<u8>), String> {
    let mut head = [0u8; 5];
    reader.read_exact(&mut head).map_err(io_reason)?;
    let len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
    if !(4..=MAX_MESSAGE).contains(&len) || !head[0].is_ascii_alphabetic() {
        return Err("não responde como Postgres".into());
    }
    let mut body = vec![0u8; len - 4];
    reader.read_exact(&mut body).map_err(io_reason)?;
    Ok((head[0], body))
}

/// Os campos de um ErrorResponse: (código do campo, texto).
fn pg_fields(body: &[u8]) -> Vec<(u8, String)> {
    body.split(|b| *b == 0).filter(|f| !f.is_empty()).map(|f| (f[0], String::from_utf8_lossy(&f[1..]).into_owned())).collect()
}

/// Uma resposta RESP do Redis: `+texto`, `-erro`, `:número` ou o texto de um `$bulk`.
fn resp(reader: &mut impl BufRead) -> Result<Result<String, String>, String> {
    let mut line = String::new();
    reader.take(64 << 10).read_line(&mut line).map_err(io_reason)?;
    if line.is_empty() {
        return Err("o servidor fechou a conexão sem responder".into());
    }
    let line = line.trim_end_matches(['\r', '\n']);
    match line.as_bytes().first() {
        Some(b'+') | Some(b':') => Ok(Ok(line[1..].to_string())),
        Some(b'-') => Ok(Err(line[1..].to_string())),
        Some(b'$') => {
            let n: i64 = line[1..].parse().map_err(|_| "não responde como Redis".to_string())?;
            if n < 0 {
                return Ok(Ok(String::new()));
            }
            let n = n as usize;
            if n > MAX_MESSAGE {
                return Err("resposta grande demais".into());
            }
            let mut body = vec![0u8; n + 2];
            reader.read_exact(&mut body).map_err(io_reason)?;
            body.truncate(n);
            Ok(Ok(String::from_utf8_lossy(&body).into_owned()))
        }
        _ => Err("não responde como Redis".into()),
    }
}

/// Um campo `nome:valor` do texto do `INFO`.
fn info_field<'a>(info: &'a str, name: &str) -> Option<&'a str> {
    info.lines().find_map(|l| l.trim().strip_prefix(name)?.strip_prefix(':'))
}

/// Redis: `PING` e, sem senha, `INFO clients` e `INFO memory`, de uma vez.
fn redis(stream: TcpStream) -> Result<Outcome, String> {
    (&stream).write_all(b"PING\r\nINFO clients\r\nINFO memory\r\n").map_err(io_reason)?;
    let mut reader = BufReader::new(&stream);
    let mut out = Outcome::ok();
    match resp(&mut reader)? {
        Ok(pong) if pong.eq_ignore_ascii_case("PONG") => out.bool("auth_required", false),
        Ok(other) => return Err(format!("respondeu {:?} ao PING", other.chars().take(40).collect::<String>())),
        Err(e) => {
            let word = e.split_whitespace().next().unwrap_or("").to_ascii_uppercase();
            match word.as_str() {
                "NOAUTH" | "WRONGPASS" | "DENIED" | "NOPERM" => out.bool("auth_required", true),
                "LOADING" => out.fail(State::Warning, "carregando os dados do disco"),
                "MASTERDOWN" => out.fail(State::Warning, "réplica sem o primário"),
                "BUSY" => out.fail(State::Critical, "ocupado com um script"),
                _ => out.bool("auth_required", true),
            }
            out.str("answer", &word);
            return Ok(out);
        }
    }
    if let Ok(Ok(clients)) = resp(&mut reader) {
        if let Some(n) = info_field(&clients, "connected_clients").and_then(|v| v.trim().parse::<i64>().ok()) {
            out.int("connections", n);
        }
    }
    if let Ok(Ok(memory)) = resp(&mut reader) {
        if let Some(bytes) = info_field(&memory, "used_memory").and_then(|v| v.trim().parse::<u64>().ok()) {
            out.int("memory_mb", (bytes as f64 / 1_048_576.0).round() as i64);
        }
    }
    Ok(out)
}

/// O documento BSON de `{hello: 1, $db: "admin"}`.
fn hello_bson() -> Vec<u8> {
    let mut doc = Vec::new();
    doc.push(0x10);
    doc.extend_from_slice(b"hello\0");
    doc.extend_from_slice(&1i32.to_le_bytes());
    doc.push(0x02);
    doc.extend_from_slice(b"$db\0");
    doc.extend_from_slice(&6i32.to_le_bytes());
    doc.extend_from_slice(b"admin\0");
    doc.push(0);
    let mut out = ((doc.len() + 4) as i32).to_le_bytes().to_vec();
    out.extend_from_slice(&doc);
    out
}

/// Os campos de primeiro nível de um documento BSON que interessam: os números, os sim/não e
/// os textos.
fn bson_fields(doc: &[u8]) -> Vec<(String, BsonValue)> {
    let mut out = Vec::new();
    let mut at = 4;
    while at < doc.len() {
        let kind = doc[at];
        if kind == 0 {
            break;
        }
        at += 1;
        let Some(end) = doc[at..].iter().position(|b| *b == 0) else { break };
        let name = String::from_utf8_lossy(&doc[at..at + end]).into_owned();
        at += end + 1;
        let i32_at = |at: usize| doc.get(at..at + 4).map(|b| i32::from_le_bytes([b[0], b[1], b[2], b[3]]));
        let (value, size) = match kind {
            0x01 => (doc.get(at..at + 8).map(|b| BsonValue::Number(f64::from_le_bytes(b.try_into().unwrap_or([0; 8])))), 8),
            0x10 => (i32_at(at).map(|n| BsonValue::Number(n as f64)), 4),
            0x12 => (doc.get(at..at + 8).map(|b| BsonValue::Number(i64::from_le_bytes(b.try_into().unwrap_or([0; 8])) as f64)), 8),
            0x08 => (doc.get(at).map(|b| BsonValue::Bool(*b != 0)), 1),
            0x02 => {
                let Some(n) = i32_at(at).filter(|n| *n > 0) else { break };
                let text = doc.get(at + 4..at + 4 + n as usize - 1).map(|b| BsonValue::Text(String::from_utf8_lossy(b).into_owned()));
                (text, 4 + n as usize)
            }
            0x03 | 0x04 => (None, i32_at(at).filter(|n| *n > 0).unwrap_or(i32::MAX) as usize),
            0x07 => (None, 12),
            0x09 | 0x11 => (None, 8),
            0x0A => (None, 0),
            0x05 => (None, i32_at(at).filter(|n| *n >= 0).map(|n| n as usize + 5).unwrap_or(usize::MAX)),
            0x13 => (None, 16),
            _ => break,
        };
        if let Some(v) = value {
            out.push((name, v));
        }
        at = at.saturating_add(size);
    }
    out
}

#[derive(Debug, Clone, PartialEq)]
enum BsonValue {
    Number(f64),
    Bool(bool),
    Text(String),
}

/// MongoDB: `hello` num OP_MSG, e o papel na resposta.
fn mongo(mut stream: TcpStream) -> Result<Outcome, String> {
    let doc = hello_bson();
    let len = 16 + 4 + 1 + doc.len();
    let mut message = Vec::with_capacity(len);
    message.extend_from_slice(&(len as i32).to_le_bytes());
    message.extend_from_slice(&1i32.to_le_bytes());
    message.extend_from_slice(&0i32.to_le_bytes());
    message.extend_from_slice(&2013i32.to_le_bytes());
    message.extend_from_slice(&0u32.to_le_bytes());
    message.push(0);
    message.extend_from_slice(&doc);
    stream.write_all(&message).map_err(io_reason)?;
    let mut head = [0u8; 16];
    stream.read_exact(&mut head).map_err(io_reason)?;
    let total = i32::from_le_bytes([head[0], head[1], head[2], head[3]]) as usize;
    let opcode = i32::from_le_bytes([head[12], head[13], head[14], head[15]]);
    if opcode != 2013 || !(21..=MAX_MESSAGE).contains(&total) {
        return Err("não responde como MongoDB".into());
    }
    let mut body = vec![0u8; total - 16];
    stream.read_exact(&mut body).map_err(io_reason)?;
    if body.get(4) != Some(&0) {
        return Err("não responde como MongoDB".into());
    }
    let fields = bson_fields(&body[5..]);
    let get = |name: &str| fields.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone());
    let yes = |name: &str| matches!(get(name), Some(BsonValue::Bool(true)));
    let mut out = Outcome::ok();
    if !matches!(get("ok"), Some(BsonValue::Number(n)) if n == 1.0) {
        // Respondeu como Mongo (um antigo, sem `hello`): está no ar.
        if let Some(BsonValue::Text(e)) = get("errmsg") {
            out.str("answer", &e);
        }
        return Ok(out);
    }
    let set = matches!(get("setName"), Some(BsonValue::Text(_)));
    let role = if matches!(get("msg"), Some(BsonValue::Text(ref m)) if m == "isdbgrid") {
        "mongos"
    } else if yes("isWritablePrimary") || yes("ismaster") {
        if set { "primary" } else { "standalone" }
    } else if yes("secondary") {
        "secondary"
    } else if yes("arbiterOnly") {
        "arbiter"
    } else {
        out.fail(State::Warning, "membro do replica set sem papel (iniciando ou recuperando)");
        "other"
    };
    out.str("role", role);
    if let Some(BsonValue::Number(n)) = get("maxWireVersion") {
        out.int("wire_version", n as i64);
    }
    Ok(out)
}

/// Um pacote do protocolo do MySQL: o número de sequência e o conteúdo.
fn mysql_packet(reader: &mut impl Read) -> Result<(u8, Vec<u8>), String> {
    let mut head = [0u8; 4];
    reader.read_exact(&mut head).map_err(io_reason)?;
    let len = u32::from_le_bytes([head[0], head[1], head[2], 0]) as usize;
    if len == 0 || len > MAX_MESSAGE {
        return Err("não responde como MySQL".into());
    }
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).map_err(io_reason)?;
    Ok((head[3], body))
}

fn mysql_send(stream: &mut TcpStream, seq: u8, body: &[u8]) -> Result<(), String> {
    let mut packet = (body.len() as u32).to_le_bytes()[..3].to_vec();
    packet.push(seq);
    packet.extend_from_slice(body);
    stream.write_all(&packet).map_err(io_reason)
}

/// O erro de um pacote ERR: o código e a mensagem.
fn mysql_error(body: &[u8]) -> (u16, String) {
    let code = body.get(1..3).map(|b| u16::from_le_bytes([b[0], b[1]])).unwrap_or(0);
    let rest = body.get(3..).unwrap_or(&[]);
    let text = if rest.first() == Some(&b'#') { rest.get(6..).unwrap_or(&[]) } else { rest };
    (code, String::from_utf8_lossy(text).into_owned())
}

/// O que um erro do MySQL diz do servidor.
fn mysql_verdict(out: &mut Outcome, code: u16, text: &str) {
    out.int("answer", code as i64);
    match code {
        1040 => out.fail(State::Warning, format!("conexões esgotadas: {text}")),
        1129 => out.fail(State::Critical, format!("a máquina do coletor está bloqueada (max_connect_errors): {text}")),
        _ => out.bool("auth_required", true),
    }
}

/// MySQL e MariaDB: a saudação, e uma entrada sem senha do usuário `vigia-coletor` até a
/// resposta (o acesso negado, em geral), para o servidor não contar a conexão como erro.
fn mysql(mut stream: TcpStream) -> Result<Outcome, String> {
    let (_, greeting) = mysql_packet(&mut stream)?;
    let mut out = Outcome::ok();
    match greeting.first() {
        Some(0xff) => {
            let (code, text) = mysql_error(&greeting);
            mysql_verdict(&mut out, code, &text);
            return Ok(out);
        }
        Some(10) => {}
        _ => return Err("não responde como MySQL".into()),
    }
    let end = greeting[1..].iter().position(|b| *b == 0).ok_or("não responde como MySQL")? + 1;
    out.str("version", &String::from_utf8_lossy(&greeting[1..end]));
    // id da conexão (4), 8 bytes do desafio, 1 de enchimento, e as capacidades baixas.
    let low = greeting.get(end + 14..end + 16).map(|b| u16::from_le_bytes([b[0], b[1]]) as u32).unwrap_or(0);
    let high = greeting.get(end + 19..end + 21).map(|b| u16::from_le_bytes([b[0], b[1]]) as u32).unwrap_or(0);
    let server = low | (high << 16);
    const LONG_PASSWORD: u32 = 0x1;
    const PROTOCOL_41: u32 = 0x200;
    const SECURE_CONNECTION: u32 = 0x8000;
    const PLUGIN_AUTH: u32 = 0x80000;
    let caps = LONG_PASSWORD | PROTOCOL_41 | SECURE_CONNECTION | (server & PLUGIN_AUTH);
    let mut answer = Vec::new();
    answer.extend_from_slice(&caps.to_le_bytes());
    answer.extend_from_slice(&(16u32 << 20).to_le_bytes());
    answer.push(33);
    answer.extend_from_slice(&[0u8; 23]);
    answer.extend_from_slice(b"vigia-coletor\0");
    answer.push(0);
    if caps & PLUGIN_AUTH != 0 {
        answer.extend_from_slice(b"mysql_native_password\0");
    }
    let mut seq = 1u8;
    mysql_send(&mut stream, seq, &answer)?;
    for _ in 0..4 {
        let (got, body) = mysql_packet(&mut stream)?;
        seq = got.wrapping_add(1);
        match body.first() {
            Some(0x00) => {
                // Entrou (um usuário sem senha): sai com COM_QUIT.
                out.bool("auth_required", false);
                let _ = mysql_send(&mut stream, 0, &[0x01]);
                return Ok(out);
            }
            Some(0xff) => {
                let (code, text) = mysql_error(&body);
                mysql_verdict(&mut out, code, &text);
                return Ok(out);
            }
            // Outro método de entrada, ou mais dados dele: a senha vazia.
            Some(0xfe) => mysql_send(&mut stream, seq, &[])?,
            Some(0x01) if body.get(1) == Some(&0x03) => {}
            Some(0x01) => mysql_send(&mut stream, seq, &[0])?,
            _ => return Err("não responde como MySQL".into()),
        }
    }
    out.bool("auth_required", true);
    Ok(out)
}

/// MinIO: `GET /minio/health/live`.
fn minio(address: &str, deadline: Instant) -> Result<Outcome, String> {
    let left = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()).ok_or("timeout")?;
    let agent = ureq::AgentBuilder::new().redirects(0).timeout(left).user_agent(concat!("vigia-coletor/", env!("CARGO_PKG_VERSION"), " (verificacao)")).build();
    match agent.get(&format!("http://{address}/minio/health/live")).call() {
        Ok(_) => Ok(Outcome::ok()),
        Err(ureq::Error::Status(code, _)) => Ok(Outcome::critical(format!("status {code}"))),
        // Sem conexão: o próximo endereço (a porta publicada) pode atender.
        Err(ureq::Error::Transport(t)) if t.kind() == ureq::ErrorKind::ConnectionFailed => Err("conexão recusada".into()),
        Err(ureq::Error::Transport(t)) if t.kind() == ureq::ErrorKind::Io && t.to_string().contains("timed out") => Ok(Outcome::critical("timeout")),
        Err(ureq::Error::Transport(t)) => Ok(Outcome::critical(format!("erro de rede: {}", t.to_string().chars().take(80).collect::<String>()))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    /// Um servidor de uma conexão só: lê o que chega e responde o que `answer` disser a cada
    /// leitura (vazio: não responde a essa). Devolve a porta e o que ele leu.
    fn server(answers: Vec<Vec<u8>>) -> (String, std::thread::JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let handle = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut read = Vec::new();
            for (i, answer) in answers.into_iter().enumerate() {
                // O MySQL fala primeiro: a primeira resposta vai antes de ler.
                if i > 0 || answer.first() != Some(&b'!') {
                    let mut buf = [0u8; 4096];
                    if let Ok(n) = s.read(&mut buf) {
                        read.extend_from_slice(&buf[..n]);
                    }
                }
                let answer = if answer.first() == Some(&b'!') { answer[1..].to_vec() } else { answer };
                if !answer.is_empty() {
                    s.write_all(&answer).unwrap();
                }
            }
            let mut buf = [0u8; 256];
            if let Ok(n) = s.read(&mut buf) {
                read.extend_from_slice(&buf[..n]);
            }
            read
        });
        (address, handle)
    }

    fn pg(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![kind];
        out.extend_from_slice(&((body.len() + 4) as u32).to_be_bytes());
        out.extend_from_slice(body);
        out
    }

    fn probe1(engine: Engine, address: &str) -> Outcome {
        probe(engine, &[address.to_string()], Duration::from_secs(3))
    }

    #[test]
    fn engines_by_image_port_and_target() {
        for (image, engine) in [("postgres:16", Some(Engine::Postgres)), ("pgvector/pgvector:pg16", Some(Engine::Postgres)), ("docker.io/bitnami/postgresql:15", Some(Engine::Postgres)),
                                ("redis:7-alpine", Some(Engine::Redis)), ("valkey/valkey:8", Some(Engine::Redis)), ("mongo:7@sha256:abc", Some(Engine::Mongo)),
                                ("mariadb:11", Some(Engine::Mysql)), ("mysql:8.4", Some(Engine::Mysql)), ("quay.io/minio/minio:latest", Some(Engine::Minio)),
                                ("ghcr.io/exemplo/api:1", None), ("redis-commander", None)] {
            assert_eq!(Engine::of_image(image), engine, "{image}");
        }
        assert_eq!((Engine::of_port(5432), Engine::of_port(9000), Engine::of_port(8080)), (Some(Engine::Postgres), None, None));
        assert_eq!(split_target("postgres://db.local"), Some((Engine::Postgres, "db.local:5432".into())));
        assert_eq!(split_target("mariadb://10.0.0.5:3307/"), Some((Engine::Mysql, "10.0.0.5:3307".into())));
        assert_eq!(split_target("redis://[::1]:6380"), Some((Engine::Redis, "[::1]:6380".into())));
        assert_eq!(split_target("oracle://x"), None);
        assert_eq!(split_target("redis://user@x"), None);
        assert_eq!(split_target("db.local:5432"), None);
    }

    #[test]
    fn postgres_asking_a_password_is_alive_and_starting_up_is_not() {
        let (address, s) = server(vec![pg(b'R', &10u32.to_be_bytes())]);
        let out = probe1(Engine::Postgres, &address);
        assert_eq!((out.state, out.field("auth_required"), out.field("engine")), (State::Ok, Some("true"), Some("\"postgres\"")));
        let read = s.join().unwrap();
        assert!(read.windows(9).any(|w| w == b"postgres\0") && read[4..8] == 196_608u32.to_be_bytes());
        let mut e = b"SFATAL\0VFATAL\0C57P03\0Mthe database system is starting up\0".to_vec();
        e.push(0);
        let (address, s) = server(vec![pg(b'E', &e)]);
        let out = probe1(Engine::Postgres, &address);
        assert_eq!((out.state, out.reason.as_str()), (State::Critical, "não aceita conexões: the database system is starting up"));
        s.join().unwrap();
        let mut e = b"SFATAL\0C28P01\0Mpassword authentication failed\0".to_vec();
        e.push(0);
        let (address, s) = server(vec![pg(b'E', &e)]);
        assert_eq!(probe1(Engine::Postgres, &address).state, State::Ok);
        s.join().unwrap();
    }

    #[test]
    fn postgres_without_a_password_says_its_version_and_leaves_with_terminate() {
        let mut answer = pg(b'R', &0u32.to_be_bytes());
        answer.extend(pg(b'S', b"server_version\x0016.4\0"));
        answer.extend(pg(b'K', &[0; 8]));
        answer.extend(pg(b'Z', b"I"));
        let (address, s) = server(vec![answer]);
        let out = probe1(Engine::Postgres, &address);
        assert_eq!((out.state, out.field("auth_required"), out.field("version")), (State::Ok, Some("false"), Some("\"16.4\"")));
        assert!(s.join().unwrap().ends_with(&[b'X', 0, 0, 0, 4]));
    }

    #[test]
    fn redis_without_a_password_says_connections_and_memory() {
        let info_clients = "# Clients\r\nconnected_clients:7\r\nblocked_clients:0\r\n";
        let info_memory = "# Memory\r\nused_memory:15728640\r\nused_memory_human:15.00M\r\n";
        let answer = format!("+PONG\r\n${}\r\n{info_clients}\r\n${}\r\n{info_memory}\r\n", info_clients.len(), info_memory.len());
        let (address, s) = server(vec![answer.into_bytes()]);
        let out = probe1(Engine::Redis, &address);
        assert_eq!((out.state, out.field("auth_required"), out.field("connections"), out.field("memory_mb")), (State::Ok, Some("false"), Some("7"), Some("15")));
        assert_eq!(s.join().unwrap(), b"PING\r\nINFO clients\r\nINFO memory\r\n");
        let (address, s) = server(vec![b"-NOAUTH Authentication required.\r\n-NOAUTH x\r\n-NOAUTH x\r\n".to_vec()]);
        let out = probe1(Engine::Redis, &address);
        assert_eq!((out.state, out.field("auth_required"), out.field("connections")), (State::Ok, Some("true"), None));
        s.join().unwrap();
        let (address, s) = server(vec![b"-LOADING Redis is loading the dataset in memory\r\n".to_vec()]);
        assert_eq!(probe1(Engine::Redis, &address).state, State::Warning);
        s.join().unwrap();
        let (address, s) = server(vec![b"HTTP/1.1 400 Bad Request\r\n\r\n".to_vec()]);
        assert_eq!(probe1(Engine::Redis, &address).state, State::Critical);
        s.join().unwrap();
    }

    /// A resposta de um MongoDB 7 a `hello`, num OP_MSG.
    fn mongo_reply(fields: &[(&str, u8, Vec<u8>)]) -> Vec<u8> {
        let mut doc = Vec::new();
        for (name, kind, value) in fields {
            doc.push(*kind);
            doc.extend_from_slice(name.as_bytes());
            doc.push(0);
            doc.extend_from_slice(value);
        }
        doc.push(0);
        let mut bson = ((doc.len() + 4) as i32).to_le_bytes().to_vec();
        bson.extend(doc);
        let len = 16 + 5 + bson.len();
        let mut out = (len as i32).to_le_bytes().to_vec();
        out.extend_from_slice(&7i32.to_le_bytes());
        out.extend_from_slice(&1i32.to_le_bytes());
        out.extend_from_slice(&2013i32.to_le_bytes());
        out.extend_from_slice(&[0, 0, 0, 0, 0]);
        out.extend(bson);
        out
    }

    #[test]
    fn mongo_says_hello_and_its_role() {
        let text = |t: &str| { let mut v = ((t.len() + 1) as i32).to_le_bytes().to_vec(); v.extend_from_slice(t.as_bytes()); v.push(0); v };
        let sub = { let mut v = 5i32.to_le_bytes().to_vec(); v.push(0); v };
        let reply = mongo_reply(&[("isWritablePrimary", 0x08, vec![1]), ("topologyVersion", 0x03, sub), ("setName", 0x02, text("rs0")),
                                  ("maxWireVersion", 0x10, 21i32.to_le_bytes().to_vec()), ("localTime", 0x09, vec![0; 8]), ("ok", 0x01, 1f64.to_le_bytes().to_vec())]);
        let (address, s) = server(vec![reply]);
        let out = probe1(Engine::Mongo, &address);
        assert_eq!((out.state, out.field("role"), out.field("wire_version"), out.field("engine")), (State::Ok, Some("\"primary\""), Some("21"), Some("\"mongodb\"")));
        let read = s.join().unwrap();
        assert_eq!(i32::from_le_bytes([read[12], read[13], read[14], read[15]]), 2013);
        assert!(read.windows(6).any(|w| w == b"hello\0") && read.windows(6).any(|w| w == b"admin\0"));
        let reply = mongo_reply(&[("isWritablePrimary", 0x08, vec![0]), ("secondary", 0x08, vec![0]), ("setName", 0x02, text("rs0")), ("ok", 0x01, 1f64.to_le_bytes().to_vec())]);
        let (address, s) = server(vec![reply]);
        assert_eq!(probe1(Engine::Mongo, &address).state, State::Warning, "recovering");
        s.join().unwrap();
    }

    fn mysql_reply(seq: u8, body: &[u8]) -> Vec<u8> {
        let mut out = (body.len() as u32).to_le_bytes()[..3].to_vec();
        out.push(seq);
        out.extend_from_slice(body);
        out
    }

    fn greeting() -> Vec<u8> {
        let mut g = vec![10];
        g.extend_from_slice(b"11.4.2-MariaDB\0");
        g.extend_from_slice(&[1, 0, 0, 0]);
        g.extend_from_slice(b"abcdefgh");
        g.push(0);
        g.extend_from_slice(&0xf7feu16.to_le_bytes());
        g.push(45);
        g.extend_from_slice(&2u16.to_le_bytes());
        g.extend_from_slice(&0x81bfu16.to_le_bytes());
        g.push(21);
        g.extend_from_slice(&[0; 10]);
        g.extend_from_slice(b"ijklmnopqrst\0");
        g.extend_from_slice(b"mysql_native_password\0");
        g
    }

    #[test]
    fn mysql_goes_as_far_as_access_denied_so_the_host_is_never_blocked() {
        let mut denied = vec![0xff];
        denied.extend_from_slice(&1045u16.to_le_bytes());
        denied.extend_from_slice(b"#28000Access denied for user 'vigia-coletor'@'172.18.0.1' (using password: NO)");
        let mut first = vec![b'!'];
        first.extend(mysql_reply(0, &greeting()));
        let (address, s) = server(vec![first, mysql_reply(2, &denied)]);
        let out = probe1(Engine::Mysql, &address);
        assert_eq!((out.state, out.field("auth_required"), out.field("version"), out.field("answer")), (State::Ok, Some("true"), Some("\"11.4.2-MariaDB\""), Some("1045")));
        let read = s.join().unwrap();
        assert_eq!(read[3], 1, "the answer to the greeting is packet 1");
        assert!(read.windows(14).any(|w| w == b"vigia-coletor\0") && read.windows(22).any(|w| w == b"mysql_native_password\0"));
        // Um usuário sem senha que entra: sai com COM_QUIT.
        let mut first = vec![b'!'];
        first.extend(mysql_reply(0, &greeting()));
        let (address, s) = server(vec![first, mysql_reply(2, &[0, 0, 0, 2, 0, 0, 0])]);
        assert_eq!(probe1(Engine::Mysql, &address).field("auth_required"), Some("false"));
        assert!(s.join().unwrap().ends_with(&[1, 0, 0, 0, 1]));
        // Bloqueado pelo servidor já na saudação.
        let mut blocked = vec![0xff];
        blocked.extend_from_slice(&1129u16.to_le_bytes());
        blocked.extend_from_slice(b"Host '172.18.0.1' is blocked because of many connection errors");
        let mut first = vec![b'!'];
        first.extend(mysql_reply(0, &blocked));
        let (address, s) = server(vec![first]);
        assert_eq!(probe1(Engine::Mysql, &address).state, State::Critical);
        s.join().unwrap();
    }

    #[test]
    fn minio_answers_its_health_and_a_closed_port_is_critical() {
        let (address, s) = server(vec![b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()]);
        let out = probe1(Engine::Minio, &address);
        assert_eq!(out.state, State::Ok);
        assert!(String::from_utf8(s.join().unwrap()).unwrap().starts_with("GET /minio/health/live HTTP/1.1"));
        let out = super::super::probe_closed_port(|port| probe1(Engine::Redis, &format!("127.0.0.1:{port}")), |o| o.reason == "conexão recusada");
        assert_eq!((out.state, out.reason.as_str()), (State::Critical, "conexão recusada"));
        // O primeiro endereço que conecta: o do contêiner fora, a porta publicada atende.
        let (address, s) = server(vec![b"+PONG\r\n$0\r\n\r\n$0\r\n\r\n".to_vec()]);
        let closed = { let l = TcpListener::bind("127.0.0.1:0").unwrap(); l.local_addr().unwrap().to_string() };
        assert_eq!(probe(Engine::Redis, &[closed, address], Duration::from_secs(3)).state, State::Ok);
        s.join().unwrap();
    }
}
