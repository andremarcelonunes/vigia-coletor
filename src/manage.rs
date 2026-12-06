//! A gestão de longe. O coletor só abre conexões de saída: de tempos em tempos ele se
//! apresenta ao vigia, diz como está, e recebe de volta o que deve fazer. O que é da máquina
//! (onde o vigia está, quem o coletor é, onde grava, e o que ela deixa ser decidido de
//! longe) fica no arquivo dela e não é aceito de lá.

use crate::config::{self, Config, Remote};
use crate::json::Object;
use crate::run::{self, Running};
use crate::sink::Sink;
use std::sync::atomic::Ordering;
use std::sync::Arc;

/// O que o vigia respondeu a um coletor que se apresentou: a versão que ele deve rodar e,
/// quando não é a que ele roda, a configuração.
#[derive(Debug, PartialEq, Eq)]
pub struct Told {
    pub version: u64,
    pub config: Option<String>,
    /// A versão do programa que o vigia oferece, se oferece alguma.
    pub program: Option<String>,
}

/// O programa que o vigia entrega: os bytes, o SHA-256 que ele diz que têm, e a assinatura
/// da chave de lançamento que veio com eles (vazia, se não veio nenhuma).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program {
    pub bytes: Vec<u8>,
    pub sha256: String,
    pub signature: Vec<u8>,
}

/// A porta por onde o coletor se apresenta.
pub trait Control: Send + Sync {
    fn sync(&self, name: &str, key: &str, status: &str) -> Result<Told, String>;
    /// O programa do coletor para este sistema.
    fn program(&self, name: &str, key: &str, system: &str, arch: &str) -> Result<Program, String>;
}

/// O sistema e a arquitetura desta máquina, como os arquivos de uma versão os nomeiam.
pub fn platform() -> (&'static str, &'static str) {
    let arch = match std::env::consts::ARCH {
        "aarch64" => "arm64",
        other => other,
    };
    (std::env::consts::OS, arch)
}

/// Põe o programa recebido no lugar do que está rodando. Antes, confere nesta ordem: que a
/// assinatura é da chave de lançamento (`key`), que os bytes são os que o vigia disse, e que o
/// arquivo roda e é a versão pedida. Um programa que não é de quem lança o coletor, ou que não
/// sobe, não toma o lugar de um que funciona.
///
/// Onde: quando o arquivo em uso pode ser trocado (uma instalação à mão, em `/usr/local/bin`),
/// no lugar dele, como sempre. Quando não pode (o do pacote, de `root`, em `/usr/bin`), ou
/// quando ele mesmo já é uma versão de `<dir>/program/`, ali, com `current` apontando para o
/// novo: o instalado passa o bastão a ele ao subir (`program::hand_over`).
pub fn replace(exe: &std::path::Path, dir: &std::path::Path, program: &Program, key: &[u8; 32], version: &str) -> Result<(), String> {
    use sha2::{Digest, Sha256};
    crate::chave_de_lancamento::confere(key, &program.bytes, &program.signature)?;
    let bytes = program.bytes.as_slice();
    let got: String = Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect();
    if !got.eq_ignore_ascii_case(program.sha256.trim()) {
        return Err(format!("what arrived is not what vigia said it sent (SHA-256 {got})"));
    }
    let name = exe.file_name().and_then(|n| n.to_str()).ok_or("the path of the program cannot be read")?;
    let beside = exe.with_file_name(if cfg!(windows) { format!("{name}.new.exe") } else { format!("{name}.new") });
    let undo = |why: String| {
        let _ = std::fs::remove_file(&beside);
        Err(why)
    };
    // No lugar só o que não é de `program/`, não está só para leitura, e ao lado do qual se escreve.
    let canonical = |p: &std::path::Path| p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
    let handed = canonical(exe).starts_with(canonical(&dir.join(crate::program::DIR)));
    let read_only = std::fs::metadata(exe).map(|m| m.permissions().readonly()).unwrap_or(false);
    if handed || read_only || crate::program::write_program(&beside, bytes).is_err() {
        let _ = std::fs::remove_file(&beside);
        if !crate::program::HANDS_OVER {
            return Err(format!("{} cannot be written, and handing over to a program kept elsewhere is not done on this system yet", exe.display()));
        }
        return crate::program::install(dir, bytes, &program.signature, version).map(|_| ());
    }
    if let Err(e) = crate::program::says(&beside, version) {
        return undo(e);
    }
    // No Windows o programa em uso não pode ser sobrescrito, mas pode mudar de nome.
    if cfg!(windows) {
        let old = exe.with_file_name(format!("{name}.old"));
        let _ = std::fs::remove_file(&old);
        if let Err(e) = std::fs::rename(exe, &old) {
            return undo(format!("the current program could not be moved aside: {e}"));
        }
    }
    if let Err(e) = std::fs::rename(&beside, exe) {
        return undo(format!("the new program could not take the place of the current one: {e}"));
    }
    Ok(())
}

/// Onde fica guardado o que foi dito por último, para o coletor subir com isso mesmo sem o vigia.
pub const STATE: &str = "remote.conf";

fn setting(line: &str) -> Option<&str> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    Some(line.split('=').next().unwrap_or("").trim())
}

fn of_the_machine(key: &str) -> bool {
    // `apm.allow_remote` deixa o coletor ler métricas fora desta máquina: só ela o diz.
    matches!(key, "vigia" | "name" | "dir" | "log" | "proxy" | "ca_file" | "apm.allow_remote") || key.starts_with("collector.")
}

/// Por que o que veio de longe não é aceito, se não é.
pub fn refusal(told: &str, remote: &Remote) -> Option<String> {
    for key in told.lines().filter_map(setting) {
        if of_the_machine(key) {
            return Some(format!("`{key}` is for this machine's own file to say, and was told from afar"));
        }
        if key.starts_with("exec.") && !remote.allow_exec {
            return Some(format!("`{key}`: running commands is not allowed from afar on this machine (it takes `collector.allow = exec` in its own file)"));
        }
        // O log de eventos do Windows é da máquina, como os arquivos dela.
        if (key.starts_with("file.") || key.starts_with("winlog.") || key.ends_with("_file") || key == "snmp.mibs_dir") && !remote.allow_file {
            return Some(format!("`{key}`: reading files is not allowed from afar on this machine (it takes `collector.allow = file` in its own file)"));
        }
    }
    None
}

/// A configuração que vale: o que é da máquina, do arquivo dela, e as entradas, de longe.
/// As entradas do arquivo da máquina só valem enquanto nada foi dito de longe.
pub fn effective(local: &str, told: &str) -> String {
    let said: Vec<&str> = told.lines().filter_map(setting).collect();
    let mut out = String::new();
    for line in local.lines() {
        if let Some(key) = setting(line) {
            // Os nomes das traps, o certificado e o token do Kubernetes são arquivos da máquina: ficam, se de longe não veio outro.
            // E os segredos de uma ferramenta lida pela API (`pull.1.token_file`), quando de longe
            // veio essa mesma ferramenta, e não o arquivo: o segredo fica na máquina.
            // O mesmo para a senha de uma verificação (`check.1.password_file`).
            let pull_secret = ["pull.", "check."].iter().any(|kind| key.strip_prefix(kind).and_then(|r| r.split_once('.'))
                .filter(|(_, field)| field.ends_with("_file"))
                .is_some_and(|(n, _)| said.iter().any(|s| s.strip_prefix(kind).and_then(|r| r.split_once('.')).is_some_and(|(m, _)| m == n))));
            if of_the_machine(key) || ((pull_secret || matches!(key, "snmp.names_file" | "snmp.mibs_dir" | "tls.cert_file" | "tls.key_file" | "tls.client_ca_file" | "kubernetes.token_file" | "kubernetes.ca_file")) && !said.contains(&key)) {
                out.push_str(line.trim());
                out.push('\n');
            }
        }
    }
    out.push_str(told);
    out
}

/// O padrão de um coletor gerido que ainda não ouviu nada de longe e cujo arquivo da máquina
/// não tem entradas: o sinal de vida, as medidas da máquina e a descoberta da rede dada (a da
/// rota padrão, quando se soube inferi-la), escritos como a tela os escreveria. `None` quando
/// o coletor não é gerido ou o arquivo da máquina já diz alguma entrada.
pub fn defaults(local: &str, network: Option<&str>) -> Option<String> {
    let keys: Vec<&str> = local.lines().filter_map(setting).collect();
    if !keys.iter().any(|k| matches!(*k, "collector.key" | "collector.key_file")) || !keys.iter().all(|k| of_the_machine(k)) {
        return None;
    }
    let mut out = String::from("heartbeat.every = 30\n");
    // As medidas (e a ficha, que vem com elas) existem no Linux, no macOS e no Windows.
    if cfg!(any(target_os = "linux", target_os = "macos", windows)) {
        out.push_str("host_metrics.every = 60\nhost_metrics.source = observacao\n");
    }
    // A descoberta, no Linux, no macOS e no Windows, quando a rede se inferiu.
    if cfg!(any(target_os = "linux", target_os = "macos", windows)) {
        if let Some(network) = network {
            out.push_str(&format!("discovery.network = {network}\ndiscovery.every = 300\ndiscovery.source = observacao\n"));
        }
    }
    Some(out)
}

/// A frase do log que diz o que o padrão roda.
fn defaults_said(network: Option<&str>) -> String {
    let host = if cfg!(any(target_os = "linux", target_os = "macos", windows)) { "host metrics" } else { "the heartbeat" };
    let what = match network {
        _ if !cfg!(any(target_os = "linux", target_os = "macos", windows)) => host.to_string(),
        Some(network) => format!("{host} and discovery of {network}"),
        None => format!("{host}; no discovery, as the network of the default route could not be inferred"),
    };
    format!("running the defaults until told otherwise: {what}")
}

/// A rede da rota padrão, onde se sabe descobrir.
fn default_network() -> Option<String> {
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    return crate::discovery::default_network();
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    None
}

/// Acrescenta à configuração os nomes das traps tirados das MIBs do diretório dado: quantos
/// arquivos foram lidos, quantas notificações achadas, quantos nomes acrescentados.
pub fn finish(config: &mut Config) -> Result<Option<(usize, usize, usize)>, String> {
    let Some(dir) = config.mibs_dir.clone() else { return Ok(None) };
    let entries = std::fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    // Um arquivo que não se lê é pulado.
    let texts: Vec<String> = entries.flatten().filter(|e| e.metadata().map(|m| m.is_file() && m.len() < 8 << 20).unwrap_or(false)).take(5000).filter_map(|e| std::fs::read(e.path()).ok()).map(|b| String::from_utf8_lossy(&b).into_owned()).collect();
    let catalog = crate::mib::read(&texts);
    let added = config.name_from_mibs(&catalog.notifications);
    config.objects = catalog.objects;
    Ok(Some((texts.len(), catalog.notifications.len(), added)))
}

/// Escreve um arquivo que só o dono lê: o que vem de longe pode ter senhas da rede.
fn write_private(path: &std::path::Path, text: &str) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)?.write_all(text.as_bytes())
}

type Read = Box<dyn Fn(&str) -> Option<String> + Send>;
type Log = Arc<dyn Fn(&str) + Send + Sync>;

/// Se o que veio de longe não traz entrada nenhuma: nenhuma chave fora as da máquina, `site`,
/// `heartbeat.*` e comentários. Um texto vazio, ou só `site = x`, não diz nada.
fn says_nothing(told: &str) -> bool {
    told.lines().filter_map(setting).all(|k| of_the_machine(k) || k == "site" || k.starts_with("heartbeat."))
}

/// O que vem de longe, com o padrão acrescentado quando a versão não traz entrada nenhuma
/// (e o arquivo da máquina também não). O `site` dito de longe fica.
fn told_or_defaults(local: &str, told: &str, infer: &dyn Fn() -> Option<String>, log: &Log) -> String {
    if !says_nothing(told) {
        return told.to_string();
    }
    let network = defaults(local, None).and_then(|_| infer());
    let Some(lines) = defaults(local, network.as_deref()) else { return told.to_string() };
    let beat = told.lines().filter_map(setting).any(|k| k.starts_with("heartbeat."));
    let mut out = told.to_string();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    for line in lines.lines().filter(|l| !(beat && l.starts_with("heartbeat."))) {
        out.push_str(line);
        out.push('\n');
    }
    log(&defaults_said(network.as_deref()));
    out
}

fn build(local: &str, told: &str, remote: &Remote, read: &Read, infer: &dyn Fn() -> Option<String>, log: &Log) -> Result<Config, String> {
    if let Some(why) = refusal(told, remote) {
        return Err(why);
    }
    let text = told_or_defaults(local, told, infer, log);
    let mut config = config::parse(&effective(local, &text), &**read).map_err(|e| e.to_string())?;
    finish(&mut config)?;
    Ok(config)
}

/// O coletor no ar, com o que ele roda agora e de onde isso veio.
pub struct Manager {
    local: String,
    read: Read,
    sink: Arc<dyn Sink>,
    control: Arc<dyn Control>,
    log: Log,
    config: Config,
    running: Option<Running>,
    applied: u64,
    /// A versão que não pôde ser aplicada: não é tentada de novo, só dita ao vigia.
    failed: u64,
    error: String,
    said: String,
    /// O que já tinha sido contado antes da última troca de configuração.
    before: [u64; 3],
    /// Onde está o programa em uso, quando ele pode ser trocado; a versão que rodava quando
    /// subiu; a que não pôde ser posta no lugar, e por quê; e se já foi trocado.
    exe: Option<std::path::PathBuf>,
    running_version: String,
    failed_program: String,
    program_error: String,
    replaced: bool,
}

impl Manager {
    /// Sobe o coletor com o arquivo da máquina e, se ele é gerido de longe e já ouviu algo,
    /// com o que ouviu por último.
    pub fn start(local: &str, read: Read, sink: Arc<dyn Sink>, control: Arc<dyn Control>, log: Log) -> Result<Manager, String> {
        Manager::begin(local, read, sink, control, log, &default_network)
    }

    /// Como `start`, com quem infere a rede do padrão dado à parte (nos testes, nenhuma: o
    /// teste não sai descobrindo a rede da máquina em que roda).
    fn begin(local: &str, read: Read, sink: Arc<dyn Sink>, control: Arc<dyn Control>, log: Log, infer: &dyn Fn() -> Option<String>) -> Result<Manager, String> {
        let mut config = config::parse(local, &*read).map_err(|e| e.to_string())?;
        let mut applied = 0;
        if let Some(remote) = config.remote.clone() {
            if let Ok(saved) = std::fs::read_to_string(config.dir.join(STATE)) {
                let (first, told) = saved.split_once('\n').unwrap_or((&saved, ""));
                match first.strip_prefix("# version ").and_then(|v| v.trim().parse::<u64>().ok()) {
                    Some(version) => match build(local, told, &remote, &read, infer, &log) {
                        Ok(kept) => (config, applied) = (kept, version),
                        Err(e) => log(&format!("what was last told from afar (version {version}) is not used: {e}")),
                    },
                    None => log("the file of what was last told from afar is not one the collector wrote; it is not used"),
                }
            }
        }
        // Gerido, sem nada ouvido de longe e sem entradas na máquina: roda o padrão até ser dito
        // outra coisa. A primeira versão que chegar vale sozinha (`apply` parte do arquivo da máquina).
        if applied == 0 && config.remote.is_some() {
            let network = defaults(local, None).and_then(|_| infer());
            if let Some(lines) = defaults(local, network.as_deref()) {
                match config::parse(&effective(local, &lines), &*read) {
                    Ok(defaulted) => {
                        config = defaulted;
                        log(&defaults_said(network.as_deref()));
                    }
                    Err(e) => log(&format!("the defaults could not be used: {e}")),
                }
            }
        }
        if applied == 0 {
            finish(&mut config)?;
        }
        let running = run::start(&config, sink.clone(), log.clone()).map_err(|e| format!("could not start: {e}"))?;
        Ok(Manager { local: local.to_string(), read, sink, control, log, config, running: Some(running), applied, failed: 0, error: String::new(), said: String::new(), before: [0; 3], exe: None, running_version: env!("CARGO_PKG_VERSION").to_string(), failed_program: String::new(), program_error: String::new(), replaced: false })
    }

    /// Diz onde está o programa em uso, para ele poder ser trocado quando o vigia oferecer
    /// outro e a máquina deixar. `version` é a que este programa diz ter.
    pub fn updates(&mut self, exe: std::path::PathBuf, version: &str) {
        self.exe = Some(exe);
        self.running_version = version.to_string();
    }

    /// O programa foi trocado: quem o roda deve subir de novo, para passar ao novo.
    pub fn replaced(&self) -> bool {
        self.replaced
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn running(&self) -> Option<&Running> {
        self.running.as_ref()
    }

    /// A versão do que foi dito de longe que o coletor roda; 0 é o arquivo da máquina.
    pub fn applied(&self) -> u64 {
        self.applied
    }

    /// Por que a versão mais nova não foi aplicada, se não foi.
    pub fn error(&self) -> &str {
        &self.error
    }

    fn counted(&self) -> [u64; 4] {
        let mut now = [self.before[0], self.before[1], self.before[2], 0];
        if let Some(r) = &self.running {
            let (dropped, pending) = r.queue();
            now[0] += r.stats.received.load(Ordering::Relaxed);
            now[1] += r.stats.sent.load(Ordering::Relaxed);
            now[2] += dropped;
            now[3] = pending;
        }
        now
    }

    /// Como o coletor está, como o diz ao vigia.
    pub fn status(&self) -> String {
        let [received, sent, dropped, queued] = self.counted();
        let mut o = Object::new();
        o.str("app_version", env!("CARGO_PKG_VERSION")).uint("applied", self.applied);
        // O APM que não serve (o Beyla sem resposta, o perfilador calado) vai junto: é o campo
        // que o vigia guarda e mostra em `GET /collectors`.
        let apm = self.running.as_ref().and_then(|r| r.apm_health.as_ref()).and_then(|h| h.problem(std::time::Instant::now())).unwrap_or_default();
        let error = [self.error.as_str(), self.program_error.as_str(), apm.as_str()].iter().filter(|e| !e.is_empty()).copied().collect::<Vec<_>>().join("; ");
        if !error.is_empty() {
            o.str("error", &error);
        }
        o.uint("received", received).uint("sent", sent).uint("dropped", dropped).uint("queued_bytes", queued);
        o.finish()
    }

    /// Sem ser gerido de longe, mas com `apm.*`: diz ao vigia como está, com a chave do APM (a
    /// mesma com que pergunta pelos perfis), e não faz nada do que ele responder. Assim o estado
    /// do Beyla e do perfilador aparece em `GET /collectors` também num coletor de APM avulso.
    pub fn report_apm(&mut self) {
        if self.config.remote.is_some() {
            return;
        }
        let Some(key) = self.config.apm.as_ref().map(|a| a.input.key.clone()).filter(|k| !k.is_empty()) else { return };
        match self.control.sync(&self.config.name, &key, &self.status()) {
            Ok(_) => {
                if !self.said.is_empty() {
                    (self.log)("apm: reporting in to vigia again");
                    self.said.clear();
                }
            }
            Err(e) => {
                if self.said != e {
                    (self.log)(&format!("apm: the state of Beyla and the profiler could not be reported to vigia ({e}); is the collector registered there with the apm key?"));
                    self.said = e;
                }
            }
        }
    }

    /// Apresenta-se ao vigia uma vez e, se ele disser outra coisa a fazer, passa a fazê-la.
    /// Quem não é gerido de longe não faz nada aqui.
    pub fn sync(&mut self) {
        let Some(remote) = self.config.remote.clone() else { return };
        let told = match self.control.sync(&self.config.name, &remote.key, &self.status()) {
            Ok(told) => told,
            Err(e) => {
                // Uma vez por motivo, e não a cada tentativa.
                if self.said != e {
                    (self.log)(&format!("could not report in to vigia: {e}"));
                    self.said = e;
                }
                return;
            }
        };
        if !self.said.is_empty() {
            (self.log)("reporting in to vigia again");
            self.said.clear();
        }
        self.update(told.program.as_deref(), &remote);
        let Some(text) = told.config else { return };
        if told.version == self.applied || told.version == self.failed {
            return;
        }
        match self.apply(told.version, &text, &remote) {
            Ok(()) => {
                self.error.clear();
                (self.log)(&format!("now doing what was told from afar, version {}", told.version));
            }
            Err(e) => {
                self.failed = told.version;
                self.error = format!("version {}: {e}", told.version);
                (self.log)(&format!("what was told from afar was not applied; going on as before. {}", self.error));
            }
        }
    }

    /// Troca o programa pelo que o vigia oferece, se oferece outro, a máquina deixa, e ainda
    /// não se tentou esse. Uma tentativa que falha é dita ao vigia e não se repete.
    fn update(&mut self, offered: Option<&str>, remote: &Remote) {
        let (Some(offered), Some(exe)) = (offered, self.exe.clone()) else { return };
        if !remote.allow_update || self.replaced || offered == self.running_version || offered == self.failed_program {
            return;
        }
        // Uma versão que recebeu o bastão e caiu logo ao subir, duas vezes, não é buscada de novo.
        if crate::program::failed(&self.config.dir).contains(&crate::program::file_name(offered)) {
            self.failed_program = offered.to_string();
            self.program_error = format!("program {offered}: it stopped with an error within {} s of starting, twice in a row, and was set aside", crate::program::QUICK.as_secs());
            (self.log)(&format!("the program was not updated; going on with this one. {}", self.program_error));
            return;
        }
        let (system, arch) = platform();
        let key = self.config.update_key.unwrap_or_else(crate::chave_de_lancamento::compilada);
        let done = self.control.program(&self.config.name, &remote.key, system, arch).and_then(|program| replace(&exe, &self.config.dir, &program, &key, offered));
        match done {
            Ok(()) => {
                self.replaced = true;
                self.program_error.clear();
                (self.log)(&format!("the program was replaced by version {offered}; starting again to run it"));
            }
            Err(e) => {
                self.failed_program = offered.to_string();
                self.program_error = format!("program {offered}: {e}");
                (self.log)(&format!("the program was not updated; going on with this one. {}", self.program_error));
            }
        }
    }

    fn apply(&mut self, version: u64, told: &str, remote: &Remote) -> Result<(), String> {
        let config = build(&self.local, told, remote, &self.read, &default_network, &self.log)?;
        // Trocar é parar e subir de novo: o que está na fila fica no disco e segue depois.
        let counted = self.counted();
        self.before = [counted[0], counted[1], counted[2]];
        if let Some(old) = self.running.take() {
            old.stop();
        }
        match run::start(&config, self.sink.clone(), self.log.clone()) {
            Ok(running) => {
                self.running = Some(running);
                self.config = config;
                self.applied = version;
                // Guardado para a próxima subida: escrito ao lado e posto no lugar de uma vez.
                let (path, beside) = (self.config.dir.join(STATE), self.config.dir.join("remote.conf.new"));
                if let Err(e) = write_private(&beside, &format!("# version {version}\n{told}")).and_then(|_| std::fs::rename(&beside, &path)) {
                    (self.log)(&format!("what was told from afar could not be kept for the next start: {e}"));
                }
                Ok(())
            }
            Err(e) => {
                // Não subiu (uma porta ocupada, por exemplo): volta ao que rodava.
                match run::start(&self.config, self.sink.clone(), self.log.clone()) {
                    Ok(running) => self.running = Some(running),
                    Err(again) => (self.log)(&format!("and what ran before could not be started again: {again}")),
                }
                Err(format!("could not start: {e}"))
            }
        }
    }

    pub fn stop(mut self) {
        if let Some(running) = self.running.take() {
            running.stop();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn remote(allow_file: bool, allow_exec: bool) -> Remote {
        Remote { key: "k".into(), every: 30, allow_file, allow_exec, allow_update: false }
    }

    #[test]
    fn keeps_to_the_machine_what_is_the_machines() {
        for key in ["vigia", "name", "dir", "log", "proxy", "ca_file", "collector.key", "collector.key_file", "collector.allow", "collector.every", "collector.update_key_file"] {
            let why = refusal(&format!("syslog.udp = 0.0.0.0:514\n  {key} = x"), &remote(true, true)).unwrap();
            assert!(why.contains(key) && why.contains("this machine's own file"), "{why}");
        }
        // comandos e arquivos, só onde a máquina deixou
        assert!(refusal("exec.1.command = id", &remote(true, false)).unwrap().contains("collector.allow = exec"));
        assert_eq!(refusal("exec.1.command = id", &remote(false, true)), None);
        for key in ["file.1.path", "file.key", "snmp.names_file", "snmp.mibs_dir", "syslog.key_file", "snmp.v3.1.auth_password_file", "winlog.channels", "kubernetes.token_file", "kubernetes.ca_file", "kubernetes.logs.1.key_file"] {
            assert!(refusal(&format!("{key} = /etc/x"), &remote(false, true)).unwrap().contains("collector.allow = file"), "{key}");
            assert_eq!(refusal(&format!("{key} = /etc/x"), &remote(true, false)), None, "{key}");
        }
        assert_eq!(refusal("# vigia = x\n\nsyslog.udp = 0.0.0.0:514\nsnmp.v3.1.auth_password = s\nnamed = x", &remote(false, false)), None);
        // o Kubernetes se liga de longe, menos os arquivos de token e de autoridades
        assert_eq!(refusal("kubernetes.every = 60\nkubernetes.api = https://k8s:6443\nkubernetes.namespaces = shop\nkubernetes.logs.1.namespace = shop\nkubernetes.logs.1.selector = app=web", &remote(false, false)), None);
        let local = "vigia = https://v\ndir = /q\ncollector.key = k\nkubernetes.token_file = /t\n";
        assert_eq!(effective(local, "kubernetes.every = 60\n"), "vigia = https://v\ndir = /q\ncollector.key = k\nkubernetes.token_file = /t\nkubernetes.every = 60\n");
    }

    #[test]
    fn a_tool_is_read_from_afar_but_its_secret_files_stay_on_the_machine() {
        // de longe, a ferramenta inteira, com o token na linha
        assert_eq!(refusal("pull.1.tool = zabbix\npull.1.url = https://zbx/zabbix\npull.1.token = t\npull.1.metrics_every = 0", &remote(false, false)), None);
        // os arquivos não: são da máquina
        for key in ["pull.1.token_file", "pull.1.passhash_file", "pull.1.api_key_file", "pull.1.app_key_file", "pull.1.ca_file", "pull.1.key_file"] {
            assert!(refusal(&format!("pull.1.tool = prtg\n{key} = /etc/x"), &remote(false, false)).unwrap().contains("collector.allow = file"), "{key}");
        }
        // o arquivo do segredo dito na máquina vale quando de longe vem a mesma ferramenta
        let local = "vigia = https://v\ndir = /q\ncollector.key = k\npull.1.token_file = /t\npull.2.token_file = /u\n";
        assert_eq!(effective(local, "pull.1.tool = zabbix\npull.1.url = https://zbx\n"),
                   "vigia = https://v\ndir = /q\ncollector.key = k\npull.1.token_file = /t\npull.1.tool = zabbix\npull.1.url = https://zbx\n");
    }

    #[test]
    fn the_inputs_come_from_afar_and_the_rest_from_the_machine() {
        let local = "# o arquivo da máquina\nvigia = https://v\n name = dc-sp \ndir = /q\ncollector.key = k\nsyslog.udp = 0.0.0.0:514\nsnmp.udp = 0.0.0.0:162\nsnmp.names_file = /etc/names\nqueue.max_mb = 10\n";
        assert_eq!(effective(local, "syslog.tcp = 0.0.0.0:601\n"), "vigia = https://v\nname = dc-sp\ndir = /q\ncollector.key = k\nsnmp.names_file = /etc/names\nsyslog.tcp = 0.0.0.0:601\n");
        // o arquivo de nomes dito de longe vale no lugar do da máquina
        assert_eq!(effective(local, "snmp.names_file = /other"), "vigia = https://v\nname = dc-sp\ndir = /q\ncollector.key = k\nsnmp.names_file = /other");
        assert_eq!(effective(local, ""), "vigia = https://v\nname = dc-sp\ndir = /q\ncollector.key = k\nsnmp.names_file = /etc/names\n");
    }

    /// Onde há medidas da máquina: Linux, macOS e Windows.
    const FULL: bool = cfg!(any(target_os = "linux", target_os = "macos", windows));

    #[test]
    fn a_new_collector_runs_the_defaults_until_told_otherwise() {
        let minimal = "vigia = https://v\nname = filial-3\ndir = /q\ncollector.key_file = /etc/k\ncollector.allow = update\n# nada mais\n";
        let read = |path: &str| (path == "/etc/k").then(|| "vgk_col".to_string());
        let lines = defaults(minimal, Some("192.168.0.0/24")).unwrap();
        let c = config::parse(&effective(minimal, &lines), &read).unwrap();
        let heartbeat = c.heartbeat.unwrap();
        assert_eq!((heartbeat.source.as_str(), heartbeat.key.as_str(), c.heartbeat_secs), ("coletor", "vgk_col", 30));
        if FULL {
            let host = c.host_metrics.unwrap();
            assert_eq!((host.every, host.input.source.as_str(), host.input.key.as_str()), (60, "observacao", "vgk_col"));
            // a ficha da máquina vem com as medidas, de hora em hora
            assert_eq!(c.host_inventory.as_ref().map(|i| i.every), Some(3600));
            assert_eq!(defaults_said(Some("192.168.0.0/24")), "running the defaults until told otherwise: host metrics and discovery of 192.168.0.0/24");
        } else {
            assert!(c.host_metrics.is_none());
            assert_eq!(defaults_said(Some("192.168.0.0/24")), "running the defaults until told otherwise: the heartbeat and discovery of 192.168.0.0/24");
        }
        // a descoberta da rede inferida, também no Windows
        let discovery = c.discovery.unwrap();
        assert_eq!((discovery.network, discovery.prefix, discovery.every, discovery.input.source.as_str()), (std::net::Ipv4Addr::new(192, 168, 0, 0), 24, 300, "observacao"));
        // sem a rede, sem descoberta, e o log diz por quê
        let c = config::parse(&effective(minimal, &defaults(minimal, None).unwrap()), &read).unwrap();
        assert!(c.host_metrics.is_some() == FULL && c.discovery.is_none());
        assert!(defaults_said(None).contains("no discovery"));
        // uma entrada no arquivo da máquina, ou um coletor que não é gerido: sem padrão
        assert_eq!(defaults(&format!("{minimal}file.1.path = /var/log/a.log\n"), Some("192.168.0.0/24")), None);
        assert_eq!(defaults(&format!("{minimal}syslog.udp = 0.0.0.0:514\n"), Some("192.168.0.0/24")), None);
        assert_eq!(defaults("vigia = https://v\ndir = /q\nsyslog.udp = 0.0.0.0:514\nsyslog.key = k\n", Some("192.168.0.0/24")), None);
        assert_eq!(defaults("vigia = https://v\ndir = /q\n", Some("192.168.0.0/24")), None);
    }

    struct Quiet;
    impl Sink for Quiet {
        fn send(&self, _: &str, _: &str, _: &[u8]) -> crate::sink::Outcome {
            crate::sink::Outcome::Accepted
        }
    }
    struct Says(String);
    impl Control for Says {
        fn sync(&self, _: &str, _: &str, _: &str) -> Result<Told, String> {
            Ok(Told { version: 4, config: Some(self.0.clone()), program: None })
        }
        fn program(&self, _: &str, _: &str, _: &str, _: &str) -> Result<Program, String> {
            Err("no".into())
        }
    }

    #[test]
    fn a_version_from_afar_with_no_input_still_means_the_defaults() {
        let local = "vigia = https://v\nname = filial-3\ndir = /q\ncollector.key = k\n";
        let log: Log = Arc::new(|_: &str| {});
        let net = || Some("192.168.0.0/24".to_string());
        for told in ["", "# nada\n", "site = casa\nheartbeat.every = 10\n"] {
            let text = told_or_defaults(local, told, &net, &log);
            assert!(text.starts_with(told) && text.contains("host_metrics.every = 60") == FULL && text.contains("heartbeat."), "{text}");
        }
        let text = told_or_defaults(local, "site = casa", &net, &log);
        assert!(text.starts_with("site = casa\n") && text.contains("heartbeat.every = 30") && text.contains("host_metrics.every = 60") == FULL, "{text}");
        // com heartbeat dito de longe, o padrão não o repete
        assert_eq!(told_or_defaults(local, "heartbeat.every = 10\n", &net, &log).matches("heartbeat.").count(), 1);
        // qualquer entrada, e só ela vale
        for told in ["host_metrics.every = 60\n", "snmp_poll.1.target = 10.0.0.1\n", "discovery.network = 10.0.0.0/24\n", "exec.1.command = x\n", "syslog.udp = 0.0.0.0:514\n", "file.1.path = /a\n"] {
            assert_eq!(told_or_defaults(local, told, &net, &log), told);
        }
        // arquivo da máquina com entrada: sem padrão
        assert_eq!(told_or_defaults(&format!("{local}syslog.udp = 0.0.0.0:514\n"), "", &net, &log), "");
    }

    #[test]
    fn a_version_from_afar_replaces_the_defaults() {
        let dir = std::env::temp_dir().join(format!("vigia-coletor-padrao-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let local = format!("vigia = https://v\nname = filial-3\ndir = {}\ncollector.key = vgk_col\n", dir.display());
        let said = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let kept = said.clone();
        let log: Log = Arc::new(move |line: &str| kept.lock().unwrap().push(line.to_string()));
        let told = "syslog.udp = 127.0.0.1:0\n";
        let mut m = Manager::begin(&local, Box::new(|_: &str| None), Arc::new(Quiet), Arc::new(Says(told.into())), log, &|| None).unwrap();
        assert!(m.config().heartbeat.is_some() && m.config().host_metrics.is_some() == FULL, "the defaults run");
        let line = if FULL { "running the defaults until told otherwise: host metrics; no discovery" } else { "running the defaults until told otherwise: the heartbeat; no discovery" };
        assert!(said.lock().unwrap().iter().any(|l| l.starts_with(line)), "{:?}", said.lock().unwrap());
        assert_eq!((m.applied(), m.error()), (0, ""));
        m.sync();
        assert_eq!((m.applied(), m.error()), (4, ""));
        let c = m.config();
        assert!(c.heartbeat.is_none() && c.host_metrics.is_none() && c.discovery.is_none() && c.syslog.is_some());
        m.stop();
        // e, ao subir de novo com a versão guardada, o padrão não volta
        let m = Manager::begin(&local, Box::new(|_: &str| None), Arc::new(Quiet), Arc::new(Says(told.into())), Arc::new(|_: &str| {}), &|| None).unwrap();
        assert!(m.applied() == 4 && m.config().host_metrics.is_none());
        m.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Quem guarda o que o coletor disse de si e com que chave.
    #[cfg(not(windows))]
    struct Hears(Arc<std::sync::Mutex<Vec<(String, String, String)>>>);
    #[cfg(not(windows))]
    impl Control for Hears {
        fn sync(&self, name: &str, key: &str, status: &str) -> Result<Told, String> {
            self.0.lock().unwrap().push((name.into(), key.into(), status.into()));
            Ok(Told { version: 9, config: Some("syslog.udp = 127.0.0.1:0\n".into()), program: None })
        }
        fn program(&self, _: &str, _: &str, _: &str, _: &str) -> Result<Program, String> {
            Err("no".into())
        }
    }

    // `apm.*` não existe no Windows (o Beyla é do Linux).
    #[cfg(not(windows))]
    #[test]
    fn an_apm_collector_not_managed_reports_its_state_with_the_apm_key_and_does_nothing_told() {
        let dir = std::env::temp_dir().join(format!("vigia-coletor-apm-estado-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let local = format!("vigia = https://v\nname = k8s-apm\ndir = {}\napm.enabled = yes\napm.key = vgk_apm\napm.profiles = no\napm.metrics_url = http://127.0.0.1:1/metrics\n", dir.display());
        let heard = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut m = Manager::begin(&local, Box::new(|_: &str| None), Arc::new(Quiet), Arc::new(Hears(heard.clone())), Arc::new(|_: &str| {}), &|| None).unwrap();
        m.running.as_ref().unwrap().apm_health.as_ref().unwrap().beyla(Err("Beyla sem resposta em http://127.0.0.1:1/metrics (refused)".into()), std::time::Instant::now().checked_sub(crate::apm::health::BEYLA_QUIET).expect("the machine is up for more than two minutes"));
        m.report_apm();
        {
            let heard = heard.lock().unwrap();
            let (name, key, status) = &heard[0];
            assert_eq!((name.as_str(), key.as_str()), ("k8s-apm", "vgk_apm"));
            let status = crate::json::parse(status).unwrap();
            assert!(status.get("error").text().unwrap().starts_with("APM: Beyla sem resposta em http://127.0.0.1:1/metrics"), "{status:?}");
        }
        // o que o vigia respondeu não é aplicado: o coletor não é gerido de longe
        assert!(m.applied() == 0 && m.config().syslog.is_none());
        // gerido de longe, quem diz o estado é o sync de sempre
        m.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
