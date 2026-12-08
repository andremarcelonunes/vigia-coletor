//! A configuração do coletor: um arquivo de `chave = valor`, curto o bastante para ser
//! gerado por uma tela e lido por uma pessoa.

use crate::syslog::{severity_number, SEVERITIES};
use std::net::SocketAddr;
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Input {
    pub udp: Option<SocketAddr>,
    pub tcp: Option<SocketAddr>,
    /// A fonte do vigia para onde vai o que chega aqui, e a chave dela.
    pub source: String,
    pub key: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Onde o vigia responde, sem a rota: `https://vigia.empresa.com/api`.
    pub vigia: String,
    /// O nome deste coletor, que vai em cada evento.
    pub name: String,
    pub dir: PathBuf,
    pub queue_bytes: u64,
    pub syslog: Option<Input>,
    /// Só o que for desta severidade ou mais grave segue (0 é a mais grave).
    pub syslog_min: u8,
    pub snmp: Option<Input>,
    /// Os equipamentos que este coletor consulta por SNMP, de tempos em tempos.
    pub snmp_polls: Vec<SnmpPoll>,
    /// As impressoras ditas uma a uma (`printer_poll.N.*`), lidas pelo Printer-MIB.
    pub printer_polls: Vec<SnmpPoll>,
    pub host_metrics: Option<HostMetrics>,
    /// A ficha da máquina (`host.inventory`), ao subir e de tanto em tanto tempo.
    pub host_inventory: Option<HostInventory>,
    pub discovery: Option<Discovery>,
    /// As filas do CUPS da própria máquina (`host_printers`), no ritmo das medidas dela.
    pub host_printers: Option<HostMetrics>,
    /// Os dispositivos USB da própria máquina (`host_usb`), no ritmo das medidas dela.
    pub host_usb: Option<HostMetrics>,
    /// O lugar onde o coletor está (a filial, a loja), carimbado em cada evento.
    pub site: Option<String>,
    /// Os usuários de SNMP v3, com as chaves já derivadas das senhas.
    pub snmp_users: Vec<crate::usm::User>,
    /// Um diretório de MIBs, de onde saem os nomes das notificações.
    pub mibs_dir: Option<PathBuf>,
    /// Nomes para traps de fabricante: OID -> (nome, o que alerta, estado).
    pub trap_names: Vec<(String, TrapName)>,
    /// E-mail: onde o SMTP escuta (em `tcp`), e como o assunto é lido.
    pub email: Option<Input>,
    pub email_max_bytes: usize,
    pub email_recovered: Vec<String>,
    pub email_problem: Vec<String>,
    /// Arquivos de log a acompanhar, e a fonte para onde vão.
    pub file: Option<Input>,
    pub files: Vec<FileInput>,
    /// Comandos cuja saída vira evento, linha a linha.
    pub execs: Vec<ExecInput>,
    /// O log de eventos do Windows: os canais a acompanhar, e até que nível (1 crítico, 2
    /// erro, 3 aviso, 4 informação).
    pub winlog: Option<Input>,
    pub winlog_channels: Vec<String>,
    pub winlog_level: u8,
    /// Sinal de vida: a fonte de fatos que o recebe, e de quanto em quanto tempo.
    pub heartbeat: Option<Input>,
    pub heartbeat_secs: u64,
    /// Um proxy HTTP para sair, e um arquivo com as autoridades certificadoras da casa.
    pub proxy: Option<String>,
    pub ca_file: Option<PathBuf>,
    /// Um arquivo para onde vai o que o coletor diz: um serviço não tem tela.
    pub log: Option<PathBuf>,
    /// O que as MIBs dizem das variáveis das traps: o nome, e o que os números querem dizer.
    pub objects: crate::mib::Objects,
    /// De que redes cada entrada aceita; vazia, de qualquer uma.
    pub syslog_allow: crate::guard::Allow,
    pub snmp_allow: crate::guard::Allow,
    pub email_allow: crate::guard::Allow,
    /// O teto de mensagens por segundo de cada um que manda; 0 é sem teto.
    pub syslog_rate: u32,
    pub snmp_rate: u32,
    /// Palavras que, numa mensagem de syslog, fazem o coletor não a enviar.
    pub syslog_drop: Vec<String>,
    /// Onde o syslog escuta sob TLS (RFC 5425), e o certificado que o coletor mostra ali e no
    /// STARTTLS do e-mail.
    pub syslog_tls: Option<SocketAddr>,
    pub tls: Option<Tls>,
    /// A gestão de longe: com ela, o coletor se apresenta ao vigia e recebe de lá as entradas.
    pub remote: Option<Remote>,
    /// A chave pública que confere um programa novo, quando a máquina põe outra no lugar da
    /// compilada (`collector.update_key_file`): para um laboratório, ou quem lança o próprio coletor.
    pub update_key: Option<[u8; 32]>,
    /// Um cluster Kubernetes visto de dentro (`kubernetes.*`): os nós, os pods, as cargas e os
    /// avisos, e as linhas de log dos pods pedidos.
    pub kubernetes: Option<Kubernetes>,
    /// As ferramentas de monitoramento que o cliente já tem, lidas pela API delas (`pull.N.*`).
    pub pulls: Vec<Pull>,
    /// As verificações sintéticas feitas de dentro da filial (`check.N.*`), e para onde vão.
    pub checks: Option<Checks>,
    /// As aplicações vistas pelo Beyla ao lado do coletor (`apm.*`).
    pub apm: Option<Apm>,
    /// Os bancos de dados em contêineres do Docker, achados e verificados (`db.*`).
    pub databases: Option<Databases>,
}

/// Os bancos de dados que rodam em contêineres do Docker da máquina (`db.discover = yes`):
/// achados pela imagem (ou por publicarem a porta de um banco) e verificados no protocolo de
/// cada um, sem senha.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Databases {
    /// De quantos em quantos segundos cada um é verificado (`db.every`, 60), e o MongoDB
    /// (`db.mongo_every`, 180: cada conexão dele vira duas linhas no log).
    pub every: u64,
    pub mongo_every: u64,
    /// O prazo de cada verificação (`db.timeout`, 5 s).
    pub timeout: u64,
    /// Os contêineres que não se verificam (`db.exclude`, nomes, com `*` no começo ou no fim):
    /// continuam no fato `docker.databases`, marcados.
    pub exclude: Vec<String>,
    /// O socket do Docker (`apm.docker_socket`, por omissão `/var/run/docker.sock`).
    pub docker_socket: PathBuf,
    pub input: Input,
}

/// As aplicações vistas pelo Beyla: onde ele expõe as métricas, de quanto em quanto tempo se
/// lê, quais namespaces, o nome do cluster nos fatos, e a fonte que os recebe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Apm {
    pub every: u64,
    pub metrics_url: String,
    /// Os namespaces observados (vazio, todos menos os de sistema) e os excluídos; aceitam `*`
    /// no começo ou no fim.
    pub namespaces: Vec<String>,
    pub exclude_namespaces: Vec<String>,
    pub cluster: String,
    /// Numa máquina fora do Kubernetes, a aplicação dos serviços dela (`apm.application`);
    /// `None`, o nome da máquina. No Kubernetes não se usa: lá a aplicação vem do pod.
    pub application: Option<String>,
    /// Numa máquina fora do Kubernetes, se entram também as séries de processos em contêineres
    /// (`apm.include_containers`, por omissão não): as que trazem rótulo `k8s_*` ou
    /// `container_*` ficam de fora, para o pod não contar duas vezes (a da máquina e a do
    /// cluster). No Kubernetes não se usa.
    pub include_containers: bool,
    /// Com `apm.include_containers = docker`: entram só os contêineres fora do Kubernetes, e os
    /// pods de um cluster da máquina ficam de fora pelo cgroup do processo; cada contêiner com o
    /// nome que o Docker dá (`apm.docker_socket`, por omissão `/var/run/docker.sock`).
    pub docker_only: bool,
    pub docker_socket: std::path::PathBuf,
    /// Onde o coletor recebe do perfilador eBPF as pilhas (OTLP/HTTP em JSON), só em
    /// 127.0.0.1; `None` com `apm.profiles = no`.
    pub profiles: Option<SocketAddr>,
    /// A taxa de amostragem de CPU do perfilador, em amostras por segundo (`apm.profiles_hz`, 19
    /// por omissão): o coletor só a repete em `apm.profile.hz`, quem amostra é o perfilador
    /// (`samples_per_second` nos manifestos); os dois valores andam juntos.
    pub profiles_hz: u32,
    pub input: Input,
}

/// As verificações sintéticas: a lista e a fonte do vigia que recebe os fatos `check.result`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checks {
    pub input: Input,
    pub list: Vec<Check>,
}

/// O que uma verificação confere.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckKind {
    Http,
    Tcp,
    Dns,
    Ping,
    Tls,
    Smtp,
    Imap,
    Pop3,
    /// Um banco de dados (`postgres://`, `redis://`, `mongodb://`, `mysql://`, `minio://`).
    Db,
}

impl CheckKind {
    /// O nome na configuração e no fato.
    pub fn name(self) -> &'static str {
        match self {
            CheckKind::Http => "http",
            CheckKind::Tcp => "tcp",
            CheckKind::Dns => "dns",
            CheckKind::Ping => "ping",
            CheckKind::Tls => "tls",
            CheckKind::Smtp => "smtp",
            CheckKind::Imap => "imap",
            CheckKind::Pop3 => "pop3",
            CheckKind::Db => "db",
        }
    }

    fn parse(text: &str) -> Option<CheckKind> {
        [CheckKind::Http, CheckKind::Tcp, CheckKind::Dns, CheckKind::Ping, CheckKind::Tls, CheckKind::Smtp, CheckKind::Imap, CheckKind::Pop3, CheckKind::Db]
            .into_iter().find(|k| k.name() == text)
    }

    /// A porta de quando o alvo não diz (só os de e-mail e o TLS têm uma de costume).
    pub fn default_port(self) -> Option<u16> {
        match self {
            CheckKind::Smtp => Some(25),
            CheckKind::Imap => Some(143),
            CheckKind::Pop3 => Some(110),
            CheckKind::Tls => Some(443),
            _ => None,
        }
    }
}

/// Uma verificação sintética: `check.1.type`, `.name`, `.target`, o ritmo, o prazo e o que se
/// espera de cada tipo. Os campos que não são do tipo ficam no padrão e não são usados.
#[derive(Clone, PartialEq, Eq)]
pub struct Check {
    /// O rótulo, que vai no fato e no `resource_id` (`check:<name>`); único entre as verificações.
    pub name: String,
    pub kind: CheckKind,
    /// A URL (http), `https://host[:porta]` (tls), `host:porta` (tcp e e-mail) ou o host (dns, ping).
    pub target: String,
    /// De quantos em quantos segundos, e o prazo de cada vez.
    pub every: u64,
    pub timeout: u64,
    /// http: o método, a faixa de status aceita, o texto que tem de estar e o que não pode.
    pub method: String,
    pub expect_status: (u16, u16),
    pub expect_text: Option<String>,
    pub not_text: Option<String>,
    pub headers: Vec<(String, String)>,
    pub user: Option<String>,
    pub password: Option<String>,
    pub follow: bool,
    pub insecure: bool,
    /// tls (e o certificado de um http em https): a partir de quantos dias é aviso e é crítico,
    /// e o nome que o certificado tem de ter.
    pub warn_days: i64,
    pub crit_days: i64,
    pub expect_name: Option<String>,
    /// As autoridades da casa, além das públicas (`check.N.ca_file`, só da máquina).
    pub ca_pem: Option<String>,
    /// dns: os endereços esperados, e se pergunta AAAA em vez de A.
    pub expect: Vec<std::net::IpAddr>,
    pub aaaa: bool,
    /// tcp e e-mail: o trecho que a saudação do servidor tem de ter.
    pub expect_banner: Option<String>,
    /// ping: quantos pacotes.
    pub count: u32,
}

impl std::fmt::Debug for Check {
    // A senha não aparece num Debug: vai para o log quando algo dá errado.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Check").field("name", &self.name).field("kind", &self.kind).field("target", &self.target)
            .field("every", &self.every).field("timeout", &self.timeout).finish_non_exhaustive()
    }
}

impl Check {
    /// Uma verificação com tudo no padrão, para os testes e para quem monta uma à mão.
    pub fn new(name: &str, kind: CheckKind, target: &str) -> Check {
        Check {
            name: name.into(), kind, target: target.into(), every: 60, timeout: 10, method: "GET".into(), expect_status: (200, 399),
            expect_text: None, not_text: None, headers: Vec::new(), user: None, password: None, follow: true, insecure: false,
            warn_days: 21, crit_days: 7, expect_name: None, ca_pem: None, expect: Vec::new(), aaaa: false, expect_banner: None, count: 3,
        }
    }
}

/// Qual ferramenta se lê.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tool {
    Zabbix,
    Prtg,
    Prometheus,
    Datadog,
}

impl Tool {
    /// O nome na configuração, nos fatos e no `resource_id`.
    pub fn name(self) -> &'static str {
        match self {
            Tool::Zabbix => "zabbix",
            Tool::Prtg => "prtg",
            Tool::Prometheus => "prometheus",
            Tool::Datadog => "datadog",
        }
    }

    /// A fonte da biblioteca do vigia que dá forma ao que o webhook da ferramenta manda.
    pub fn source(self) -> &'static str {
        match self {
            Tool::Prometheus => "alertmanager",
            other => other.name(),
        }
    }
}

/// Uma ferramenta de monitoramento do cliente, lida pela API com uma conta de só leitura:
/// `pull.1.tool`, `.url`, as credenciais, os ritmos e para onde vai o que se lê.
#[derive(Clone, PartialEq, Eq)]
pub struct Pull {
    /// O nome na fila e no arquivo de estado: `pull-1`.
    pub name: String,
    pub tool: Tool,
    /// O endereço da ferramenta (no Datadog, `https://api.<site>` quando não dito).
    pub url: String,
    /// O token da API (Zabbix, PRTG `apitoken`, o bearer do Prometheus).
    pub token: Option<String>,
    /// O PRTG sem token: usuário e passhash.
    pub user: Option<String>,
    pub passhash: Option<String>,
    /// O Datadog: as duas chaves.
    pub api_key: Option<String>,
    pub app_key: Option<String>,
    /// As autoridades que assinam o certificado da ferramenta, em PEM.
    pub ca_pem: Option<String>,
    /// De quantos em quantos segundos: os problemas abertos, as medidas (0 desliga) e o
    /// inventário (0 desliga).
    pub state_every: u64,
    pub metrics_every: u64,
    pub inventory_every: u64,
    /// Para onde vão os alertas (a fonte da ferramenta) e os fatos (`observacao`).
    pub alerts: Input,
    pub facts: Input,
}

impl std::fmt::Debug for Pull {
    // As credenciais não aparecem num Debug: vão para o log quando algo dá errado.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pull").field("name", &self.name).field("tool", &self.tool).field("url", &self.url)
            .field("state_every", &self.state_every).field("metrics_every", &self.metrics_every)
            .field("inventory_every", &self.inventory_every).finish_non_exhaustive()
    }
}

/// O cluster Kubernetes que o coletor observa, e como chega à API dele.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kubernetes {
    /// De quantos em quantos segundos saem os fatos; 0 os desliga (as linhas de log seguem).
    pub every: u64,
    /// A API: `https://kubernetes.default.svc` de dentro do cluster, ou a dada.
    pub api: String,
    /// O token da conta de serviço, relido a cada pedido (o kubelet o troca), e as
    /// autoridades que assinam o certificado da API.
    pub token_file: Option<PathBuf>,
    pub ca_file: Option<PathBuf>,
    /// Os namespaces observados; vazio, todos.
    pub namespaces: Vec<String>,
    /// O nome do cluster no `resource_id` (`k8s:<cluster>:...`).
    pub cluster: String,
    pub input: Input,
    pub logs: Vec<PodLogs>,
}

/// As linhas de log de pods (`kubernetes.logs.N.*`): de um namespace, pelos rótulos.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PodLogs {
    /// O nome na fila em disco: `kubernetes-logs-1`.
    pub name: String,
    pub namespace: String,
    /// Um seletor de rótulos, como o do kubectl (`app=web,tier!=cache`); vazio, todos os pods.
    pub selector: String,
    /// Só este contêiner de cada pod; sem ele, cada contêiner do pod.
    pub container: Option<String>,
    pub matches: Vec<String>,
    pub excludes: Vec<String>,
    pub severity: String,
    pub input: Input,
}

/// Onde a conta de serviço de um pod encontra o token e as autoridades da API.
pub const SERVICE_ACCOUNT: &str = "/var/run/secrets/kubernetes.io/serviceaccount";

/// O certificado e a chave do coletor, como estão nos arquivos PEM.
#[derive(Clone, PartialEq, Eq)]
pub struct Tls {
    pub cert_pem: String,
    pub key_pem: String,
    /// Quando dada, só entra quem mostra um certificado assinado por estas autoridades.
    pub client_ca_pem: Option<String>,
}

impl std::fmt::Debug for Tls {
    // A chave não aparece em mensagem nenhuma.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Tls(..)")
    }
}

/// Como o coletor é gerido de longe, dito no arquivo da própria máquina e só nele.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Remote {
    /// A chave do coletor: com ela se apresenta, e envia os eventos das fontes dele.
    pub key: String,
    /// De quantos em quantos segundos se apresenta.
    pub every: u64,
    /// O que a máquina deixa ser decidido de longe: ler arquivos dela, e rodar comandos nela.
    pub allow_file: bool,
    pub allow_exec: bool,
    /// E trocar o próprio programa pelo que o vigia oferece.
    pub allow_update: bool,
}

impl Config {
    /// Uma configuração sem entrada nenhuma, com os valores de quando nada é dito: o ponto de
    /// partida de quem a monta por código.
    pub fn bare(vigia: &str, dir: &std::path::Path) -> Config {
        Config {
            vigia: vigia.trim_end_matches('/').to_string(),
            name: "coletor".into(),
            dir: dir.to_path_buf(),
            queue_bytes: 256 << 20,
            syslog: None,
            syslog_min: 4,
            snmp: None,
            snmp_polls: Vec::new(),
            host_metrics: None,
            host_inventory: None,
            discovery: None,
            printer_polls: Vec::new(),
            host_printers: None,
            host_usb: None,
            site: None,
            snmp_users: Vec::new(),
            mibs_dir: None,
            trap_names: Vec::new(),
            email: None,
            email_max_bytes: 512 << 10,
            email_recovered: ["recovery", "recovered", "resolved", "resolvido"].map(String::from).to_vec(),
            email_problem: ["problem", "problema", "alert", "firing", "critical"].map(String::from).to_vec(),
            file: None,
            files: Vec::new(),
            execs: Vec::new(),
            winlog: None,
            winlog_channels: Vec::new(),
            winlog_level: 3,
            heartbeat: None,
            heartbeat_secs: 60,
            proxy: None,
            ca_file: None,
            log: None,
            objects: crate::mib::Objects::default(),
            syslog_allow: Default::default(),
            snmp_allow: Default::default(),
            email_allow: Default::default(),
            syslog_rate: 0,
            snmp_rate: 0,
            syslog_drop: Vec::new(),
            syslog_tls: None,
            tls: None,
            remote: None,
            update_key: None,
            kubernetes: None,
            pulls: Vec::new(),
            checks: None,
            apm: None,
            databases: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrapName {
    pub name: String,
    pub object: String,
    pub state: String,
}

/// Um equipamento consultado por SNMP v2c: `snmp_poll.1.target`, `.community` (ou
/// `.credentials_file`, um snmp.conf com `defCommunity`), `.every`, `.source`, `.key`.
#[derive(Clone, PartialEq, Eq)]
pub struct SnmpPoll {
    /// O nome nos eventos e na fila em disco: `snmp-poll-1`.
    pub name: String,
    pub destination: SocketAddr,
    pub community: String,
    pub every: u64,
    pub input: Input,
    /// Os nomes pelos quais as pessoas conhecem as interfaces: `inf.4094=WAN1 Vivo`.
    pub names: Vec<(String, String)>,
    /// As interfaces que são links de internet, pelo nome que o equipamento dá.
    pub wan: Vec<String>,
}

impl std::fmt::Debug for SnmpPoll {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("SnmpPoll").field("name", &self.name).field("destination", &self.destination).field("every", &self.every).finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostMetrics {
    pub every: u64,
    pub input: Input,
}

/// A ficha da máquina: de quanto em quanto tempo, e para onde vai.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostInventory {
    pub every: u64,
    pub input: Input,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Discovery {
    pub network: std::net::Ipv4Addr,
    pub prefix: u8,
    pub every: u64,
    pub input: Input,
    /// A comunidade do GET de SNMP feito a cada dispositivo achado (`discovery.snmp_community`,
    /// `public` por omissão); nenhuma com `discovery.snmp = no`.
    pub snmp: Option<String>,
    /// Se a cada dispositivo achado se tenta abrir as portas TCP conhecidas
    /// (`discovery.ports`, `yes` por omissão).
    pub ports: bool,
    /// Se cada impressora achada que fala SNMP (ou jetdirect) é lida pelo Printer-MIB com a
    /// comunidade da descoberta (`discovery.printers`, `yes` por omissão).
    pub printers: bool,
}

impl Config {
    /// Acrescenta os nomes tirados das MIBs. O que o arquivo de nomes já diz vale mais: é
    /// onde se corrige um palpite errado.
    pub fn name_from_mibs(&mut self, found: &[crate::mib::Notification]) -> usize {
        let mut added = 0;
        for n in found {
            if self.trap_names.iter().any(|(oid, _)| *oid == n.oid) {
                continue;
            }
            let (object, state) = crate::mib::reading(&n.name);
            self.trap_names.push((n.oid.clone(), TrapName { name: n.name.clone(), object, state: state.to_string() }));
            added += 1;
        }
        added
    }
}

/// Um comando que o coletor roda e cuja saída acompanha: o log de eventos do Windows, o
/// journal do systemd, ou um script que busca numa ferramenta sem webhook.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecInput {
    /// O nome dele nos eventos, e na fila em disco.
    pub name: String,
    pub command: String,
    pub matches: Vec<String>,
    /// As linhas com alguma destas palavras ficam na máquina: o ruído conhecido.
    pub excludes: Vec<String>,
    pub severity: String,
    pub source: String,
    pub key: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileInput {
    pub path: PathBuf,
    /// Só as linhas com alguma destas palavras seguem; vazio, todas.
    pub matches: Vec<String>,
    /// As linhas com alguma destas palavras ficam na máquina: o ruído conhecido.
    pub excludes: Vec<String>,
    pub severity: String,
}

/// Uma lista de palavras separadas por vírgula, sem as vazias.
fn word_list(value: Option<String>) -> Vec<String> {
    value.map(|m| m.split(',').map(|w| w.trim().to_string()).filter(|w| !w.is_empty()).collect()).unwrap_or_default()
}

/// Lê o arquivo de nomes de traps: `OID = nome [, o que alerta [, triggered|recovered]]`.
pub fn trap_names(text: &str) -> Result<Vec<(String, TrapName)>, Invalid> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let bad = || Invalid(format!("trap names, line {}: expected `OID = name[, object[, triggered|recovered]]`", n + 1));
        let (oid, rest) = line.split_once('=').ok_or_else(bad)?;
        let oid = oid.trim().trim_start_matches('.');
        if oid.is_empty() || !oid.chars().all(|c| c.is_ascii_digit() || c == '.') {
            return Err(bad());
        }
        let mut parts = rest.split(',').map(str::trim);
        let name = parts.next().filter(|s| !s.is_empty()).ok_or_else(bad)?.to_string();
        let object = parts.next().filter(|s| !s.is_empty()).unwrap_or(&name).to_string();
        let state = parts.next().unwrap_or("triggered").to_string();
        if state != "triggered" && state != "recovered" {
            return Err(bad());
        }
        out.push((oid.to_string(), TrapName { name, object, state }));
    }
    Ok(out)
}

#[derive(Debug, PartialEq, Eq)]
pub struct Invalid(pub String);

impl std::fmt::Display for Invalid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Lê a configuração. `read` busca o conteúdo de um arquivo de chave, citado por `*.key_file`.
/// Se `key` é uma chave que esta versão do coletor entende.
pub fn is_setting(key: &str) -> bool {
    const KNOWN: &[&str] = &[
        "vigia", "name", "dir", "log", "queue.max_mb", "proxy", "ca_file", "syslog.udp", "syslog.tcp", "syslog.source", "syslog.key", "syslog.key_file", "syslog.min_severity", "snmp.udp", "snmp.source",
        "snmp.key", "snmp.key_file", "snmp.names_file", "snmp.mibs_dir", "email.smtp", "email.source", "email.key", "email.key_file", "email.max_kb", "email.recovered_words", "email.problem_words", "file.source",
        "file.key", "file.key_file", "heartbeat.source", "heartbeat.key", "heartbeat.key_file", "heartbeat.every", "heartbeat.off", "collector.key", "collector.key_file", "collector.every", "collector.allow", "collector.update_key_file", "tls.cert_file", "tls.key_file", "syslog.tls", "tls.client_ca_file", "allow", "syslog.allow", "snmp.allow", "email.allow", "syslog.max_per_second", "snmp.max_per_second", "syslog.drop", "winlog.channels", "winlog.max_level", "winlog.source", "winlog.key", "winlog.key_file",
        "site",
        "host_metrics.every", "host_metrics.source", "host_metrics.key", "host_metrics.key_file",
        "host_inventory.every", "host_inventory.source", "host_inventory.key", "host_inventory.key_file",
        "discovery.network", "discovery.every", "discovery.source", "discovery.key", "discovery.key_file", "discovery.snmp", "discovery.snmp_community", "discovery.ports",
        "discovery.printers", "host_printers", "host_usb", "heartbeat", "host_metrics", "host_inventory", "discovery",
        "kubernetes.every", "kubernetes.api", "kubernetes.token_file", "kubernetes.ca_file", "kubernetes.namespaces", "kubernetes.cluster", "kubernetes.source", "kubernetes.key", "kubernetes.key_file",
        "db.discover", "db.every", "db.mongo_every", "db.timeout", "db.exclude", "db.source", "db.key", "db.key_file",
        "apm.enabled", "apm.metrics_url", "apm.every", "apm.namespaces", "apm.exclude_namespaces", "apm.cluster", "apm.application", "apm.include_containers", "apm.docker_socket", "apm.source", "apm.key", "apm.key_file", "apm.allow_remote", "apm.profiles", "apm.profiles_listen", "apm.profiles_hz",
    ];
    // Os arquivos são numerados: file.1.path, file.1.match, file.1.severity.
    let numbered = key.strip_prefix("file.").and_then(|r| r.split_once('.')).is_some_and(|(n, f)| n.parse::<u32>().is_ok() && matches!(f, "path" | "match" | "exclude" | "severity"));
    // E os usuários de SNMP v3: snmp.v3.1.user, .auth, .auth_password, .priv, .priv_password (ou *_password_file).
    let user = key.strip_prefix("snmp.v3.").and_then(|r| r.split_once('.')).is_some_and(|(n, f)| n.parse::<u32>().is_ok() && matches!(f, "user" | "auth" | "auth_password" | "auth_password_file" | "priv" | "priv_password" | "priv_password_file"));
    let exec = key.strip_prefix("exec.").and_then(|r| r.split_once('.')).is_some_and(|(n, f)| n.parse::<u32>().is_ok() && matches!(f, "command" | "name" | "match" | "exclude" | "severity" | "source" | "key" | "key_file"));
    // E os equipamentos consultados: snmp_poll.1.target, .community, .credentials_file, .every, .source, .key, .key_file.
    let poll = key.strip_prefix("snmp_poll.").and_then(|r| r.split_once('.')).is_some_and(|(n, f)| n.parse::<u32>().is_ok() && matches!(f, "target" | "community" | "credentials_file" | "every" | "source" | "key" | "key_file" | "names" | "wan"));
    // E as impressoras: printer_poll.1.target, .community, .every, .source, .key, .key_file.
    let printer = key.strip_prefix("printer_poll.").and_then(|r| r.split_once('.')).is_some_and(|(n, f)| n.parse::<u32>().is_ok() && matches!(f, "target" | "community" | "every" | "source" | "key" | "key_file"));
    // E as linhas de log de pods: kubernetes.logs.1.namespace, .selector, .container, .match, .exclude, .severity, .source, .key, .key_file.
    let pod_logs = key.strip_prefix("kubernetes.logs.").and_then(|r| r.split_once('.')).is_some_and(|(n, f)| n.parse::<u32>().is_ok() && matches!(f, "namespace" | "selector" | "container" | "match" | "exclude" | "severity" | "source" | "key" | "key_file"));
    // E as ferramentas lidas pela API: pull.1.tool, .url, .token, .token_file, ...
    let pull = key.strip_prefix("pull.").and_then(|r| r.split_once('.')).is_some_and(|(n, f)| n.parse::<u32>().is_ok() && matches!(f,
        "tool" | "url" | "token" | "token_file" | "user" | "passhash" | "passhash_file" | "api_key" | "api_key_file" | "app_key" | "app_key_file" | "site"
        | "ca_file" | "state_every" | "metrics_every" | "inventory_every" | "source" | "facts_source" | "key" | "key_file"));
    // E as verificações sintéticas: check.1.type, .name, .target, ..., e check.1.header.X-Nome.
    let check = key.strip_prefix("check.").and_then(|r| r.split_once('.')).is_some_and(|(n, f)| n.parse::<u32>().is_ok() && (matches!(f,
        "type" | "name" | "target" | "every" | "timeout" | "method" | "expect_status" | "expect_text" | "not_text" | "user" | "password" | "password_file"
        | "follow" | "insecure" | "warn_days" | "crit_days" | "expect_name" | "ca_file" | "expect" | "record" | "expect_banner" | "count")
        || f.strip_prefix("header.").is_some_and(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))))
        || matches!(key, "check.source" | "check.key" | "check.key_file");
    KNOWN.contains(&key) || numbered || user || exec || poll || printer || pod_logs || pull || check
}

/// O texto sem as linhas de chaves que esta versão não entende, e quais eram. Para `--check`
/// de um programa instalado mais velho que o que vai rodar: uma chave nova não é erro dele.
pub fn without_unknown(text: &str) -> (String, Vec<String>) {
    let mut out = String::new();
    let mut unknown = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some((key, _)) = trimmed.split_once('=').filter(|_| !trimmed.starts_with('#')) {
            if !is_setting(key.trim()) {
                unknown.push(key.trim().to_string());
                continue;
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    (out, unknown)
}

pub fn parse(text: &str, read: &dyn Fn(&str) -> Option<String>) -> Result<Config, Invalid> {
    let mut seen = std::collections::BTreeMap::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(Invalid(format!("line {}: expected `name = value`", n + 1)));
        };
        let (key, value) = (key.trim(), value.trim());
        if !is_setting(key) {
            return Err(Invalid(format!("line {}: `{key}` is not a setting of the collector", n + 1)));
        }
        if seen.insert(key.to_string(), value.to_string()).is_some() {
            return Err(Invalid(format!("line {}: `{key}` is set twice", n + 1)));
        }
    }
    let get = |key: &str| seen.get(key).filter(|v| !v.is_empty()).cloned();
    let need = |key: &str| get(key).ok_or_else(|| Invalid(format!("`{key}` is required")));
    let addr = |key: &str| -> Result<Option<SocketAddr>, Invalid> {
        get(key).map(|v| v.parse().map_err(|_| Invalid(format!("`{key}`: {v:?} is not an address like 0.0.0.0:514")))).transpose()
    };
    let vigia = need("vigia")?.trim_end_matches('/').to_string();
    if !(vigia.starts_with("https://") || vigia.starts_with("http://")) {
        return Err(Invalid("`vigia` is an address starting with https://".into()));
    }
    // A chave do próprio coletor, quando ele é gerido de longe: vale para toda entrada sem chave.
    let own = match (get("collector.key"), get("collector.key_file")) {
        (Some(_), Some(_)) => return Err(Invalid("`collector.key` and `collector.key_file`: give one of them".into())),
        (Some(k), None) => Some(k),
        (None, Some(path)) => Some(read(&path).map(|k| k.trim().to_string()).filter(|k| !k.is_empty()).ok_or_else(|| Invalid(format!("`collector.key_file`: {path} could not be read, or is empty")))?),
        (None, None) => None,
    };
    // Uma chave de lançamento da máquina no lugar da compilada: a pública, em base64.
    let update_key = match get("collector.update_key_file") {
        Some(path) => Some(read(&path).and_then(|k| crate::chave_de_lancamento::ler(&k)).ok_or_else(|| Invalid(format!("`collector.update_key_file`: {path} could not be read, or is not an Ed25519 public key in base64 (32 bytes)")))?),
        None => None,
    };
    if own.is_none() && (get("collector.every").is_some() || get("collector.allow").is_some()) {
        return Err(Invalid("`collector.every` and `collector.allow` need `collector.key`: the key of this collector in vigia".into()));
    }
    let key_of = |prefix: &str| -> Result<Option<String>, Invalid> {
        match (get(&format!("{prefix}.key")), get(&format!("{prefix}.key_file"))) {
            (Some(_), Some(_)) => Err(Invalid(format!("`{prefix}.key` and `{prefix}.key_file`: give one of them"))),
            (Some(k), None) => Ok(Some(k)),
            (None, Some(path)) => read(&path).map(|k| k.trim().to_string()).filter(|k| !k.is_empty()).map(Some).ok_or_else(|| Invalid(format!("`{prefix}.key_file`: {path} could not be read, or is empty"))),
            (None, None) => Ok(own.clone()),
        }
    };
    let source_of = |prefix: &str, default: &str| -> Result<String, Invalid> {
        let source = get(&format!("{prefix}.source")).unwrap_or_else(|| default.to_string());
        if source.contains('/') || source.contains(' ') || source.contains('?') {
            return Err(Invalid(format!("`{prefix}.source`: {source:?} is not the name of a source")));
        }
        Ok(source)
    };
    let words = |key: &str, default: &str| -> Vec<String> { get(key).unwrap_or_else(|| default.to_string()).split(',').map(|w| w.trim().to_lowercase()).filter(|w| !w.is_empty()).collect() };
    let tls = match (get("tls.cert_file"), get("tls.key_file")) {
        (Some(cert), Some(key)) => {
            let cert_pem = read(&cert).ok_or_else(|| Invalid(format!("`tls.cert_file`: {cert} could not be read")))?;
            let key_pem = read(&key).ok_or_else(|| Invalid(format!("`tls.key_file`: {key} could not be read")))?;
            // Conferido já: um certificado que não serve é dito ao ler a configuração, e não à primeira conexão.
            let client_ca_pem = match get("tls.client_ca_file") {
                Some(file) => Some(read(&file).ok_or_else(|| Invalid(format!("`tls.client_ca_file`: {file} could not be read")))?),
                None => None,
            };
            crate::tls::Acceptor::new(&cert_pem, &key_pem, client_ca_pem.as_deref()).map_err(|e| Invalid(format!("`tls.cert_file`, `tls.key_file` and `tls.client_ca_file`: {e}")))?;
            Some(Tls { cert_pem, key_pem, client_ca_pem })
        }
        (None, None) => None,
        _ => return Err(Invalid("`tls.cert_file` and `tls.key_file` go together: the certificate the collector shows, and its key".into())),
    };
    if tls.is_none() && get("tls.client_ca_file").is_some() {
        return Err(Invalid("`tls.client_ca_file` needs `tls.cert_file` and `tls.key_file`".into()));
    }
    // De onde se aceita: a lista de cada entrada, ou a de todas.
    let allow = |key: &str| -> Result<crate::guard::Allow, Invalid> {
        let list = get(key).or_else(|| get("allow")).unwrap_or_default();
        crate::guard::Allow::parse(&list).map_err(|e| Invalid(format!("`{}`: {e}", if get(key).is_some() { key } else { "allow" })))
    };
    let (syslog_allow, snmp_allow, email_allow) = (allow("syslog.allow")?, allow("snmp.allow")?, allow("email.allow")?);
    let rate = |key: &str| -> Result<u32, Invalid> {
        match get(key) {
            Some(v) => v.parse().ok().filter(|n| (1..=1_000_000).contains(n)).ok_or_else(|| Invalid(format!("`{key}`: {v:?} is not a number of messages a second, from 1 to 1000000"))),
            None => Ok(0),
        }
    };
    let (syslog_rate, snmp_rate) = (rate("syslog.max_per_second")?, rate("snmp.max_per_second")?);
    let syslog_tls = addr("syslog.tls")?;
    if syslog_tls.is_some() && tls.is_none() {
        return Err(Invalid("`syslog.tls` needs `tls.cert_file` and `tls.key_file`: the certificate the collector shows".into()));
    }
    let input = |prefix: &str, default_source: &str| -> Result<Option<Input>, Invalid> {
        let (udp, tcp) = match prefix {
            "syslog" => (addr("syslog.udp")?, addr("syslog.tcp")?),
            "email" => (None, addr("email.smtp")?),
            _ => (addr(&format!("{prefix}.udp"))?, None),
        };
        if udp.is_none() && tcp.is_none() && !(prefix == "syslog" && syslog_tls.is_some()) {
            return Ok(None);
        }
        let key = key_of(prefix)?.ok_or_else(|| Invalid(format!("`{prefix}.key` is required: the key of the source in vigia")))?;
        Ok(Some(Input { udp, tcp, source: source_of(prefix, default_source)?, key }))
    };
    let (syslog, snmp, email) = (input("syslog", "syslog")?, input("snmp", "snmp")?, input("email", "email")?);
    // Os arquivos a acompanhar, na ordem dos números.
    let mut numbers: Vec<u32> = seen.keys().filter_map(|k| k.strip_prefix("file.")?.split_once('.')?.0.parse().ok()).collect();
    numbers.sort_unstable();
    numbers.dedup();
    let mut files = Vec::new();
    for n in numbers {
        let path = get(&format!("file.{n}.path")).ok_or_else(|| Invalid(format!("`file.{n}.path` is required: the file to follow")))?;
        let severity = get(&format!("file.{n}.severity")).unwrap_or_else(|| "err".into());
        let severity = SEVERITIES[severity_number(&severity).ok_or_else(|| Invalid(format!("`file.{n}.severity`: {severity:?} is not a severity")))? as usize].to_string();
        files.push(FileInput { path: PathBuf::from(path), matches: word_list(get(&format!("file.{n}.match"))), excludes: word_list(get(&format!("file.{n}.exclude"))), severity });
    }
    let file = if files.is_empty() {
        None
    } else {
        let key = key_of("file")?.ok_or_else(|| Invalid("`file.key` is required: the key of the source in vigia".into()))?;
        Some(Input { udp: None, tcp: None, source: source_of("file", "arquivo")?, key })
    };
    let mut execs = Vec::new();
    let mut numbers: Vec<u32> = seen.keys().filter_map(|k| k.strip_prefix("exec.")?.split_once('.')?.0.parse().ok()).collect();
    numbers.sort_unstable();
    numbers.dedup();
    for n in numbers {
        let prefix = format!("exec.{n}");
        let command = get(&format!("{prefix}.command")).ok_or_else(|| Invalid(format!("`{prefix}.command` is required: the command to run")))?;
        let name = get(&format!("{prefix}.name")).unwrap_or_else(|| format!("exec-{n}"));
        if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            return Err(Invalid(format!("`{prefix}.name`: {name:?} has only letters, digits, - and _")));
        }
        let severity = get(&format!("{prefix}.severity")).unwrap_or_else(|| "err".into());
        let severity = SEVERITIES[severity_number(&severity).ok_or_else(|| Invalid(format!("`{prefix}.severity`: {severity:?} is not a severity")))? as usize].to_string();
        let key = key_of(&prefix)?.ok_or_else(|| Invalid(format!("`{prefix}.key` is required: the key of the source in vigia")))?;
        execs.push(ExecInput { name, command, matches: word_list(get(&format!("{prefix}.match"))), excludes: word_list(get(&format!("{prefix}.exclude"))), severity, source: source_of(&prefix, "comando")?, key });
    }
    let winlog_channels: Vec<String> = get("winlog.channels").map(|c| c.split(',').map(|w| w.trim().to_string()).filter(|w| !w.is_empty()).collect()).unwrap_or_default();
    if let Some(bad) = winlog_channels.iter().find(|c| c.len() > 200 || c.contains(['"', '\\', '*', '?'])) {
        return Err(Invalid(format!("`winlog.channels`: {bad:?} is not the name of an event log")));
    }
    let winlog = if winlog_channels.is_empty() {
        None
    } else {
        let key = key_of("winlog")?.ok_or_else(|| Invalid("`winlog.key` is required: the key of the source in vigia".into()))?;
        Some(Input { udp: None, tcp: None, source: source_of("winlog", "windows")?, key })
    };
    let winlog_level = match get("winlog.max_level") {
        Some(v) => v.parse().ok().filter(|n| (1..=5).contains(n)).ok_or_else(|| Invalid(format!("`winlog.max_level`: {v:?} is not a level from 1 (critical) to 5 (verbose)")))?,
        None => 3,
    };
    let mut snmp_users = Vec::new();
    let mut numbers: Vec<u32> = seen.keys().filter_map(|k| k.strip_prefix("snmp.v3.")?.split_once('.')?.0.parse().ok()).collect();
    numbers.sort_unstable();
    numbers.dedup();
    for n in numbers {
        let at = |field: &str| get(&format!("snmp.v3.{n}.{field}"));
        let name = at("user").ok_or_else(|| Invalid(format!("`snmp.v3.{n}.user` is required")))?;
        // A senha vem escrita ou num arquivo, como as chaves.
        let secret = |field: &str| -> Result<Option<String>, Invalid> {
            match (at(field), at(&format!("{field}_file"))) {
                (Some(_), Some(_)) => Err(Invalid(format!("`snmp.v3.{n}.{field}` and `snmp.v3.{n}.{field}_file`: give one of them"))),
                (Some(p), None) => Ok(Some(p)),
                (None, Some(path)) => read(&path).map(|p| p.trim().to_string()).filter(|p| !p.is_empty()).map(Some).ok_or_else(|| Invalid(format!("`snmp.v3.{n}.{field}_file`: {path} could not be read, or is empty"))),
                (None, None) => Ok(None),
            }
        };
        let pair = |kind: &str, password: Option<String>| -> Result<Option<(String, String)>, Invalid> {
            match (at(kind), password) {
                (Some(k), Some(p)) => Ok(Some((k, p))),
                (None, None) => Ok(None),
                _ => Err(Invalid(format!("`snmp.v3.{n}.{kind}` and its password go together"))),
            }
        };
        let auth = pair("auth", secret("auth_password")?)?;
        let privacy = pair("priv", secret("priv_password")?)?;
        let auth = match &auth {
            Some((k, p)) => Some((crate::usm::Auth::named(k).ok_or_else(|| Invalid(format!("`snmp.v3.{n}.auth`: {k:?} is not md5, sha, sha224, sha256, sha384 or sha512")))?, p.as_str())),
            None => None,
        };
        let privacy = match &privacy {
            Some((k, p)) => Some((crate::usm::Privacy::named(k).ok_or_else(|| Invalid(format!("`snmp.v3.{n}.priv`: {k:?} is not des, aes, aes192 or aes256")))?, p.as_str())),
            None => None,
        };
        let user = crate::usm::User::new(&name, auth, privacy).map_err(|e| Invalid(format!("`snmp.v3.{n}`: {e}")))?;
        if snmp_users.iter().any(|u: &crate::usm::User| u.name == user.name) {
            return Err(Invalid(format!("`snmp.v3.{n}.user`: {name:?} is declared twice")));
        }
        snmp_users.push(user);
    }
    if !snmp_users.is_empty() && snmp.is_none() {
        return Err(Invalid("SNMP v3 users are declared, and `snmp.udp` is not".into()));
    }
    let trap_names = match get("snmp.names_file") {
        Some(path) => trap_names(&read(&path).ok_or_else(|| Invalid(format!("`snmp.names_file`: {path} could not be read")))?)?,
        None => Vec::new(),
    };
    // O sinal de vida só existe com uma chave: é uma fonte à parte, de fatos.
    // Com a chave do coletor valendo para tudo, ele só existe se foi pedido: quem se apresenta
    // ao vigia já dá sinal de vida por ali.
    // Um sim ou não, com o sim por omissão.
    let yes = |key: &str| -> Result<bool, Invalid> {
        match get(key).as_deref() {
            None | Some("yes") => Ok(true),
            Some("no") => Ok(false),
            Some(other) => Err(Invalid(format!("`{key}`: {other:?} is not yes or no"))),
        }
    };
    // `heartbeat = no` (ou `heartbeat.off`) o desliga, mesmo pedido.
    let asked = ["heartbeat.key", "heartbeat.key_file", "heartbeat.source", "heartbeat.every"].iter().any(|k| get(k).is_some());
    let heartbeat = match key_of("heartbeat")? {
        Some(key) if yes("heartbeat")? && get("heartbeat.off").is_none() && asked => Some(Input { udp: None, tcp: None, source: source_of("heartbeat", "coletor")?, key }),
        _ => None,
    };
    let number = |key: &str, default: u64, min: u64, max: u64| -> Result<u64, Invalid> {
        match get(key) {
            Some(v) => v.parse().ok().filter(|n| (min..=max).contains(n)).ok_or_else(|| Invalid(format!("`{key}`: {v:?} is not a number between {min} and {max}"))),
            None => Ok(default),
        }
    };
    let proxy = get("proxy");
    if proxy.as_ref().is_some_and(|p| !p.starts_with("http://")) {
        return Err(Invalid("`proxy` is an address starting with http://".into()));
    }
    let syslog_min = match get("syslog.min_severity") {
        Some(name) => severity_number(&name).ok_or_else(|| Invalid(format!("`syslog.min_severity`: {name:?} is not a severity (emerg, alert, crit, err, warning, notice, info, debug)")))?,
        None => 4,
    };
    let queue_mb: u64 = match get("queue.max_mb") {
        Some(v) => v.parse().ok().filter(|n| (1..=65_536).contains(n)).ok_or_else(|| Invalid(format!("`queue.max_mb`: {v:?} is not a number of megabytes")))?,
        None => 256,
    };
    let remote = match own.clone() {
        Some(key) => {
            let (mut allow_file, mut allow_exec, mut allow_update) = (false, false, false);
            for what in get("collector.allow").unwrap_or_default().split(',').map(str::trim).filter(|w| !w.is_empty()) {
                match what {
                    "file" => allow_file = true,
                    "exec" => allow_exec = true,
                    "update" => allow_update = true,
                    _ => return Err(Invalid(format!("`collector.allow`: {what:?} is not `file`, `exec` or `update`"))),
                }
            }
            Some(Remote { key, every: number("collector.every", 30, 5, 3600)?, allow_file, allow_exec, allow_update })
        }
        None => None,
    };
    // Uma entrada que não escuta nada: só diz a fonte e a chave para onde o que se mede vai.
    let telemetry_input = |prefix: &str| -> Result<Input, Invalid> {
        let key = key_of(prefix)?.ok_or_else(|| Invalid(format!("`{prefix}.key` is required: the key of the source in vigia")))?;
        Ok(Input { udp: None, tcp: None, source: source_of(prefix, "observacao")?, key })
    };
    let site = match get("site") {
        None => None,
        Some(s) if s.len() <= 64 && s.chars().all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c)) => Some(s),
        Some(s) => return Err(Invalid(format!("`site`: {s:?} is not the name of a site: letters, digits, '_', '-' or '.', up to 64"))),
    };
    let mut snmp_polls = Vec::new();
    let mut numbers: Vec<u32> = seen.keys().filter_map(|k| k.strip_prefix("snmp_poll.")?.split_once('.')?.0.parse().ok()).collect();
    numbers.sort_unstable();
    numbers.dedup();
    for n in numbers {
        let prefix = format!("snmp_poll.{n}");
        let address = need(&format!("{prefix}.target"))?;
        let destination: SocketAddr = address.parse().or_else(|_| format!("{address}:161").parse())
            .map_err(|_| Invalid(format!("`{prefix}.target`: {address:?} is not an IPv4 address, with or without a port")))?;
        if !matches!(destination.ip(), std::net::IpAddr::V4(ip) if ip.is_private() || ip.is_loopback() || ip.is_link_local()) || destination.port() == 0 {
            return Err(Invalid(format!("`{prefix}.target` must be a private IPv4 address: the collector only asks what is on its own network")));
        }
        let community = match (get(&format!("{prefix}.community")), get(&format!("{prefix}.credentials_file"))) {
            (Some(_), Some(_)) => return Err(Invalid(format!("`{prefix}.community` and `{prefix}.credentials_file`: give one of them"))),
            (Some(c), None) => c,
            (None, Some(path)) => {
                let text = read(&path).ok_or_else(|| Invalid(format!("`{prefix}.credentials_file`: {path} could not be read")))?;
                let mut found = text.lines().filter_map(|line| {
                    let (directive, value) = line.trim().split_once(char::is_whitespace)?;
                    directive.eq_ignore_ascii_case("defCommunity").then_some(value.trim())
                });
                let value = found.next().map(|v| v.strip_prefix('"').and_then(|v| v.strip_suffix('"')).unwrap_or(v).to_string())
                    .filter(|_| found.next().is_none())
                    .ok_or_else(|| Invalid(format!("`{prefix}.credentials_file`: {path} must give one `defCommunity` line")))?;
                value
            }
            (None, None) => return Err(Invalid(format!("`{prefix}.community` is required: the read-only community of the device (or `{prefix}.credentials_file`)"))),
        };
        if community.is_empty() || community.len() > 255 || community.chars().any(|c| c.is_control() || c == '"') {
            return Err(Invalid(format!("`{prefix}.community` is not a community string")));
        }
        let list = |key: &str| -> Vec<String> { get(&format!("{prefix}.{key}")).map(|v| v.split(',').map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect()).unwrap_or_default() };
        let mut names = Vec::new();
        for pair in list("names") {
            let Some((ifname, alias)) = pair.split_once('=') else {
                return Err(Invalid(format!("`{prefix}.names`: {pair:?} is not `interface=name`")));
            };
            names.push((ifname.trim().to_string(), alias.trim().chars().take(64).collect()));
        }
        snmp_polls.push(SnmpPoll { name: format!("snmp-poll-{n}"), destination, community, every: number(&format!("{prefix}.every"), 60, 15, 3600)?, input: telemetry_input(&prefix)?, names, wan: list("wan") });
    }
    // As impressoras ditas uma a uma, lidas pelo Printer-MIB a cada 5 minutos por omissão.
    let mut printer_polls = Vec::new();
    let mut numbers: Vec<u32> = seen.keys().filter_map(|k| k.strip_prefix("printer_poll.")?.split_once('.')?.0.parse().ok()).collect();
    numbers.sort_unstable();
    numbers.dedup();
    for n in numbers {
        let prefix = format!("printer_poll.{n}");
        let address = need(&format!("{prefix}.target"))?;
        let destination: SocketAddr = address.parse().or_else(|_| format!("{address}:161").parse())
            .map_err(|_| Invalid(format!("`{prefix}.target`: {address:?} is not an IPv4 address, with or without a port")))?;
        if !matches!(destination.ip(), std::net::IpAddr::V4(ip) if ip.is_private() || ip.is_loopback() || ip.is_link_local()) || destination.port() == 0 {
            return Err(Invalid(format!("`{prefix}.target` must be a private IPv4 address: the collector only asks what is on its own network")));
        }
        let community = get(&format!("{prefix}.community")).unwrap_or_else(|| "public".into());
        if community.len() > 255 || community.chars().any(|c| c.is_control() || c == '"') {
            return Err(Invalid(format!("`{prefix}.community` is not a community string")));
        }
        printer_polls.push(SnmpPoll { name: format!("printer-poll-{n}"), destination, community, every: number(&format!("{prefix}.every"), 300, 60, 3600)?,
                                      input: telemetry_input(&prefix)?, names: Vec::new(), wan: Vec::new() });
    }
    // Cada entrada padrão tem a sua chave de desligar: `host_metrics = no`, `host_inventory = no`,
    // `discovery = no` (e `host_usb = no`, `host_printers = no`). Ela vence o que se disse da entrada.
    let host_metrics = if yes("host_metrics")? && seen.keys().any(|key| key.starts_with("host_metrics.")) {
        if !cfg!(any(target_os = "linux", target_os = "macos", windows)) {
            return Err(Invalid("`host_metrics` is available on Linux, macOS and Windows".into()));
        }
        Some(HostMetrics { every: number("host_metrics.every", 60, 15, 3600)?, input: telemetry_input("host_metrics")? })
    } else { None };
    // A ficha da máquina vem com as medidas dela (de hora em hora, por omissão), ou sozinha;
    // `host_inventory.every = 0` a desliga. A fonte e a chave, se não ditas, são as das medidas.
    let host_inventory = if yes("host_inventory")? && seen.keys().any(|key| key.starts_with("host_inventory.") || key.starts_with("host_metrics.")) {
        if !cfg!(any(target_os = "linux", target_os = "macos", windows)) {
            return Err(Invalid("`host_inventory` is available on Linux, macOS and Windows".into()));
        }
        let every = number("host_inventory.every", 3600, 0, 86_400)?;
        if every != 0 && every < 300 {
            return Err(Invalid(format!("`host_inventory.every`: {every} is not 0 (off) or a number between 300 and 86400")));
        }
        let told = ["host_inventory.key", "host_inventory.key_file"].iter().any(|k| get(k).is_some());
        let key = key_of(if told { "host_inventory" } else { "host_metrics" })?
            .ok_or_else(|| Invalid("`host_inventory.key` is required: the key of the source in vigia".into()))?;
        let source = source_of("host_inventory", &source_of("host_metrics", "observacao")?)?;
        (every != 0).then_some(HostInventory { every, input: Input { udp: None, tcp: None, source, key } })
    } else { None };
    // As impressoras da própria máquina (as filas do CUPS; no Windows, as do spooler) vão com
    // as medidas dela, no mesmo ritmo e para a mesma fonte; com só a ficha, a cada minuto, para
    // a fonte da ficha.
    let host_printers = if yes("host_printers")? && cfg!(any(target_os = "linux", target_os = "macos", windows)) {
        host_metrics.clone().or_else(|| host_inventory.as_ref().map(|i| HostMetrics { every: 60, input: i.input.clone() }))
    } else { None };
    // Os dispositivos USB (o PinPad, o leitor, a balança, a impressora de cupom), do mesmo jeito.
    let host_usb = if yes("host_usb")? && cfg!(any(target_os = "linux", target_os = "macos", windows)) {
        host_metrics.clone().or_else(|| host_inventory.as_ref().map(|i| HostMetrics { every: 60, input: i.input.clone() }))
    } else { None };
    let discovery = if yes("discovery")? && seen.keys().any(|key| key.starts_with("discovery.")) {
        if !cfg!(any(target_os = "linux", target_os = "macos", windows)) {
            return Err(Invalid("`discovery` is available on Linux, macOS and Windows".into()));
        }
        let cidr = need("discovery.network")?;
        let invalid = || Invalid("`discovery.network` must be an authorized private IPv4 CIDR".into());
        let (address, length) = cidr.split_once('/').ok_or_else(invalid)?;
        let network: std::net::Ipv4Addr = address.parse().map_err(|_| invalid())?;
        let minimum = match network.octets() {
            [10, ..] => 8,
            [172, 16..=31, ..] => 12,
            [192, 168, ..] => 16,
            _ => return Err(invalid()),
        };
        let prefix: u8 = length.parse().ok().filter(|value| (minimum..=30).contains(value)).ok_or_else(invalid)?;
        if u32::from(network).trailing_zeros() < 32 - u32::from(prefix) {
            return Err(invalid());
        }
        let community = get("discovery.snmp_community").unwrap_or_else(|| "public".into());
        if community.len() > 255 || community.chars().any(|c| c.is_control() || c == '"') {
            return Err(Invalid("`discovery.snmp_community` is not a community string".into()));
        }
        let snmp = match get("discovery.snmp").as_deref() {
            None | Some("yes") => Some(community),
            Some("no") => None,
            Some(other) => return Err(Invalid(format!("`discovery.snmp`: {other:?} is not yes or no"))),
        };
        let ports = match get("discovery.ports").as_deref() {
            None | Some("yes") => true,
            Some("no") => false,
            Some(other) => return Err(Invalid(format!("`discovery.ports`: {other:?} is not yes or no"))),
        };
        Some(Discovery { network, prefix, every: number("discovery.every", 300, 120, 3600)?,
                         input: telemetry_input("discovery")?, snmp, ports, printers: yes("discovery.printers")? })
    } else { None };
    let kubernetes = if seen.keys().any(|key| key.starts_with("kubernetes.")) {
        // Um nome do Kubernetes: letras minúsculas, dígitos e '-', até 63 (o de um namespace).
        let dns_label = |s: &str| !s.is_empty() && s.len() <= 63 && s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
        let every = number("kubernetes.every", 60, 0, 3600)?;
        if every != 0 && every < 15 {
            return Err(Invalid(format!("`kubernetes.every`: {every} is not 0 (off) or a number between 15 and 3600")));
        }
        let told = get("kubernetes.api");
        let api = told.clone().unwrap_or_else(|| "https://kubernetes.default.svc".into()).trim_end_matches('/').to_string();
        if !(api.starts_with("https://") || api.starts_with("http://")) || api.contains(' ') {
            return Err(Invalid(format!("`kubernetes.api`: {api:?} is an address starting with https://")));
        }
        // De dentro do cluster, o token e as autoridades são os da conta de serviço do pod; de
        // fora, os arquivos dados (um `kubectl proxy` em http://127.0.0.1:8001 não pede nenhum).
        let inside = |file: &str| told.is_none().then(|| PathBuf::from(format!("{SERVICE_ACCOUNT}/{file}")));
        let token_file = get("kubernetes.token_file").map(PathBuf::from).or_else(|| inside("token"));
        let ca_file = get("kubernetes.ca_file").map(PathBuf::from).or_else(|| inside("ca.crt"));
        // Os arquivos ditos são conferidos já; os da conta de serviço só existem dentro do pod.
        if let Some(path) = get("kubernetes.token_file") {
            read(&path).filter(|t| !t.trim().is_empty()).ok_or_else(|| Invalid(format!("`kubernetes.token_file`: {path} could not be read, or is empty")))?;
        }
        if let Some(path) = get("kubernetes.ca_file") {
            let pem = read(&path).ok_or_else(|| Invalid(format!("`kubernetes.ca_file`: {path} could not be read")))?;
            crate::sink::certificates(&pem).map_err(|e| Invalid(format!("`kubernetes.ca_file`: {e}")))?;
        }
        let namespaces = word_list(get("kubernetes.namespaces"));
        if let Some(bad) = namespaces.iter().find(|n| !dns_label(n)) {
            return Err(Invalid(format!("`kubernetes.namespaces`: {bad:?} is not the name of a namespace")));
        }
        let cluster = get("kubernetes.cluster").unwrap_or_else(|| "kubernetes".into());
        if cluster.len() > 64 || !cluster.chars().all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c)) {
            return Err(Invalid(format!("`kubernetes.cluster`: {cluster:?} is not a name: letters, digits, '_', '-' or '.', up to 64")));
        }
        let mut logs = Vec::new();
        let mut numbers: Vec<u32> = seen.keys().filter_map(|k| k.strip_prefix("kubernetes.logs.")?.split_once('.')?.0.parse().ok()).collect();
        numbers.sort_unstable();
        numbers.dedup();
        for n in numbers {
            let prefix = format!("kubernetes.logs.{n}");
            let namespace = need(&format!("{prefix}.namespace"))?;
            if !dns_label(&namespace) {
                return Err(Invalid(format!("`{prefix}.namespace`: {namespace:?} is not the name of a namespace")));
            }
            let selector = get(&format!("{prefix}.selector")).unwrap_or_default();
            if selector.len() > 1024 || selector.chars().any(char::is_control) {
                return Err(Invalid(format!("`{prefix}.selector` is not a label selector")));
            }
            let container = get(&format!("{prefix}.container"));
            if container.as_deref().is_some_and(|c| !dns_label(c)) {
                return Err(Invalid(format!("`{prefix}.container` is not the name of a container")));
            }
            let severity = get(&format!("{prefix}.severity")).unwrap_or_else(|| "err".into());
            let severity = SEVERITIES[severity_number(&severity).ok_or_else(|| Invalid(format!("`{prefix}.severity`: {severity:?} is not a severity")))? as usize].to_string();
            let key = key_of(&prefix)?.ok_or_else(|| Invalid(format!("`{prefix}.key` is required: the key of the source in vigia")))?;
            logs.push(PodLogs { name: format!("kubernetes-logs-{n}"), namespace, selector, container, matches: word_list(get(&format!("{prefix}.match"))),
                                excludes: word_list(get(&format!("{prefix}.exclude"))), severity, input: Input { udp: None, tcp: None, source: source_of(&prefix, "kubernetes")?, key } });
        }
        if every == 0 && logs.is_empty() {
            None
        } else {
            // Sem fatos, a fonte deles não precisa de chave: cada log tem a sua.
            let input = if every == 0 { Input { udp: None, tcp: None, source: source_of("kubernetes", "observacao")?, key: key_of("kubernetes")?.unwrap_or_default() } } else { telemetry_input("kubernetes")? };
            Some(Kubernetes { every, api, token_file, ca_file, namespaces, cluster, input, logs })
        }
    } else { None };
    // As ferramentas do cliente, lidas pela API: o que muda nos problemas vira alerta na fonte
    // da ferramenta; as medidas e o inventário viram fatos.
    let mut pulls = Vec::new();
    let mut numbers: Vec<u32> = seen.keys().filter_map(|k| k.strip_prefix("pull.")?.split_once('.')?.0.parse().ok()).collect();
    numbers.sort_unstable();
    numbers.dedup();
    for n in numbers {
        let prefix = format!("pull.{n}");
        let tool = match need(&format!("{prefix}.tool"))?.as_str() {
            "zabbix" => Tool::Zabbix,
            "prtg" => Tool::Prtg,
            "prometheus" => Tool::Prometheus,
            "datadog" => Tool::Datadog,
            other => return Err(Invalid(format!("`{prefix}.tool`: {other:?} is not zabbix, prtg, prometheus or datadog"))),
        };
        // Um segredo dito na linha ou num arquivo da máquina, nunca os dois.
        let secret = |field: &str| -> Result<Option<String>, Invalid> {
            match (get(&format!("{prefix}.{field}")), get(&format!("{prefix}.{field}_file"))) {
                (Some(_), Some(_)) => Err(Invalid(format!("`{prefix}.{field}` and `{prefix}.{field}_file`: give one of them"))),
                (Some(v), None) => Ok(Some(v)),
                (None, Some(path)) => read(&path).map(|v| v.trim().to_string()).filter(|v| !v.is_empty()).map(Some)
                    .ok_or_else(|| Invalid(format!("`{prefix}.{field}_file`: {path} could not be read, or is empty"))),
                (None, None) => Ok(None),
            }
        };
        let (token, passhash, api_key, app_key) = (secret("token")?, secret("passhash")?, secret("api_key")?, secret("app_key")?);
        let user = get(&format!("{prefix}.user"));
        if [&token, &passhash, &api_key, &app_key, &user].iter().any(|v| v.as_deref().is_some_and(|v| v.chars().any(char::is_control))) {
            return Err(Invalid(format!("`{prefix}`: a credential has a control character")));
        }
        let site = get(&format!("{prefix}.site")).unwrap_or_else(|| "datadoghq.com".into());
        if !site.chars().all(|c| c.is_ascii_alphanumeric() || "-.".contains(c)) || site.is_empty() {
            return Err(Invalid(format!("`{prefix}.site`: {site:?} is not a Datadog site like datadoghq.com or datadoghq.eu")));
        }
        let url = match (get(&format!("{prefix}.url")), tool) {
            (Some(url), _) => url,
            (None, Tool::Datadog) => format!("https://api.{site}"),
            (None, _) => return Err(Invalid(format!("`{prefix}.url` is required: the address of the {} server", tool.name()))),
        };
        let url = url.trim_end_matches('/').to_string();
        if !(url.starts_with("https://") || url.starts_with("http://")) || url.contains(char::is_whitespace) {
            return Err(Invalid(format!("`{prefix}.url`: {url:?} is an address starting with https://")));
        }
        match tool {
            Tool::Zabbix if token.is_none() => return Err(Invalid(format!("`{prefix}.token` is required: an API token of a Zabbix user that only reads (or `{prefix}.token_file`)"))),
            Tool::Prtg if token.is_none() && (user.is_none() || passhash.is_none()) =>
                return Err(Invalid(format!("`{prefix}.token` is required: the API token of a PRTG user that only reads (or `{prefix}.user` and `{prefix}.passhash`)"))),
            Tool::Datadog if api_key.is_none() || app_key.is_none() =>
                return Err(Invalid(format!("`{prefix}.api_key` and `{prefix}.app_key` are required: the API key and an application key with read scopes"))),
            _ => {}
        }
        let ca_pem = match get(&format!("{prefix}.ca_file")) {
            Some(path) => {
                let pem = read(&path).ok_or_else(|| Invalid(format!("`{prefix}.ca_file`: {path} could not be read")))?;
                crate::sink::certificates(&pem).map_err(|e| Invalid(format!("`{prefix}.ca_file`: {e}")))?;
                Some(pem)
            }
            None => None,
        };
        let state_every = number(&format!("{prefix}.state_every"), 60, 15, 3600)?;
        // O Datadog conta os pedidos de medidas por hora: menos de 5 minutos não se pede.
        let least = if tool == Tool::Datadog { 300 } else { 60 };
        let metrics_every = number(&format!("{prefix}.metrics_every"), 300, 0, 86_400)?;
        if metrics_every != 0 && metrics_every < least {
            return Err(Invalid(format!("`{prefix}.metrics_every`: {metrics_every} is not 0 (off) or a number between {least} and 86400")));
        }
        let inventory_every = number(&format!("{prefix}.inventory_every"), 3600, 0, 86_400)?;
        if inventory_every != 0 && inventory_every < 300 {
            return Err(Invalid(format!("`{prefix}.inventory_every`: {inventory_every} is not 0 (off) or a number between 300 and 86400")));
        }
        let key = key_of(&prefix)?.ok_or_else(|| Invalid(format!("`{prefix}.key` is required: the key of the sources in vigia")))?;
        let facts_source = get(&format!("{prefix}.facts_source")).unwrap_or_else(|| "observacao".into());
        if facts_source.contains('/') || facts_source.contains(' ') || facts_source.contains('?') {
            return Err(Invalid(format!("`{prefix}.facts_source`: {facts_source:?} is not the name of a source")));
        }
        pulls.push(Pull { name: format!("pull-{n}"), tool, url, token, user, passhash, api_key, app_key, ca_pem, state_every, metrics_every, inventory_every,
                          alerts: Input { udp: None, tcp: None, source: source_of(&prefix, tool.source())?, key: key.clone() },
                          facts: Input { udp: None, tcp: None, source: facts_source, key } });
    }
    let checks = checks_of(&seen, &get, read, &key_of, &source_of)?;
    let apm = apm_of(&get, &telemetry_input, get("site").or_else(|| get("name")).unwrap_or_else(|| "coletor".into()))?;
    let databases = databases_of(&get, &telemetry_input)?;
    if apm.is_none() && databases.is_none() && syslog.is_none() && snmp.is_none() && email.is_none() && file.is_none() && execs.is_empty() && kubernetes.is_none() && pulls.is_empty() && checks.is_none()
        && winlog.is_none() && remote.is_none() && snmp_polls.is_empty() && printer_polls.is_empty() && host_metrics.is_none() && host_inventory.is_none() && discovery.is_none() {
        return Err(Invalid("nothing to listen to: configure an input or native telemetry".into()));
    }
    Ok(Config {
        vigia,
        name: get("name").unwrap_or_else(|| "coletor".into()),
        dir: PathBuf::from(need("dir")?),
        queue_bytes: queue_mb << 20,
        syslog,
        syslog_min,
        snmp,
        snmp_polls,
        host_metrics,
        host_inventory,
        discovery,
        printer_polls,
        host_printers,
        host_usb,
        site,
        snmp_users,
        mibs_dir: get("snmp.mibs_dir").map(PathBuf::from),
        trap_names,
        email,
        email_max_bytes: (number("email.max_kb", 512, 1, 65_536)? as usize) << 10,
        email_recovered: words("email.recovered_words", "recovery,recovered,resolved,resolvido,resolvida,normalizado,normalizada,cleared,[ok]"),
        email_problem: words("email.problem_words", "problem,problema,alert,alerta,firing,critical,crítico,warning,triggered"),
        file,
        files,
        execs,
        winlog,
        winlog_channels,
        winlog_level,
        heartbeat,
        heartbeat_secs: number("heartbeat.every", 60, 5, 3600)?,
        proxy,
        ca_file: get("ca_file").map(PathBuf::from),
        log: get("log").map(PathBuf::from),
        objects: crate::mib::Objects::default(),
        syslog_allow,
        snmp_allow,
        email_allow,
        syslog_rate,
        snmp_rate,
        syslog_drop: get("syslog.drop").map(|d| d.split(',').map(|w| w.trim().to_lowercase()).filter(|w| !w.is_empty()).collect()).unwrap_or_default(),
        syslog_tls,
        tls,
        remote,
        update_key,
        kubernetes,
        pulls,
        checks,
        apm,
        databases,
    })
}

/// O endereço é desta máquina? `127.0.0.0/8`, `::1` ou `localhost`.
fn loopback(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://").or_else(|| url.strip_prefix("https://")) else { return false };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return false;
    }
    let host = match authority.strip_prefix('[') {
        Some(inside) => inside.split(']').next().unwrap_or(""),
        None => authority.rsplit_once(':').map(|(h, _)| h).unwrap_or(authority),
    };
    host.eq_ignore_ascii_case("localhost") || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// As aplicações (`apm.*`): ligadas só com `apm.enabled = yes`. O endereço das métricas é desta
/// máquina, a não ser que o arquivo dela diga `apm.allow_remote = yes` (de longe não se diz).
fn apm_of(get: &Lookup, telemetry_input: &dyn Fn(&str) -> Result<Input, Invalid>, default_cluster: String) -> Result<Option<Apm>, Invalid> {
    match get("apm.enabled").as_deref() {
        None | Some("no") => return Ok(None),
        Some("yes") => {}
        Some(other) => return Err(Invalid(format!("`apm.enabled`: {other:?} is not yes or no"))),
    }
    if cfg!(windows) {
        return Err(Invalid("`apm` is available on Linux, where Beyla (eBPF) runs beside the collector; not on Windows".into()));
    }
    let every = match get("apm.every") {
        Some(v) => v.parse().ok().filter(|n| (15..=600).contains(n)).ok_or_else(|| Invalid(format!("`apm.every`: {v:?} is not a number between 15 and 600")))?,
        None => 60,
    };
    let metrics_url = get("apm.metrics_url").unwrap_or_else(|| "http://127.0.0.1:9400/metrics".into());
    if !(metrics_url.starts_with("http://") || metrics_url.starts_with("https://")) || metrics_url.contains(char::is_whitespace) {
        return Err(Invalid(format!("`apm.metrics_url`: {metrics_url:?} is an address starting with http://")));
    }
    let remote = match get("apm.allow_remote").as_deref() {
        None | Some("no") => false,
        Some("yes") => true,
        Some(other) => return Err(Invalid(format!("`apm.allow_remote`: {other:?} is not yes or no"))),
    };
    if !remote && !loopback(&metrics_url) {
        return Err(Invalid(format!("`apm.metrics_url`: {metrics_url:?} is not on this machine (127.0.0.1, ::1 or localhost); Beyla listens beside the collector. Another address takes `apm.allow_remote = yes` in this machine's own file")));
    }
    let list = |key: &str| -> Result<Vec<String>, Invalid> {
        let names = word_list(get(key));
        let pattern = |n: &str| {
            let core = n.strip_prefix('*').or_else(|| n.strip_suffix('*')).unwrap_or(n);
            !n.is_empty() && n.len() <= 63 && !core.contains('*') && core.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        };
        match names.iter().find(|n| !pattern(n)) {
            Some(bad) => Err(Invalid(format!("`{key}`: {bad:?} is not the name of a namespace (a `*` may start or end it)"))),
            None => Ok(names),
        }
    };
    let (namespaces, exclude_namespaces) = (list("apm.namespaces")?, list("apm.exclude_namespaces")?);
    let cluster = get("apm.cluster").unwrap_or(default_cluster);
    if cluster.is_empty() || cluster.len() > 64 || !cluster.chars().all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c)) {
        return Err(Invalid(format!("`apm.cluster`: {cluster:?} is not a name: letters, digits, '_', '-' or '.', up to 64")));
    }
    let application = get("apm.application");
    if let Some(a) = application.as_deref().filter(|a| a.is_empty() || a.len() > 64 || !a.chars().all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))) {
        return Err(Invalid(format!("`apm.application`: {a:?} is not a name: letters, digits, '_', '-' or '.', up to 64")));
    }
    // O perfil sob demanda: as pilhas chegam do perfilador ao lado, só pelo loopback.
    let (include_containers, docker_only) = match get("apm.include_containers").as_deref() {
        None | Some("no") => (false, false),
        Some("yes") => (true, false),
        Some("docker") => (true, true),
        Some(other) => return Err(Invalid(format!("`apm.include_containers`: {other:?} is not yes, no or docker"))),
    };
    let docker_socket = std::path::PathBuf::from(get("apm.docker_socket").unwrap_or_else(|| "/var/run/docker.sock".into()));
    if !docker_socket.is_absolute() {
        return Err(Invalid(format!("`apm.docker_socket`: {:?} is not an absolute path", docker_socket.display().to_string())));
    }
    let profiles = match get("apm.profiles").as_deref() {
        None | Some("yes") => {
            let listen = get("apm.profiles_listen").unwrap_or_else(|| "127.0.0.1:9401".into());
            let address: SocketAddr = listen.parse().map_err(|_| Invalid(format!("`apm.profiles_listen`: {listen:?} is not an address like 127.0.0.1:9401")))?;
            if !address.ip().is_loopback() || address.port() == 0 {
                return Err(Invalid(format!("`apm.profiles_listen`: {listen:?} must be a loopback address with a port: the profiler sends from beside the collector")));
            }
            Some(address)
        }
        Some("no") => None,
        Some(other) => return Err(Invalid(format!("`apm.profiles`: {other:?} is not yes or no"))),
    };
    let profiles_hz = match get("apm.profiles_hz") {
        None => 19,
        Some(v) => match v.trim().parse::<u32>() {
            Ok(n) if (1..=1000).contains(&n) => n,
            _ => return Err(Invalid(format!("`apm.profiles_hz`: {v:?} is not a number of samples per second from 1 to 1000"))),
        },
    };
    Ok(Some(Apm { every, metrics_url, namespaces, exclude_namespaces, cluster, application, include_containers, docker_only, docker_socket, profiles, profiles_hz, input: telemetry_input("apm")? }))
}

type Lookup<'a> = dyn Fn(&str) -> Option<String> + 'a;

/// Os bancos em contêineres (`db.*`): ligados só com `db.discover = yes`.
fn databases_of(get: &Lookup, telemetry_input: &dyn Fn(&str) -> Result<Input, Invalid>) -> Result<Option<Databases>, Invalid> {
    match get("db.discover").as_deref() {
        None | Some("no") => {
            if let Some(key) = ["db.every", "db.mongo_every", "db.timeout", "db.exclude"].iter().find(|k| get(k).is_some()) {
                return Err(Invalid(format!("`{key}` needs `db.discover = yes`")));
            }
            return Ok(None);
        }
        Some("yes") => {}
        Some(other) => return Err(Invalid(format!("`db.discover`: {other:?} is not yes or no"))),
    }
    if !cfg!(unix) {
        return Err(Invalid("`db.discover` asks Docker by its Unix socket: Linux and macOS, not Windows".into()));
    }
    let number = |key: &str, default: u64, min: u64, max: u64| -> Result<u64, Invalid> {
        match get(key) {
            Some(v) => v.parse().ok().filter(|n| (min..=max).contains(n)).ok_or_else(|| Invalid(format!("`{key}`: {v:?} is not a number between {min} and {max}"))),
            None => Ok(default),
        }
    };
    let every = number("db.every", 60, 30, 3600)?;
    let mongo_every = number("db.mongo_every", 180, 30, 3600)?;
    let timeout = number("db.timeout", 5, 1, 30)?;
    if timeout >= every.min(mongo_every) {
        return Err(Invalid("`db.timeout` must be shorter than `db.every` and `db.mongo_every`".into()));
    }
    let exclude = word_list(get("db.exclude"));
    if let Some(bad) = exclude.iter().find(|n| {
        let core = n.strip_prefix('*').or_else(|| n.strip_suffix('*')).unwrap_or(n);
        core.contains('*') || n.len() > 128 || !core.chars().all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))
    }) {
        return Err(Invalid(format!("`db.exclude`: {bad:?} is not the name of a container (a `*` may start or end it)")));
    }
    let docker_socket = PathBuf::from(get("apm.docker_socket").unwrap_or_else(|| crate::docker::SOCKET.into()));
    if !docker_socket.is_absolute() {
        return Err(Invalid(format!("`apm.docker_socket`: {:?} is not an absolute path", docker_socket.display().to_string())));
    }
    Ok(Some(Databases { every, mongo_every, timeout, exclude, docker_socket, input: telemetry_input("db")? }))
}

/// As verificações sintéticas (`check.N.*`): cada uma conferida já, para um alvo que não serve
/// ser dito ao ler a configuração, e não na primeira vez que roda.
fn checks_of(
    seen: &std::collections::BTreeMap<String, String>,
    get: &Lookup<'_>,
    read: &dyn Fn(&str) -> Option<String>,
    key_of: &dyn Fn(&str) -> Result<Option<String>, Invalid>,
    source_of: &dyn Fn(&str, &str) -> Result<String, Invalid>,
) -> Result<Option<Checks>, Invalid> {
    let mut numbers: Vec<u32> = seen.keys().filter_map(|k| k.strip_prefix("check.")?.split_once('.')?.0.parse().ok()).collect();
    numbers.sort_unstable();
    numbers.dedup();
    if numbers.is_empty() {
        if seen.keys().any(|k| k.starts_with("check.")) {
            return Err(Invalid("`check.source` and `check.key` need a check: `check.1.type`, `check.1.name` and `check.1.target`".into()));
        }
        return Ok(None);
    }
    let number = |key: &str, default: i64, min: i64, max: i64| -> Result<i64, Invalid> {
        match get(key) {
            Some(v) => v.parse().ok().filter(|n| (min..=max).contains(n)).ok_or_else(|| Invalid(format!("`{key}`: {v:?} is not a number between {min} and {max}"))),
            None => Ok(default),
        }
    };
    let yes = |key: &str, default: bool| -> Result<bool, Invalid> {
        match get(key).as_deref() {
            None => Ok(default),
            // yes/no como no resto do arquivo, e true/false e 1/0 como o console escreve.
            Some("yes" | "sim" | "true" | "1") => Ok(true),
            Some("no" | "não" | "nao" | "false" | "0") => Ok(false),
            Some(other) => Err(Invalid(format!("`{key}`: {other:?} is not yes or no"))),
        }
    };
    let mut list: Vec<Check> = Vec::new();
    for n in numbers {
        let prefix = format!("check.{n}");
        let field = |f: &str| format!("{prefix}.{f}");
        let need = |f: &str, what: &str| get(&field(f)).ok_or_else(|| Invalid(format!("`{prefix}.{f}` is required: {what}")));
        let kind_text = need("type", "http, tcp, dns, ping, tls, smtp, imap, pop3 or db")?;
        let kind = CheckKind::parse(&kind_text).ok_or_else(|| Invalid(format!("`{prefix}.type`: {kind_text:?} is not http, tcp, dns, ping, tls, smtp, imap, pop3 or db")))?;
        let name = need("name", "a label for the check, like site-erp")?;
        if name.chars().count() > 100 || name.chars().any(char::is_control) {
            return Err(Invalid(format!("`{prefix}.name`: {name:?} is not a label of up to 100 characters")));
        }
        if list.iter().any(|c| c.name == name) {
            return Err(Invalid(format!("`{prefix}.name`: {name:?} names another check too")));
        }
        let target = need("target", "what to check")?;
        let target = valid_target(kind, &target).map_err(|e| Invalid(format!("`{prefix}.target`: {e}")))?;
        let mut check = Check::new(&name, kind, &target);
        check.every = number(&field("every"), 60, 30, 3600)? as u64;
        check.timeout = number(&field("timeout"), 10, 1, 60)? as u64;
        if check.timeout >= check.every {
            return Err(Invalid(format!("`{prefix}.timeout` must be shorter than `{prefix}.every`")));
        }
        // Os campos de um tipo, ditos para outro, são um engano: é dito, e não ignorado.
        let only = |fields: &[&str], kinds: &[CheckKind]| -> Result<(), Invalid> {
            for f in fields {
                if get(&field(f)).is_some() && !kinds.contains(&kind) {
                    return Err(Invalid(format!("`{prefix}.{f}` is not for a {} check", kind.name())));
                }
            }
            Ok(())
        };
        use CheckKind::*;
        only(&["method", "expect_status", "expect_text", "not_text", "user", "password", "password_file", "follow", "insecure"], &[Http])?;
        only(&["warn_days", "crit_days"], &[Http, Tls, Smtp, Imap, Pop3])?;
        only(&["expect_name", "ca_file"], &[Http, Tls, Smtp, Imap, Pop3])?;
        only(&["expect", "record"], &[Dns])?;
        only(&["expect_banner"], &[Tcp, Smtp, Imap, Pop3])?;
        only(&["count"], &[Ping])?;
        if kind != Http && seen.keys().any(|k| k.starts_with(&format!("{prefix}.header."))) {
            return Err(Invalid(format!("`{prefix}.header.*` is only for an http check")));
        }
        if let Some(method) = get(&field("method")) {
            let method = method.to_ascii_uppercase();
            if !matches!(method.as_str(), "GET" | "HEAD" | "POST") {
                return Err(Invalid(format!("`{prefix}.method`: {method:?} is not GET, HEAD or POST")));
            }
            check.method = method;
        }
        if let Some(status) = get(&field("expect_status")) {
            check.expect_status = status_range(&status).ok_or_else(|| Invalid(format!("`{prefix}.expect_status`: {status:?} is not a status like 200 or a range like 200-299")))?;
        }
        check.expect_text = get(&field("expect_text"));
        check.not_text = get(&field("not_text"));
        for (k, v) in seen.iter() {
            if let Some(header) = k.strip_prefix(&format!("{prefix}.header.")) {
                if v.chars().any(char::is_control) {
                    return Err(Invalid(format!("`{k}`: a header value has a control character")));
                }
                check.headers.push((header.to_string(), v.clone()));
            }
        }
        check.user = get(&field("user"));
        check.password = match (get(&field("password")), get(&field("password_file"))) {
            (Some(_), Some(_)) => return Err(Invalid(format!("`{prefix}.password` and `{prefix}.password_file`: give one of them"))),
            (Some(p), None) => Some(p),
            (None, Some(path)) => Some(read(&path).map(|v| v.trim_end_matches(['\r', '\n']).to_string()).filter(|v| !v.is_empty())
                .ok_or_else(|| Invalid(format!("`{prefix}.password_file`: {path} could not be read, or is empty")))?),
            (None, None) => None,
        };
        if check.password.is_some() != check.user.is_some() {
            return Err(Invalid(format!("`{prefix}.user` and `{prefix}.password` go together: the basic authentication of the site")));
        }
        if [&check.user, &check.password].iter().any(|v| v.as_deref().is_some_and(|v| v.chars().any(char::is_control)) ) || check.user.as_deref().is_some_and(|u| u.contains(':')) {
            return Err(Invalid(format!("`{prefix}.user`: a credential has a control character, or the user a colon")));
        }
        check.follow = yes(&field("follow"), true)?;
        check.insecure = yes(&field("insecure"), false)?;
        check.warn_days = number(&field("warn_days"), 21, 0, 3650)?;
        check.crit_days = number(&field("crit_days"), 7, 0, 3650)?;
        if check.crit_days > check.warn_days {
            return Err(Invalid(format!("`{prefix}.crit_days` is more than `{prefix}.warn_days`: the critical comes closer to the end")));
        }
        if let Some(expect_name) = get(&field("expect_name")) {
            if expect_name.contains(|c: char| c.is_whitespace() || c == '/') {
                return Err(Invalid(format!("`{prefix}.expect_name`: {expect_name:?} is not a host name")));
            }
            check.expect_name = Some(expect_name);
        }
        if let Some(path) = get(&field("ca_file")) {
            let pem = read(&path).ok_or_else(|| Invalid(format!("`{prefix}.ca_file`: {path} could not be read")))?;
            crate::sink::certificates(&pem).map_err(|e| Invalid(format!("`{prefix}.ca_file`: {e}")))?;
            check.ca_pem = Some(pem);
        }
        if let Some(expect) = get(&field("expect")) {
            check.expect = expect.split(',').map(str::trim).filter(|a| !a.is_empty())
                .map(|a| a.parse().map_err(|_| Invalid(format!("`{prefix}.expect`: {a:?} is not an IP address"))))
                .collect::<Result<_, _>>()?;
        }
        check.aaaa = match get(&field("record")).map(|r| r.to_ascii_uppercase()).as_deref() {
            None | Some("A") => false,
            Some("AAAA") => true,
            Some(other) => return Err(Invalid(format!("`{prefix}.record`: {other:?} is not A or AAAA"))),
        };
        if check.expect.iter().any(|a| a.is_ipv6() != check.aaaa) {
            return Err(Invalid(format!("`{prefix}.expect`: the addresses must be of the record asked ({})", if check.aaaa { "AAAA, IPv6" } else { "A, IPv4" })));
        }
        check.expect_banner = get(&field("expect_banner"));
        check.count = number(&field("count"), 3, 1, 20)? as u32;
        list.push(check);
    }
    let key = key_of("check")?.ok_or_else(|| Invalid("`check.key` is required: the key of the source in vigia".into()))?;
    Ok(Some(Checks { input: Input { udp: None, tcp: None, source: source_of("check", "observacao")?, key }, list }))
}

/// A faixa de status aceita: `200` ou `200-299`.
fn status_range(text: &str) -> Option<(u16, u16)> {
    let (low, high) = text.split_once('-').unwrap_or((text, text));
    let (low, high): (u16, u16) = (low.trim().parse().ok()?, high.trim().parse().ok()?);
    ((100..=599).contains(&low) && (low..=599).contains(&high)).then_some((low, high))
}

/// Um host que pode ir à linha de comando do `ping` e ao resolvedor: sem espaço, sem começar
/// por `-` (que viraria uma opção), só letras, números e `.-_:%`.
fn valid_host(host: &str) -> bool {
    !host.is_empty() && host.len() <= 253 && !host.starts_with('-')
        && host.chars().all(|c| c.is_ascii_alphanumeric() || ".-_:%".contains(c))
}

/// O alvo, na forma do tipo, já normalizado: `host:porta` com a porta de costume quando falta.
fn valid_target(kind: CheckKind, target: &str) -> Result<String, String> {
    let target = target.trim();
    match kind {
        CheckKind::Http => {
            let rest = target.strip_prefix("https://").or_else(|| target.strip_prefix("http://"));
            match rest {
                Some(rest) if !rest.is_empty() && !target.contains(char::is_whitespace) && !rest.starts_with('/') => Ok(target.to_string()),
                _ => Err(format!("{target:?} is a URL starting with http:// or https://")),
            }
        }
        CheckKind::Db => crate::checks::db::split_target(target).map(|(engine, address)| format!("{}://{address}", engine.name()))
            .ok_or_else(|| format!("{target:?} is a database as postgres://host[:port], redis://, mongodb://, mysql:// or minio://, without user or password")),
        CheckKind::Dns | CheckKind::Ping => {
            if valid_host(target) { Ok(target.to_string()) } else { Err(format!("{target:?} is a host name or an IP address")) }
        }
        CheckKind::Tls | CheckKind::Tcp | CheckKind::Smtp | CheckKind::Imap | CheckKind::Pop3 => {
            let bare = if kind == CheckKind::Tls { target.strip_prefix("https://").unwrap_or(target).trim_end_matches('/') } else { target };
            let shape = if kind == CheckKind::Tcp { "host:port, like erp.local:1433" } else { "host or host:port" };
            let (host, port) = split_host_port(bare).ok_or_else(|| format!("{target:?} is {shape}"))?;
            let port = match (port, kind.default_port()) {
                (Some(p), _) => p,
                (None, Some(p)) => p,
                (None, None) => return Err(format!("{target:?} is {shape}")),
            };
            if !valid_host(&host) || port == 0 {
                return Err(format!("{target:?} is {shape}"));
            }
            Ok(if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") })
        }
    }
}

/// `host:porta`, `[v6]:porta`, `host` ou `v6`: o host e a porta, se há.
pub(crate) fn split_host_port(text: &str) -> Option<(String, Option<u16>)> {
    if let Some(inside) = text.strip_prefix('[') {
        let (host, rest) = inside.split_once(']')?;
        return match rest.strip_prefix(':') {
            Some(port) => Some((host.to_string(), Some(port.parse().ok()?))),
            None if rest.is_empty() => Some((host.to_string(), None)),
            None => None,
        };
    }
    match text.matches(':').count() {
        0 => Some((text.to_string(), None)),
        1 => {
            let (host, port) = text.split_once(':')?;
            Some((host.to_string(), Some(port.parse().ok()?)))
        }
        // Um IPv6 sem colchetes: só o host.
        _ => Some((text.to_string(), None)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_files(_: &str) -> Option<String> {
        None
    }

    #[test]
    fn synthetic_checks_are_read_and_checked() {
        let read = |file: &str| match file {
            "/senha" => Some("s3gredo\n".into()),
            "/ca.crt" => Some(include_str!("../tests/tls/cert.pem").to_string()),
            _ => None,
        };
        let base = "vigia = https://v\ndir = /q\ncollector.key = own\n";
        let c = parse(&format!("{base}check.1.type = http\ncheck.1.name = site\ncheck.1.target = https://www.exemplo.com.br/login\ncheck.1.expect_text = Entrar\n\
            check.1.expect_status = 200-299\ncheck.1.header.X-Filial = 42\ncheck.1.user = vigia\ncheck.1.password_file = /senha\ncheck.1.follow = false\ncheck.1.insecure = true\n\
            check.2.type = tcp\ncheck.2.name = erp\ncheck.2.target = 10.0.0.5:1433\ncheck.2.every = 30\ncheck.2.timeout = 5\n\
            check.3.type = tls\ncheck.3.name = cert\ncheck.3.target = https://portal.exemplo.com.br\ncheck.3.warn_days = 30\ncheck.3.expect_name = www.exemplo.com.br\ncheck.3.ca_file = /ca.crt\n\
            check.4.type = dns\ncheck.4.name = dns\ncheck.4.target = erp.filial.local\ncheck.4.expect = 10.0.0.5, 10.0.0.6\n\
            check.5.type = ping\ncheck.5.name = roteador\ncheck.5.target = 10.0.0.1\ncheck.5.count = 5\n\
            check.6.type = smtp\ncheck.6.name = correio\ncheck.6.target = mail.exemplo.com.br\ncheck.6.expect_banner = ESMTP\n\
            check.7.type = imap\ncheck.7.name = imaps\ncheck.7.target = [::1]:993\n"), &read).unwrap();
        let checks = c.checks.unwrap();
        assert_eq!((checks.input.source.as_str(), checks.input.key.as_str()), ("observacao", "own"));
        let summary: Vec<_> = checks.list.iter().map(|c| (c.name.as_str(), c.kind, c.target.as_str(), c.every, c.timeout)).collect();
        assert_eq!(summary, [
            ("site", CheckKind::Http, "https://www.exemplo.com.br/login", 60, 10),
            ("erp", CheckKind::Tcp, "10.0.0.5:1433", 30, 5),
            ("cert", CheckKind::Tls, "portal.exemplo.com.br:443", 60, 10),
            ("dns", CheckKind::Dns, "erp.filial.local", 60, 10),
            ("roteador", CheckKind::Ping, "10.0.0.1", 60, 10),
            ("correio", CheckKind::Smtp, "mail.exemplo.com.br:25", 60, 10),
            ("imaps", CheckKind::Imap, "[::1]:993", 60, 10),
        ]);
        let site = &checks.list[0];
        assert_eq!((site.expect_status, site.expect_text.as_deref(), site.follow, site.insecure), ((200, 299), Some("Entrar"), false, true));
        assert_eq!((site.user.as_deref(), site.password.as_deref()), (Some("vigia"), Some("s3gredo")));
        assert_eq!(site.headers, [("X-Filial".to_string(), "42".to_string())]);
        assert!(!format!("{:?}", checks.list).contains("s3gredo"));
        assert_eq!((checks.list[2].warn_days, checks.list[2].crit_days, checks.list[2].expect_name.as_deref()), (30, 7, Some("www.exemplo.com.br")));
        assert!(checks.list[2].ca_pem.is_some());
        assert_eq!(checks.list[3].expect, ["10.0.0.5".parse::<std::net::IpAddr>().unwrap(), "10.0.0.6".parse().unwrap()]);
        assert_eq!(checks.list[4].count, 5);
        assert_eq!(checks.list[5].expect_banner.as_deref(), Some("ESMTP"));
        // os sim/não do console: true/false e 1/0
        for (v, want) in [("true", true), ("1", true), ("yes", true), ("false", false), ("0", false), ("no", false)] {
            let c = parse(&format!("{base}check.1.type = http\ncheck.1.name = s\ncheck.1.target = http://s\ncheck.1.insecure = {v}\ncheck.1.follow = {v}\n"), &read).unwrap();
            let c = &c.checks.unwrap().list[0];
            assert_eq!((c.insecure, c.follow), (want, want), "{v}");
        }
        // a fonte e a chave
        let c = parse(&format!("{base}check.source = sintetico\ncheck.key = kc\ncheck.1.type = ping\ncheck.1.name = r\ncheck.1.target = 10.0.0.1\n"), &read).unwrap();
        assert_eq!((c.checks.as_ref().unwrap().input.source.as_str(), c.checks.as_ref().unwrap().input.key.as_str()), ("sintetico", "kc"));
        // só checks já basta para subir; sem chave nenhuma, não
        assert!(parse("vigia = https://v\ndir = /q\ncheck.1.type = ping\ncheck.1.name = r\ncheck.1.target = 10.0.0.1\n", &read).is_err());
        for bad in ["check.1.type = icmp\ncheck.1.name = a\ncheck.1.target = h", "check.1.type = ping\ncheck.1.target = h", "check.1.type = ping\ncheck.1.name = a",
                    "check.1.type = ping\ncheck.1.name = a\ncheck.1.target = -f", "check.1.type = ping\ncheck.1.name = a\ncheck.1.target = a b",
                    "check.1.type = http\ncheck.1.name = a\ncheck.1.target = www.site", "check.1.type = tcp\ncheck.1.name = a\ncheck.1.target = erp.local",
                    "check.1.type = ping\ncheck.1.name = a\ncheck.1.target = h\ncheck.1.every = 10", "check.1.type = ping\ncheck.1.name = a\ncheck.1.target = h\ncheck.1.every = 30\ncheck.1.timeout = 30",
                    "check.1.type = ping\ncheck.1.name = a\ncheck.1.target = h\ncheck.2.type = ping\ncheck.2.name = a\ncheck.2.target = g",
                    "check.1.type = ping\ncheck.1.name = a\ncheck.1.target = h\ncheck.1.expect_text = x", "check.1.type = dns\ncheck.1.name = a\ncheck.1.target = h\ncheck.1.header.X = y",
                    "check.1.type = http\ncheck.1.name = a\ncheck.1.target = http://h\ncheck.1.method = DELETE", "check.1.type = http\ncheck.1.name = a\ncheck.1.target = http://h\ncheck.1.expect_status = 2xx",
                    "check.1.type = http\ncheck.1.name = a\ncheck.1.target = http://h\ncheck.1.user = u", "check.1.type = http\ncheck.1.name = a\ncheck.1.target = http://h\ncheck.1.user = u\ncheck.1.password = p\ncheck.1.password_file = /senha",
                    "check.1.type = http\ncheck.1.name = a\ncheck.1.target = http://h\ncheck.1.insecure = talvez", "check.1.type = tls\ncheck.1.name = a\ncheck.1.target = h\ncheck.1.crit_days = 30",
                    "check.1.type = dns\ncheck.1.name = a\ncheck.1.target = h\ncheck.1.expect = x.y", "check.1.type = dns\ncheck.1.name = a\ncheck.1.target = h\ncheck.1.record = MX",
                    "check.1.type = dns\ncheck.1.name = a\ncheck.1.target = h\ncheck.1.record = AAAA\ncheck.1.expect = 1.2.3.4", "check.1.type = ping\ncheck.1.name = a\ncheck.1.target = h\ncheck.1.count = 0",
                    "check.1.type = tls\ncheck.1.name = a\ncheck.1.target = h\ncheck.1.ca_file = /missing", "check.source = x", "check.1.type = ping\ncheck.1.name = a\ncheck.1.target = h\ncheck.1.bogus = 1"] {
            assert!(parse(&format!("{base}{bad}"), &read).is_err(), "{bad}");
        }
        // de longe, as verificações sim, com a senha na linha; o arquivo da senha não
        let remote = Remote { key: "k".into(), every: 30, allow_file: false, allow_exec: false, allow_update: false };
        assert_eq!(crate::manage::refusal("check.1.type = http\ncheck.1.name = s\ncheck.1.target = https://s\ncheck.1.user = u\ncheck.1.password = p\ncheck.1.header.X-A = b", &remote), None);
        assert!(crate::manage::refusal("check.1.type = http\ncheck.1.password_file = /senha", &remote).is_some());
        assert!(crate::manage::refusal("check.1.type = tls\ncheck.1.ca_file = /ca.crt", &remote).is_some());
        // o arquivo da senha dito na máquina vale quando de longe vem a mesma verificação
        let local = "vigia = https://v\ndir = /q\ncollector.key = k\ncheck.1.password_file = /senha\ncheck.2.password_file = /outra\n";
        assert_eq!(crate::manage::effective(local, "check.1.type = http\n"),
                   "vigia = https://v\ndir = /q\ncollector.key = k\ncheck.1.password_file = /senha\ncheck.1.type = http\n");
    }

    #[test]
    fn a_tool_the_customer_has_is_read_by_its_api() {
        let read = |file: &str| match file {
            "/zbx-token" => Some("zbx-secret\n".into()),
            "/hash" => Some("1234567890".into()),
            "/empty" => Some("  ".into()),
            _ => None,
        };
        let base = "vigia = https://v\ndir = /q\ncollector.key = own\n";
        let c = parse(&format!("{base}pull.1.tool = zabbix\npull.1.url = https://zbx.cliente/zabbix/\npull.1.token_file = /zbx-token\n\
            pull.2.tool = prtg\npull.2.url = https://prtg.cliente\npull.2.user = vigia\npull.2.passhash_file = /hash\npull.2.metrics_every = 0\npull.2.inventory_every = 0\n\
            pull.3.tool = prometheus\npull.3.url = http://10.0.0.5:9090\npull.3.state_every = 30\npull.3.source = prom\npull.3.facts_source = fatos\npull.3.key = k3\n\
            pull.4.tool = datadog\npull.4.api_key = a\npull.4.app_key = b\npull.4.site = datadoghq.eu\n"), &read).unwrap();
        let summary: Vec<_> = c.pulls.iter().map(|p| (p.name.as_str(), p.tool, p.url.as_str(), p.state_every, p.metrics_every, p.inventory_every, p.alerts.source.as_str(), p.facts.source.as_str(), p.alerts.key.as_str())).collect();
        assert_eq!(summary, [
            ("pull-1", Tool::Zabbix, "https://zbx.cliente/zabbix", 60, 300, 3600, "zabbix", "observacao", "own"),
            ("pull-2", Tool::Prtg, "https://prtg.cliente", 60, 0, 0, "prtg", "observacao", "own"),
            ("pull-3", Tool::Prometheus, "http://10.0.0.5:9090", 30, 300, 3600, "prom", "fatos", "k3"),
            ("pull-4", Tool::Datadog, "https://api.datadoghq.eu", 60, 300, 3600, "datadog", "observacao", "own"),
        ]);
        assert_eq!(c.pulls[0].token.as_deref(), Some("zbx-secret"));
        assert_eq!((c.pulls[1].user.as_deref(), c.pulls[1].passhash.as_deref()), (Some("vigia"), Some("1234567890")));
        assert_eq!((c.pulls[3].api_key.as_deref(), c.pulls[3].app_key.as_deref()), (Some("a"), Some("b")));
        // as credenciais não vão a um Debug
        let shown = format!("{:?}", c.pulls);
        assert!(!shown.contains("zbx-secret") && !shown.contains("1234567890"), "{shown}");
        // só com as credenciais, e cada uma de um jeito
        for bad in ["pull.1.tool = nagios\npull.1.url = https://n", "pull.1.tool = zabbix\npull.1.token = t", "pull.1.tool = zabbix\npull.1.url = https://z",
                    "pull.1.tool = zabbix\npull.1.url = zbx.cliente\npull.1.token = t", "pull.1.tool = zabbix\npull.1.url = https://z\npull.1.token = t\npull.1.token_file = /zbx-token",
                    "pull.1.tool = zabbix\npull.1.url = https://z\npull.1.token_file = /empty", "pull.1.tool = zabbix\npull.1.url = https://z\npull.1.token_file = /missing",
                    "pull.1.tool = prtg\npull.1.url = https://p\npull.1.user = vigia", "pull.1.tool = datadog\npull.1.api_key = a",
                    "pull.1.tool = datadog\npull.1.api_key = a\npull.1.app_key = b\npull.1.metrics_every = 120",
                    "pull.1.tool = prometheus\npull.1.url = http://p\npull.1.state_every = 5", "pull.1.tool = prometheus\npull.1.url = http://p\npull.1.metrics_every = 30",
                    "pull.1.tool = prometheus\npull.1.url = http://p\npull.1.inventory_every = 60", "pull.1.tool = prometheus\npull.1.url = http://p\npull.1.ca_file = /missing",
                    "pull.1.tool = prometheus\npull.1.url = http://p\npull.1.password = x", "pull.tool = zabbix"] {
            assert!(parse(&format!("{base}{bad}"), &read).is_err(), "{bad}");
        }
        // sem a chave do coletor, a da ferramenta é pedida; com ela, só a ferramenta basta
        assert!(parse("vigia = https://v\ndir = /q\npull.1.tool = prometheus\npull.1.url = http://p", &read).is_err());
        assert_eq!(parse("vigia = https://v\ndir = /q\npull.1.tool = prometheus\npull.1.url = http://p\npull.1.key = k", &read).unwrap().pulls.len(), 1);
        // de longe, a ferramenta sim, os arquivos dos segredos não
        let remote = Remote { key: "k".into(), every: 30, allow_file: false, allow_exec: false, allow_update: false };
        assert_eq!(crate::manage::refusal("pull.1.tool = zabbix\npull.1.url = https://z\npull.1.token = t", &remote), None);
        assert!(crate::manage::refusal("pull.1.tool = zabbix\npull.1.url = https://z\npull.1.token_file = /t", &remote).is_some());
    }

    #[test]
    fn devices_are_polled_one_by_one_and_only_on_the_own_network() {
        let read = |file: &str| match file {
            "/credentials" => Some("# lab\ndefCommunity \"example-test-value\"\n".into()),
            "/source" => Some("source-key".into()),
            _ => None,
        };
        let base = "vigia = https://v\ndir = /q\nsite = loja-12\nsnmp_poll.1.target = 192.168.1.1\nsnmp_poll.1.credentials_file = /credentials\nsnmp_poll.1.key_file = /source\n";
        let config = parse(&format!("{base}snmp_poll.3.target = 10.0.0.2:1161\nsnmp_poll.3.community = public\nsnmp_poll.3.every = 30\nsnmp_poll.3.source = rede\nsnmp_poll.3.key = k\nsnmp_poll.3.names = inf.4094=WAN1 Vivo, inf.4093 = WAN2 Claro\nsnmp_poll.3.wan = inf.4094, inf.4093"), &read).unwrap();
        assert_eq!(config.snmp_polls[1].names, [("inf.4094".to_string(), "WAN1 Vivo".to_string()), ("inf.4093".to_string(), "WAN2 Claro".to_string())]);
        assert_eq!(config.snmp_polls[1].wan, ["inf.4094", "inf.4093"]);
        assert!(parse(&format!("{base}snmp_poll.3.target = 10.0.0.2\nsnmp_poll.3.community = c\nsnmp_poll.3.key = k\nsnmp_poll.3.names = semigual"), &read).is_err());
        assert_eq!(config.site.as_deref(), Some("loja-12"));
        let names: Vec<_> = config.snmp_polls.iter().map(|p| (p.name.as_str(), p.destination.to_string(), p.every, p.input.source.as_str())).collect();
        assert_eq!(names, [("snmp-poll-1", "192.168.1.1:161".into(), 60, "observacao"), ("snmp-poll-3", "10.0.0.2:1161".into(), 30, "rede")]);
        assert_eq!(config.snmp_polls[0].community, "example-test-value");
        assert!(!format!("{:?}", config.snmp_polls[0]).contains("example-test-value"));
        for bad in ["snmp_poll.2.target = 8.8.8.8\nsnmp_poll.2.community = c\nsnmp_poll.2.key = k", "snmp_poll.2.target = 192.168.1.1\nsnmp_poll.2.key = k",
                    "snmp_poll.2.target = 192.168.1.1\nsnmp_poll.2.community = c", "snmp_poll.2.target = 192.168.1.1\nsnmp_poll.2.community = c\nsnmp_poll.2.every = 5\nsnmp_poll.2.key = k",
                    "snmp_poll.2.target = 192.168.1.1\nsnmp_poll.2.community = c\nsnmp_poll.2.credentials_file = /credentials\nsnmp_poll.2.key = k", "snmp_poll.target = 192.168.1.1", "site = a b"] {
            assert!(parse(&format!("{base}{bad}"), &read).is_err(), "{bad}");
        }
        // Gerido de longe, a chave do coletor serve para o que se mede.
        let own = "vigia = https://v\ndir = /q\ncollector.key = own\nsnmp_poll.1.target = 192.168.1.1\nsnmp_poll.1.community = c";
        assert_eq!(parse(own, &read).unwrap().snmp_polls[0].input.key, "own");
        // As medidas do equipamento existem so onde ha o que medir: Linux, macOS e Windows.
        let with_host = parse(&format!("{own}\nhost_metrics.every = 60"), &read);
        if cfg!(any(target_os = "linux", target_os = "macos", windows)) {
            let c = with_host.unwrap();
            assert_eq!(c.host_metrics.as_ref().map(|h| h.input.key.as_str()), Some("own"));
        } else {
            assert!(with_host.is_err());
        }
    }

    #[test]
    fn a_kubernetes_cluster_from_inside_or_from_outside() {
        let read = |path: &str| match path {
            "/token" => Some("eyJhbGciOi\n".to_string()),
            "/ca.crt" => Some(include_str!("../tests/tls/cert.pem").to_string()),
            "/empty" => Some(" ".to_string()),
            _ => None,
        };
        let base = "vigia = https://v\ndir = /q\ncollector.key = own\n";
        // De dentro: a API, o token e as autoridades da conta de serviço, a cada minuto.
        let k = parse(&format!("{base}kubernetes.every = 60"), &read).unwrap().kubernetes.unwrap();
        assert_eq!((k.every, k.api.as_str(), k.cluster.as_str(), k.input.source.as_str(), k.input.key.as_str()), (60, "https://kubernetes.default.svc", "kubernetes", "observacao", "own"));
        assert_eq!(k.token_file, Some(PathBuf::from("/var/run/secrets/kubernetes.io/serviceaccount/token")));
        assert_eq!(k.ca_file, Some(PathBuf::from("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")));
        assert!(k.namespaces.is_empty() && k.logs.is_empty());
        // De fora: a API dada e os arquivos dados; um kubectl proxy não pede nenhum.
        let k = parse(&format!("{base}kubernetes.api = https://10.0.0.5:6443/\nkubernetes.token_file = /token\nkubernetes.ca_file = /ca.crt\nkubernetes.namespaces = shop, ops\nkubernetes.cluster = prd-sp\nkubernetes.source = k8s\nkubernetes.key = facts"), &read).unwrap().kubernetes.unwrap();
        assert_eq!((k.api.as_str(), k.token_file, k.ca_file, k.namespaces.clone(), k.cluster.as_str(), k.input.source.as_str(), k.input.key.as_str()),
                   ("https://10.0.0.5:6443", Some(PathBuf::from("/token")), Some(PathBuf::from("/ca.crt")), vec!["shop".to_string(), "ops".to_string()], "prd-sp", "k8s", "facts"));
        let k = parse(&format!("{base}kubernetes.api = http://127.0.0.1:8001"), &read).unwrap().kubernetes.unwrap();
        assert_eq!((k.token_file, k.ca_file), (None, None));
        // Os logs: um namespace, os rótulos, as palavras; a fonte é kubernetes.
        let k = parse(&format!("{base}kubernetes.logs.2.namespace = shop\nkubernetes.logs.2.selector = app=web,tier!=cache\nkubernetes.logs.2.container = web\nkubernetes.logs.2.match = error, fatal\nkubernetes.logs.2.exclude = healthz\nkubernetes.logs.1.namespace = ops\nkubernetes.logs.1.severity = warning\nkubernetes.logs.1.key = logs"), &read).unwrap().kubernetes.unwrap();
        assert_eq!(k.every, 60, "the facts come with the logs");
        let logs: Vec<_> = k.logs.iter().map(|l| (l.name.as_str(), l.namespace.as_str(), l.selector.as_str(), l.container.as_deref(), l.matches.clone(), l.excludes.clone(), l.severity.as_str(), l.input.source.as_str(), l.input.key.as_str())).collect();
        assert_eq!(logs, [("kubernetes-logs-1", "ops", "", None, vec![], vec![], "warning", "kubernetes", "logs"),
                          ("kubernetes-logs-2", "shop", "app=web,tier!=cache", Some("web"), vec!["error".to_string(), "fatal".to_string()], vec!["healthz".to_string()], "err", "kubernetes", "own")]);
        // Sem fatos, os logs seguem; sem fatos nem logs, nada.
        let k = parse(&format!("{base}kubernetes.every = 0\nkubernetes.logs.1.namespace = shop"), &read).unwrap().kubernetes.unwrap();
        assert_eq!((k.every, k.logs.len()), (0, 1));
        assert_eq!(parse(&format!("{base}kubernetes.every = 0"), &read).unwrap().kubernetes, None);
        let alone = parse("vigia = https://v\ndir = /q\nkubernetes.every = 0\nkubernetes.logs.1.namespace = shop\nkubernetes.logs.1.key = l", &read).unwrap();
        assert_eq!(alone.kubernetes.unwrap().logs[0].input.key, "l");
        for bad in ["kubernetes.every = 5", "kubernetes.every = x", "kubernetes.api = k8s:6443", "kubernetes.token_file = /missing", "kubernetes.token_file = /empty", "kubernetes.ca_file = /token",
                    "kubernetes.namespaces = Shop", "kubernetes.cluster = a b", "kubernetes.logs.1.selector = app=web", "kubernetes.logs.1.namespace = shop\nkubernetes.logs.1.severity = loud",
                    "kubernetes.logs.1.namespace = shop\nkubernetes.logs.1.container = Web", "kubernetes.logs.x.namespace = shop", "kubernetes.color = red"] {
            assert!(parse(&format!("{base}{bad}"), &read).is_err(), "{bad}");
        }
        // Sem a chave do coletor, a dos fatos é pedida.
        assert!(parse("vigia = https://v\ndir = /q\nkubernetes.every = 60", &read).unwrap_err().0.contains("kubernetes.key"));
    }

    #[test]
    fn the_inventory_comes_with_the_host_metrics() {
        let read = |path: &str| (path == "/k").then(|| "from-file\n".to_string());
        let base = "vigia = https://v\ndir = /q\ncollector.key = own\n";
        let parsed = parse(&format!("{base}host_metrics.every = 60\nhost_metrics.source = maquinas"), &read);
        if !cfg!(any(target_os = "linux", target_os = "macos", windows)) {
            assert!(parsed.is_err());
            assert!(parse(&format!("{base}host_inventory.every = 3600"), &read).is_err());
            return;
        }
        // De hora em hora, para a fonte e com a chave das medidas.
        let inventory = parsed.unwrap().host_inventory.unwrap();
        assert_eq!((inventory.every, inventory.input.source.as_str(), inventory.input.key.as_str()), (3600, "maquinas", "own"));
        let c = parse(&format!("{base}host_metrics.every = 60\nhost_metrics.key = metrics"), &read).unwrap();
        let inventory = c.host_inventory.unwrap();
        assert_eq!((inventory.input.source.as_str(), inventory.input.key.as_str()), ("observacao", "metrics"));
        // Dita por si: o intervalo, a fonte e a chave dela.
        let c = parse(&format!("{base}host_metrics.every = 60\nhost_inventory.every = 900\nhost_inventory.source = ficha\nhost_inventory.key_file = /k"), &read).unwrap();
        let inventory = c.host_inventory.unwrap();
        assert_eq!((inventory.every, inventory.input.source.as_str(), inventory.input.key.as_str()), (900, "ficha", "from-file"));
        // Zero desliga; sozinha, vale sem as medidas.
        let c = parse(&format!("{base}host_metrics.every = 60\nhost_inventory.every = 0"), &read).unwrap();
        assert!(c.host_metrics.is_some() && c.host_inventory.is_none());
        let c = parse(&format!("{base}host_inventory.every = 3600"), &read).unwrap();
        assert!(c.host_metrics.is_none() && c.host_inventory.is_some());
        assert!(parse("vigia = https://v\ndir = /q\nhost_inventory.every = 0\nhost_inventory.key = k", &read).is_err(), "nothing to listen to");
        for bad in ["host_inventory.every = 60", "host_inventory.every = 90000", "host_inventory.every = x", "host_inventory.source = a b", "host_inventory.color = red"] {
            assert!(parse(&format!("{base}host_metrics.every = 60\n{bad}"), &read).is_err(), "{bad}");
        }
        assert!(parse("vigia = https://v\ndir = /q\nhost_inventory.every = 3600", &read).is_err(), "a key is required");
    }

    #[test]
    fn discovery_is_accepted_on_windows_as_on_linux_and_macos() {
        let read = |_: &str| Some("source-key".into());
        let parsed = parse("vigia = https://v\ndir = /q\ndiscovery.key_file = /source\ndiscovery.network = 192.168.0.0/24\n", &read);
        let native = cfg!(any(target_os = "linux", target_os = "macos", windows));
        assert_eq!(parsed.is_ok(), native, "{:?}", parsed.err());
        if cfg!(windows) {
            assert_eq!(parsed.unwrap().discovery.unwrap().prefix, 24);
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[test]
    fn native_discovery_requires_an_authorized_cidr_and_a_key() {
        let read = |_: &str| Some("source-key".into());
        let base = "vigia = https://v\ndir = /q\ndiscovery.key_file = /source\n";
        let config = parse(&format!("{base}discovery.network = 192.168.0.0/24"), &read).unwrap();
        assert_eq!(config.discovery.unwrap().every, 300);
        for network in ["192.168.0.1/24", "8.8.8.0/24", "172.16.0.0/8"] {
            assert!(parse(&format!("{base}discovery.network = {network}"), &read).is_err());
        }
        assert!(parse(&format!("{base}discovery.network = 192.168.0.0/24\ndiscovery.every = 5"), &read).is_err());
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[test]
    fn discovery_asks_by_snmp_with_public_unless_told_otherwise() {
        let read = |_: &str| Some("source-key".into());
        let base = "vigia = https://v\ndir = /q\ndiscovery.key_file = /source\ndiscovery.network = 192.168.0.0/24\n";
        let snmp = |more: &str| parse(&format!("{base}{more}"), &read).map(|c| c.discovery.unwrap().snmp);
        assert_eq!(snmp("").unwrap().as_deref(), Some("public"));
        assert_eq!(snmp("discovery.snmp = yes").unwrap().as_deref(), Some("public"));
        assert_eq!(snmp("discovery.snmp_community = filial").unwrap().as_deref(), Some("filial"));
        assert_eq!(snmp("discovery.snmp = no\ndiscovery.snmp_community = filial").unwrap(), None);
        for bad in ["discovery.snmp = talvez", "discovery.snmp_community = a\"b"] {
            assert!(snmp(bad).is_err(), "{bad}");
        }
        // Dito de longe, como as outras chaves de discovery.*, sem pedir nada à máquina.
        let remote = Remote { key: "k".into(), every: 30, allow_file: false, allow_exec: false, allow_update: false };
        assert_eq!(crate::manage::refusal("discovery.snmp = no\ndiscovery.snmp_community = filial", &remote), None);
        let local = "vigia = https://v\ndir = /q\ncollector.key = own\n";
        let told = "discovery.network = 192.168.0.0/24\ndiscovery.snmp = yes\ndiscovery.snmp_community = filial\n";
        let config = parse(&crate::manage::effective(local, told), &read).unwrap();
        assert_eq!(config.discovery.unwrap().snmp.as_deref(), Some("filial"));
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[test]
    fn discovery_knocks_on_the_ports_unless_told_not_to() {
        let read = |_: &str| Some("source-key".into());
        let base = "vigia = https://v\ndir = /q\ndiscovery.key_file = /source\ndiscovery.network = 192.168.0.0/24\n";
        let ports = |more: &str| parse(&format!("{base}{more}"), &read).map(|c| c.discovery.unwrap().ports);
        assert!(ports("").unwrap());
        assert!(ports("discovery.ports = yes").unwrap());
        assert!(!ports("discovery.ports = no").unwrap());
        assert!(ports("discovery.ports = talvez").is_err());
        // Dito de longe, como as outras chaves de discovery.*, sem pedir nada à máquina.
        let remote = Remote { key: "k".into(), every: 30, allow_file: false, allow_exec: false, allow_update: false };
        assert_eq!(crate::manage::refusal("discovery.ports = no", &remote), None);
        let local = "vigia = https://v\ndir = /q\ncollector.key = own\n";
        let told = "discovery.network = 192.168.0.0/24\ndiscovery.ports = no\n";
        assert!(!parse(&crate::manage::effective(local, told), &read).unwrap().discovery.unwrap().ports);
    }

    #[test]
    fn printers_are_read_by_discovery_and_one_by_one() {
        let read = |_: &str| Some("source-key".into());
        let base = "vigia = https://v\ndir = /q\ndiscovery.key_file = /source\ndiscovery.network = 192.168.0.0/24\n";
        let printers = |more: &str| parse(&format!("{base}{more}"), &read).map(|c| c.discovery.unwrap().printers);
        assert!(printers("").unwrap());
        assert!(!printers("discovery.printers = no").unwrap());
        assert!(printers("discovery.printers = talvez").is_err());
        let base = "vigia = https://v\ndir = /q\ncollector.key = own\n";
        let config = parse(&format!("{base}printer_poll.2.target = 192.168.0.40\nprinter_poll.7.target = 10.0.0.9:1161\nprinter_poll.7.community = filial\nprinter_poll.7.every = 120\nprinter_poll.7.source = impressoras\nprinter_poll.7.key = k"), &read).unwrap();
        let polls: Vec<_> = config.printer_polls.iter().map(|p| (p.name.as_str(), p.destination.to_string(), p.community.as_str(), p.every, p.input.source.as_str(), p.input.key.as_str())).collect();
        assert_eq!(polls, [("printer-poll-2", "192.168.0.40:161".into(), "public", 300, "observacao", "own"), ("printer-poll-7", "10.0.0.9:1161".into(), "filial", 120, "impressoras", "k")]);
        assert!(config.snmp_polls.is_empty());
        for bad in ["printer_poll.1.target = 8.8.8.8", "printer_poll.1.community = c", "printer_poll.1.target = 10.0.0.9\nprinter_poll.1.every = 30",
                    "printer_poll.1.target = 10.0.0.9\nprinter_poll.1.community = a\"b", "printer_poll.1.target = 10.0.0.9\nprinter_poll.1.names = a=b"] {
            assert!(parse(&format!("{base}{bad}"), &read).is_err(), "{bad}");
        }
        // Só uma impressora basta para o coletor ter o que fazer; e diz-se de longe.
        let lone = "vigia = https://v\ndir = /q\nprinter_poll.1.target = 10.0.0.9\nprinter_poll.1.key = k";
        assert_eq!(parse(lone, &read).unwrap().printer_polls.len(), 1);
        let remote = Remote { key: "k".into(), every: 30, allow_file: false, allow_exec: false, allow_update: false };
        assert_eq!(crate::manage::refusal("printer_poll.1.target = 10.0.0.9\nprinter_poll.1.community = c\ndiscovery.printers = no\nhost_printers = no", &remote), None);
        let told = "printer_poll.1.target = 10.0.0.9\nprinter_poll.1.every = 600\n";
        assert_eq!(parse(&crate::manage::effective(base, told), &read).unwrap().printer_polls[0].every, 600);
    }

    #[test]
    fn the_cups_queues_go_with_the_host_measures() {
        let read = |_: &str| Some("source-key".into());
        let base = "vigia = https://v\ndir = /q\ncollector.key = own\n";
        let host = |more: &str| parse(&format!("{base}{more}"), &read).map(|c| c.host_printers.map(|p| (p.every, p.input.source)));
        if cfg!(any(target_os = "linux", target_os = "macos", windows)) {
            assert_eq!(host("host_metrics.every = 30").unwrap(), Some((30, "observacao".into())));
            assert_eq!(host("host_metrics.every = 30\nhost_printers = yes").unwrap(), Some((30, "observacao".into())));
            assert_eq!(host("host_metrics.every = 30\nhost_printers = no").unwrap(), None);
            assert_eq!(host("host_inventory.every = 900\nhost_inventory.source = ficha").unwrap(), Some((60, "ficha".into())));
            assert!(host("host_metrics.every = 30\nhost_printers = talvez").is_err());
            let usb = |more: &str| parse(&format!("{base}{more}"), &read).map(|c| c.host_usb.map(|p| (p.every, p.input.source)));
            assert_eq!(usb("host_metrics.every = 30").unwrap(), Some((30, "observacao".into())));
            assert_eq!(usb("host_metrics.every = 30\nhost_usb = no").unwrap(), None);
            assert!(usb("host_metrics.every = 30\nhost_usb = talvez").is_err());
        }
        assert_eq!(host("syslog.udp = 0.0.0.0:514").unwrap(), None);
    }

    #[test]
    fn reads_a_whole_configuration() {
        let c = parse(
            "# o coletor do datacenter\nvigia = https://vigia.acme.com/api/\nname = dc-sp\ndir = /var/lib/vigia-coletor\nqueue.max_mb = 64\n\nsyslog.udp = 0.0.0.0:514\nsyslog.tcp = 0.0.0.0:6514\nsyslog.key = vgk_a_b\nsyslog.min_severity = error\nsnmp.udp = 0.0.0.0:162\nsnmp.source = rede\nsnmp.key_file = /etc/vigia/snmp.key\n",
            &|path| (path == "/etc/vigia/snmp.key").then(|| "vgk_c_d\n".to_string()),
        )
        .unwrap();
        assert_eq!(c.vigia, "https://vigia.acme.com/api");
        assert_eq!((c.name.as_str(), c.queue_bytes, c.syslog_min), ("dc-sp", 64 << 20, 3));
        let s = c.syslog.unwrap();
        assert_eq!((s.udp.unwrap().port(), s.tcp.unwrap().port(), s.source.as_str(), s.key.as_str()), (514, 6514, "syslog", "vgk_a_b"));
        let n = c.snmp.unwrap();
        assert_eq!((n.udp.unwrap().port(), n.tcp, n.source.as_str(), n.key.as_str()), (162, None, "rede", "vgk_c_d"));
        // o mínimo: um destino, uma pasta e uma entrada
        let c = parse("vigia=http://127.0.0.1:8080\ndir=/tmp/q\nsnmp.udp=127.0.0.1:1162\nsnmp.key=k", &no_files).unwrap();
        assert_eq!((c.name.as_str(), c.queue_bytes, c.syslog_min, c.syslog), ("coletor", 256 << 20, 4, None));
        assert_eq!((c.heartbeat, c.email, c.file, c.proxy, c.ca_file, c.trap_names.len()), (None, None, None, None, None, 0));
    }

    #[test]
    fn reads_the_other_inputs_and_the_way_out() {
        let c = parse(
            "vigia = https://v\ndir = /q\nproxy = http://proxy.acme.local:3128\nca_file = /etc/ssl/acme.pem\nemail.smtp = 0.0.0.0:2525\nemail.key = ke\nemail.max_kb = 64\nemail.recovered_words = OK, Voltou\nfile.2.path = /var/log/b.log\nfile.1.path = /var/log/a.log\nfile.1.match = ERROR, fatal\nfile.1.severity = critical\nfile.key = kf\nheartbeat.key = kh\nheartbeat.every = 30\nsnmp.udp = 0.0.0.0:162\nsnmp.key = ks\nsnmp.names_file = /etc/traps\n",
            &|path| (path == "/etc/traps").then(|| "# cisco\n.1.3.6.1.4.1.9.9.41.2.0.1 = clogMessageGenerated\n1.3.6.1.4.1.9.0.1 = bgpDown, bgp peer\n1.3.6.1.4.1.9.0.2 = bgpUp, bgp peer, recovered\n".to_string()),
        )
        .unwrap();
        assert_eq!((c.proxy.as_deref(), c.ca_file.as_deref()), (Some("http://proxy.acme.local:3128"), Some(std::path::Path::new("/etc/ssl/acme.pem"))));
        let e = c.email.unwrap();
        assert_eq!((e.tcp.unwrap().port(), e.udp, e.source.as_str(), e.key.as_str()), (2525, None, "email", "ke"));
        assert_eq!((c.email_max_bytes, c.email_recovered), (64 << 10, vec!["ok".to_string(), "voltou".to_string()]));
        assert!(c.email_problem.contains(&"problema".to_string()));
        assert_eq!((c.file.unwrap().source.as_str(), c.files.len()), ("arquivo", 2));
        assert_eq!((c.files[0].path.to_str(), c.files[0].matches.clone(), c.files[0].severity.as_str()), (Some("/var/log/a.log"), vec!["ERROR".to_string(), "fatal".to_string()], "crit"));
        assert_eq!((c.files[1].matches.len(), c.files[1].severity.as_str()), (0, "err"));
        // gerido de longe: sem entrada nenhuma, com a chave do coletor valendo para as que vierem
        let m = parse("vigia = https://v\ndir = /q\ncollector.key = vgk_col", &no_files).unwrap();
        assert_eq!(m.remote, Some(Remote { key: "vgk_col".into(), every: 30, allow_file: false, allow_exec: false, allow_update: false }));
        assert!(m.syslog.is_none() && m.heartbeat.is_none());
        let m = parse("vigia = https://v\ndir = /q\ncollector.key = vgk_col\ncollector.every = 10\ncollector.allow = exec, file, update\nsyslog.udp = 0.0.0.0:514\nsnmp.udp = 0.0.0.0:162\nsnmp.key = other\nheartbeat.every = 30", &no_files).unwrap();
        assert_eq!(m.remote, Some(Remote { key: "vgk_col".into(), every: 10, allow_file: true, allow_exec: true, allow_update: true }));
        assert_eq!((m.syslog.unwrap().key.as_str(), m.snmp.unwrap().key.as_str(), m.heartbeat.unwrap().key.as_str()), ("vgk_col", "other", "vgk_col"));
        assert_eq!(m.update_key, None);
        // a chave de lançamento da máquina, no lugar da compilada
        let k = parse("vigia = https://v\ndir = /q\ncollector.key = k\ncollector.update_key_file = /pub", &|_| Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n".into())).unwrap();
        assert_eq!(k.update_key, Some([0; 32]));
        for (bad, want) in [("collector.every = 10", "need `collector.key`"), ("collector.key = k\ncollector.allow = shell", "is not `file`, `exec` or `update`"), ("collector.key = k\ncollector.every = 1", "between 5 and 3600"), ("collector.key = k\ncollector.key_file = /k", "give one of them"), ("collector.key_file = /k", "could not be read"), ("collector.key = k\ncollector.update_key_file = /k", "is not an Ed25519 public key")] {
            assert!(parse(&format!("vigia = https://v\ndir = /q\n{bad}"), &no_files).unwrap_err().0.contains(want), "{bad}");
        }
        // o log de eventos do Windows basta como entrada
        let w = parse("vigia = https://v\ndir = /q\nwinlog.channels = System, Application ,Microsoft-Windows-Sysmon/Operational\nwinlog.key = k\nwinlog.max_level = 2", &no_files).unwrap();
        assert_eq!((w.winlog_channels.len(), w.winlog_level, w.winlog.as_ref().map(|i| i.source.as_str())), (3, 2, Some("windows")));
        for (bad, want) in [("winlog.channels = System", "`winlog.key` is required"), ("winlog.channels = Sys*\nwinlog.key = k", "not the name of an event log"), ("winlog.channels = System\nwinlog.key = k\nwinlog.max_level = 0", "from 1 (critical)")] {
            assert!(parse(&format!("vigia = https://v\ndir = /q\n{bad}"), &no_files).unwrap_err().0.contains(want), "{bad}");
        }
        // quem pode mandar, quanto, e o que não se envia
        let g = parse("vigia = https://v\ndir = /q\nallow = 10.0.0.0/8\nsnmp.allow = 192.168.0.0/16\nsyslog.udp = 0.0.0.0:514\nsyslog.key = k\nsyslog.max_per_second = 50\nsyslog.drop = Debug , heartbeat\nsnmp.udp = 0.0.0.0:162\nsnmp.key = k", &no_files).unwrap();
        assert!(g.syslog_allow.allows("10.1.1.1".parse().unwrap()) && !g.syslog_allow.allows("192.168.1.1".parse().unwrap()) && g.snmp_allow.allows("192.168.1.1".parse().unwrap()) && !g.snmp_allow.allows("10.1.1.1".parse().unwrap()));
        assert_eq!((g.syslog_rate, g.snmp_rate, g.syslog_drop), (50, 0, vec!["debug".to_string(), "heartbeat".to_string()]));
        for (bad, want) in [("allow = everyone", "`allow`:"), ("syslog.allow = 10.0.0.0/40", "`syslog.allow`:"), ("syslog.max_per_second = 0", "messages a second"), ("tls.client_ca_file = /ca", "needs `tls.cert_file`")] {
            assert!(parse(&format!("vigia = https://v\ndir = /q\nsyslog.udp = 0.0.0.0:514\nsyslog.key = k\n{bad}"), &no_files).unwrap_err().0.contains(want), "{bad}");
        }
        // TLS na entrada: o certificado e a chave vão juntos, e o syslog sob TLS precisa deles
        let pems = |file: &str| match file {
            "/cert" => Some(include_str!("../tests/tls/cert.pem").to_string()),
            "/key" => Some(include_str!("../tests/tls/key.pem").to_string()),
            _ => None,
        };
        for (bad, want) in [("syslog.tls = 0.0.0.0:6514\nsyslog.key = k", "needs `tls.cert_file`"), ("tls.cert_file = /cert\nsyslog.udp = 0.0.0.0:514\nsyslog.key = k", "go together"), ("tls.cert_file = /nope\ntls.key_file = /key\nsyslog.udp = 0.0.0.0:514\nsyslog.key = k", "/nope could not be read"), ("tls.cert_file = /key\ntls.key_file = /key\nsyslog.udp = 0.0.0.0:514\nsyslog.key = k", "no certificate")] {
            assert!(parse(&format!("vigia = https://v\ndir = /q\n{bad}"), &pems).unwrap_err().0.contains(want), "{bad}");
        }
        #[cfg(feature = "tls")]
        {
            let t = parse("vigia = https://v\ndir = /q\ntls.cert_file = /cert\ntls.key_file = /key\nsyslog.tls = 0.0.0.0:6514\nsyslog.key = k", &pems).unwrap();
            assert_eq!((t.syslog_tls, t.syslog.as_ref().map(|s| (s.udp, s.tcp))), ("0.0.0.0:6514".parse().ok(), Some((None, None))));
            assert_eq!(format!("{:?}", t.tls), "Some(Tls(..))");
        }
        // um comando basta como entrada
        let e = parse("vigia = https://v\ndir = /q\nexec.2.command = journalctl -f -o json -p warning\nexec.2.name = journal\nexec.2.source = journald\nexec.2.key = kj\nexec.2.match = failed\nexec.2.exclude = kauditd_printk_skb, missed beacons\nexec.2.severity = warning", &no_files).unwrap();
        assert_eq!(e.execs, vec![ExecInput { name: "journal".into(), command: "journalctl -f -o json -p warning".into(), matches: vec!["failed".into()], excludes: vec!["kauditd_printk_skb".into(), "missed beacons".into()], severity: "warning".into(), source: "journald".into(), key: "kj".into() }]);
        let h = c.heartbeat.unwrap();
        assert_eq!((h.source.as_str(), h.key.as_str(), c.heartbeat_secs), ("coletor", "kh", 30));
        assert_eq!(c.trap_names.len(), 3);
        assert_eq!(c.trap_names[0], ("1.3.6.1.4.1.9.9.41.2.0.1".to_string(), TrapName { name: "clogMessageGenerated".into(), object: "clogMessageGenerated".into(), state: "triggered".into() }));
        assert_eq!(c.trap_names[2].1, TrapName { name: "bgpUp".into(), object: "bgp peer".into(), state: "recovered".into() });
        for bad in ["not a line", "abc = name", "1.3 = ", "1.3 = n, o, maybe"] {
            assert!(trap_names(bad).is_err(), "{bad}");
        }
        // os nomes das MIBs entram onde o arquivo de nomes não disse nada
        let mut c = Config { trap_names: c.trap_names, ..Config::bare("https://v", std::path::Path::new("/q")) };
        let found = vec![
            crate::mib::Notification { oid: "1.3.6.1.4.1.9.0.1".into(), name: "ciscoBgpDown".into() },
            crate::mib::Notification { oid: "1.3.6.1.4.1.99999.0.2".into(), name: "acmeFanOk".into() },
        ];
        assert_eq!(c.name_from_mibs(&found), 1);
        assert_eq!(c.trap_names[1].1.name, "bgpDown", "what the names file says is kept");
        assert_eq!(c.trap_names[3], ("1.3.6.1.4.1.99999.0.2".to_string(), TrapName { name: "acmeFanOk".into(), object: "acmeFan".into(), state: "recovered".into() }));
    }

    #[test]
    fn reads_snmp_v3_users() {
        let base = "vigia = https://v\ndir = /q\nsnmp.udp = 0.0.0.0:162\nsnmp.key = k\n";
        let c = parse(
            &format!("{base}snmp.v3.2.user = leitura\nsnmp.v3.1.user = ops\nsnmp.v3.1.auth = sha\nsnmp.v3.1.auth_password = authpass123\nsnmp.v3.1.priv = aes\nsnmp.v3.1.priv_password_file = /etc/priv\n"),
            &|path| (path == "/etc/priv").then(|| "privpass123\n".to_string()),
        )
        .unwrap();
        assert_eq!(c.snmp_users.len(), 2);
        assert_eq!(format!("{:?}", c.snmp_users[0]), r#"User("ops", auth: Some(Sha1), privacy: Some(Aes128))"#);
        assert_eq!(format!("{:?}", c.snmp_users[1]), r#"User("leitura", auth: None, privacy: None)"#);
        for (lines, want) in [
            ("snmp.v3.1.auth = sha\nsnmp.v3.1.auth_password = authpass123", "`snmp.v3.1.user` is required"),
            ("snmp.v3.1.user = u\nsnmp.v3.1.auth = sha", "go together"),
            ("snmp.v3.1.user = u\nsnmp.v3.1.auth = crc\nsnmp.v3.1.auth_password = authpass123", "is not md5"),
            ("snmp.v3.1.user = u\nsnmp.v3.1.auth = sha\nsnmp.v3.1.auth_password = authpass123\nsnmp.v3.1.priv = rot13\nsnmp.v3.1.priv_password = privpass123", "is not des"),
            ("snmp.v3.1.user = u\nsnmp.v3.1.auth = sha\nsnmp.v3.1.auth_password = short", "at least 8"),
            ("snmp.v3.1.user = u\nsnmp.v3.2.user = u", "declared twice"),
            ("snmp.v3.1.user = u\nsnmp.v3.1.colour = blue", "is not a setting"),
            ("snmp.v3.1.user = u\nsnmp.v3.1.auth = sha\nsnmp.v3.1.auth_password = authpass123\nsnmp.v3.1.auth_password_file = /x", "give one of them"),
        ] {
            match parse(&format!("{base}{lines}"), &no_files) {
                Err(Invalid(said)) => assert!(said.contains(want), "{lines:?}: said {said:?}, want {want:?}"),
                Ok(_) => panic!("{lines:?} was taken"),
            }
        }
        assert!(parse("vigia = https://v\ndir = /q\nsyslog.udp = 0.0.0.0:514\nsyslog.key = k\nsnmp.v3.1.user = u", &no_files).unwrap_err().0.contains("`snmp.udp` is not"));
    }

    #[test]
    fn a_key_this_version_does_not_know_can_be_set_aside_for_check() {
        let (known, unknown) = without_unknown("vigia = https://v\n# comentário = sim\ndir = /q\napm.nova_coisa = sim\ncheck.1.type = db\nsyslog.udp = 0.0.0.0:514\n");
        assert_eq!(unknown, vec!["apm.nova_coisa"]);
        assert_eq!(known, "vigia = https://v\n# comentário = sim\ndir = /q\ncheck.1.type = db\nsyslog.udp = 0.0.0.0:514\n");
        assert!(is_setting("db.discover") && is_setting("check.7.header.X-Api") && !is_setting("db.senha"));
    }

    #[test]
    fn says_what_is_wrong() {
        let base = "vigia = https://v\ndir = /q\n";
        for (text, want) in [
            ("dir = /q\nsnmp.udp = 0.0.0.0:162\nsnmp.key = k", "`vigia` is required"),
            ("vigia = v.acme.com\ndir = /q\nsnmp.udp = 0.0.0.0:162\nsnmp.key = k", "starting with https://"),
            ("vigia = https://v\nsnmp.udp = 0.0.0.0:162\nsnmp.key = k", "`dir` is required"),
            (base, "nothing to listen to"),
            (&format!("{base}email.smtp = 0.0.0.0:2525"), "`email.key` is required"),
            (&format!("{base}file.1.match = error\nfile.key = k"), "`file.1.path` is required"),
            (&format!("{base}file.1.path = /var/log/a.log"), "`file.key` is required"),
            (&format!("{base}file.1.path = /a\nfile.key = k\nfile.1.severity = loud"), "is not a severity"),
            (&format!("{base}file.x.path = /a"), "is not a setting"),
            (&format!("{base}exec.1.key = k"), "`exec.1.command` is required"),
            (&format!("{base}exec.1.command = journalctl -f"), "`exec.1.key` is required"),
            (&format!("{base}exec.1.command = x\nexec.1.key = k\nexec.1.name = a b"), "only letters"),
            (&format!("{base}snmp.udp = 0.0.0.0:162\nsnmp.key = k\nsnmp.names_file = /nope"), "could not be read"),
            (&format!("{base}snmp.udp = 0.0.0.0:162\nsnmp.key = k\nproxy = socks5://p"), "starting with http://"),
            (&format!("{base}snmp.udp = 0.0.0.0:162\nsnmp.key = k\nheartbeat.key = h\nheartbeat.every = 1"), "between 5 and 3600"),
            (&format!("{base}syslog.udp = 514\nsyslog.key = k"), "is not an address"),
            (&format!("{base}syslog.udp = 0.0.0.0:514"), "`syslog.key` is required"),
            (&format!("{base}syslog.udp = 0.0.0.0:514\nsyslog.key = k\nsyslog.key_file = f"), "give one of them"),
            (&format!("{base}syslog.udp = 0.0.0.0:514\nsyslog.key_file = /nope"), "could not be read"),
            (&format!("{base}syslog.udp = 0.0.0.0:514\nsyslog.key = k\nsyslog.min_severity = loud"), "is not a severity"),
            (&format!("{base}syslog.udp = 0.0.0.0:514\nsyslog.key = k\nsyslog.source = a/b"), "is not the name of a source"),
            (&format!("{base}syslog.udp = 0.0.0.0:514\nsyslog.key = k\nqueue.max_mb = lots"), "is not a number of megabytes"),
            (&format!("{base}snmp.tcp = 0.0.0.0:162"), "is not a setting"),
            (&format!("{base}colour = blue"), "line 3: `colour` is not a setting"),
            (&format!("{base}name = a\nname = b"), "`name` is set twice"),
            (&format!("{base}just words"), "expected `name = value`"),
        ] {
            match parse(text, &no_files) {
                Err(Invalid(said)) => assert!(said.contains(want), "{text:?}: said {said:?}, want {want:?}"),
                Ok(c) => panic!("{text:?} was taken: {c:?}"),
            }
        }
    }
}
