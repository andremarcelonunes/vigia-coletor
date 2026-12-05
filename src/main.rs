//! A raiz de composição: lê a configuração, liga o coletor ao vigia e fica no ar, como um
//! programa comum ou, no Windows, como um serviço do sistema.

use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime};
use vigia_coletor::{chave_de_lancamento, config, event, manage, program, sink};

const USAGE: &str = "vigia-coletor: recebe syslog, traps SNMP, e-mail e linhas de log e os envia ao vigia

  vigia-coletor --config /etc/vigia-coletor.conf           fica no ar
  vigia-coletor --config /etc/vigia-coletor.conf --check   confere a configuração e sai
  vigia-coletor --config C:\\...\\coletor.conf --service     no Windows: roda como serviço do sistema
  vigia-coletor --version
";

static LOG_FILE: OnceLock<Mutex<std::fs::File>> = OnceLock::new();

fn log(line: &str) {
    let line = format!("{} {line}", event::rfc3339(SystemTime::now()));
    eprintln!("{line}");
    if let Some(file) = LOG_FILE.get() {
        let _ = writeln!(file.lock().unwrap_or_else(|e| e.into_inner()), "{line}");
    }
}

/// O que foi lido e preparado: o arquivo da máquina, a configuração que ele dá, o cliente do
/// vigia, e o que as MIBs deram.
struct Ready {
    text: String,
    config: config::Config,
    http: sink::Http,
    from_mibs: Option<(usize, usize, usize)>,
}

fn read_file(file: &str) -> Option<String> {
    std::fs::read_to_string(file).ok()
}

fn prepare(path: &str) -> Result<Ready, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let mut config = config::parse(&text, &read_file).map_err(|e| format!("{path}: {e}"))?;
    let from_mibs = manage::finish(&mut config)?;
    let authorities = match &config.ca_file {
        Some(file) => Some(std::fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?),
        None => None,
    };
    let http = sink::Http::new(&config.vigia, config.proxy.as_deref(), authorities.as_deref()).map_err(|e| format!("{path}: {e}"))?;
    Ok(Ready { text, config, http, from_mibs })
}

fn listening(manager: &manage::Manager) {
    let Some(running) = manager.running() else { return };
    for (what, addr) in [("syslog udp", running.syslog_udp), ("syslog tcp", running.syslog_tcp), ("syslog tls", running.syslog_tls), ("snmp udp", running.snmp_udp), ("email smtp", running.email_smtp)] {
        if let Some(addr) = addr {
            log(&format!("listening: {what} on {addr}"));
        }
    }
    for f in &manager.config().files {
        log(&format!("following: {}", f.path.display()));
    }
    for channel in &manager.config().winlog_channels {
        log(&format!("following the event log: {channel}"));
    }
    for e in &manager.config().execs {
        log(&format!("running: {}", e.name));
    }
    for poll in &manager.config().snmp_polls {
        log(&format!("asking {} by SNMP every {} s", poll.destination, poll.every));
    }
    if let Some(host) = &manager.config().host_metrics {
        log(&format!("native host metrics every {} s", host.every));
    }
    if let Some(inventory) = &manager.config().host_inventory {
        log(&format!("native host inventory every {} s", inventory.every));
    }
    if let Some(discovery) = &manager.config().discovery {
        log(&format!("native discovery: {}/{} every {} s", discovery.network, discovery.prefix, discovery.every));
    }
}

/// Fica no ar até `stop` virar verdade. De minuto em minuto, uma linha com o que se passou;
/// e, gerido de longe, apresenta-se ao vigia de tempos em tempos.
fn serve(ready: Ready, stop: &AtomicBool) -> Result<bool, String> {
    let Ready { text, config, http, .. } = ready;
    if let Some(path) = &config.log {
        let file = std::fs::OpenOptions::new().create(true).append(true).open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let _ = LOG_FILE.set(Mutex::new(file));
    }
    let http = Arc::new(http);
    let mut manager = manage::Manager::start(&text, Box::new(read_file), http.clone(), http, Arc::new(log))?;
    // Onde este programa está, para poder ser trocado pelo que o vigia oferecer.
    if let Ok(exe) = std::env::current_exe() {
        manager.updates(exe, env!("CARGO_PKG_VERSION"));
    }
    listening(&manager);
    log(&format!("vigia-coletor {} sending to {} as \"{}\"", env!("CARGO_PKG_VERSION"), config.vigia, config.name));
    let every = config.remote.as_ref().map(|r| Duration::from_secs(r.every));
    if every.is_some() {
        log(&format!("managed from vigia: running what was told in version {} (0 is this machine's file)", manager.applied()));
    }
    let mut last = std::time::Instant::now();
    let mut reported: Option<std::time::Instant> = None;
    while !stop.load(Ordering::SeqCst) {
        if let Some(every) = every {
            if reported.is_none_or(|at| at.elapsed() >= every) {
                reported = Some(std::time::Instant::now());
                let before = manager.applied();
                manager.sync();
                if manager.applied() != before {
                    listening(&manager);
                }
                if manager.replaced() {
                    manager.stop();
                    return Ok(true);
                }
            }
        }
        std::thread::sleep(Duration::from_millis(250));
        if last.elapsed() < Duration::from_secs(60) {
            continue;
        }
        last = std::time::Instant::now();
        let Some(running) = manager.running() else { continue };
        let s = &running.stats;
        let (dropped, pending) = running.queue();
        log(&format!(
            "received={} filtered={} malformed={} denied={} limited={} sent={} refused={} lost={} dropped={} queued_bytes={}",
            s.received.load(Ordering::Relaxed),
            s.filtered.load(Ordering::Relaxed),
            s.malformed.load(Ordering::Relaxed),
            s.denied.load(Ordering::Relaxed),
            s.limited.load(Ordering::Relaxed),
            s.sent.load(Ordering::Relaxed),
            s.refused.load(Ordering::Relaxed),
            s.lost.load(Ordering::Relaxed),
            dropped,
            pending
        ));
    }
    log("stopping");
    manager.stop();
    Ok(false)
}

/// Passa o bastão a uma versão mais nova guardada em `<dir>/program/`, se há uma que serve
/// (ver `program`), e sai com o código dela quando ela termina. Do arquivo da máquina só se
/// leem `dir` e `collector.update_key_file`, linha a linha, sem a leitura completa: uma versão
/// mais nova pode entender opções que esta não entende, e é ela quem deve julgá-las.
fn hand_over(path: &str, args: &[String]) {
    let Ok(text) = std::fs::read_to_string(path) else { return };
    let get = |key: &str| {
        text.lines().map(str::trim).filter(|l| !l.starts_with('#')).filter_map(|l| l.split_once('=')).find(|(k, _)| k.trim() == key).map(|(_, v)| v.trim().to_string())
    };
    let Some(dir) = get("dir") else { return };
    let key = match get("collector.update_key_file") {
        // Uma chave que não se lê: a leitura completa diz por quê, e este roda.
        Some(file) => match std::fs::read_to_string(&file).ok().and_then(|k| chave_de_lancamento::ler(&k)) {
            Some(key) => key,
            None => return,
        },
        None => chave_de_lancamento::compilada(),
    };
    if let Some(code) = program::hand_over(std::path::Path::new(&dir), &key, env!("CARGO_PKG_VERSION"), args, &log) {
        std::process::exit(code);
    }
}

/// Sobe de novo, agora com o programa novo no lugar do antigo.
fn start_again() -> ! {
    // Quem recebeu o bastão volta a quem o passou, para ele escolher de novo.
    if std::env::var_os(program::HANDED).is_some() {
        std::process::exit(program::START_AGAIN);
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    let exe = std::env::current_exe().unwrap_or_else(|_| "vigia-coletor".into());
    #[cfg(unix)]
    {
        // No mesmo processo: quem o vigia (o systemd, um contêiner) não vê ninguém sair. O
        // programa novo pode estar no lugar deste ou em `<dir>/program/`: aí este, ao subir,
        // passa o bastão a ele.
        use std::os::unix::process::CommandExt;
        let failed = std::process::Command::new(&exe).args(&args).exec();
        log(&format!("the new program could not be started: {failed}"));
        std::process::exit(1);
    }
    #[cfg(not(unix))]
    {
        match std::process::Command::new(&exe).args(&args).spawn() {
            Ok(_) => std::process::exit(0),
            Err(e) => {
                log(&format!("the new program could not be started: {e}"));
                std::process::exit(1);
            }
        }
    }
}

/// O coletor como serviço do Windows: apresenta-se ao sistema, fica no ar, e para quando o
/// sistema manda parar.
#[cfg(windows)]
mod service {
    use super::*;
    use std::ffi::OsString;
    use windows_service::service::{ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType};
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::{define_windows_service, service_dispatcher};

    pub const NAME: &str = "vigia-coletor";
    static PATH: OnceLock<String> = OnceLock::new();

    define_windows_service!(ffi_main, service_main);

    pub fn run(path: String) -> Result<(), String> {
        let _ = PATH.set(path);
        service_dispatcher::start(NAME, ffi_main).map_err(|e| format!("could not run as a service (start it with the service manager, not by hand): {e}"))
    }

    fn service_main(_: Vec<OsString>) {
        let stop = Arc::new(AtomicBool::new(false));
        let asked = stop.clone();
        let handle = match service_control_handler::register(NAME, move |control| match control {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                asked.store(true, Ordering::SeqCst);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }) {
            Ok(h) => h,
            Err(_) => return,
        };
        let status = |state: ServiceState, code: u32| ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: if state == ServiceState::Running { ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN } else { ServiceControlAccept::empty() },
            exit_code: ServiceExitCode::Win32(code),
            checkpoint: 0,
            wait_hint: Duration::from_secs(10),
            process_id: None,
        };
        let outcome = prepare(PATH.get().map(String::as_str).unwrap_or("")).and_then(|ready| {
            let _ = handle.set_service_status(status(ServiceState::Running, 0));
            serve(ready, &stop)
        });
        if let Err(e) = &outcome {
            log(&format!("vigia-coletor: {e}"));
        }
        // O programa foi trocado: sair sem se despedir faz o Windows subir o serviço de novo,
        // como o instalador o configurou, já com o programa novo.
        if matches!(outcome, Ok(true)) {
            std::process::exit(1);
        }
        let _ = handle.set_service_status(status(ServiceState::Stopped, if outcome.is_ok() { 0 } else { 1 }));
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (mut path, mut check, mut as_service) = (None, false, false);
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--version" => {
                println!("vigia-coletor {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            "--check" => check = true,
            "--service" => as_service = true,
            "--config" if i + 1 < args.len() => {
                i += 1;
                path = Some(args[i].clone());
            }
            _ => {
                eprint!("{USAGE}");
                std::process::exit(2);
            }
        }
        i += 1;
    }
    let Some(path) = path else {
        eprint!("{USAGE}");
        std::process::exit(2);
    };
    let fail = |e: String| -> ! {
        eprintln!("vigia-coletor: {e}");
        std::process::exit(1);
    };
    if as_service {
        #[cfg(windows)]
        if let Err(e) = service::run(path) {
            fail(e);
        }
        #[cfg(not(windows))]
        fail("--service is for Windows; here, use the systemd unit in packaging/".into());
        #[cfg(windows)]
        return;
    }
    // Antes de tudo: se há uma versão mais nova baixada, é ela que roda.
    if !check {
        hand_over(&path, &args);
    }
    let ready = prepare(&path).unwrap_or_else(|e| fail(e));
    if check {
        println!("a configuração está certa: envia a {} como \"{}\"", ready.config.vigia, ready.config.name);
        if let Some(remote) = &ready.config.remote {
            let may = |yes: bool| if yes { "pode" } else { "não pode" };
            println!("gerido pelo vigia: apresenta-se a cada {} s; de longe {} mandar ler arquivos, {} mandar rodar comandos e {} trocar o programa", remote.every, may(remote.allow_file), may(remote.allow_exec), may(remote.allow_update));
        }
        if let Some((files, found, added)) = ready.from_mibs {
            println!("MIBs: {files} arquivos lidos, {found} notificações, {added} nomes acrescentados, {} variáveis com nome", ready.config.objects.len());
        }
        return;
    }
    // Como programa comum, fica no ar até ser morto: o que está na fila fica no disco.
    match serve(ready, &AtomicBool::new(false)) {
        Ok(true) => start_again(),
        Ok(false) => {}
        Err(e) => fail(e),
    }
}
