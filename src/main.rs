//! A raiz de composição: lê a configuração, liga o coletor ao vigia e fica no ar, como um
//! programa comum ou, no Windows, como um serviço do sistema.

use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime};
use vigia_coletor::{config, event, run, sink};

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

/// O que foi lido e preparado: a configuração, o cliente do vigia, e o que as MIBs deram.
struct Ready {
    config: config::Config,
    http: sink::Http,
    from_mibs: Option<(usize, usize, usize)>,
}

fn prepare(path: &str) -> Result<Ready, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let mut config = config::parse(&text, &|file| std::fs::read_to_string(file).ok()).map_err(|e| format!("{path}: {e}"))?;
    // Os nomes das traps, tirados das MIBs do diretório dado. Um arquivo que não se lê é pulado.
    let mut from_mibs = None;
    if let Some(dir) = config.mibs_dir.clone() {
        let entries = std::fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let texts: Vec<String> = entries.flatten().filter(|e| e.metadata().map(|m| m.is_file() && m.len() < 8 << 20).unwrap_or(false)).take(5000).filter_map(|e| std::fs::read(e.path()).ok()).map(|b| String::from_utf8_lossy(&b).into_owned()).collect();
        let found = vigia_coletor::mib::notifications(&texts);
        from_mibs = Some((texts.len(), found.len(), config.name_from_mibs(&found)));
    }
    let authorities = match &config.ca_file {
        Some(file) => Some(std::fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?),
        None => None,
    };
    let http = sink::Http::new(&config.vigia, config.proxy.as_deref(), authorities.as_deref()).map_err(|e| format!("{path}: {e}"))?;
    Ok(Ready { config, http, from_mibs })
}

/// Fica no ar até `stop` virar verdade. De minuto em minuto, uma linha com o que se passou.
fn serve(ready: Ready, stop: &AtomicBool) -> Result<(), String> {
    let Ready { config, http, .. } = ready;
    if let Some(path) = &config.log {
        let file = std::fs::OpenOptions::new().create(true).append(true).open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let _ = LOG_FILE.set(Mutex::new(file));
    }
    let running = run::start(&config, Arc::new(http), Arc::new(log)).map_err(|e| format!("could not start: {e}"))?;
    for (what, addr) in [("syslog udp", running.syslog_udp), ("syslog tcp", running.syslog_tcp), ("snmp udp", running.snmp_udp), ("email smtp", running.email_smtp)] {
        if let Some(addr) = addr {
            log(&format!("listening: {what} on {addr}"));
        }
    }
    for f in &config.files {
        log(&format!("following: {}", f.path.display()));
    }
    log(&format!("vigia-coletor {} sending to {} as \"{}\"", env!("CARGO_PKG_VERSION"), config.vigia, config.name));
    let mut last = std::time::Instant::now();
    while !stop.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(250));
        if last.elapsed() < Duration::from_secs(60) {
            continue;
        }
        last = std::time::Instant::now();
        let s = &running.stats;
        let (dropped, pending) = running.queue();
        log(&format!(
            "received={} filtered={} malformed={} sent={} refused={} lost={} dropped={} queued_bytes={}",
            s.received.load(Ordering::Relaxed),
            s.filtered.load(Ordering::Relaxed),
            s.malformed.load(Ordering::Relaxed),
            s.sent.load(Ordering::Relaxed),
            s.refused.load(Ordering::Relaxed),
            s.lost.load(Ordering::Relaxed),
            dropped,
            pending
        ));
    }
    log("stopping");
    running.stop();
    Ok(())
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
    let ready = prepare(&path).unwrap_or_else(|e| fail(e));
    if check {
        println!("a configuração está certa: envia a {} como \"{}\"", ready.config.vigia, ready.config.name);
        if let Some((files, found, added)) = ready.from_mibs {
            println!("MIBs: {files} arquivos lidos, {found} notificações, {added} nomes acrescentados");
        }
        return;
    }
    // Como programa comum, fica no ar até ser morto: o que está na fila fica no disco.
    if let Err(e) = serve(ready, &AtomicBool::new(false)) {
        fail(e);
    }
}
