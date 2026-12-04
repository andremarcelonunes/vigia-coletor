//! A raiz de composição: lê a configuração, liga o coletor ao vigia e fica no ar.

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use vigia_coletor::{config, event, run, sink};

const USAGE: &str = "vigia-coletor: recebe syslog e traps SNMP e os envia ao vigia

  vigia-coletor --config /etc/vigia-coletor.conf           fica no ar
  vigia-coletor --config /etc/vigia-coletor.conf --check   confere a configuração e sai
  vigia-coletor --version
";

fn log(line: &str) {
    eprintln!("{} {line}", event::rfc3339(SystemTime::now()));
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut path = None;
    let mut check = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--version" => {
                println!("vigia-coletor {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            "--check" => check = true,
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
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("vigia-coletor: {path}: {e}");
            std::process::exit(1);
        }
    };
    let config = match config::parse(&text, &|file| std::fs::read_to_string(file).ok()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("vigia-coletor: {path}: {e}");
            std::process::exit(1);
        }
    };
    let authorities = match &config.ca_file {
        Some(file) => match std::fs::read_to_string(file) {
            Ok(pem) => Some(pem),
            Err(e) => {
                eprintln!("vigia-coletor: {}: {e}", file.display());
                std::process::exit(1);
            }
        },
        None => None,
    };
    let http = match sink::Http::new(&config.vigia, config.proxy.as_deref(), authorities.as_deref()) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("vigia-coletor: {path}: {e}");
            std::process::exit(1);
        }
    };
    if check {
        println!("a configuração está certa: envia a {} como \"{}\"", config.vigia, config.name);
        return;
    }
    let running = match run::start(&config, Arc::new(http), Arc::new(log)) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("vigia-coletor: could not start: {e}");
            std::process::exit(1);
        }
    };
    for (what, addr) in [("syslog udp", running.syslog_udp), ("syslog tcp", running.syslog_tcp), ("snmp udp", running.snmp_udp), ("email smtp", running.email_smtp)] {
        if let Some(addr) = addr {
            log(&format!("listening: {what} on {addr}"));
        }
    }
    for f in &config.files {
        log(&format!("following: {}", f.path.display()));
    }
    log(&format!("sending to {} as \"{}\"", config.vigia, config.name));
    // De minuto em minuto, uma linha com o que se passou: é o que se lê quando algo parece errado.
    loop {
        std::thread::sleep(Duration::from_secs(60));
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
}
