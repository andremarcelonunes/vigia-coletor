//! A máquina Windows: as medidas (`host.metrics`), a ficha (`host.inventory`) e as impressoras
//! dela (`printer.status`), com os mesmos campos do Linux e do macOS e mais os que só o Windows
//! tem (antivírus, firewall, atualizações, BitLocker, domínio). Cada uma numa chamada só do
//! PowerShell por ciclo, pelo CIM, que responde em JSON (`ConvertTo-Json`), com prazo: passado
//! ele, o PowerShell é morto e o fato sai com o que se leu sem ele. Quem lê o JSON é separado
//! de quem pergunta, para ser testado em qualquer sistema com respostas capturadas.
// Quem pergunta só existe no Windows; os leitores são testados em todos.
#![allow(dead_code)]

use crate::host_inventory::{array, gb, quoted, texts, used_percent};
use crate::json::{Object, Value};
use std::collections::BTreeMap;
use std::time::{Duration, UNIX_EPOCH};

/// O prazo das medidas e da ficha: o de todo PowerShell, que só para subir pode passar de 5 s
/// num computador lento de filial.
pub(crate) const METRICS_WAIT: Duration = crate::host_inventory::POWERSHELL_WAIT;
pub(crate) const INVENTORY_WAIT: Duration = crate::host_inventory::POWERSHELL_WAIT;
/// O prazo da busca de atualizações pendentes, à parte: pode ser lenta.
pub(crate) const UPDATES_WAIT: Duration = Duration::from_secs(30);

/// O começo de todo script: sem erros na saída, a saída em UTF-8 sem marca, e `E`, que dá
/// uma data em segundos desde 1970 (o JSON das datas muda de uma versão do PowerShell para
/// outra), e `Q`, que engole o erro de um comando que não existe ou não responde.
const PRELUDE: &str = r#"$ErrorActionPreference='SilentlyContinue'
$ProgressPreference='SilentlyContinue'
[Console]::OutputEncoding=New-Object System.Text.UTF8Encoding $false
$z=[datetime]::SpecifyKind([datetime]'1970-01-01',[DateTimeKind]::Utc)
function E($d){ if($d){ try { [int64]([datetime]$d).ToUniversalTime().Subtract($z).TotalSeconds } catch { $null } } }
function Q($b){ try { & $b } catch { $null } }
$o=@{}
$os=Get-CimInstance Win32_OperatingSystem
$o.boot=(E $os.LastBootUpTime)
$o.services=@(Get-CimInstance Win32_Service -Filter "StartMode='Auto' AND State<>'Running'" | Select-Object Name,ExitCode,DelayedAutoStart)
"#;

/// As impressoras pelo spooler: o estado, os erros que ele detectou, as filas e as portas.
const PRINTERS: &str = r#"$o.printers=@(Get-CimInstance Win32_Printer | Select-Object Name,PortName,DriverName,Default,Shared,Network,WorkOffline,PrinterStatus,ExtendedPrinterStatus,DetectedErrorState,ExtendedDetectedErrorState,PrinterState)
$o.jobs=@(Get-CimInstance Win32_PrintJob | ForEach-Object { $_.Name })
$o.ports=@(Q { Get-CimInstance -Namespace root/StandardCimv2 -ClassName MSFT_PrinterPort -ErrorAction Stop | Select-Object Name,Description })
$o.tcpports=@(Get-CimInstance Win32_TCPIPPrinterPort | ForEach-Object { $_.Name })
"#;

const END: &str = "$o | ConvertTo-Json -Depth 4 -Compress\n";

/// O script das medidas; `pid` é o do coletor, para a memória dele.
pub(crate) fn metrics_script(pid: u32) -> String {
    let mut script = String::from(PRELUDE);
    script.push_str(r#"$o.os=$os | Select-Object TotalVisibleMemorySize,FreePhysicalMemory,SystemDrive
$o.cpu=@(Get-CimInstance Win32_Processor | ForEach-Object { $_.LoadPercentage })
$o.disk=Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$($os.SystemDrive)'" | Select-Object Size,FreeSpace
$o.page=@(Get-CimInstance Win32_PageFileUsage | Select-Object AllocatedBaseSize,CurrentUsage)
$o.procs=@(Get-Process | Select-Object Id,ProcessName,CPU,WorkingSet64)
"#);
    script.push_str(&format!("$o.self=(Get-Process -Id {pid}).WorkingSet64\n"));
    script.push_str(END);
    script
}

/// O script das impressoras (`host_printers`), no ritmo das medidas.
pub(crate) fn printers_script() -> String {
    format!("$ErrorActionPreference='SilentlyContinue'\n[Console]::OutputEncoding=New-Object System.Text.UTF8Encoding $false\n\
             function Q($b){{ try {{ & $b }} catch {{ $null }} }}\n$o=@{{}}\n{PRINTERS}{END}")
}

/// O script da ficha.
pub(crate) fn inventory_script() -> String {
    let mut script = String::from(PRELUDE);
    script.push_str(r#"$o.os=$os | Select-Object Caption,Version,BuildNumber,TotalVisibleMemorySize,SystemDrive
$o.reg=Q { Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop | Select-Object DisplayVersion,ReleaseId,UBR }
$o.cpu=@(Get-CimInstance Win32_Processor | Select-Object Name,Architecture)
$o.cs=Get-CimInstance Win32_ComputerSystem | Select-Object UserName,Domain,PartOfDomain
$o.disks=@(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | Select-Object DeviceID,FileSystem,Size,FreeSpace)
$o.parts=@(Q { Get-CimInstance -Namespace root/Microsoft/Windows/Storage -ClassName MSFT_Partition -ErrorAction Stop | Where-Object { [int][char]$_.DriveLetter -gt 0 } | Select-Object @{n='Letter';e={[string]$_.DriveLetter}},DiskNumber })
$o.physical=@(Q { Get-CimInstance -Namespace root/Microsoft/Windows/Storage -ClassName MSFT_PhysicalDisk -ErrorAction Stop | Select-Object DeviceId,@{n='Health';e={[string]$_.HealthStatus}} })
$o.nics=@(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=TRUE' | Select-Object InterfaceIndex,Description,MACAddress,IPAddress)
$o.names=@(Get-CimInstance Win32_NetworkAdapter | Where-Object { $_.NetConnectionID } | Select-Object InterfaceIndex,NetConnectionID)
$o.quser=Q { (query.exe user 2>$null) -join "`n" }
$o.battery=@(Get-CimInstance Win32_Battery | Select-Object EstimatedChargeRemaining,BatteryStatus)
$o.av=Q { Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop | Select-Object displayName,productState }
$o.defender=Q { Get-MpComputerStatus -ErrorAction Stop | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,@{n='Signatures';e={E $_.AntivirusSignatureLastUpdated}} }
$o.firewall=@(Q { Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object { @{name=[string]$_.Name; enabled=([string]$_.Enabled -eq 'True')} } })
$o.hotfix=Q { E ((Get-HotFix -ErrorAction Stop | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1).InstalledOn) }
$o.bitlocker=Q { (Get-CimInstance -Namespace root/CIMV2/Security/MicrosoftVolumeEncryption -ClassName Win32_EncryptableVolume -Filter "DriveLetter='$($os.SystemDrive)'" -ErrorAction Stop).ProtectionStatus }
"#);
    script.push_str(PRINTERS);
    script.push_str(END);
    script
}

/// Quantas atualizações faltam, pelo agente do Windows Update, no que ele já sabe (sem ir à
/// rede): só o número, ou nada.
pub(crate) const UPDATES_SCRIPT: &str = r#"$ErrorActionPreference='Stop'
try { $s=New-Object -ComObject Microsoft.Update.Session; $q=$s.CreateUpdateSearcher(); $q.Online=$false; $r=$q.Search('IsInstalled=0 and IsHidden=0'); [Console]::Out.Write($r.Updates.Count) } catch { }
"#;

/// Base64, para o `-EncodedCommand`: o script vai sem aspas a escapar na linha de comando.
pub(crate) fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8) | u32::from(*chunk.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// O script como o PowerShell o quer em `-EncodedCommand`: UTF-16LE em base64.
pub(crate) fn encoded(script: &str) -> String {
    let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    base64(&bytes)
}

/// Um número inteiro não negativo.
fn uint(value: &Value) -> Option<u64> {
    value.number().filter(|n| *n >= 0.0).map(|n| n as u64)
}

/// Um texto não vazio, aparado.
fn text(value: &Value) -> Option<String> {
    value.text().map(str::trim).filter(|t| !t.is_empty()).map(String::from)
}

/// Os itens de uma lista, sem os nulos (`@($null)` vira `[null]`).
fn items(value: &Value) -> Vec<&Value> {
    value.items().into_iter().filter(|v| !v.is_null()).collect()
}

/// Um percentual com uma casa.
fn percent(part: f64, whole: f64) -> Option<String> {
    (whole > 0.0 && part >= 0.0).then(|| format!("{:.1}", 100.0 * part / whole))
}

/// Os serviços automáticos que não estão rodando e falharam: de fora os que pararam bem
/// (código 0, como os que sobem por gatilho e saem) e os de início atrasado que ainda não
/// subiram desde que a máquina ligou (1077).
pub(crate) fn failed_services(v: &Value) -> Vec<String> {
    let mut names: Vec<String> = items(v.get("services")).into_iter().filter_map(|service| {
        let name = text(service.get("Name"))?;
        let code = uint(service.get("ExitCode")).unwrap_or(0);
        let delayed = service.get("DelayedAutoStart").bool().unwrap_or(false);
        (code != 0 && !(delayed && code == 1077)).then_some(name)
    }).collect();
    names.sort();
    names
}

/// Os tempos de processador de cada processo (em segundos, desde que começou), por pid e nome.
pub(crate) type Times = BTreeMap<(u64, String), f64>;

/// Os processos lidos: pid, nome, segundos de processador e memória (WorkingSet64).
fn processes(v: &Value) -> Vec<(u64, String, Option<f64>, f64)> {
    items(v.get("procs")).into_iter().filter_map(|p| {
        let id = uint(p.get("Id")).filter(|id| *id != 0)?;
        let name = text(p.get("ProcessName"))?;
        Some((id, name, p.get("CPU").number(), p.get("WorkingSet64").number().unwrap_or(0.0)))
    }).collect()
}

/// Os que mais usaram o processador entre a leitura anterior e esta, em % de um núcleo
/// (como o `ps`), até `n`; sem leitura anterior, nenhum.
pub(crate) fn top(v: &Value, previous: Option<&Times>, elapsed: f64, n: usize) -> (Vec<(String, f64, f64)>, Times) {
    let mut now = Times::new();
    let mut found = Vec::new();
    for (id, name, cpu, memory) in processes(v) {
        let Some(cpu) = cpu else { continue };
        if let Some(before) = previous.and_then(|p| p.get(&(id, name.clone()))) {
            if elapsed > 0.0 && cpu >= *before {
                found.push((name.clone(), 100.0 * (cpu - before) / elapsed, memory / (1u64 << 20) as f64));
            }
        }
        now.insert((id, name), cpu);
    }
    found.sort_by(|a, b| b.1.total_cmp(&a.1));
    found.truncate(n);
    (found, now)
}

/// Preenche as medidas com o que o script disse: as de sempre em `metrics`, e as de relance
/// (as mesmas do Linux e do macOS, menos a carga, que o Windows não tem) em `readable`.
/// Devolve os tempos de processador, para a próxima leitura.
pub(crate) fn fill_metrics(v: &Value, now: u64, previous: Option<&Times>, elapsed: f64, metrics: &mut Object, readable: &mut Object) -> Times {
    let os = v.get("os");
    let cpus: Vec<f64> = items(v.get("cpu")).into_iter().filter_map(Value::number).collect();
    let cpu = (!cpus.is_empty()).then(|| format!("{:.1}", cpus.iter().sum::<f64>() / cpus.len() as f64));
    let memory = uint(os.get("TotalVisibleMemorySize")).zip(uint(os.get("FreePhysicalMemory"))).map(|(t, f)| (t * 1024, f * 1024));
    let disk = uint(v.get("disk").get("Size")).zip(uint(v.get("disk").get("FreeSpace"))).filter(|(t, _)| *t > 0);
    let uptime = uint(v.get("boot")).filter(|b| *b > 0 && *b <= now).map(|b| now - b);
    if let Some((total, free)) = memory {
        metrics.uint("memory_total_bytes", total).uint("memory_available_bytes", free);
    }
    if let Some(up) = uptime {
        metrics.uint("uptime_seconds", up);
    }
    if let Some((total, free)) = disk {
        metrics.uint("root_disk_total_bytes", total).uint("root_disk_free_bytes", free);
    }
    if let Some(rss) = uint(v.get("self")) {
        metrics.uint("collector_rss_bytes", rss);
    }
    if let Some(cpu) = &cpu {
        metrics.raw("cpu_percent", cpu);
        readable.raw("cpu_percent", cpu);
    }
    if let Some(used) = disk.and_then(|(t, f)| percent(t.saturating_sub(f) as f64, t as f64)) {
        readable.raw("disk_used_percent", &used);
    }
    if let Some(used) = memory.and_then(|(t, f)| percent(t.saturating_sub(f) as f64, t as f64)) {
        readable.raw("memory_used_percent", &used);
    }
    if let Some(up) = uptime {
        readable.uint("uptime_seconds", up);
    }
    let (found, times) = top(v, previous, elapsed, 5);
    if !found.is_empty() {
        readable.raw("top_processes", &crate::host_inventory::top_processes(&found));
    }
    if let Some((_, free)) = disk {
        readable.raw("disk_free_gb", &gb(free));
    }
    // O arquivo de paginação, que é a troca do Windows (em MB).
    let pages: Vec<(f64, f64)> = items(v.get("page")).into_iter()
        .filter_map(|p| Some((p.get("AllocatedBaseSize").number()?, p.get("CurrentUsage").number()?))).collect();
    if let Some(used) = percent(pages.iter().map(|p| p.1).sum(), pages.iter().map(|p| p.0).sum()) {
        readable.raw("swap_used_percent", &used);
    }
    if !v.get("services").is_null() {
        readable.uint("failed_services_count", failed_services(v).len() as u64);
    }
    times
}

/// Uma impressora como o spooler a diz.
#[derive(Debug, PartialEq)]
pub(crate) struct Printer {
    pub name: String,
    pub port: String,
    pub driver: Option<String>,
    pub default: bool,
    pub shared: bool,
    /// `usb`, `network` ou `other`.
    pub connection: &'static str,
    /// `idle`, `printing`, `warmup`, `other` ou `unknown`.
    pub status: &'static str,
    pub errors: Vec<&'static str>,
    /// Os bits de `PrinterState` acesos que dizem um problema, pelo nome (como `reasons` do CUPS).
    pub reasons: Vec<&'static str>,
    /// `receipt` para a impressora de cupom (térmica, do caixa), pelo driver ou pela porta.
    pub kind: Option<&'static str>,
    /// O estado na ficha, de um olhar: o problema, quando há um, ou o `status`.
    pub state: &'static str,
    pub jobs: u64,
}

/// O `PrinterStatus` do Win32_Printer: 3 parada à espera, 4 imprimindo, 5 aquecendo, 2 não
/// se sabe; o resto (1 outro, 6 parou de imprimir, 7 fora de linha) é outro.
pub(crate) fn printer_status(code: Option<u64>) -> &'static str {
    match code {
        Some(3) => "idle",
        Some(4) => "printing",
        Some(5) => "warmup",
        Some(2) | None => "unknown",
        Some(_) => "other",
    }
}

/// O erro que o spooler detectou (`DetectedErrorState`), nos nomes do `printer.status`; a
/// bandeja de saída cheia (11) no nome do SNMP, `output_full`.
pub(crate) fn printer_error(code: u64) -> Option<&'static str> {
    Some(match code {
        3 => "low_paper",
        4 => "no_paper",
        5 => "low_toner",
        6 => "no_toner",
        7 => "door_open",
        8 => "jammed",
        9 => "offline",
        10 => "service_requested",
        11 => "output_full",
        _ => return None,
    })
}

/// O `ExtendedDetectedErrorState`, o mesmo sem o fora de linha e com mais motivos: 9 pede
/// alguém, 10 é a bandeja de saída cheia, 11 a 14 (problema de papel, página que não sai,
/// intervenção, memória) pedem alguém também.
pub(crate) fn extended_error(code: u64) -> Option<&'static str> {
    Some(match code {
        3 => "low_paper",
        4 => "no_paper",
        5 => "low_toner",
        6 => "no_toner",
        7 => "door_open",
        8 => "jammed",
        9 | 11..=14 => "service_requested",
        10 => "output_full",
        _ => return None,
    })
}

/// Os bits de `PrinterState` (os `PRINTER_STATUS_*` do spooler, que o driver acende): o nome
/// do bit e o erro que ele é, quando é um. Os de trabalho (imprimindo, ocupado, esperando)
/// ficam de fora.
const STATE_BITS: &[(u64, &str, Option<&str>)] = &[
    (0x1, "paused", None),
    (0x2, "error", None),
    (0x8, "paper_jam", Some("jammed")),
    (0x10, "paper_out", Some("no_paper")),
    (0x20, "manual_feed", None),
    (0x40, "paper_problem", Some("service_requested")),
    (0x80, "offline", Some("offline")),
    (0x800, "output_bin_full", Some("output_full")),
    (0x1000, "not_available", None),
    (0x20000, "toner_low", Some("low_toner")),
    (0x40000, "no_toner", Some("no_toner")),
    (0x100000, "user_intervention", Some("service_requested")),
    (0x200000, "out_of_memory", Some("service_requested")),
    (0x400000, "door_open", Some("door_open")),
    (0x1000000, "power_save", None),
];

/// Os nomes e os erros dos bits acesos de `PrinterState`.
pub(crate) fn state_bits(bits: u64) -> (Vec<&'static str>, Vec<&'static str>) {
    let lit = STATE_BITS.iter().filter(|(bit, _, _)| bits & bit != 0);
    (lit.clone().map(|(_, name, _)| *name).collect(), lit.filter_map(|(_, _, error)| *error).collect())
}

/// Uma impressora de cupom (térmica, do caixa), pelo driver ou pela porta: as marcas e linhas
/// do varejo (Epson TM-, Elgin e a i9, Bematech MP-, Daruma DR, Sweda, Diebold), `POS` como
/// palavra (POS-80, POS58; não PostScript), `Thermal`, e o `Generic / Text Only` numa porta USB
/// ou serial (COM), que é como muito caixa imprime o cupom.
pub(crate) fn receipt(driver: Option<&str>, port: &str) -> bool {
    let port = port.to_ascii_uppercase();
    let words = format!("{} {port}", driver.unwrap_or("")).to_ascii_uppercase();
    let word = |needle: &str, digits_after: bool| words.match_indices(needle).any(|(at, _)| {
        let before = words[..at].chars().next_back().map_or(true, |c| !c.is_ascii_alphanumeric());
        let after = words[at + needle.len()..].chars().next().map_or(true, |c| !c.is_ascii_alphabetic() || (!digits_after && !c.is_ascii_alphanumeric()));
        before && after
    });
    let generic = words.contains("GENERIC / TEXT ONLY") || words.contains("GENERIC TEXT-ONLY");
    ["EPSON TM-", "TM-T", "TM-U", "TM-M", "BEMATECH MP-", "DARUMA DR", "THERMAL", "TÉRMICA", "TERMICA"].iter().any(|n| words.contains(n))
        || ["ELGIN", "SWEDA", "DIEBOLD"].iter().any(|n| word(n, false))
        // A i9 da Elgin às vezes vem só como `i9`; o Core i9 é processador.
        || (word("I9", false) && !words.contains("CORE I9"))
        || word("POS", true)
        || (generic && (port.starts_with("USB") || port.starts_with("COM") || port.starts_with("ESDPRT")))
}

/// Por onde a impressora está ligada, pela porta: USB (e DOT4, o USB das multifuncionais),
/// rede (TCP/IP, WSD, uma impressora compartilhada de outra máquina), ou outro.
pub(crate) fn connection(port: &str, description: Option<&str>, network: bool, tcp: bool) -> &'static str {
    let upper = port.to_ascii_uppercase();
    let description = description.unwrap_or("").to_ascii_uppercase();
    if upper.starts_with("USB") || upper.starts_with("DOT4") || description.contains("USB") {
        "usb"
    } else if network || tcp || upper.starts_with("WSD") || upper.starts_with("IP_") || upper.starts_with("\\\\")
        || description.contains("TCP/IP") || description.contains("WSD") {
        "network"
    } else {
        "other"
    }
}

/// O estado da impressora na ficha: fora de linha, pausada, sem papel, atolada, com erro, ou
/// o que ela está fazendo.
pub(crate) fn printer_state(status: &'static str, errors: &[&str], extended: Option<u64>) -> &'static str {
    if errors.contains(&"offline") {
        "offline"
    } else if extended == Some(8) || errors.contains(&"paused") {
        "paused"
    } else if errors.contains(&"no_paper") {
        "paper_out"
    } else if errors.contains(&"jammed") {
        "jammed"
    } else if errors.iter().any(|e| matches!(*e, "no_toner" | "door_open" | "service_requested" | "output_full")) || extended == Some(9) {
        "error"
    } else {
        status
    }
}

/// As impressoras que o script leu, com as filas contadas: cada trabalho do Win32_PrintJob se
/// chama `impressora, número`.
pub(crate) fn printers(v: &Value) -> Vec<Printer> {
    let descriptions: BTreeMap<String, String> = items(v.get("ports")).into_iter()
        .filter_map(|p| Some((text(p.get("Name"))?.to_ascii_uppercase(), text(p.get("Description"))?))).collect();
    let tcp: Vec<String> = items(v.get("tcpports")).into_iter().filter_map(text).map(|p| p.to_ascii_uppercase()).collect();
    let jobs: Vec<String> = items(v.get("jobs")).into_iter().filter_map(text)
        .filter_map(|job| job.rsplit_once(',').map(|(printer, _)| printer.trim().to_string())).collect();
    items(v.get("printers")).into_iter().filter_map(|p| {
        let name = text(p.get("Name"))?;
        let port = text(p.get("PortName")).unwrap_or_default();
        let upper = port.to_ascii_uppercase();
        let extended = uint(p.get("ExtendedPrinterStatus"));
        let code = uint(p.get("PrinterStatus"));
        // O que o driver disse ao spooler, por três caminhos: o erro detectado, o estendido e os
        // bits do estado; sem repetir. Nada aqui abre a porta da impressora (o caixa a segura).
        let (reasons, lit) = state_bits(uint(p.get("PrinterState")).unwrap_or(0));
        let mut errors: Vec<&'static str> = Vec::new();
        let offline = p.get("WorkOffline").bool() == Some(true) || code == Some(7) || extended == Some(7);
        let found = uint(p.get("DetectedErrorState")).and_then(printer_error).into_iter()
            .chain(uint(p.get("ExtendedDetectedErrorState")).and_then(extended_error))
            .chain(lit).chain(offline.then_some("offline"));
        for error in found {
            if !errors.contains(&error) {
                errors.push(error);
            }
        }
        // O bit de erro sozinho, sem outro que diga qual, pede alguém.
        if errors.is_empty() && reasons.contains(&"error") {
            errors.push("service_requested");
        }
        let driver = text(p.get("DriverName"));
        let kind = receipt(driver.as_deref(), &port).then_some("receipt");
        // A térmica não tem toner: o que o driver diz dele não vale.
        if kind.is_some() {
            errors.retain(|e| !matches!(*e, "low_toner" | "no_toner"));
        }
        let status = printer_status(code);
        let mut flags = errors.clone();
        if reasons.contains(&"paused") {
            flags.push("paused");
        }
        Some(Printer {
            connection: connection(&port, descriptions.get(&upper).map(String::as_str), p.get("Network").bool() == Some(true), tcp.contains(&upper)),
            driver,
            default: p.get("Default").bool() == Some(true),
            shared: p.get("Shared").bool() == Some(true),
            state: printer_state(status, &flags, extended),
            reasons,
            kind,
            jobs: jobs.iter().filter(|j| **j == name).count() as u64,
            status,
            errors,
            port,
            name,
        })
    }).collect()
}

/// As impressoras que não são de papel (PDF, XPS, OneNote, fax) não têm um `printer.status`:
/// a porta delas não é USB, nem de rede, nem paralela ou serial.
pub(crate) fn is_virtual(printer: &Printer) -> bool {
    let upper = printer.port.to_ascii_uppercase();
    printer.connection == "other" && !upper.starts_with("LPT") && !upper.starts_with("COM")
}

/// O fato `printer.status` de uma impressora desta máquina, com as filas dela: `queues[0]`
/// é a que dá o nome e o estado.
pub(crate) fn printer_fact(queues: &[&Printer], host: &str, observed_at: &str, ttl: u64) -> String {
    let printer = queues[0];
    let mut event = Object::new();
    event.str("type", "printer.status").uint("schema_version", 1).str("resource_id", &format!("printer:{host}:{}", printer.name))
        .str("observed_at", observed_at).uint("ttl_seconds", ttl).str("method", "spooler")
        .str("device", &printer.name);
    let mut names: Vec<&str> = queues.iter().map(|q| q.name.as_str()).collect();
    names.sort();
    event.raw("queues", &array(names.iter().map(|n| quoted(n)))).str("host", host).str("connection", printer.connection);
    event.opt("model", printer.driver.as_deref()).opt("kind", printer.kind);
    event.str("status", printer.status).raw("errors", &array(printer.errors.iter().map(|e| quoted(e))))
        .raw("reasons", &array(printer.reasons.iter().map(|r| quoted(r))))
        .raw("supplies", "[]").uint("jobs", queues.iter().map(|q| q.jobs).sum()).str("port", &printer.port)
        .raw("default", bool_text(queues.iter().any(|q| q.default))).raw("shared", bool_text(queues.iter().any(|q| q.shared)));
    event.finish()
}

/// Uma cópia da fila (`EPSON TM-T20 (Cópia 1)`, `(Copy 2)`) perde para a original no nome.
fn is_copy(name: &str) -> bool {
    let lower = name.to_lowercase();
    lower.ends_with(')') && ["(cópia ", "(copia ", "(copy "].iter().any(|c| lower.contains(c))
}

/// As filas de uma mesma impressora: as que dividem a porta e o driver (a mesma térmica
/// instalada duas vezes). A primeira de cada grupo é a que mais diz (mais erros), e, entre as
/// que dizem o mesmo, a original, a de nome mais curto.
pub(crate) fn group(found: &[Printer]) -> Vec<Vec<&Printer>> {
    let mut groups: Vec<Vec<&Printer>> = Vec::new();
    for printer in found {
        let same = |other: &&Printer| !printer.port.is_empty() && other.port.eq_ignore_ascii_case(&printer.port) && other.driver == printer.driver;
        match groups.iter_mut().find(|g| g.first().is_some_and(same)) {
            Some(group) => group.push(printer),
            None => groups.push(vec![printer]),
        }
    }
    for group in &mut groups {
        group.sort_by_key(|p| (std::cmp::Reverse(p.errors.len() + p.reasons.len()), is_copy(&p.name), p.name.len(), p.name.clone()));
    }
    groups
}

/// Os fatos `printer.status` do que o script leu, sem as impressoras virtuais: um por
/// impressora, com as filas dela juntas.
pub(crate) fn printer_facts(v: &Value, host: &str, observed_at: &str, ttl: u64) -> Vec<String> {
    let found: Vec<Printer> = printers(v).into_iter().filter(|p| !is_virtual(p)).collect();
    group(&found).iter().map(|queues| printer_fact(queues, host, observed_at, ttl)).collect()
}

/// O `productState` de um antivírus da Central de Segurança: ligado (0x1000) e em dia (sem 0x0010).
pub(crate) fn product_state(state: u64) -> (bool, bool) {
    (state & 0x1000 != 0, state & 0x0010 == 0)
}

/// A saúde de um disco físico (`HealthStatus` do MSFT_PhysicalDisk): 0 saudável, 1 aviso, 2
/// doente, ou os nomes.
pub(crate) fn disk_health(value: &str) -> &'static str {
    match value.trim() {
        "0" | "Healthy" => "ok",
        "1" | "2" | "Warning" | "Unhealthy" => "failing",
        _ => "unknown",
    }
}

/// A arquitetura do processador (`Architecture` do Win32_Processor), nos nomes do `uname`.
pub(crate) fn arch(code: u64) -> Option<&'static str> {
    Some(match code {
        0 => "x86",
        5 => "arm",
        9 => "x86_64",
        12 => "aarch64",
        _ => return None,
    })
}

/// Quem está logado, da saída de `query user` (a primeira coluna, sem o `>` da sessão
/// atual) e do usuário do console (`DOMÍNIO\nome`).
pub(crate) fn logged_users(quser: Option<&str>, console: Option<&str>) -> Vec<String> {
    let mut users: Vec<String> = quser.unwrap_or("").lines().skip(1)
        .filter_map(|line| line.trim_start().trim_start_matches('>').split_whitespace().next()).map(String::from).collect();
    if let Some(console) = console {
        users.push(console.rsplit('\\').next().unwrap_or(console).to_string());
    }
    users.retain(|u| !u.is_empty());
    users.sort_by_key(|u| u.to_lowercase());
    users.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
    users
}

/// Um endereço que vale mostrar: sem loopback nem enlace local.
fn shown(ip: &str) -> bool {
    let lower = ip.to_ascii_lowercase();
    !(lower.starts_with("127.") || lower == "::1" || lower.starts_with("fe80:"))
}

fn rfc3339(epoch: u64) -> String {
    crate::event::rfc3339(UNIX_EPOCH + Duration::from_secs(epoch))
}

fn bool_text(value: bool) -> &'static str {
    if value { "true" } else { "false" }
}

/// Preenche a ficha com o que o script disse. `updates` é o que a busca à parte achou;
/// `reboot` compara quando a máquina ligou com o que ficou guardado.
pub(crate) fn fill_inventory(v: &Value, now: u64, name: &str, cores: Option<u64>, updates: Option<u64>,
                             reboot: &mut dyn FnMut(u64) -> bool, event: &mut Object) {
    let os = v.get("os");
    let reg = v.get("reg");
    if let Some(caption) = text(os.get("Caption")) {
        let release = text(reg.get("DisplayVersion")).or_else(|| text(reg.get("ReleaseId")));
        event.str("os", &match release { Some(release) => format!("{caption} {release}"), None => caption });
    }
    if let Some(version) = text(os.get("Version")) {
        event.str("kernel", &match uint(reg.get("UBR")) { Some(ubr) => format!("Windows NT {version}.{ubr}"), None => format!("Windows NT {version}") });
    }
    let cpu = items(v.get("cpu"));
    if let Some(arch) = cpu.first().and_then(|c| uint(c.get("Architecture"))).and_then(arch) {
        event.str("arch", arch);
    }
    event.str("hostname", name);
    event.opt("cpu_model", cpu.first().and_then(|c| text(c.get("Name"))).as_deref());
    if let Some(cores) = cores {
        event.uint("cpu_cores", cores);
    }
    if let Some(kb) = uint(os.get("TotalVisibleMemorySize")) {
        event.uint("memory_total_mb", kb >> 10);
    }
    // Os discos: a letra, o disco físico em que está (pela partição) e a saúde dele.
    let parts: BTreeMap<String, u64> = items(v.get("parts")).into_iter()
        .filter_map(|p| Some((text(p.get("Letter"))?.to_ascii_uppercase(), uint(p.get("DiskNumber"))?))).collect();
    let health: BTreeMap<String, &'static str> = items(v.get("physical")).into_iter()
        .filter_map(|p| Some((text(p.get("DeviceId")).or_else(|| uint(p.get("DeviceId")).map(|n| n.to_string()))?, disk_health(&text(p.get("Health")).unwrap_or_default())))).collect();
    let disks = items(v.get("disks")).into_iter().filter_map(|d| {
        let mount = text(d.get("DeviceID"))?;
        let total = uint(d.get("Size")).filter(|t| *t > 0)?;
        let free = uint(d.get("FreeSpace")).unwrap_or(0);
        let number = parts.get(&mount.trim_end_matches(':').to_ascii_uppercase()).copied();
        let mut disk = Object::new();
        disk.str("mount", &mount).str("device", &number.map(|n| format!("\\\\.\\PhysicalDrive{n}")).unwrap_or_else(|| mount.clone()));
        disk.opt("fs", text(d.get("FileSystem")).as_deref());
        disk.raw("total_gb", &gb(total));
        if let Some(used) = used_percent(total, free, free) {
            disk.raw("used_percent", &used);
        }
        disk.str("smart_health", number.and_then(|n| health.get(&n.to_string()).copied()).unwrap_or("unknown"));
        Some(disk.finish())
    }).collect::<Vec<_>>();
    event.raw("disks", &array(disks));
    // As interfaces: o nome que a pessoa vê (Ethernet, Wi-Fi), ou a descrição do adaptador.
    let names: BTreeMap<u64, String> = items(v.get("names")).into_iter()
        .filter_map(|n| Some((uint(n.get("InterfaceIndex"))?, text(n.get("NetConnectionID"))?))).collect();
    let interfaces = items(v.get("nics")).into_iter().filter_map(|nic| {
        let ips: Vec<String> = items(nic.get("IPAddress")).into_iter().filter_map(text).filter(|ip| shown(ip)).collect();
        if ips.is_empty() {
            return None;
        }
        let name = uint(nic.get("InterfaceIndex")).and_then(|i| names.get(&i).cloned()).or_else(|| text(nic.get("Description")))?;
        let mut interface = Object::new();
        interface.str("name", &name).raw("ips", &texts(&ips));
        interface.opt("mac", text(nic.get("MACAddress")).map(|m| m.to_ascii_lowercase().replace('-', ":")).as_deref());
        Some(interface.finish())
    }).collect::<Vec<_>>();
    event.raw("interfaces", &array(interfaces));
    if let Some(boot) = uint(v.get("boot")).filter(|b| *b > 0) {
        event.str("boot_time", &rfc3339(boot)).raw("rebooted", bool_text(reboot(boot)));
    }
    let found = printers(v);
    event.raw("printers", &array(found.iter().map(|p| {
        let mut printer = Object::new();
        printer.str("name", &p.name).str("state", p.state).raw("default", bool_text(p.default)).raw("shared", bool_text(p.shared))
            .str("port", &p.port);
        printer.opt("driver", p.driver.as_deref());
        printer.str("connection", p.connection).uint("jobs", p.jobs).opt("kind", p.kind);
        printer.finish()
    })));
    if !v.get("services").is_null() {
        event.raw("failed_services", &texts(&failed_services(v)));
    }
    let cs = v.get("cs");
    event.raw("logged_users", &texts(&logged_users(v.get("quser").text(), text(cs.get("UserName")).as_deref())));
    if let Some(battery) = items(v.get("battery")).first() {
        if let Some(percent) = uint(battery.get("EstimatedChargeRemaining")).filter(|p| *p <= 100) {
            // 2 é ligada na tomada; 6 a 9, carregando.
            let charging = matches!(uint(battery.get("BatteryStatus")), Some(2 | 6..=9));
            event.raw("battery", &format!("{{\"percent\":{percent},\"charging\":{charging}}}"));
        }
    }
    // O que só o Windows tem.
    if !v.get("av").is_null() {
        event.raw("antivirus", &array(items(v.get("av")).into_iter().filter_map(|av| {
            let (enabled, up_to_date) = product_state(uint(av.get("productState"))?);
            let mut product = Object::new();
            product.str("name", &text(av.get("displayName"))?).raw("enabled", bool_text(enabled)).raw("up_to_date", bool_text(up_to_date));
            Some(product.finish())
        })));
    }
    let defender = v.get("defender");
    if !defender.is_null() {
        let mut out = Object::new();
        if let Some(enabled) = defender.get("AntivirusEnabled").bool() {
            out.raw("enabled", bool_text(enabled));
        }
        if let Some(realtime) = defender.get("RealTimeProtectionEnabled").bool() {
            out.raw("realtime", bool_text(realtime));
        }
        if let Some(at) = uint(defender.get("Signatures")).filter(|at| *at > 0 && *at <= now) {
            out.uint("signatures_age_days", (now - at) / 86_400);
        }
        event.raw("defender", &out.finish());
    }
    let profiles: Vec<(String, bool)> = items(v.get("firewall")).into_iter()
        .filter_map(|p| Some((text(p.get("name"))?.to_ascii_lowercase(), p.get("enabled").bool()?))).collect();
    if !profiles.is_empty() {
        let mut firewall = Object::new();
        for key in ["domain", "private", "public"] {
            if let Some((_, on)) = profiles.iter().find(|(name, _)| name == key) {
                firewall.raw(key, bool_text(*on));
            }
        }
        event.raw("firewall", &firewall.finish());
    }
    if let Some(count) = updates {
        event.uint("updates_pending", count);
    }
    if let Some(at) = uint(v.get("hotfix")).filter(|at| *at > 0) {
        event.str("last_update", &rfc3339(at));
    }
    // BitLocker no disco do sistema: 1 protegido, 0 não; 2 (não se sabe) fica de fora.
    match uint(v.get("bitlocker")) {
        Some(1) => { event.raw("bitlocker", "true"); }
        Some(0) => { event.raw("bitlocker", "false"); }
        _ => {}
    }
    if let Some(domain) = text(cs.get("Domain")) {
        let joined = cs.get("PartOfDomain").bool().unwrap_or(false);
        event.raw("domain", &format!("{{\"name\":{},\"joined\":{joined}}}", quoted(&domain)));
    }
}

/// O número que a busca de atualizações escreveu.
pub(crate) fn updates_count(out: &str) -> Option<u64> {
    out.trim_start_matches('\u{feff}').trim().parse().ok()
}

#[cfg(windows)]
pub(crate) use platform::{inventory, powershell, printers_cycle, Sampler};

#[cfg(windows)]
mod platform {
    use super::*;
    use crate::host_inventory::run_for;
    use std::path::Path;
    use std::time::{Instant, SystemTime};

    /// O PowerShell do sistema; pelo caminho, se a pasta do Windows não se acha.
    pub(crate) fn powershell() -> String {
        std::env::var("SystemRoot").ok()
            .map(|root| format!("{root}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"))
            .filter(|path| Path::new(path).exists())
            .unwrap_or_else(|| "powershell.exe".to_string())
    }

    /// Roda um script, com prazo, e devolve o que ele escreveu.
    pub(super) fn ask(script: &str, wait: Duration) -> Option<String> {
        let command = encoded(script);
        let ran = run_for(&powershell(), &["-NoProfile", "-NonInteractive", "-NoLogo", "-EncodedCommand", &command], wait)?;
        Some(ran.out)
    }

    fn epoch(at: SystemTime) -> u64 {
        at.duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
    }

    /// O que as medidas guardam de um ciclo para o outro: os tempos de processador, para os
    /// processos mais ocupados.
    #[derive(Default)]
    pub(crate) struct Sampler {
        times: Option<(Instant, Times)>,
    }

    impl Sampler {
        pub(crate) fn sample(&mut self, at: SystemTime, metrics: &mut Object, readable: &mut Object) {
            let Some(v) = ask(&metrics_script(std::process::id()), METRICS_WAIT).and_then(|out| crate::json::parse(&out)) else {
                return;
            };
            let previous = self.times.take();
            let elapsed = previous.as_ref().map(|(when, _)| when.elapsed().as_secs_f64()).unwrap_or(0.0);
            let times = fill_metrics(&v, epoch(at), previous.as_ref().map(|(_, t)| t), elapsed, metrics, readable);
            self.times = Some((Instant::now(), times));
        }
    }

    /// Um ciclo das impressoras: um `printer.status` por impressora de papel do spooler.
    pub(crate) fn printers_cycle(every: u64, emit: &mut dyn FnMut(String)) {
        let at = SystemTime::now();
        let Some(v) = ask(&printers_script(), METRICS_WAIT).and_then(|out| crate::json::parse(&out)) else { return };
        let host = crate::host_metrics::hostname();
        for fact in printer_facts(&v, &host, &crate::event::rfc3339(at), every * 3) {
            emit(fact);
        }
    }

    /// O fato `host.inventory` do Windows.
    pub(crate) fn inventory(every: u64, saved: &Path, at: SystemTime) -> String {
        let name = crate::host_metrics::hostname();
        let mut event = Object::new();
        event.str("type", "host.inventory").uint("schema_version", 1).str("resource_id", &format!("host:{name}"))
            .str("observed_at", &crate::event::rfc3339(at)).uint("ttl_seconds", every * 3)
            .str("method", "os").str("device", &name);
        let cores = std::thread::available_parallelism().ok().map(|c| c.get() as u64);
        match ask(&inventory_script(), INVENTORY_WAIT).and_then(|out| crate::json::parse(&out)) {
            Some(v) => {
                // A busca de atualizações, à parte e uma vez por ficha: fica de fora se passa do prazo.
                let updates = ask(UPDATES_SCRIPT, UPDATES_WAIT).and_then(|out| updates_count(&out));
                fill_inventory(&v, epoch(at), &name, cores, updates, &mut |boot| crate::host_inventory::check_reboot(saved, boot), &mut event);
            }
            None => {
                event.str("hostname", &name);
                if let Some(cores) = cores {
                    event.uint("cpu_cores", cores);
                }
            }
        }
        event.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// As medidas, como o PowerShell 5.1 as escreve numa máquina com Windows 11.
    const METRICS: &str = r#"{"boot":1764900000,"services":[{"Name":"gupdate","ExitCode":0,"DelayedAutoStart":true},{"Name":"Spooler","ExitCode":1067,"DelayedAutoStart":false},{"Name":"sppsvc","ExitCode":1077,"DelayedAutoStart":true},{"Name":"BackupAgent","ExitCode":1,"DelayedAutoStart":null}],"os":{"TotalVisibleMemorySize":16645120,"FreePhysicalMemory":6658048,"SystemDrive":"C:"},"cpu":[12,18],"disk":{"Size":511101808640,"FreeSpace":127775452160},"page":{"AllocatedBaseSize":2432,"CurrentUsage":608},"procs":[{"Id":0,"ProcessName":"Idle","CPU":null,"WorkingSet64":8192},{"Id":4120,"ProcessName":"chrome","CPU":120.5,"WorkingSet64":524288000},{"Id":980,"ProcessName":"svchost","CPU":40.0,"WorkingSet64":20971520},{"Id":5000,"ProcessName":"Teams","CPU":10.0,"WorkingSet64":314572800}],"self":12582912}"#;

    #[test]
    fn reads_the_measures_of_windows() {
        let v = crate::json::parse(METRICS).unwrap();
        let (mut metrics, mut readable) = (Object::new(), Object::new());
        let times = fill_metrics(&v, 1_764_903_600, None, 0.0, &mut metrics, &mut readable);
        assert_eq!(metrics.finish(), "{\"memory_total_bytes\":17044602880,\"memory_available_bytes\":6817841152,\"uptime_seconds\":3600,\
\"root_disk_total_bytes\":511101808640,\"root_disk_free_bytes\":127775452160,\"collector_rss_bytes\":12582912,\"cpu_percent\":15.0}");
        // Sem leitura anterior, não há como saber quem está ocupado agora.
        assert_eq!(readable.finish(), "{\"cpu_percent\":15.0,\"disk_used_percent\":75.0,\"memory_used_percent\":60.0,\"uptime_seconds\":3600,\
\"disk_free_gb\":119.0,\"swap_used_percent\":25.0,\"failed_services_count\":2}");
        assert_eq!(times.len(), 3);
        // Um minuto depois: o Chrome usou 30 s de processador, o svchost 3 s, e um Teams novo
        // (outro pid) ainda não tem medida.
        let later = METRICS.replace("\"CPU\":120.5", "\"CPU\":150.5").replace("\"CPU\":40.0", "\"CPU\":43.0").replace("\"Id\":5000", "\"Id\":5001");
        let v = crate::json::parse(&later).unwrap();
        let (found, _) = top(&v, Some(&times), 60.0, 5);
        assert_eq!(found, vec![("chrome".to_string(), 50.0, 500.0), ("svchost".to_string(), 5.0, 20.0)]);
        let (mut metrics, mut readable) = (Object::new(), Object::new());
        fill_metrics(&v, 1_764_903_660, Some(&times), 60.0, &mut metrics, &mut readable);
        assert!(readable.finish().contains("\"top_processes\":[{\"name\":\"chrome\",\"cpu_percent\":50.0,\"memory_mb\":500.0},{\"name\":\"svchost\",\"cpu_percent\":5.0,\"memory_mb\":20.0}]"));
        // O que não veio fica de fora.
        let (mut metrics, mut readable) = (Object::new(), Object::new());
        fill_metrics(&crate::json::parse("{\"cpu\":[],\"services\":[]}").unwrap(), 1, None, 0.0, &mut metrics, &mut readable);
        assert_eq!((metrics.finish().as_str(), readable.finish().as_str()), ("{}", "{\"failed_services_count\":0}"));
    }

    #[test]
    fn says_which_services_failed() {
        let v = crate::json::parse(METRICS).unwrap();
        assert_eq!(failed_services(&v), ["BackupAgent", "Spooler"]);
        // Um só, o PowerShell o escreve sem a lista.
        let one = crate::json::parse(r#"{"services":{"Name":"W32Time","ExitCode":1079,"DelayedAutoStart":false}}"#).unwrap();
        assert_eq!(failed_services(&one), ["W32Time"]);
    }

    /// As impressoras: uma de rede imprimindo e padrão, uma USB sem papel com dois trabalhos
    /// presos, uma compartilhada de outra máquina fora de linha, e duas virtuais.
    const PRINTERS_JSON: &str = r#"{"printers":[
{"Name":"HP LaserJet M404 (Recepção)","PortName":"IP_192.168.0.50","DriverName":"HP LaserJet Pro M404-M405 PCL 6 (V3)","Default":true,"Shared":false,"Network":false,"WorkOffline":false,"PrinterStatus":4,"ExtendedPrinterStatus":4,"DetectedErrorState":2},
{"Name":"EPSON L3250 Series","PortName":"USB001","DriverName":"EPSON L3250 Series","Default":false,"Shared":true,"Network":false,"WorkOffline":false,"PrinterStatus":1,"ExtendedPrinterStatus":9,"DetectedErrorState":4},
{"Name":"\\\\SRV01\\Etiquetas","PortName":"\\\\SRV01\\Etiquetas","DriverName":"ZDesigner GC420t (EPL)","Default":false,"Shared":false,"Network":true,"WorkOffline":true,"PrinterStatus":7,"ExtendedPrinterStatus":7,"DetectedErrorState":0},
{"Name":"Microsoft Print to PDF","PortName":"PORTPROMPT:","DriverName":"Microsoft Print To PDF","Default":false,"Shared":false,"Network":false,"WorkOffline":false,"PrinterStatus":3,"ExtendedPrinterStatus":2,"DetectedErrorState":0},
{"Name":"OneNote (Desktop)","PortName":"nul:","DriverName":"Send to Microsoft OneNote 16 Driver","Default":false,"Shared":false,"Network":false,"WorkOffline":false,"PrinterStatus":3,"ExtendedPrinterStatus":2,"DetectedErrorState":0}],
"jobs":["EPSON L3250 Series, 12","EPSON L3250 Series, 13","HP LaserJet M404 (Recepção), 7"],
"ports":[{"Name":"USB001","Description":"Porta de impressora virtual para USB"},{"Name":"IP_192.168.0.50","Description":"Porta TCP/IP padrão"},{"Name":"PORTPROMPT:","Description":"Porta local"}],
"tcpports":"IP_192.168.0.50"}"#;

    #[test]
    fn reads_the_printers_of_the_spooler() {
        let v = crate::json::parse(PRINTERS_JSON).unwrap();
        let found = printers(&v);
        let summary: Vec<_> = found.iter().map(|p| (p.name.as_str(), p.connection, p.status, p.errors.clone(), p.state, p.jobs, p.default, p.shared)).collect();
        assert_eq!(summary, vec![
            ("HP LaserJet M404 (Recepção)", "network", "printing", vec![], "printing", 1, true, false),
            ("EPSON L3250 Series", "usb", "other", vec!["no_paper"], "paper_out", 2, false, true),
            ("\\\\SRV01\\Etiquetas", "network", "other", vec!["offline"], "offline", 0, false, false),
            ("Microsoft Print to PDF", "other", "idle", vec![], "idle", 0, false, false),
            ("OneNote (Desktop)", "other", "idle", vec![], "idle", 0, false, false),
        ]);
        let facts = printer_facts(&v, "PC-RECEPCAO", "2026-12-05T10:00:00.000Z", 180);
        assert_eq!(facts.len(), 3, "the virtual ones have no printer.status");
        assert_eq!(facts[1], "{\"type\":\"printer.status\",\"schema_version\":1,\"resource_id\":\"printer:PC-RECEPCAO:EPSON L3250 Series\",\
\"observed_at\":\"2026-12-05T10:00:00.000Z\",\"ttl_seconds\":180,\"method\":\"spooler\",\"device\":\"EPSON L3250 Series\",\"queues\":[\"EPSON L3250 Series\"],\"host\":\"PC-RECEPCAO\",\
\"connection\":\"usb\",\"model\":\"EPSON L3250 Series\",\"status\":\"other\",\"errors\":[\"no_paper\"],\"reasons\":[],\"supplies\":[],\"jobs\":2,\"port\":\"USB001\",\
\"default\":false,\"shared\":true}");
        assert!(facts[2].contains("\"resource_id\":\"printer:PC-RECEPCAO:\\\\\\\\SRV01\\\\Etiquetas\""), "{}", facts[2]);
    }

    /// As térmicas de um caixa, como o Win32_Printer as diz: a Epson TM-T20 (driver APD, porta
    /// ESDPRT) sem papel, com o mesmo erro pelos três caminhos e o toner que o driver genérico
    /// acende; a mesma TM-T20 instalada de novo (Cópia 1), na mesma porta e com o mesmo
    /// driver; e a Elgin i9 na USB001 fora de linha (desligada do cabo), pelo bit do estado.
    const RECEIPT_JSON: &str = r#"{"printers":[
{"Name":"EPSON TM-T20 Receipt","PortName":"ESDPRT001","DriverName":"EPSON TM-T20 Receipt5","Default":true,"Shared":false,"Network":false,"WorkOffline":false,"PrinterStatus":1,"ExtendedPrinterStatus":1,"DetectedErrorState":4,"ExtendedDetectedErrorState":4,"PrinterState":131088},
{"Name":"EPSON TM-T20 Receipt (Cópia 1)","PortName":"ESDPRT001","DriverName":"EPSON TM-T20 Receipt5","Default":false,"Shared":false,"Network":false,"WorkOffline":false,"PrinterStatus":3,"ExtendedPrinterStatus":2,"DetectedErrorState":2,"ExtendedDetectedErrorState":2,"PrinterState":0},
{"Name":"ELGIN i9","PortName":"USB001","DriverName":"ELGIN i9(USB)","Default":false,"Shared":false,"Network":false,"WorkOffline":false,"PrinterStatus":1,"ExtendedPrinterStatus":1,"DetectedErrorState":0,"ExtendedDetectedErrorState":0,"PrinterState":128},
{"Name":"Cupom","PortName":"COM1:","DriverName":"Generic / Text Only","Default":false,"Shared":false,"Network":false,"WorkOffline":true,"PrinterStatus":3,"ExtendedPrinterStatus":2,"DetectedErrorState":0,"PrinterState":0},
{"Name":"Etiquetas","PortName":"USB002","DriverName":"ZDesigner GC420t (EPL)","Default":false,"Shared":false,"Network":false,"WorkOffline":false,"PrinterStatus":3,"ExtendedPrinterStatus":2,"DetectedErrorState":2,"PrinterState":0}],
"jobs":["EPSON TM-T20 Receipt (Cópia 1), 3","EPSON TM-T20 Receipt, 4"],
"ports":[{"Name":"ESDPRT001","Description":"EPSON TM-T20 Receipt5 USB"},{"Name":"USB001","Description":"Porta de impressora virtual para USB"},{"Name":"COM1:","Description":"Porta serial"}],"tcpports":[]}"#;

    #[test]
    fn the_receipt_printers_say_what_the_driver_says() {
        let v = crate::json::parse(RECEIPT_JSON).unwrap();
        let found = printers(&v);
        let summary: Vec<_> = found.iter().map(|p| (p.name.as_str(), p.kind, p.errors.clone(), p.reasons.clone(), p.state)).collect();
        assert_eq!(summary, vec![
            // O toner baixo que o bit diz não vale numa térmica.
            ("EPSON TM-T20 Receipt", Some("receipt"), vec!["no_paper"], vec!["paper_out", "toner_low"], "paper_out"),
            ("EPSON TM-T20 Receipt (Cópia 1)", Some("receipt"), vec![], vec![], "idle"),
            ("ELGIN i9", Some("receipt"), vec!["offline"], vec!["offline"], "offline"),
            ("Cupom", Some("receipt"), vec!["offline"], vec![], "offline"),
            ("Etiquetas", None, vec![], vec![], "idle"),
        ]);
        let facts = printer_facts(&v, "CAIXA-1", "2026-12-05T10:00:00.000Z", 180);
        assert_eq!(facts.len(), 4, "the two queues of the TM-T20 are one printer: {facts:#?}");
        assert_eq!(facts[0], concat!(r#"{"type":"printer.status","schema_version":1,"resource_id":"printer:CAIXA-1:EPSON TM-T20 Receipt","#,
            r#""observed_at":"2026-12-05T10:00:00.000Z","ttl_seconds":180,"method":"spooler","device":"EPSON TM-T20 Receipt","#,
            r#""queues":["EPSON TM-T20 Receipt","EPSON TM-T20 Receipt (Cópia 1)"],"host":"CAIXA-1","connection":"usb","#,
            r#""model":"EPSON TM-T20 Receipt5","kind":"receipt","status":"other","errors":["no_paper"],"reasons":["paper_out","toner_low"],"#,
            r#""supplies":[],"jobs":2,"port":"ESDPRT001","default":true,"shared":false}"#));
        assert!(facts[1].contains(r#""device":"ELGIN i9","queues":["ELGIN i9"],"#) && facts[1].contains(r#""kind":"receipt","status":"other","errors":["offline"],"reasons":["offline"]"#), "{}", facts[1]);
        assert!(!facts[3].contains("kind"), "{}", facts[3]);
    }

    #[test]
    fn tells_a_receipt_printer_by_driver_or_port() {
        for (driver, port) in [("EPSON TM-T20II Receipt", "USB001"), ("ELGIN i9(USB)", "USB001"), ("ELGIN I7", "COM3:"), ("Bematech MP-4200 TH", "USB002"),
                               ("DARUMA DR800", "COM1:"), ("Sweda SI-300", "USB001"), ("Diebold IM433TD", "USB001"), ("POS-80C", "USB001"),
                               ("POS58 Printer", "USB003"), ("Thermal Receipt Printer", "USB001"), ("Generic / Text Only", "COM2:"),
                               ("Generic / Text Only", "USB001"), ("qualquer", "ESDPRT001 TM-T88")] {
            assert!(receipt(Some(driver), port), "{driver} {port}");
        }
        for (driver, port) in [("HP Universal Printing PostScript", "IP_10.0.0.9"), ("Generic / Text Only", "FILE:"), ("EPSON L3250 Series", "USB001"),
                               ("Microsoft Print To PDF", "PORTPROMPT:"), ("Intel Core i9 Lab", "LPT1:"), ("Brother HL-L2350DW", "USB001")] {
            assert!(!receipt(Some(driver), port), "{driver} {port}");
        }
        assert_eq!(state_bits(0x10 | 0x80 | 0x400 | 0x400000), (vec!["paper_out", "offline", "door_open"], vec!["no_paper", "offline", "door_open"]));
        assert_eq!((0..=15).filter_map(extended_error).collect::<Vec<_>>(),
                   ["low_paper", "no_paper", "low_toner", "no_toner", "door_open", "jammed", "service_requested", "output_full",
                    "service_requested", "service_requested", "service_requested", "service_requested"]);
    }

    #[test]
    fn maps_the_states_of_a_printer() {
        assert_eq!([3, 4, 5, 2, 1, 6, 7].map(|c| printer_status(Some(c))), ["idle", "printing", "warmup", "unknown", "other", "other", "other"]);
        assert_eq!(printer_status(None), "unknown");
        assert_eq!((0..=12).filter_map(printer_error).collect::<Vec<_>>(),
                   ["low_paper", "no_paper", "low_toner", "no_toner", "door_open", "jammed", "offline", "service_requested", "output_full"]);
        assert_eq!(printer_state("idle", &["low_toner"], Some(3)), "idle");
        assert_eq!(printer_state("idle", &[], Some(8)), "paused");
        assert_eq!(printer_state("other", &["jammed"], None), "jammed");
        assert_eq!(printer_state("other", &["door_open"], None), "error");
        assert_eq!(printer_state("other", &[], Some(9)), "error");
        assert_eq!(printer_state("printing", &["offline", "no_paper"], None), "offline");
        assert_eq!(connection("USB002", None, false, false), "usb");
        assert_eq!(connection("DOT4_001", None, false, false), "usb");
        assert_eq!(connection("ESDPRT001", Some("Canon USB port"), false, false), "usb");
        assert_eq!(connection("192.168.0.9", None, false, true), "network");
        assert_eq!(connection("WSD-1f2e-33", None, false, false), "network");
        assert_eq!(connection("LPT1:", Some("Porta de impressora"), false, false), "other");
    }

    #[test]
    fn decodes_the_state_of_an_antivirus() {
        // Defender ligado e em dia (397568 = 0x061100), desligado (393472 = 0x060100),
        // ligado e desatualizado (397584 = 0x061110), e um de terceiros (266240 = 0x041000).
        assert_eq!(product_state(397_568), (true, true));
        assert_eq!(product_state(393_472), (false, true));
        assert_eq!(product_state(397_584), (true, false));
        assert_eq!(product_state(266_240), (true, true));
        assert_eq!(product_state(393_488), (false, false));
    }

    /// A ficha, como o PowerShell 5.1 a escreve num notebook com Windows 11 num domínio.
    const INVENTORY: &str = r#"{"boot":1764900000,"services":[{"Name":"Spooler","ExitCode":1067,"DelayedAutoStart":false}],
"os":{"Caption":"Microsoft Windows 11 Pro","Version":"10.0.22631","BuildNumber":"22631","TotalVisibleMemorySize":16645120,"SystemDrive":"C:"},
"reg":{"DisplayVersion":"23H2","ReleaseId":"2009","UBR":4602},
"cpu":{"Name":"13th Gen Intel(R) Core(TM) i5-1335U","Architecture":9},
"cs":{"UserName":"EMPRESA\\maria.silva","Domain":"empresa.local","PartOfDomain":true},
"disks":[{"DeviceID":"C:","FileSystem":"NTFS","Size":511101808640,"FreeSpace":127775452160},{"DeviceID":"D:","FileSystem":"NTFS","Size":1000202039296,"FreeSpace":900181835366}],
"parts":[{"Letter":"C","DiskNumber":0},{"Letter":"D","DiskNumber":1}],
"physical":[{"DeviceId":"0","Health":"0"},{"DeviceId":"1","Health":"1"}],
"nics":[{"InterfaceIndex":12,"Description":"Intel(R) Wi-Fi 6E AX211 160MHz","MACAddress":"A4:C3:F0:12:34:56","IPAddress":["192.168.0.23","fe80::1c2d:3e4f:5a6b:7c8d","2804:14c:65a1:4000::23"]},{"InterfaceIndex":7,"Description":"Hyper-V Virtual Ethernet Adapter","MACAddress":"00:15:5D:01:02:03","IPAddress":["172.20.16.1"]}],
"names":[{"InterfaceIndex":12,"NetConnectionID":"Wi-Fi"}],
"quser":" USERNAME              SESSIONNAME        ID  STATE   IDLE TIME  LOGON TIME\n>maria.silva           console             1  Active      none   05/12/2026 08:01\n suporte                                   2  Disc           12  05/12/2026 07:40",
"battery":{"EstimatedChargeRemaining":87,"BatteryStatus":2},
"av":[{"displayName":"Windows Defender","productState":393472},{"displayName":"Sophos Intercept X","productState":266240}],
"defender":{"AntivirusEnabled":false,"RealTimeProtectionEnabled":false,"Signatures":1764555000},
"firewall":[{"name":"Domain","enabled":true},{"name":"Private","enabled":true},{"name":"Public","enabled":false}],
"hotfix":1764288000,"bitlocker":1,
"printers":[{"Name":"EPSON L3250 Series","PortName":"USB001","DriverName":"EPSON L3250 Series","Default":true,"Shared":false,"Network":false,"WorkOffline":false,"PrinterStatus":3,"ExtendedPrinterStatus":3,"DetectedErrorState":0}],
"jobs":[],"ports":[],"tcpports":[]}"#;

    #[test]
    fn reads_the_fact_sheet_of_windows() {
        let v = crate::json::parse(INVENTORY).unwrap();
        let mut event = Object::new();
        let mut asked = Vec::new();
        fill_inventory(&v, 1_764_903_600, "NB-MARIA", Some(12), Some(3), &mut |boot| { asked.push(boot); true }, &mut event);
        assert_eq!(asked, [1_764_900_000]);
        assert_eq!(event.finish(), [
            "{\"os\":\"Microsoft Windows 11 Pro 23H2\",\"kernel\":\"Windows NT 10.0.22631.4602\",\"arch\":\"x86_64\",\"hostname\":\"NB-MARIA\"",
            ",\"cpu_model\":\"13th Gen Intel(R) Core(TM) i5-1335U\",\"cpu_cores\":12,\"memory_total_mb\":16255",
            ",\"disks\":[{\"mount\":\"C:\",\"device\":\"\\\\\\\\.\\\\PhysicalDrive0\",\"fs\":\"NTFS\",\"total_gb\":476.0,\"used_percent\":75.0,\"smart_health\":\"ok\"}",
            ",{\"mount\":\"D:\",\"device\":\"\\\\\\\\.\\\\PhysicalDrive1\",\"fs\":\"NTFS\",\"total_gb\":931.5,\"used_percent\":10.0,\"smart_health\":\"failing\"}]",
            ",\"interfaces\":[{\"name\":\"Wi-Fi\",\"ips\":[\"192.168.0.23\",\"2804:14c:65a1:4000::23\"],\"mac\":\"a4:c3:f0:12:34:56\"}",
            ",{\"name\":\"Hyper-V Virtual Ethernet Adapter\",\"ips\":[\"172.20.16.1\"],\"mac\":\"00:15:5d:01:02:03\"}]",
            ",\"boot_time\":\"2025-12-05T02:00:00.000Z\",\"rebooted\":true",
            ",\"printers\":[{\"name\":\"EPSON L3250 Series\",\"state\":\"idle\",\"default\":true,\"shared\":false,\"port\":\"USB001\",\"driver\":\"EPSON L3250 Series\",\"connection\":\"usb\",\"jobs\":0}]",
            ",\"failed_services\":[\"Spooler\"],\"logged_users\":[\"maria.silva\",\"suporte\"],\"battery\":{\"percent\":87,\"charging\":true}",
            ",\"antivirus\":[{\"name\":\"Windows Defender\",\"enabled\":false,\"up_to_date\":true},{\"name\":\"Sophos Intercept X\",\"enabled\":true,\"up_to_date\":true}]",
            ",\"defender\":{\"enabled\":false,\"realtime\":false,\"signatures_age_days\":4}",
            ",\"firewall\":{\"domain\":true,\"private\":true,\"public\":false},\"updates_pending\":3,\"last_update\":\"2025-11-28T00:00:00.000Z\"",
            ",\"bitlocker\":true,\"domain\":{\"name\":\"empresa.local\",\"joined\":true}}",
        ].concat());
    }

    #[test]
    fn a_server_without_security_center_still_has_a_fact_sheet() {
        // Windows Server: sem a Central de Segurança, sem bateria, num grupo de trabalho; o
        // firewall e o Defender pelos módulos, e a busca de atualizações passou do prazo.
        let server = r#"{"boot":null,"services":[],"os":{"Caption":"Microsoft Windows Server 2019 Standard","Version":"10.0.17763","TotalVisibleMemorySize":8388608},
"reg":{"ReleaseId":"1809"},"cpu":[{"Name":"Intel(R) Xeon(R) Silver 4210R CPU @ 2.40GHz","Architecture":9},{"Name":"Intel(R) Xeon(R) Silver 4210R CPU @ 2.40GHz","Architecture":9}],
"cs":{"UserName":null,"Domain":"WORKGROUP","PartOfDomain":false},"disks":{"DeviceID":"C:","FileSystem":"NTFS","Size":107374182400,"FreeSpace":53687091200},
"parts":[null],"physical":[null],"nics":[],"names":[],"quser":null,"battery":[],"av":null,
"defender":{"AntivirusEnabled":true,"RealTimeProtectionEnabled":true,"Signatures":1764900000},"firewall":[null],"hotfix":null,"bitlocker":null,
"printers":[],"jobs":[],"ports":[null],"tcpports":[]}"#;
        let v = crate::json::parse(server).unwrap();
        let mut event = Object::new();
        fill_inventory(&v, 1_764_903_600, "SRV01", None, None, &mut |_| panic!("no boot time"), &mut event);
        let out = event.finish();
        assert!(out.starts_with("{\"os\":\"Microsoft Windows Server 2019 Standard 1809\",\"kernel\":\"Windows NT 10.0.17763\",\"arch\":\"x86_64\""), "{out}");
        assert!(out.contains("\"disks\":[{\"mount\":\"C:\",\"device\":\"C:\",\"fs\":\"NTFS\",\"total_gb\":100.0,\"used_percent\":50.0,\"smart_health\":\"unknown\"}]"), "{out}");
        assert!(out.contains("\"interfaces\":[],\"printers\":[],\"failed_services\":[],\"logged_users\":[],\"defender\":{\"enabled\":true,\"realtime\":true,\"signatures_age_days\":0}"), "{out}");
        assert!(out.ends_with(",\"domain\":{\"name\":\"WORKGROUP\",\"joined\":false}}"), "{out}");
        for absent in ["boot_time", "battery", "antivirus", "firewall", "updates_pending", "last_update", "bitlocker"] {
            assert!(!out.contains(absent), "{absent}: {out}");
        }
    }

    #[test]
    fn reads_who_is_logged_on_windows() {
        let quser = " USERNAME              SESSIONNAME        ID  STATE   IDLE TIME  LOGON TIME\n>andre                 console             1  Active      none   12/5/2026 8:01 AM\n";
        assert_eq!(logged_users(Some(quser), Some("PC\\Andre")), ["andre"]);
        assert_eq!(logged_users(None, Some("maria")), ["maria"]);
        assert!(logged_users(Some(""), None).is_empty());
    }

    #[test]
    fn small_readers() {
        assert_eq!(disk_health("Healthy"), "ok");
        assert_eq!(disk_health("2"), "failing");
        assert_eq!(disk_health("5"), "unknown");
        assert_eq!(arch(12), Some("aarch64"));
        assert_eq!(arch(99), None);
        assert_eq!(updates_count("\u{feff}4\r\n"), Some(4));
        assert_eq!(updates_count(""), None);
    }

    #[test]
    fn the_scripts_go_encoded() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
        // O que o PowerShell espera: [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('dir'))
        assert_eq!(encoded("dir"), "ZABpAHIA");
        assert_eq!(crate::text::base64(&encoded(&inventory_script())).map(|b| b.len()), Some(inventory_script().encode_utf16().count() * 2));
        // Uma chamada só por ciclo, que termina em JSON; as impressoras à parte e na ficha.
        let metrics = metrics_script(4242);
        assert!(metrics.contains("Get-Process -Id 4242") && metrics.ends_with("ConvertTo-Json -Depth 4 -Compress\n") && !metrics.contains("Win32_Printer"));
        let printers = printers_script();
        assert!(printers.contains("function Q($b){ try { & $b } catch { $null } }\n$o=@{}\n$o.printers=@(Get-CimInstance Win32_Printer"), "{printers}");
        assert!(printers.ends_with("ConvertTo-Json -Depth 4 -Compress\n") && inventory_script().contains("Win32_Printer"));
        // A linha de comando do Windows tem 32767 caracteres.
        assert!(encoded(&inventory_script()).len() < 30_000);
    }
}
