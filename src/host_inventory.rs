//! A ficha da máquina em que o coletor roda (`host.inventory`): o sistema, o processador, a
//! memória, os discos, as interfaces, quando ligou, as impressoras, os serviços que falharam,
//! quem está logado e a bateria. Tudo pelo que o sistema diz, sem privilégio: o que não se lê
//! fica de fora, e nunca derruba o fato. Os leitores de texto são separados de quem pergunta,
//! para serem testados com saídas capturadas; `host.metrics` usa alguns deles também.
// Os leitores de um sistema ficam sem uso no outro (e no Windows, que lê pelo `host_windows`), mas são testados em todos.
#![allow(dead_code)]

use crate::json;
use std::time::Duration;

/// Até onde se espera um comando do sistema.
const WAIT: Duration = Duration::from_secs(5);
/// Até onde se espera o PowerShell, que só para subir pode passar de 5 s num computador lento.
pub(crate) const POWERSHELL_WAIT: Duration = Duration::from_secs(20);
/// O que se lê, no máximo, da saída de um comando.
const MAX_OUTPUT: u64 = 1 << 20;

/// O que um comando disse: a saída e o código de saída (nenhum quando foi morto).
pub(crate) struct Ran {
    pub code: Option<i32>,
    pub out: String,
    /// O que foi para o erro padrão (só o começo).
    pub err: String,
}

/// Roda um comando do sistema, sem entrada, em C (números com ponto, frases em inglês), e
/// espera no máximo `WAIT` (`POWERSHELL_WAIT`, se é o PowerShell): passado isso, é morto.
/// `None` quando não existe ou não sobe.
pub(crate) fn run(program: &str, args: &[&str]) -> Option<Ran> {
    run_for(program, args, wait_for(program))
}

/// O prazo de um programa: o do PowerShell (`powershell`, `powershell.exe`, `pwsh`, por
/// qualquer caminho), ou o de todos.
pub(crate) fn wait_for(program: &str) -> Duration {
    let name = program.rsplit(['\\', '/']).next().unwrap_or(program).to_ascii_lowercase();
    let name = name.trim_end_matches(".exe");
    if name == "powershell" || name == "pwsh" { POWERSHELL_WAIT } else { WAIT }
}

/// Como `run`, com outro prazo: para o que se sabe demorado (no Windows, a ficha inteira numa
/// chamada só, e a busca de atualizações).
pub(crate) fn run_for(program: &str, args: &[&str], wait: Duration) -> Option<Ran> {
    use std::io::Read;
    use std::process::{Command, Stdio};
    let mut command = Command::new(program);
    command.args(args).env("LC_ALL", "C").env("LANG", "C").stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    // No Windows, sem abrir uma janela de console a cada pergunta.
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = command.spawn().ok()?;
    let stdout = child.stdout.take()?;
    let stderr = child.stderr.take();
    // O erro lê-se à parte, e pouco: serve para dizer por que falhou, e não pode encher o cano.
    let err_reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        if let Some(stderr) = stderr {
            let _ = stderr.take(4096).read_to_end(&mut bytes);
        }
        String::from_utf8_lossy(&bytes).into_owned()
    });
    let (tx, rx) = std::sync::mpsc::channel();
    // Quem lê fica preso até o fim da saída: num fio à parte, para a espera ter prazo.
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = stdout.take(MAX_OUTPUT).read_to_end(&mut bytes);
        let _ = tx.send(bytes);
    });
    let deadline = std::time::Instant::now() + wait;
    let bytes = rx.recv_timeout(wait).ok();
    let code = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code(),
            Ok(None) if std::time::Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    let err = err_reader.join().unwrap_or_default();
    Some(Ran { code, out: String::from_utf8_lossy(&bytes?).into_owned(), err })
}

/// Um texto JSON, com as aspas.
pub(crate) fn quoted(text: &str) -> String {
    let mut out = String::new();
    json::text(&mut out, text);
    out
}

/// Uma lista JSON de valores já escritos.
pub(crate) fn array(items: impl IntoIterator<Item = String>) -> String {
    format!("[{}]", items.into_iter().collect::<Vec<_>>().join(","))
}

/// Uma lista JSON de textos.
pub(crate) fn texts<'a>(items: impl IntoIterator<Item = &'a String>) -> String {
    array(items.into_iter().map(|s| quoted(s)))
}

/// O nome e a versão do sistema, de `/etc/os-release`: `PRETTY_NAME`, ou `NAME` e `VERSION`.
pub(crate) fn os_release(text: &str) -> Option<String> {
    let value = |key: &str| text.lines().find_map(|line| line.trim().strip_prefix(key)?.strip_prefix('='))
        .map(|v| v.trim().trim_matches(|c| c == '"' || c == '\'').to_string()).filter(|v| !v.is_empty());
    value("PRETTY_NAME").or_else(|| {
        let name = value("NAME")?;
        Some(match value("VERSION") { Some(version) => format!("{name} {version}"), None => name })
    })
}

/// O nome e a versão do macOS, da saída de `sw_vers`: `macOS 15.5 (24F74)`.
pub(crate) fn sw_vers(text: &str) -> Option<String> {
    let value = |key: &str| text.lines().find_map(|line| line.trim().strip_prefix(key)?.strip_prefix(':'))
        .map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
    let mut out = value("ProductName")?;
    if let Some(version) = value("ProductVersion") {
        out = format!("{out} {version}");
    }
    if let Some(build) = value("BuildVersion") {
        out = format!("{out} ({build})");
    }
    Some(out)
}

/// O modelo do processador, de `/proc/cpuinfo` (`model name`; nas placas ARM, `Model` ou `Hardware`).
pub(crate) fn cpuinfo_model(text: &str) -> Option<String> {
    ["model name", "Model", "Hardware", "cpu model"].iter().find_map(|key| {
        text.lines().find_map(|line| {
            let (name, value) = line.split_once(':')?;
            (name.trim() == *key).then(|| value.trim().to_string()).filter(|v| !v.is_empty())
        })
    })
}

/// Um valor em kB de `/proc/meminfo`, em bytes.
pub(crate) fn meminfo(text: &str, key: &str) -> Option<u64> {
    let value = text.lines().find_map(|line| line.strip_prefix(key)?.strip_prefix(':'))?.split_whitespace().next()?;
    value.parse::<u64>().ok()?.checked_mul(1024)
}

/// A troca em bytes, `(total, usado)`, do total e do livre que o sistema diz (`SwapTotal` e
/// `SwapFree` de `/proc/meminfo`; `xsu_total` e `xsu_avail` do `vm.swapusage` no macOS). Um
/// livre maior que o total não é leitura que sirva.
pub(crate) fn swap_bytes(total: u64, free: u64) -> Option<(u64, u64)> {
    (free <= total).then(|| (total, total - free))
}

/// O quanto da troca está usado, em %, com uma casa; nada quando não há troca.
pub(crate) fn swap_percent(total: u64, used: u64) -> Option<String> {
    (total > 0).then(|| format!("{:.1}", 100.0 * used as f64 / total as f64))
}

/// O `kern.memorystatus_level` do macOS: a porcentagem da memória que o núcleo tem por livre
/// (o contrário da pressão de memória). Fora de 0 a 100 não é leitura que sirva.
pub(crate) fn memory_pressure_free_percent(level: i32) -> Option<u64> {
    (0..=100).contains(&level).then_some(level as u64)
}

/// Quando a máquina ligou, em segundos desde 1970: a linha `btime` de `/proc/stat`.
pub(crate) fn btime(text: &str) -> Option<u64> {
    text.lines().find_map(|line| line.strip_prefix("btime "))?.trim().parse().ok()
}

/// A carga de 1 e 5 minutos, de `/proc/loadavg` (`0.52 0.58 0.59 1/389 12345`) ou de
/// `sysctl -n vm.loadavg` (`{ 1.92 2.13 2.20 }`).
pub(crate) fn loadavg(text: &str) -> Option<(f64, f64)> {
    let mut numbers = text.split_whitespace().filter(|w| *w != "{" && *w != "}").map(|w| w.parse::<f64>().ok().filter(|n| n.is_finite() && *n >= 0.0));
    Some((numbers.next()??, numbers.next()??))
}

/// A temperatura de uma zona térmica do Linux (`/sys/class/thermal/thermal_zone*/temp`, em
/// milésimos de grau), em graus. Uma leitura fora do que um processador vê não serve.
pub(crate) fn millidegrees(text: &str) -> Option<f64> {
    let value = text.trim().parse::<i64>().ok()? as f64 / 1000.0;
    (-40.0..=150.0).contains(&value).then_some(value)
}

/// Uma impressora como `lpstat -p -d` a diz.
#[derive(Debug, PartialEq)]
pub(crate) struct Printer {
    pub name: String,
    pub state: String,
    pub default: bool,
}

/// As impressoras de `lpstat -p -d`: `printer X is idle.`, `printer X now printing X-12.`,
/// `printer X disabled since ...`, e `system default destination: X`.
pub(crate) fn lpstat(text: &str) -> Vec<Printer> {
    let default = text.lines().find_map(|line| line.trim().strip_prefix("system default destination:")).map(str::trim);
    text.lines().filter_map(|line| {
        let rest = line.strip_prefix("printer ")?;
        let (name, rest) = rest.split_once(' ')?;
        let rest = rest.trim_start_matches("is ").trim();
        let state = if rest.starts_with("idle") {
            "idle"
        } else if rest.starts_with("now printing") || rest.starts_with("printing") {
            "printing"
        } else if rest.starts_with("disabled") {
            "disabled"
        } else {
            "unknown"
        };
        Some(Printer { name: name.to_string(), state: state.to_string(), default: default == Some(name) })
    }).collect()
}

/// As unidades de `systemctl --failed --plain --no-legend`: a primeira palavra de cada linha.
pub(crate) fn systemctl_failed(text: &str) -> Vec<String> {
    text.lines().filter_map(|line| line.trim().trim_start_matches('●').split_whitespace().next())
        .filter(|unit| unit.contains('.')).map(String::from).collect()
}

/// Os serviços de `launchctl list` (`PID Status Label`) que não estão rodando e cuja última
/// saída foi um erro. Um status negativo é um sinal (o launchd encerra assim o que fica ocioso)
/// e os da Apple, sob demanda, saem com erro às dezenas sem que nada esteja errado: ficam de fora.
pub(crate) fn launchctl_failed(text: &str) -> Vec<String> {
    text.lines().filter_map(|line| {
        let mut words = line.split('\t');
        let (pid, status, label) = (words.next()?.trim(), words.next()?.trim(), words.next()?.trim());
        (pid == "-" && status.parse::<i64>().is_ok_and(|s| s > 0) && !label.is_empty() && !label.starts_with("com.apple."))
            .then(|| label.to_string())
    }).collect()
}

/// Quem está logado, da saída de `who`: cada nome uma vez.
pub(crate) fn who(text: &str) -> Vec<String> {
    let mut users: Vec<String> = text.lines().filter_map(|line| line.split_whitespace().next()).map(String::from).collect();
    users.sort();
    users.dedup();
    users
}

/// A bateria em `pmset -g batt`: ` -InternalBattery-0 (id=...)	85%; charging; 1:23 remaining`.
pub(crate) fn pmset_batt(text: &str) -> Option<(u8, bool)> {
    let line = text.lines().find(|line| line.contains("InternalBattery"))?;
    let (before, after) = line.split_once('%')?;
    let percent = before.rsplit(|c: char| !c.is_ascii_digit()).next()?.parse::<u8>().ok().filter(|p| *p <= 100)?;
    let state = after.trim_start_matches(';').split(';').next().unwrap_or("").trim();
    Some((percent, matches!(state, "charging" | "finishing charge")))
}

/// Uma fonte de energia do Linux (`/sys/class/power_supply/*`): só a que é bateria.
pub(crate) fn sys_battery(kind: &str, capacity: &str, status: &str) -> Option<(u8, bool)> {
    if kind.trim() != "Battery" {
        return None;
    }
    let percent = capacity.trim().parse::<u8>().ok().filter(|p| *p <= 100)?;
    Some((percent, status.trim() == "Charging"))
}

/// Os processos que mais usam o processador, da saída de `ps` com as colunas `comm`, `%cpu`
/// e `rss` (em kB): nome, CPU em % e memória em MB, do maior para o menor, até `n`. O nome
/// pode ter espaços: as duas colunas de número são lidas da direita.
pub(crate) fn ps_top(text: &str, n: usize) -> Vec<(String, f64, f64)> {
    let mut found: Vec<(String, f64, f64)> = text.lines().skip(1).filter_map(|line| {
        let line = line.trim();
        let (rest, rss) = line.rsplit_once(char::is_whitespace)?;
        let (name, cpu) = rest.trim_end().rsplit_once(char::is_whitespace)?;
        let (cpu, rss) = (cpu.parse::<f64>().ok().filter(|c| c.is_finite())?, rss.parse::<u64>().ok()?);
        let name = name.trim();
        (!name.is_empty()).then(|| (name.to_string(), cpu, rss as f64 / 1024.0))
    }).collect();
    found.sort_by(|a, b| b.1.total_cmp(&a.1));
    found.truncate(n);
    found
}

/// A lista de `top_processes`, em JSON.
pub(crate) fn top_processes(found: &[(String, f64, f64)]) -> String {
    array(found.iter().map(|(name, cpu, memory)| format!("{{\"name\":{},\"cpu_percent\":{cpu:.1},\"memory_mb\":{memory:.1}}}", quoted(name))))
}

/// A saúde de um disco pelo `smartctl -H`: `ok`, `failing` ou `unknown`. Os dois bits mais
/// baixos do código dizem que o comando não leu ou não abriu o disco (sem privilégio, quase
/// sempre): não se sabe.
pub(crate) fn smart(text: &str, code: Option<i32>) -> &'static str {
    let Some(code) = code else { return "unknown" };
    if code & 0b11 != 0 {
        return "unknown";
    }
    for line in text.lines().map(str::to_ascii_lowercase) {
        if line.contains("overall-health") || line.contains("smart health status") {
            if line.contains("failed") || line.contains("failing") {
                return "failing";
            }
            if line.contains("passed") || line.trim_end().ends_with("ok") {
                return "ok";
            }
        }
    }
    if code & 0b1000 != 0 { "failing" } else { "unknown" }
}

/// O disco inteiro de uma partição, que é o que o `smartctl` pergunta: `/dev/sda1` → `/dev/sda`,
/// `/dev/nvme0n1p2` → `/dev/nvme0n1`, `/dev/mmcblk0p1` → `/dev/mmcblk0`, `/dev/disk3s1s1` → `/dev/disk3`.
pub(crate) fn whole_disk(device: &str) -> String {
    let Some(name) = device.strip_prefix("/dev/") else { return device.to_string() };
    if name.starts_with("nvme") || name.starts_with("mmcblk") {
        if let Some((disk, part)) = name.rsplit_once('p') {
            if !part.is_empty() && part.chars().all(|c| c.is_ascii_digit()) && disk.ends_with(|c: char| c.is_ascii_digit()) {
                return format!("/dev/{disk}");
            }
        }
        return device.to_string();
    }
    if let Some(rest) = name.strip_prefix("disk") {
        let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
        return format!("/dev/disk{digits}");
    }
    if name.starts_with("sd") || name.starts_with("hd") || name.starts_with("vd") || name.starts_with("xvd") {
        return format!("/dev/{}", name.trim_end_matches(|c: char| c.is_ascii_digit()));
    }
    device.to_string()
}

/// Desfaz os escapes de `/proc/mounts` (`\040` é um espaço).
fn unescape(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'\\' && at + 3 < bytes.len() && bytes[at + 1..at + 4].iter().all(|b| (b'0'..=b'7').contains(b)) {
            out.push((bytes[at + 1] - b'0') * 64 + (bytes[at + 2] - b'0') * 8 + (bytes[at + 3] - b'0'));
            at += 4;
        } else {
            out.push(bytes[at]);
            at += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Um sistema de arquivos montado: o aparelho, onde está montado e o tipo.
#[derive(Debug, PartialEq)]
pub(crate) struct Mount {
    pub device: String,
    pub mount: String,
    pub fs: String,
}

/// Os discos de verdade de `/proc/mounts`: de um aparelho em `/dev/`, sem os de loop nem as
/// imagens só de leitura (squashfs, de snap), cada aparelho uma vez.
pub(crate) fn mounts_linux(text: &str) -> Vec<Mount> {
    let mut found: Vec<Mount> = Vec::new();
    for line in text.lines() {
        let mut words = line.split_whitespace();
        let (Some(device), Some(mount), Some(fs)) = (words.next(), words.next(), words.next()) else { continue };
        if !device.starts_with("/dev/") || device.starts_with("/dev/loop") || matches!(fs, "squashfs" | "iso9660" | "udf")
            || found.iter().any(|m| m.device == device) {
            continue;
        }
        found.push(Mount { device: device.to_string(), mount: unescape(mount), fs: fs.to_string() });
    }
    found
}

/// Os discos de verdade da saída de `mount` do macOS (`/dev/disk3s1s1 on / (apfs, sealed, ...)`):
/// de fora os volumes do sistema em `/System/Volumes`, menos o de dados.
pub(crate) fn mounts_macos(text: &str) -> Vec<Mount> {
    text.lines().filter_map(|line| {
        let (device, rest) = line.split_once(" on ")?;
        let (mount, options) = rest.rsplit_once(" (")?;
        let fs = options.split([',', ')']).next()?.trim();
        if !device.starts_with("/dev/") || (mount.starts_with("/System/Volumes/") && mount != "/System/Volumes/Data") {
            return None;
        }
        Some(Mount { device: device.to_string(), mount: mount.to_string(), fs: fs.to_string() })
    }).collect()
}

/// Bytes em GB (de 2^30, como o `df -h`), com uma casa.
pub(crate) fn gb(bytes: u64) -> String {
    format!("{:.1}", bytes as f64 / (1u64 << 30) as f64)
}

/// O quanto está usado, como o `df` diz: o usado sobre o usado mais o livre para quem não é root.
pub(crate) fn used_percent(total: u64, free: u64, available: u64) -> Option<String> {
    let used = total.checked_sub(free)?;
    let base = used + available;
    (base > 0).then(|| format!("{:.1}", 100.0 * used as f64 / base as f64))
}

/// Se a máquina religou desde o último inventário: quando ligou agora é depois do que ficou
/// guardado. Um minuto de folga, para o relógio que se acerta não parecer um religar. Sem nada
/// guardado, não religou.
pub(crate) fn rebooted(saved: Option<&str>, boot: u64) -> bool {
    let previous = saved.and_then(|text| {
        let start = text.find("\"boot_epoch\":")? + "\"boot_epoch\":".len();
        text[start..].trim_start().split(|c: char| !c.is_ascii_digit()).next()?.parse::<u64>().ok()
    });
    previous.is_some_and(|previous| boot > previous + 60)
}

/// O que se guarda para o próximo inventário saber se a máquina religou.
pub(crate) fn remembered(boot: u64) -> String {
    let at = std::time::UNIX_EPOCH + Duration::from_secs(boot);
    format!("{{\"boot_epoch\":{boot},\"boot_time\":{}}}\n", quoted(&crate::event::rfc3339(at)))
}

/// Compara com o que ficou guardado em `path` e guarda o de agora (escrito ao lado e trocado).
pub(crate) fn check_reboot(path: &std::path::Path, boot: u64) -> bool {
    let saved = std::fs::read_to_string(path).ok();
    let answer = rebooted(saved.as_deref(), boot);
    let beside = path.with_extension("json.new");
    if std::fs::write(&beside, remembered(boot)).is_ok() && std::fs::rename(&beside, path).is_err() {
        let _ = std::fs::remove_file(&beside);
    }
    answer
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) use platform::{failed_services, inventory, swap, temperature_c, top};
#[cfg(windows)]
pub(crate) use crate::host_windows::inventory;

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod platform {
    use super::*;
    use crate::json::Object;
    use std::collections::BTreeMap;
    use std::ffi::CStr;
    use std::mem::MaybeUninit;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::path::Path;
    use std::time::SystemTime;

    fn field(raw: &[libc::c_char]) -> String {
        let bytes: Vec<u8> = raw.iter().take_while(|&&c| c != 0).map(|&c| c as u8).collect();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    #[cfg(target_os = "macos")]
    fn read_sysctl<Value>(name: &CStr) -> Option<Value> {
        let mut value = MaybeUninit::<Value>::uninit();
        let mut len = std::mem::size_of::<Value>();
        let status = unsafe { libc::sysctlbyname(name.as_ptr(), value.as_mut_ptr().cast(), &mut len, std::ptr::null_mut(), 0) };
        (status == 0 && len == std::mem::size_of::<Value>()).then(|| unsafe { value.assume_init() })
    }

    #[cfg(target_os = "macos")]
    fn sysctl_text(name: &CStr) -> Option<String> {
        let mut len = 0usize;
        if unsafe { libc::sysctlbyname(name.as_ptr(), std::ptr::null_mut(), &mut len, std::ptr::null_mut(), 0) } != 0 || len == 0 || len > 4096 {
            return None;
        }
        let mut buffer = vec![0u8; len];
        if unsafe { libc::sysctlbyname(name.as_ptr(), buffer.as_mut_ptr().cast(), &mut len, std::ptr::null_mut(), 0) } != 0 {
            return None;
        }
        let end = buffer.iter().position(|&b| b == 0).unwrap_or(len.min(buffer.len()));
        Some(String::from_utf8_lossy(&buffer[..end]).trim().to_string()).filter(|s| !s.is_empty())
    }

    /// Os serviços que falharam; `None` quando não há a quem perguntar.
    pub(crate) fn failed_services() -> Option<Vec<String>> {
        #[cfg(target_os = "linux")]
        let ran = run("systemctl", &["--failed", "--plain", "--no-legend"]).filter(|r| r.code == Some(0))?;
        #[cfg(target_os = "macos")]
        let ran = run("launchctl", &["list"]).filter(|r| r.code == Some(0))?;
        #[cfg(target_os = "linux")]
        return Some(systemctl_failed(&ran.out));
        #[cfg(target_os = "macos")]
        return Some(launchctl_failed(&ran.out));
    }

    /// Os cinco processos que mais usam o processador, em JSON.
    pub(crate) fn top() -> Option<String> {
        #[cfg(target_os = "linux")]
        let ran = run("ps", &["-eo", "comm,%cpu,rss", "--sort=-%cpu"])?;
        // O `ps` do macOS não tem --sort: -r ordena pelo processador, -c dá só o nome do programa.
        #[cfg(target_os = "macos")]
        let ran = run("ps", &["-Aco", "comm,%cpu,rss", "-r"])?;
        let found = ps_top(&ran.out, 5);
        (!found.is_empty()).then(|| top_processes(&found))
    }

    /// A memória de troca, `(total, usado)` em bytes; `None` quando não se lê.
    pub(crate) fn swap() -> Option<(u64, u64)> {
        #[cfg(target_os = "linux")]
        let (total, free) = {
            let text = std::fs::read_to_string("/proc/meminfo").ok()?;
            (meminfo(&text, "SwapTotal")?, meminfo(&text, "SwapFree")?)
        };
        #[cfg(target_os = "macos")]
        let (total, free) = {
            let usage = read_sysctl::<libc::xsw_usage>(c"vm.swapusage")?;
            (usage.xsu_total, usage.xsu_avail)
        };
        swap_bytes(total, free)
    }

    /// A temperatura da primeira zona térmica que se lê, em graus; só no Linux.
    pub(crate) fn temperature_c() -> Option<String> {
        #[cfg(target_os = "linux")]
        {
            let mut zones: Vec<_> = std::fs::read_dir("/sys/class/thermal").ok()?.flatten()
                .map(|entry| entry.path()).filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("thermal_zone"))).collect();
            zones.sort_by_key(|p| p.file_name().and_then(|n| n.to_str()).and_then(|n| n["thermal_zone".len()..].parse::<u32>().ok()).unwrap_or(u32::MAX));
            zones.iter().find_map(|zone| millidegrees(&std::fs::read_to_string(zone.join("temp")).ok()?)).map(|c| format!("{c:.1}"))
        }
        #[cfg(target_os = "macos")]
        None
    }

    fn uname() -> Option<(String, String)> {
        let mut name = MaybeUninit::<libc::utsname>::zeroed();
        if unsafe { libc::uname(name.as_mut_ptr()) } != 0 {
            return None;
        }
        let name = unsafe { name.assume_init() };
        Some((format!("{} {}", field(&name.sysname), field(&name.release)), field(&name.machine)))
    }

    fn os() -> Option<String> {
        #[cfg(target_os = "linux")]
        return ["/etc/os-release", "/usr/lib/os-release"].iter().find_map(|path| os_release(&std::fs::read_to_string(path).ok()?));
        #[cfg(target_os = "macos")]
        return sw_vers(&run("sw_vers", &[])?.out);
    }

    fn cpu_model() -> Option<String> {
        #[cfg(target_os = "linux")]
        return cpuinfo_model(&std::fs::read_to_string("/proc/cpuinfo").ok()?);
        #[cfg(target_os = "macos")]
        return sysctl_text(c"machdep.cpu.brand_string");
    }

    fn memory_total() -> Option<u64> {
        #[cfg(target_os = "linux")]
        return meminfo(&std::fs::read_to_string("/proc/meminfo").ok()?, "MemTotal");
        #[cfg(target_os = "macos")]
        return read_sysctl::<u64>(c"hw.memsize");
    }

    fn boot_epoch() -> Option<u64> {
        #[cfg(target_os = "linux")]
        return btime(&std::fs::read_to_string("/proc/stat").ok()?);
        #[cfg(target_os = "macos")]
        return read_sysctl::<libc::timeval>(c"kern.boottime").and_then(|t| u64::try_from(t.tv_sec).ok()).filter(|&t| t > 0);
    }

    fn statvfs(path: &str) -> Option<(u64, u64, u64)> {
        let path = std::ffi::CString::new(path).ok()?;
        let mut result = MaybeUninit::<libc::statvfs>::uninit();
        if unsafe { libc::statvfs(path.as_ptr(), result.as_mut_ptr()) } != 0 {
            return None;
        }
        let result = unsafe { result.assume_init() };
        let bytes = |blocks: libc::fsblkcnt_t| (u128::from(blocks) * u128::from(result.f_frsize)).min(u64::MAX as u128) as u64;
        Some((bytes(result.f_blocks), bytes(result.f_bfree), bytes(result.f_bavail))).filter(|(total, _, _)| *total > 0)
    }

    /// Onde está o `smartctl`: no caminho, ou onde os pacotes o põem.
    fn smartctl() -> Option<&'static str> {
        ["smartctl", "/usr/sbin/smartctl", "/usr/local/sbin/smartctl", "/opt/homebrew/bin/smartctl", "/usr/local/bin/smartctl"]
            .into_iter().find(|p| !p.starts_with('/') || Path::new(p).exists())
    }

    fn disks() -> Option<String> {
        #[cfg(target_os = "linux")]
        let mounts = mounts_linux(&std::fs::read_to_string("/proc/mounts").ok()?);
        #[cfg(target_os = "macos")]
        let mounts = mounts_macos(&run("mount", &[])?.out);
        // Uma pergunta por disco inteiro; se o comando não existe, nenhuma mais.
        let mut health: BTreeMap<String, &'static str> = BTreeMap::new();
        let mut program = smartctl();
        let mut items = Vec::new();
        for mount in mounts {
            let Some((total, free, available)) = statvfs(&mount.mount) else { continue };
            let whole = whole_disk(&mount.device);
            let state = match (health.get(&whole), program) {
                (Some(state), _) => *state,
                (None, None) => "unknown",
                (None, Some(path)) => {
                    let state = match run(path, &["-H", &whole]) {
                        Some(ran) => smart(&ran.out, ran.code),
                        None => {
                            program = None;
                            "unknown"
                        }
                    };
                    health.insert(whole, state);
                    state
                }
            };
            let mut disk = Object::new();
            disk.str("mount", &mount.mount).str("device", &mount.device).str("fs", &mount.fs).raw("total_gb", &gb(total));
            if let Some(used) = used_percent(total, free, available) {
                disk.raw("used_percent", &used);
            }
            disk.str("smart_health", state);
            items.push(disk.finish());
        }
        Some(array(items))
    }

    /// As interfaces com algum endereço, sem a de loopback: nome, endereços (IPv4 e IPv6, sem
    /// os de enlace local) e o MAC.
    fn interfaces() -> Option<String> {
        let mut head = std::ptr::null_mut();
        if unsafe { libc::getifaddrs(&mut head) } != 0 {
            return None;
        }
        let mut found: BTreeMap<String, (Vec<String>, Option<String>)> = BTreeMap::new();
        let mut current = head;
        while !current.is_null() {
            let interface = unsafe { &*current };
            current = interface.ifa_next;
            if interface.ifa_name.is_null() || interface.ifa_addr.is_null() || interface.ifa_flags as libc::c_int & libc::IFF_LOOPBACK != 0 {
                continue;
            }
            let Ok(name) = unsafe { CStr::from_ptr(interface.ifa_name) }.to_str() else { continue };
            let entry = found.entry(name.to_string()).or_default();
            let family = unsafe { (*interface.ifa_addr).sa_family } as libc::c_int;
            match family {
                libc::AF_INET => {
                    let ip = Ipv4Addr::from(u32::from_be(unsafe { (*interface.ifa_addr.cast::<libc::sockaddr_in>()).sin_addr.s_addr }));
                    entry.0.push(ip.to_string());
                }
                libc::AF_INET6 => {
                    let ip = Ipv6Addr::from(unsafe { (*interface.ifa_addr.cast::<libc::sockaddr_in6>()).sin6_addr.s6_addr });
                    if ip.segments()[0] & 0xffc0 != 0xfe80 {
                        entry.0.push(ip.to_string());
                    }
                }
                #[cfg(target_os = "linux")]
                libc::AF_PACKET => {
                    let link = unsafe { &*interface.ifa_addr.cast::<libc::sockaddr_ll>() };
                    if link.sll_halen == 6 {
                        entry.1 = mac(&link.sll_addr[..6]);
                    }
                }
                #[cfg(target_os = "macos")]
                libc::AF_LINK => {
                    let link = unsafe { &*interface.ifa_addr.cast::<libc::sockaddr_dl>() };
                    if link.sdl_alen == 6 {
                        // O endereço vem depois do nome, dentro de sdl_data (o LLADDR do C).
                        let offset = std::mem::offset_of!(libc::sockaddr_dl, sdl_data) + usize::from(link.sdl_nlen);
                        if offset + 6 <= usize::from(link.sdl_len) {
                            let bytes = unsafe { std::slice::from_raw_parts(interface.ifa_addr.cast::<u8>().add(offset), 6) };
                            entry.1 = mac(bytes);
                        }
                    }
                }
                _ => {}
            }
        }
        unsafe { libc::freeifaddrs(head) };
        Some(array(found.into_iter().filter(|(_, (ips, _))| !ips.is_empty()).map(|(name, (ips, mac))| {
            let mut interface = Object::new();
            interface.str("name", &name).raw("ips", &texts(&ips));
            interface.opt("mac", mac.as_deref());
            interface.finish()
        })))
    }

    fn mac(bytes: &[u8]) -> Option<String> {
        bytes.iter().any(|&b| b != 0).then(|| bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":"))
    }

    fn printers() -> String {
        let found = run("lpstat", &["-p", "-d"]).map(|ran| lpstat(&ran.out)).unwrap_or_default();
        array(found.iter().map(|p| format!("{{\"name\":{},\"state\":{},\"default\":{}}}", quoted(&p.name), quoted(&p.state), p.default)))
    }

    fn battery() -> Option<(u8, bool)> {
        #[cfg(target_os = "linux")]
        {
            let mut supplies: Vec<_> = std::fs::read_dir("/sys/class/power_supply").ok()?.flatten().map(|e| e.path()).collect();
            supplies.sort();
            supplies.iter().find_map(|supply| {
                let read = |name: &str| std::fs::read_to_string(supply.join(name)).ok();
                sys_battery(&read("type")?, &read("capacity")?, &read("status").unwrap_or_default())
            })
        }
        #[cfg(target_os = "macos")]
        pmset_batt(&run("pmset", &["-g", "batt"])?.out)
    }

    /// O fato `host.inventory`, com o que se pôde ler. `saved` é onde fica quando a máquina
    /// ligou, para o próximo saber se ela religou.
    pub(crate) fn inventory(every: u64, saved: &Path, at: SystemTime) -> String {
        let name = crate::host_metrics::hostname();
        let mut event = Object::new();
        event.str("type", "host.inventory").uint("schema_version", 1).str("resource_id", &format!("host:{name}"))
            .str("observed_at", &crate::event::rfc3339(at)).uint("ttl_seconds", every * 3)
            .str("method", "os").str("device", &name);
        event.opt("os", os().as_deref());
        if let Some((kernel, arch)) = uname() {
            event.str("kernel", &kernel).str("arch", &arch);
        }
        event.str("hostname", &name);
        event.opt("cpu_model", cpu_model().as_deref());
        if let Ok(cores) = std::thread::available_parallelism() {
            event.uint("cpu_cores", cores.get() as u64);
        }
        if let Some(total) = memory_total() {
            event.uint("memory_total_mb", total >> 20);
        }
        if let Some(disks) = disks() {
            event.raw("disks", &disks);
        }
        if let Some(interfaces) = interfaces() {
            event.raw("interfaces", &interfaces);
        }
        if let Some(boot) = boot_epoch() {
            event.str("boot_time", &crate::event::rfc3339(std::time::UNIX_EPOCH + Duration::from_secs(boot)))
                .raw("rebooted", if check_reboot(saved, boot) { "true" } else { "false" });
        }
        event.raw("printers", &printers());
        if let Some(failed) = failed_services() {
            event.raw("failed_services", &texts(&failed));
        }
        if let Some(ran) = run("who", &[]).filter(|r| r.code == Some(0)) {
            event.raw("logged_users", &texts(&who(&ran.out)));
        }
        if let Some((percent, charging)) = battery() {
            event.raw("battery", &format!("{{\"percent\":{percent},\"charging\":{charging}}}"));
        }
        event.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_powershell_has_more_time() {
        assert_eq!(wait_for("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\PowerShell.exe"), POWERSHELL_WAIT);
        assert_eq!(wait_for("powershell"), POWERSHELL_WAIT);
        assert_eq!(wait_for("/usr/local/bin/pwsh"), POWERSHELL_WAIT);
        assert_eq!(wait_for("smartctl"), WAIT);
        assert_eq!(wait_for("C:\\tools\\powershell-helper.exe"), WAIT);
    }

    #[test]
    fn reads_the_name_of_the_system() {
        let debian = "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nNAME=\"Debian GNU/Linux\"\nVERSION_ID=\"12\"\nVERSION=\"12 (bookworm)\"\nID=debian\n";
        assert_eq!(os_release(debian).as_deref(), Some("Debian GNU/Linux 12 (bookworm)"));
        assert_eq!(os_release("NAME=Alpine\nVERSION='3.20'\n").as_deref(), Some("Alpine 3.20"));
        assert_eq!(os_release("ID=x\n"), None);
        let mac = "ProductName:\t\tmacOS\nProductVersion:\t\t15.5\nBuildVersion:\t\t24F74\n";
        assert_eq!(sw_vers(mac).as_deref(), Some("macOS 15.5 (24F74)"));
        assert_eq!(sw_vers(""), None);
    }

    #[test]
    fn reads_swap_and_memory_pressure() {
        // 2 GiB de troca, 1,5 GiB usados.
        assert_eq!(swap_bytes(2 << 30, 512 << 20), Some((2 << 30, 1536 << 20)));
        assert_eq!(swap_bytes(0, 0), Some((0, 0)));
        assert_eq!(swap_bytes(1 << 30, 2 << 30), None);
        assert_eq!(swap_percent(2 << 30, 1536 << 20).as_deref(), Some("75.0"));
        assert_eq!(swap_percent(1000, 0).as_deref(), Some("0.0"));
        assert_eq!(swap_percent(0, 0), None);
        assert_eq!(memory_pressure_free_percent(0), Some(0));
        assert_eq!(memory_pressure_free_percent(42), Some(42));
        assert_eq!(memory_pressure_free_percent(100), Some(100));
        assert_eq!(memory_pressure_free_percent(-1), None);
        assert_eq!(memory_pressure_free_percent(101), None);
    }

    #[test]
    fn reads_the_processor_memory_and_boot() {
        let intel = "processor\t: 0\nvendor_id\t: GenuineIntel\nmodel name\t: Intel(R) Core(TM) i5-8250U CPU @ 1.60GHz\n";
        assert_eq!(cpuinfo_model(intel).as_deref(), Some("Intel(R) Core(TM) i5-8250U CPU @ 1.60GHz"));
        let pi = "processor\t: 0\nBogoMIPS\t: 108.00\n\nHardware\t: BCM2835\nModel\t\t: Raspberry Pi 4 Model B Rev 1.4\n";
        assert_eq!(cpuinfo_model(pi).as_deref(), Some("Raspberry Pi 4 Model B Rev 1.4"));
        let memory = "MemTotal:        8040516 kB\nMemFree:          312644 kB\nSwapTotal:       2097148 kB\nSwapFree:        2097148 kB\n";
        assert_eq!(meminfo(memory, "MemTotal"), Some(8040516 * 1024));
        assert_eq!(meminfo(memory, "SwapFree"), Some(2097148 * 1024));
        assert_eq!(meminfo(memory, "Mem"), None);
        let swap = swap_bytes(meminfo(memory, "SwapTotal").unwrap(), meminfo(memory, "SwapFree").unwrap());
        assert_eq!(swap, Some((2097148 * 1024, 0)));
        assert_eq!(btime("cpu  1 2 3\nintr 5\nbtime 1764900000\nprocesses 9\n"), Some(1764900000));
    }

    #[test]
    fn reads_the_load_and_the_temperature() {
        assert_eq!(loadavg("0.52 0.58 0.59 1/389 12345\n"), Some((0.52, 0.58)));
        assert_eq!(loadavg("{ 1.92 2.13 2.20 }\n"), Some((1.92, 2.13)));
        assert_eq!(loadavg("x y"), None);
        assert_eq!(millidegrees("47800\n"), Some(47.8));
        assert_eq!(millidegrees("-273000"), None);
        assert_eq!(millidegrees(""), None);
    }

    #[test]
    fn reads_the_printers() {
        let text = "printer HP_LaserJet_M404 is idle.  enabled since Thu Dec  4 09:12:01 2026\n\
                    printer Etiquetas disabled since Wed Dec  3 18:00:00 2026 -\n\treason unknown\n\
                    printer Sala now printing Sala-42.  enabled since Thu Dec  4 10:00:00 2026\n\
                    system default destination: HP_LaserJet_M404\n";
        let found = lpstat(text);
        assert_eq!(found, vec![
            Printer { name: "HP_LaserJet_M404".into(), state: "idle".into(), default: true },
            Printer { name: "Etiquetas".into(), state: "disabled".into(), default: false },
            Printer { name: "Sala".into(), state: "printing".into(), default: false },
        ]);
        assert!(lpstat("no system default destination\n").is_empty());
        assert!(lpstat("").is_empty());
    }

    #[test]
    fn reads_the_failed_services() {
        let linux = "nginx.service      loaded failed failed A high performance web server\n\
                     ● backup.timer loaded failed failed Nightly backup\n";
        assert_eq!(systemctl_failed(linux), ["nginx.service", "backup.timer"]);
        assert!(systemctl_failed("").is_empty());
        let mac = "PID\tStatus\tLabel\n-\t0\tcom.apple.SafariHistoryServiceAgent\n512\t-9\tcom.apple.Finder\n-\t78\tcom.empresa.agente\n\
                   -\t-15\tcom.empresa.ocioso\n-\t1\tcom.apple.weatherd\n-\t2\tus.zoom.updater\n";
        assert_eq!(launchctl_failed(mac), ["com.empresa.agente", "us.zoom.updater"]);
    }

    #[test]
    fn reads_who_is_logged_and_the_battery() {
        let text = "andre    console  Dec  4 09:00\nandre    ttys000  Dec  4 09:05\nmaria    pts/0    2026-12-04 10:00 (10.0.0.5)\n";
        assert_eq!(who(text), ["andre", "maria"]);
        let charging = "Now drawing from 'AC Power'\n -InternalBattery-0 (id=4653155)\t85%; charging; 1:23 remaining present: true\n";
        assert_eq!(pmset_batt(charging), Some((85, true)));
        let on_battery = "Now drawing from 'Battery Power'\n -InternalBattery-0 (id=4653155)\t100%; discharging; 9:12 remaining present: true\n";
        assert_eq!(pmset_batt(on_battery), Some((100, false)));
        assert_eq!(pmset_batt("Now drawing from 'AC Power'\n"), None);
        assert_eq!(sys_battery("Battery\n", "64\n", "Charging\n"), Some((64, true)));
        assert_eq!(sys_battery("Battery", "64", "Discharging"), Some((64, false)));
        assert_eq!(sys_battery("Mains", "", ""), None);
    }

    #[test]
    fn reads_the_busiest_processes() {
        let linux = "COMMAND         %CPU   RSS\nfirefox         12.5 524288\nsystemd          0.0 12288\nkworker/0:1      3.1     0\n";
        let found = ps_top(linux, 5);
        assert_eq!(found[0], ("firefox".to_string(), 12.5, 512.0));
        assert_eq!(found[1].0, "kworker/0:1");
        let mac = "COMM             %CPU    RSS\nkernel_task       2.0  1024\nGoogle Chrome Helper 40.2 204800\nWindowServer     18.0 102400\n";
        let found = ps_top(mac, 2);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0], ("Google Chrome Helper".to_string(), 40.2, 200.0));
        assert_eq!(top_processes(&found), "[{\"name\":\"Google Chrome Helper\",\"cpu_percent\":40.2,\"memory_mb\":200.0},{\"name\":\"WindowServer\",\"cpu_percent\":18.0,\"memory_mb\":100.0}]");
        assert!(ps_top("COMMAND %CPU RSS\n", 5).is_empty());
    }

    #[test]
    fn reads_the_disks() {
        let mounts = "sysfs /sys sysfs rw 0 0\n/dev/sda2 / ext4 rw,relatime 0 0\n/dev/sda1 /boot/efi vfat rw 0 0\n\
                      /dev/loop0 /snap/core/1 squashfs ro 0 0\n/dev/sda2 /var/lib/docker ext4 rw 0 0\n/dev/sdb1 /mnt/meus\\040dados xfs rw 0 0\n";
        let found = mounts_linux(mounts);
        assert_eq!(found.iter().map(|m| (m.device.as_str(), m.mount.as_str(), m.fs.as_str())).collect::<Vec<_>>(),
                   [("/dev/sda2", "/", "ext4"), ("/dev/sda1", "/boot/efi", "vfat"), ("/dev/sdb1", "/mnt/meus dados", "xfs")]);
        let mac = "/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)\ndevfs on /dev (devfs, local, nobrowse)\n\
                   /dev/disk3s6 on /System/Volumes/VM (apfs, local, noexec, journaled, noatime, nobrowse)\n\
                   /dev/disk3s5 on /System/Volumes/Data (apfs, local, journaled, nobrowse, protect)\n\
                   /dev/disk5s1 on /Volumes/Backup Externo (hfs, local, nodev, nosuid, journaled)\n";
        let found = mounts_macos(mac);
        assert_eq!(found.iter().map(|m| (m.device.as_str(), m.mount.as_str(), m.fs.as_str())).collect::<Vec<_>>(),
                   [("/dev/disk3s1s1", "/", "apfs"), ("/dev/disk3s5", "/System/Volumes/Data", "apfs"), ("/dev/disk5s1", "/Volumes/Backup Externo", "hfs")]);
        assert_eq!(whole_disk("/dev/sda2"), "/dev/sda");
        assert_eq!(whole_disk("/dev/nvme0n1p3"), "/dev/nvme0n1");
        assert_eq!(whole_disk("/dev/nvme0n1"), "/dev/nvme0n1");
        assert_eq!(whole_disk("/dev/mmcblk0p1"), "/dev/mmcblk0");
        assert_eq!(whole_disk("/dev/disk3s1s1"), "/dev/disk3");
        assert_eq!(whole_disk("/dev/mapper/vg-root"), "/dev/mapper/vg-root");
        // Como o `df -k` diz de um disco: 1K-blocks 61202244, Used 20476224, Available 37583456, Use% 36%.
        let (total, used, available) = (61202244u64 * 1024, 20476224u64 * 1024, 37583456u64 * 1024);
        assert_eq!(used_percent(total, total - used, available).as_deref(), Some("35.3"));
        assert_eq!(gb(total), "58.4");
        assert_eq!(used_percent(0, 0, 0), None);
    }

    #[test]
    fn reads_the_health_of_a_disk() {
        assert_eq!(smart("SMART overall-health self-assessment test result: PASSED\n", Some(0)), "ok");
        assert_eq!(smart("SMART overall-health self-assessment test result: FAILED!\n", Some(8)), "failing");
        assert_eq!(smart("SMART Health Status: OK\n", Some(0)), "ok");
        assert_eq!(smart("Smartctl open device: /dev/sda failed: Permission denied\n", Some(2)), "unknown");
        assert_eq!(smart("", None), "unknown");
    }

    #[test]
    fn says_when_the_machine_rebooted() {
        let dir = std::env::temp_dir().join(format!("vigia-inventario-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let saved = dir.join("host-inventory.json");
        let _ = std::fs::remove_file(&saved);
        // Sem nada guardado, não religou; o de agora fica guardado.
        assert!(!check_reboot(&saved, 1_764_900_000));
        assert!(std::fs::read_to_string(&saved).unwrap().starts_with("{\"boot_epoch\":1764900000,\"boot_time\":\"2025-12-05T"));
        // A mesma hora (ou um acerto do relógio) não é religar.
        assert!(!check_reboot(&saved, 1_764_900_000));
        assert!(!check_reboot(&saved, 1_764_900_030));
        assert!(check_reboot(&saved, 1_764_990_000));
        assert!(!check_reboot(&saved, 1_764_990_000));
        assert!(!rebooted(Some("lixo"), 5));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
