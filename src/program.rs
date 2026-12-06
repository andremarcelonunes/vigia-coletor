//! Onde o coletor guarda as versões que baixou, e como o programa instalado passa o bastão a
//! uma delas.
//!
//! O programa instalado pelo pacote é de `root` (`/usr/bin`, `Program Files`) e o coletor não o
//! escreve. As versões que ele baixa vão para `<dir>/program/`, que é dele:
//! `vigia-coletor-<versão>[.exe]`, a assinatura ao lado (`.sig`, 64 bytes) e um arquivo
//! `current` com o nome da que vale. Ficam as duas mais novas.
//!
//! A passagem de bastão: ao subir, o instalado olha `current`. Se aponta para um arquivo que
//! existe, cuja assinatura confere com a chave de lançamento, cuja versão (o que ele diz em
//! `--version`) é mais nova que a sua e que não está em `failed`, o instalado o sobe como
//! processo filho, com os mesmos argumentos, e espera. Filho, e não `exec`: só quem fica de
//! fora vê o programa novo sair, e quando, e é isso que permite voltar atrás sem que o
//! programa novo precise cooperar. O custo é um processo a mais, parado em `wait`. Os sinais de
//! parada (TERM, INT, HUP) são repassados ao filho; o instalado sai com o código dele.
//!
//! Voltar atrás: se o filho sai com erro nos primeiros 60 segundos duas vezes seguidas, o
//! instalado escreve o nome dele em `<dir>/program/failed` e passa o bastão à versão anterior
//! que ainda serve, ou roda ele mesmo. Uma saída com erro depois de 60 segundos é uma falha
//! comum: o instalado sai com o mesmo código e o gerente do serviço o sobe de novo, como
//! sempre. O programa que roda (o instalado, ou outro filho) diz ao vigia, em `status.error`,
//! que a versão foi marcada, e não a busca de novo.
//!
//! O filho sabe que é filho por `VIGIA_COLETOR_HANDED` no ambiente: não passa o bastão adiante
//! e, quando ele mesmo se troca por uma versão mais nova, sai com `START_AGAIN` para o
//! instalado escolher de novo, em vez de subir outra vez a si mesmo.
//!
//! No Windows o instalado é o serviço (`--service`) e o filho roda como programa de console,
//! sem `--service` (ver `child_args`), na conta do serviço. Não há sinais: o filho sobe num
//! grupo de processos próprio (`CREATE_NEW_PROCESS_GROUP`), no console do serviço (que o
//! aloca, já que um serviço não tem um), e a parada que o gerente de serviços pede (`stop`)
//! chega a ele como CTRL_BREAK. Se em 10 segundos ele não saiu, é terminado.

use std::path::{Path, PathBuf};

/// O diretório das versões baixadas, dentro do `dir` do coletor.
pub const DIR: &str = "program";
/// No ambiente de um programa que recebeu o bastão.
pub const HANDED: &str = "VIGIA_COLETOR_HANDED";
/// O código com que um filho que se trocou pede ao instalado para escolher de novo.
pub const START_AGAIN: i32 = 3;
/// Um filho que sai com erro antes disto, duas vezes seguidas, é marcado como falhado.
pub const QUICK: std::time::Duration = std::time::Duration::from_secs(60);

/// Se este sistema passa o bastão: Linux e macOS por sinais, Windows pelo console (ver
/// `signals`). Onde não passa, `replace()` só troca o programa no lugar.
pub const HANDS_OVER: bool = cfg!(any(target_os = "linux", target_os = "macos", windows));

/// Os argumentos com que o filho sobe: os do instalado, sem `--service`. No Windows o serviço
/// é o instalado; o filho é um programa de console sob ele, e não se apresenta ao gerente de
/// serviços (que só fala com o processo que ele mesmo subiu).
pub fn child_args(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut value = false;
    for arg in args {
        // O valor de `--config` passa como está, mesmo que se chame `--service`.
        if !value && arg == "--service" {
            continue;
        }
        value = !value && arg == "--config";
        out.push(arg.clone());
    }
    out
}

/// Pede ao filho que pare: o gerente de serviços do Windows mandou parar. Sem filho no ar, só
/// fica dito, e `hand_over` não sobe mais nenhum.
pub fn stop() {
    signals::stop();
}

const PREFIX: &str = "vigia-coletor-";

/// O nome do arquivo de uma versão.
pub fn file_name(version: &str) -> String {
    if cfg!(windows) {
        format!("{PREFIX}{version}.exe")
    } else {
        format!("{PREFIX}{version}")
    }
}

/// A versão que o nome de um arquivo de `program/` diz, se é um deles.
fn version_in(name: &str) -> Option<&str> {
    let version = name.strip_prefix(PREFIX)?;
    let version = if cfg!(windows) { version.strip_suffix(".exe")? } else { version };
    // Só os que este módulo escreve: nada de caminhos, nem os arquivos de passagem.
    let ok = !version.is_empty() && version.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+')) && !version.ends_with(".new") && !version.ends_with(".sig");
    ok.then_some(version)
}

/// Se a versão `a` é mais nova que `b`: número a número, `0.10.0` depois de `0.9.1`. O que
/// não é número (`-rc1`) conta como zero.
pub fn newer(a: &str, b: &str) -> bool {
    let parts = |v: &str| -> Vec<u64> { v.split(['.', '-', '+']).map(|p| p.parse().unwrap_or(0)).collect() };
    let (a, b) = (parts(a), parts(b));
    for i in 0..a.len().max(b.len()) {
        let (x, y) = (a.get(i).copied().unwrap_or(0), b.get(i).copied().unwrap_or(0));
        if x != y {
            return x > y;
        }
    }
    false
}

/// Confere que o programa no caminho dado roda e diz ser a versão pedida.
pub fn says(path: &Path, version: &str) -> Result<(), String> {
    // ETXTBSY: um outro fio deste processo subiu um filho (um `exec.*`, um teste ao lado)
    // enquanto o arquivo estava aberto para escrita, e o filho herdou o descritor até o exec
    // dele. Passa em milissegundos; tenta-se de novo por até 2 s.
    let mut output = run_version(path);
    for _ in 0..40 {
        match &output {
            Err(e) if e.raw_os_error() == Some(TEXT_BUSY) => std::thread::sleep(std::time::Duration::from_millis(50)),
            _ => break,
        }
        output = run_version(path);
    }
    match output {
        Ok(out) if out.status.success() && String::from_utf8_lossy(&out.stdout).trim() == format!("vigia-coletor {version}") => Ok(()),
        Ok(out) => Err(format!("the new program does not say it is version {version}: it says {:?}", String::from_utf8_lossy(&out.stdout).trim())),
        Err(e) => Err(format!("the new program does not run on this machine: {e}")),
    }
}

/// "Text file busy" no Linux e no macOS.
const TEXT_BUSY: i32 = if cfg!(unix) { 26 } else { i32::MIN };

fn run_version(path: &Path) -> std::io::Result<std::process::Output> {
    std::process::Command::new(path).arg("--version").stdin(std::process::Stdio::null()).stderr(std::process::Stdio::null()).output()
}

/// Escreve um programa: executável, e no disco antes de seguir.
pub fn write_program(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o755);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// Os nomes marcados como falhados.
pub fn failed(dir: &Path) -> Vec<String> {
    std::fs::read_to_string(dir.join(DIR).join("failed")).unwrap_or_default().lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_string).collect()
}

/// Marca uma versão como falhada: não recebe mais o bastão, nem é buscada de novo.
pub fn mark_failed(dir: &Path, name: &str) -> std::io::Result<()> {
    use std::io::Write;
    if failed(dir).iter().any(|f| f == name) {
        return Ok(());
    }
    std::fs::OpenOptions::new().create(true).append(true).open(dir.join(DIR).join("failed"))?.write_all(format!("{name}\n").as_bytes())
}

/// Os programas de `program/`, do mais novo ao mais velho: (nome, versão).
fn kept(programs: &Path) -> Vec<(String, String)> {
    let mut found: Vec<(String, String)> = std::fs::read_dir(programs).into_iter().flatten().flatten().filter_map(|e| e.file_name().into_string().ok()).filter_map(|n| version_in(&n).map(|v| (n.clone(), v.to_string()))).collect();
    found.sort_by(|a, b| if newer(&a.1, &b.1) { std::cmp::Ordering::Less } else if newer(&b.1, &a.1) { std::cmp::Ordering::Greater } else { a.0.cmp(&b.0) });
    found
}

/// Guarda em `<dir>/program/` um programa já conferido (assinatura e SHA-256): escreve ao
/// lado, confere que roda e é a versão pedida, põe no lugar com a assinatura ao lado e aponta
/// `current` para ele. Ficam as duas versões mais novas.
pub fn install(dir: &Path, bytes: &[u8], signature: &[u8], version: &str) -> Result<PathBuf, String> {
    let programs = dir.join(DIR);
    std::fs::create_dir_all(&programs).map_err(|e| format!("{}: {e}", programs.display()))?;
    let name = file_name(version);
    let path = programs.join(&name);
    let beside = programs.join(if cfg!(windows) { format!("{PREFIX}{version}.new.exe") } else { format!("{name}.new") });
    let undo = |why: String| {
        let _ = std::fs::remove_file(&beside);
        Err(why)
    };
    if let Err(e) = write_program(&beside, bytes) {
        return undo(format!("the new program could not be written in {}: {e}", programs.display()));
    }
    if let Err(e) = says(&beside, version) {
        return undo(e);
    }
    let sig = programs.join(format!("{name}.sig"));
    let current = (programs.join("current"), programs.join("current.new"));
    let placed = std::fs::write(&sig, signature)
        .and_then(|_| std::fs::rename(&beside, &path))
        .and_then(|_| std::fs::write(&current.1, format!("{name}\n")))
        .and_then(|_| std::fs::rename(&current.1, &current.0));
    if let Err(e) = placed {
        return undo(format!("the new program could not be put in {}: {e}", programs.display()));
    }
    // As duas mais novas ficam; as outras saem, com a assinatura.
    for (old, _) in kept(&programs).into_iter().skip(2) {
        let _ = std::fs::remove_file(programs.join(&old));
        let _ = std::fs::remove_file(programs.join(format!("{old}.sig")));
    }
    Ok(path)
}

/// O programa que deve receber o bastão, se há um: o de `current` e, se ele não serve, o mais
/// novo dos outros que serve. Serve o que existe, não está em `failed`, tem a assinatura ao
/// lado conferindo com `key`, e diz em `--version` a versão do nome, mais nova que `ours`.
pub fn choose(dir: &Path, key: &[u8; 32], ours: &str) -> Option<(PathBuf, String)> {
    let programs = dir.join(DIR);
    let current = std::fs::read_to_string(programs.join("current")).unwrap_or_default().trim().to_string();
    let failed = failed(dir);
    let mut names: Vec<(String, String)> = kept(&programs);
    if let Some(at) = names.iter().position(|(n, _)| *n == current) {
        let first = names.remove(at);
        names.insert(0, first);
    }
    names.into_iter().find_map(|(name, version)| {
        if failed.contains(&name) || !newer(&version, ours) {
            return None;
        }
        let path = programs.join(&name);
        let bytes = std::fs::read(&path).ok()?;
        let signature = std::fs::read(programs.join(format!("{name}.sig"))).ok()?;
        crate::chave_de_lancamento::confere(key, &bytes, &signature).ok()?;
        says(&path, &version).ok()?;
        Some((path, version))
    })
}

/// Passa o bastão, se há a quem: sobe o escolhido como filho com `args` e espera. `Some` com o
/// código de saída quando passou (o instalado sai com ele); `None` quando o instalado deve
/// rodar ele mesmo.
pub fn hand_over(dir: &Path, key: &[u8; 32], ours: &str, args: &[String], log: &dyn Fn(&str)) -> Option<i32> {
    if std::env::var_os(HANDED).is_some() {
        return None;
    }
    if !HANDS_OVER {
        if let Some((path, version)) = choose(dir, key, ours) {
            log(&format!("version {version} is in {}, but handing over is not done on this system yet; running this one", path.display()));
        }
        return None;
    }
    let mut quick: Option<(PathBuf, u32)> = None;
    loop {
        if signals::stopping() {
            return Some(0);
        }
        let (path, version) = choose(dir, key, ours)?;
        log(&format!("handing over to version {version} ({})", path.display()));
        let started = std::time::Instant::now();
        let status = match signals::run(std::process::Command::new(&path).args(args).env(HANDED, "1")) {
            Ok(status) => status,
            Err(e) => {
                log(&format!("version {version} could not be started: {e}"));
                if mark_failed(dir, &path.file_name().unwrap_or_default().to_string_lossy()).is_err() {
                    return None;
                }
                continue;
            }
        };
        if signals::stopping() {
            return Some(status.code().unwrap_or(0));
        }
        match status.code() {
            Some(0) => return Some(0),
            Some(START_AGAIN) => {
                quick = None;
                continue;
            }
            _ => {}
        }
        if started.elapsed() >= QUICK {
            // Uma falha comum: o gerente do serviço sobe o instalado de novo.
            log(&format!("version {version} stopped with an error ({status})"));
            return Some(status.code().unwrap_or(1));
        }
        let times = match &quick {
            Some((p, n)) if *p == path => n + 1,
            _ => 1,
        };
        if times >= 2 {
            let name = path.file_name().unwrap_or_default().to_string_lossy().to_string();
            log(&format!("version {version} stopped with an error within {} s of starting, twice in a row ({status}); it is marked in {} and not run again", QUICK.as_secs(), dir.join(DIR).join("failed").display()));
            if let Err(e) = mark_failed(dir, &name) {
                // Sem poder marcar, sair: o gerente do serviço tenta de novo mais tarde.
                log(&format!("and it could not be marked: {e}"));
                return Some(status.code().unwrap_or(1));
            }
            quick = None;
        } else {
            log(&format!("version {version} stopped with an error within {} s of starting ({status}); starting it once more", QUICK.as_secs()));
            quick = Some((path, times));
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
    }
}

/// Os sinais de parada, repassados ao filho enquanto ele roda.
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod signals {
    use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};

    static CHILD: AtomicI32 = AtomicI32::new(0);
    static STOPPING: AtomicBool = AtomicBool::new(false);

    // Só o que se pode fazer dentro de um tratador de sinal: atômicos e kill(2).
    extern "C" fn forward(signal: libc::c_int) {
        STOPPING.store(true, Ordering::SeqCst);
        let pid = CHILD.load(Ordering::SeqCst);
        if pid > 0 {
            unsafe { libc::kill(pid, signal) };
        }
    }

    pub fn run(command: &mut std::process::Command) -> std::io::Result<std::process::ExitStatus> {
        for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
            unsafe { libc::signal(signal, forward as *const () as libc::sighandler_t) };
        }
        let mut child = command.spawn()?;
        CHILD.store(child.id() as i32, Ordering::SeqCst);
        // Um sinal chegado entre subir o filho e guardar quem ele é.
        if STOPPING.load(Ordering::SeqCst) {
            unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
        }
        let status = child.wait();
        CHILD.store(0, Ordering::SeqCst);
        status
    }

    pub fn stopping() -> bool {
        STOPPING.load(Ordering::SeqCst)
    }

    pub fn stop() {
        forward(libc::SIGTERM);
    }
}

/// No Windows: a parada chega por `stop` (o gerente de serviços) ou pelo console (Ctrl+C, quando
/// o instalado roda à mão), e vai ao filho como CTRL_BREAK, que só alcança o grupo dele.
#[cfg(windows)]
mod signals {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};
    use windows_sys::Win32::System::Console::{AllocConsole, GenerateConsoleCtrlEvent, SetConsoleCtrlHandler, CTRL_BREAK_EVENT, CTRL_LOGOFF_EVENT};
    use windows_sys::Win32::System::Threading::CREATE_NEW_PROCESS_GROUP;

    static STOPPING: AtomicBool = AtomicBool::new(false);
    static CONSOLE: std::sync::Once = std::sync::Once::new();
    /// Quanto o filho tem para sair depois do CTRL_BREAK.
    const GRACE: Duration = Duration::from_secs(10);

    // O fim de sessão de um usuário chega também aos serviços, e não é parada.
    unsafe extern "system" fn asked(kind: u32) -> i32 {
        if kind != CTRL_LOGOFF_EVENT {
            STOPPING.store(true, Ordering::SeqCst);
        }
        1
    }

    pub fn run(command: &mut std::process::Command) -> std::io::Result<std::process::ExitStatus> {
        use std::os::windows::process::CommandExt;
        CONSOLE.call_once(|| unsafe {
            // Um serviço não tem console, e CTRL_BREAK só vai a quem divide um com quem o
            // manda; o filho herda este. Quem já tem um (rodando à mão) fica com o seu.
            AllocConsole();
            SetConsoleCtrlHandler(Some(asked), 1);
        });
        let mut child = command.creation_flags(CREATE_NEW_PROCESS_GROUP).spawn()?;
        let mut asked_at: Option<Instant> = None;
        loop {
            if let Some(status) = child.try_wait()? {
                return Ok(status);
            }
            if STOPPING.load(Ordering::SeqCst) {
                match asked_at {
                    None => {
                        // O grupo do filho tem o número dele.
                        unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, child.id()) };
                        asked_at = Some(Instant::now());
                    }
                    Some(at) if at.elapsed() >= GRACE => {
                        let _ = child.kill();
                        return child.wait();
                    }
                    Some(_) => {}
                }
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    pub fn stopping() -> bool {
        STOPPING.load(Ordering::SeqCst)
    }

    pub fn stop() {
        STOPPING.store(true, Ordering::SeqCst);
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod signals {
    pub fn run(command: &mut std::process::Command) -> std::io::Result<std::process::ExitStatus> {
        command.status()
    }

    pub fn stopping() -> bool {
        false
    }

    pub fn stop() {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_are_compared_number_by_number() {
        assert!(newer("0.10.0", "0.9.1") && newer("1.0.0", "0.99.99") && newer("0.8.2", "0.8.1") && newer("0.8.1.1", "0.8.1"));
        assert!(!newer("0.8.1", "0.8.1") && !newer("0.8.0", "0.8.1") && !newer("0.8.1-rc1", "0.8.1.1"));
    }

    #[test]
    fn the_child_runs_without_service() {
        let args = |list: &[&str]| list.iter().map(|a| a.to_string()).collect::<Vec<_>>();
        assert_eq!(child_args(&args(&["--config", r"C:\ProgramData\vigia-coletor\coletor.conf", "--service"])), args(&["--config", r"C:\ProgramData\vigia-coletor\coletor.conf"]));
        assert_eq!(child_args(&args(&["--service", "--config", "/etc/vigia-coletor.conf"])), args(&["--config", "/etc/vigia-coletor.conf"]));
        assert_eq!(child_args(&args(&["--config", "/etc/vigia-coletor.conf"])), args(&["--config", "/etc/vigia-coletor.conf"]));
        // Um arquivo chamado `--service` ainda é o arquivo.
        assert_eq!(child_args(&args(&["--config", "--service", "--service"])), args(&["--config", "--service"]));
    }

    #[test]
    fn only_its_own_files_are_versions() {
        assert_eq!(version_in(&file_name("0.9.0")), Some("0.9.0"));
        for name in ["current", "failed", "vigia-coletor-", "vigia-coletor-0.9.0.sig", "vigia-coletor-0.9.0.new", "vigia-coletor-../x", "outro-0.9.0"] {
            assert_eq!(version_in(name), None, "{name}");
        }
    }
}
