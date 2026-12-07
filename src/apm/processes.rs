//! Os processos que mais usam a CPU numa máquina fora do Kubernetes, para o vigia oferecer o
//! perfil de qualquer um deles: o fato `apm.processes`, a cada leitura do Beyla.
//!
//! Lidos de `/proc/<pid>/stat` (o nome, os tiques de CPU do processo) e `/proc/<pid>/statm` (a
//! memória residente), que qualquer usuário lê; a CPU é a diferença dos tiques entre duas
//! leituras, em % de um núcleo. O serviço de um processo é o que o Beyla deu a ele, pelo pid do
//! rótulo `instance`. A primeira leitura só serve de base.

use crate::json::Object;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Quantos processos vão no fato.
pub(crate) const TOP: usize = 20;

/// Um processo lido: o nome, os tiques de CPU até agora, a memória residente em páginas e
/// quando ele começou (em tiques depois do boot), que o separa de outro com o mesmo pid.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Stat {
    pub name: String,
    pub ticks: u64,
    pub rss_pages: u64,
    pub start: u64,
}

/// O que se lê de `/proc/<pid>/stat`: o nome (entre parênteses, pode ter espaços e
/// parênteses), `utime` + `stime` (os campos 14 e 15) e `starttime` (o 22).
pub(crate) fn stat(text: &str) -> Option<(String, u64, u64)> {
    let open = text.find('(')?;
    let close = text.rfind(')')?;
    let name = text.get(open + 1..close)?.to_string();
    let rest: Vec<&str> = text.get(close + 1..)?.split_whitespace().collect();
    // depois do nome: o estado (3), ..., utime (14) e stime (15), contados do começo.
    let utime: u64 = rest.get(11)?.parse().ok()?;
    let stime: u64 = rest.get(12)?.parse().ok()?;
    let start: u64 = rest.get(19)?.parse().ok()?;
    Some((name, utime + stime, start))
}

/// Um processo no fato.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Busy {
    pub pid: u32,
    pub name: String,
    pub cpu_percent: f64,
    pub memory_mb: f64,
    pub start: u64,
}

/// Os mais ocupados entre duas leituras: a CPU de cada um pelos tiques que andou em `seconds`,
/// do maior para o menor (empate, pelo pid), até `n`.
pub(crate) fn busiest(before: &HashMap<u32, Stat>, now: &HashMap<u32, Stat>, seconds: f64, hz: f64, page: u64, n: usize) -> Vec<Busy> {
    if seconds <= 0.0 || hz <= 0.0 {
        return Vec::new();
    }
    let mut out: Vec<Busy> = now.iter().filter_map(|(pid, s)| {
        let was = before.get(pid).filter(|b| b.name == s.name && b.start == s.start && b.ticks <= s.ticks)?;
        let cpu = (s.ticks - was.ticks) as f64 / hz / seconds * 100.0;
        Some(Busy { pid: *pid, name: s.name.clone(), cpu_percent: (cpu * 10.0).round() / 10.0, memory_mb: ((s.rss_pages * page) as f64 / 1048576.0 * 10.0).round() / 10.0, start: s.start })
    }).collect();
    out.sort_by(|a, b| b.cpu_percent.total_cmp(&a.cpu_percent).then(b.memory_mb.total_cmp(&a.memory_mb)).then(a.pid.cmp(&b.pid)));
    out.truncate(n);
    out
}

/// Quando começou o processo `pid` de `proc`, em tiques depois do boot; `None` quando ele
/// não existe mais.
pub(crate) fn started(proc: &Path, pid: u32) -> Option<u64> {
    std::fs::read_to_string(proc.join(pid.to_string()).join("stat")).ok().and_then(|t| stat(&t)).map(|s| s.2)
}

/// Lê todos os processos de `proc`.
pub(crate) fn read(proc: &Path) -> HashMap<u32, Stat> {
    let mut out = HashMap::new();
    let Ok(dir) = std::fs::read_dir(proc) else { return out };
    for entry in dir.flatten() {
        let Some(pid) = entry.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else { continue };
        let Some((name, ticks, start)) = std::fs::read_to_string(entry.path().join("stat")).ok().and_then(|t| stat(&t)) else { continue };
        let rss_pages = std::fs::read_to_string(entry.path().join("statm")).ok()
            .and_then(|t| t.split_whitespace().nth(1).and_then(|v| v.parse().ok())).unwrap_or(0);
        out.insert(pid, Stat { name, ticks, rss_pages, start });
    }
    out
}

/// Os tiques por segundo e o tamanho da página do sistema.
fn system() -> (f64, u64) {
    #[cfg(target_os = "linux")]
    {
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        (if hz > 0 { hz as f64 } else { 100.0 }, if page > 0 { page as u64 } else { 4096 })
    }
    #[cfg(not(target_os = "linux"))]
    {
        (100.0, 4096)
    }
}

/// Quem lê os processos a cada ciclo e guarda a leitura anterior.
pub(crate) struct Top {
    proc: PathBuf,
    before: Option<(Instant, HashMap<u32, Stat>)>,
}

impl Top {
    pub(crate) fn new(proc: &Path) -> Top {
        Top { proc: proc.to_path_buf(), before: None }
    }

    /// Os mais ocupados desde a leitura anterior; nada na primeira, ou sem `/proc`.
    pub(crate) fn sample(&mut self) -> Vec<Busy> {
        let now = read(&self.proc);
        let at = Instant::now();
        let (hz, page) = system();
        let out = match &self.before {
            Some((then, before)) => busiest(before, &now, at.duration_since(*then).as_secs_f64(), hz, page, TOP),
            None => Vec::new(),
        };
        self.before = Some((at, now));
        out
    }
}

/// O fato `apm.processes`: a máquina (`node`), e cada processo com o serviço que o Beyla deu a
/// ele, quando deu.
pub(crate) fn fact(cluster: &str, node: &str, ttl: u64, at: std::time::SystemTime, busy: &[Busy], services: &BTreeMap<u32, String>) -> String {
    let list: Vec<String> = busy.iter().map(|b| {
        let mut o = Object::new();
        o.uint("pid", u64::from(b.pid)).str("name", &b.name).raw("cpu_percent", &crate::checks::number(b.cpu_percent)).raw("memory_mb", &crate::checks::number(b.memory_mb))
            .uint("start", b.start);
        if let Some(s) = services.get(&b.pid) {
            o.str("service", s);
        }
        o.finish()
    }).collect();
    let mut o = Object::new();
    o.str("type", "apm.processes").uint("schema_version", 1).str("resource_id", &format!("apm-processes:{cluster}"))
        .str("observed_at", &crate::event::rfc3339(at)).uint("ttl_seconds", ttl).str("cluster", cluster).str("node", node)
        .raw("processes", &format!("[{}]", list.join(",")));
    o.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_name_and_the_cpu_of_a_process() {
        let text = "4242 (cloudflared) S 1 4242 4242 0 -1 4194560 52047 0 3 0 1200 345 0 0 20 0 15 0 4321 1500000000 10000 18446744073709551615";
        assert_eq!(stat(text), Some(("cloudflared".into(), 1545, 4321)));
        // Um nome com espaço e parênteses.
        assert_eq!(stat("9 (tmux: server (1)) S 1 9 9 0 -1 0 0 0 0 0 7 3 0 0 20 0 1 0 1 1 1 1").map(|s| s.1), Some(10));
        assert_eq!(stat("9 (curto) S 1"), None);
        assert_eq!(stat("lixo"), None);
    }

    #[test]
    fn the_busiest_between_two_readings() {
        let s = |name: &str, ticks, rss| Stat { name: name.into(), ticks, rss_pages: rss, start: 7 };
        let before = HashMap::from([(1, s("a", 100, 256)), (2, s("b", 100, 256)), (3, s("c", 500, 256)), (4, s("velho", 10, 1)), (6, s("e", 10, 1))]);
        let mut again = s("e", 900, 1);
        again.start = 8;
        let now = HashMap::from([(1, s("a", 400, 256)), (2, s("b", 150, 512)), (3, s("c", 500, 256)), (4, s("novo", 900, 1)), (5, s("d", 10, 1)), (6, again)]);
        // 60 s a 100 tiques por segundo: 300 tiques são 5% de um núcleo.
        let got = busiest(&before, &now, 60.0, 100.0, 4096, 2);
        assert_eq!(got, vec![Busy { pid: 1, name: "a".into(), cpu_percent: 5.0, memory_mb: 1.0, start: 7 }, Busy { pid: 2, name: "b".into(), cpu_percent: 0.8, memory_mb: 2.0, start: 7 }]);
        // O pid reusado por outro programa (ou pelo mesmo, de novo) e o processo novo não têm base.
        let all = busiest(&before, &now, 60.0, 100.0, 4096, 10);
        assert!(all.iter().all(|b| b.pid != 4 && b.pid != 5 && b.pid != 6), "{all:?}");
        assert!(busiest(&before, &now, 0.0, 100.0, 4096, 10).is_empty());
    }

    #[test]
    fn the_fact_of_the_processes() {
        let at = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_764_936_000);
        let busy = [Busy { pid: 77, name: "cloudflared".into(), cpu_percent: 3.5, memory_mb: 40.0, start: 4321 }, Busy { pid: 9, name: "bash".into(), cpu_percent: 0.0, memory_mb: 4.2, start: 1 }];
        assert_eq!(fact("maquina", "maquina", 180, at, &busy, &BTreeMap::from([(77, "cloudflared".to_string())])),
            r#"{"type":"apm.processes","schema_version":1,"resource_id":"apm-processes:maquina","observed_at":"2025-12-05T12:00:00.000Z","ttl_seconds":180,"cluster":"maquina","node":"maquina","processes":[{"pid":77,"name":"cloudflared","cpu_percent":3.5,"memory_mb":40,"start":4321,"service":"cloudflared"},{"pid":9,"name":"bash","cpu_percent":0,"memory_mb":4.2,"start":1}]}"#);
    }

    #[test]
    fn reads_the_processes_of_a_proc() {
        let dir = std::env::temp_dir().join(format!("vigia-proc-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("77")).unwrap();
        std::fs::create_dir_all(dir.join("self")).unwrap();
        std::fs::write(dir.join("77").join("stat"), "77 (cloudflared) S 1 77 77 0 -1 0 0 0 0 0 30 20 0 0 20 0 1 0 1 1 1 1").unwrap();
        std::fs::write(dir.join("77").join("statm"), "1000 250 10 1 0 100 0").unwrap();
        let got = read(&dir);
        assert_eq!(got.len(), 1);
        assert_eq!(got[&77], Stat { name: "cloudflared".into(), ticks: 50, rss_pages: 250, start: 1 });
        assert_eq!((started(&dir, 77), started(&dir, 78)), (Some(1), None));
        let mut top = Top::new(&dir);
        assert!(top.sample().is_empty(), "the first is the base");
        assert_eq!(top.sample().len(), 1);
        std::fs::remove_dir_all(&dir).ok();
    }
}
