//! Arquivos de log: acompanha um arquivo e devolve as linhas novas, mesmo quando o arquivo
//! é trocado ou esvaziado pela rotação. Onde parou fica guardado, para um coletor que cai e
//! volta não perder nem repetir linhas.

use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

const MAX_LINE: usize = 64 * 1024;
const MAX_READ: u64 = 4 << 20;

pub struct Tail {
    path: PathBuf,
    state: PathBuf,
    offset: u64,
    identity: u64,
    partial: Vec<u8>,
}

/// O que distingue um arquivo de outro com o mesmo nome: muda quando a rotação o troca.
#[cfg(unix)]
fn identity(meta: &fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    meta.ino()
}

#[cfg(not(unix))]
fn identity(meta: &fs::Metadata) -> u64 {
    // Sem número de arquivo, vale o instante de criação.
    meta.created().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_nanos() as u64).unwrap_or(0)
}

impl Tail {
    /// Acompanha `path`. `state` é onde a posição fica guardada. Na primeira vez começa do
    /// fim: o que já estava no arquivo não é novidade.
    pub fn open(path: &Path, state: &Path) -> Tail {
        let mut tail = Tail { path: path.to_path_buf(), state: state.to_path_buf(), offset: 0, identity: 0, partial: Vec::new() };
        let saved = fs::read_to_string(state).ok().and_then(|s| {
            let mut parts = s.split_whitespace().map(str::parse::<u64>);
            Some((parts.next()?.ok()?, parts.next()?.ok()?))
        });
        match (saved, fs::metadata(path)) {
            (Some((identity, offset)), _) => {
                tail.identity = identity;
                tail.offset = offset;
            }
            (None, Ok(meta)) => {
                tail.identity = identity(&meta);
                tail.offset = meta.len();
            }
            (None, Err(_)) => {}
        }
        tail
    }

    /// As linhas completas que apareceram desde a última vez. Um arquivo que não existe
    /// ainda não tem linhas: não é erro.
    pub fn poll(&mut self) -> io::Result<Vec<String>> {
        let meta = match fs::metadata(&self.path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let now = identity(&meta);
        // Outro arquivo no lugar, ou o mesmo esvaziado: recomeça do início dele.
        if now != self.identity || meta.len() < self.offset {
            self.identity = now;
            self.offset = 0;
            self.partial.clear();
        }
        if meta.len() == self.offset {
            return Ok(Vec::new());
        }
        let mut file = File::open(&self.path)?;
        file.seek(SeekFrom::Start(self.offset))?;
        let mut chunk = Vec::new();
        file.take(MAX_READ).read_to_end(&mut chunk)?;
        self.offset += chunk.len() as u64;
        self.partial.extend_from_slice(&chunk);
        let mut lines = Vec::new();
        while let Some(end) = self.partial.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = self.partial.drain(..=end).collect();
            let line = String::from_utf8_lossy(&line[..line.len() - 1]);
            let line = line.trim_end_matches('\r');
            if !line.is_empty() {
                lines.push(line.chars().take(MAX_LINE).collect());
            }
        }
        // Uma linha que não acaba nunca não pode crescer sem fim.
        if self.partial.len() > MAX_LINE {
            self.partial.clear();
        }
        Ok(lines)
    }

    /// Guarda a posição: chamado depois de as linhas devolvidas estarem na fila.
    pub fn save(&self) -> io::Result<()> {
        // A parte de uma linha ainda incompleta será lida de novo.
        let at = self.offset - self.partial.len() as u64;
        let tmp = self.state.with_extension("tmp");
        fs::write(&tmp, format!("{} {}\n", self.identity, at))?;
        fs::rename(tmp, &self.state)
    }
}

/// Uma linha interessa se contém alguma das palavras, sem ligar para maiúsculas. Sem palavras, toda linha interessa.
pub fn matches<'a>(line: &str, words: &'a [String]) -> Option<&'a str> {
    if words.is_empty() {
        return Some("");
    }
    let lower = line.to_lowercase();
    words.iter().find(|w| lower.contains(&w.to_lowercase())).map(String::as_str)
}

/// Uma linha fica de fora se contém alguma das palavras, sem ligar para maiúsculas: o ruído
/// que se conhece e não vale a viagem.
pub fn excluded(line: &str, words: &[String]) -> bool {
    !words.is_empty() && matches(line, words).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("vigia-coletor-tail-{}-{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn append(path: &Path, text: &str) {
        fs::OpenOptions::new().create(true).append(true).open(path).unwrap().write_all(text.as_bytes()).unwrap();
    }

    #[test]
    fn follows_new_lines_and_survives_rotation() {
        let dir = temp("follow");
        let (log, state) = (dir.join("app.log"), dir.join("app.pos"));
        append(&log, "old line\n");
        let mut tail = Tail::open(&log, &state);
        assert!(tail.poll().unwrap().is_empty(), "what was already there is not news");
        append(&log, "one\ntwo\r\npart");
        assert_eq!(tail.poll().unwrap(), vec!["one", "two"]);
        append(&log, "ial\n\n");
        assert_eq!(tail.poll().unwrap(), vec!["partial"]);
        assert!(tail.poll().unwrap().is_empty());
        // a rotação troca o arquivo por outro: recomeça do início do novo
        fs::rename(&log, dir.join("app.log.1")).unwrap();
        append(&log, "after rotation\n");
        assert_eq!(tail.poll().unwrap(), vec!["after rotation"]);
        // ou o esvazia no lugar
        fs::write(&log, "x\n").unwrap();
        assert_eq!(tail.poll().unwrap(), vec!["x"]);
        // um arquivo que some não é erro
        fs::remove_file(&log).unwrap();
        assert!(tail.poll().unwrap().is_empty());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn resumes_where_it_stopped() {
        let dir = temp("resume");
        let (log, state) = (dir.join("app.log"), dir.join("app.pos"));
        append(&log, "a\n");
        let mut tail = Tail::open(&log, &state);
        append(&log, "b\nc\nhalf");
        assert_eq!(tail.poll().unwrap(), vec!["b", "c"]);
        tail.save().unwrap();
        // o coletor cai; enquanto está fora, o arquivo cresce
        drop(tail);
        append(&log, " line\nd\n");
        let mut again = Tail::open(&log, &state);
        assert_eq!(again.poll().unwrap(), vec!["half line", "d"], "nothing lost and nothing repeated");
        // um arquivo que ainda não existe é acompanhado desde que aparece
        let (later, later_state) = (dir.join("later.log"), dir.join("later.pos"));
        let mut tail = Tail::open(&later, &later_state);
        assert!(tail.poll().unwrap().is_empty());
        append(&later, "first\n");
        assert_eq!(tail.poll().unwrap(), vec!["first"]);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn picks_the_lines_that_matter() {
        let words = vec!["ERROR".to_string(), "fatal".to_string()];
        assert_eq!(matches("2026 error: disk", &words), Some("ERROR"));
        assert_eq!(matches("FATAL crash", &words), Some("fatal"));
        assert_eq!(matches("all good", &words), None);
        assert_eq!(matches("anything", &[]), Some(""));
        let noise = vec!["kauditd_printk_skb".to_string(), "missed beacons".to_string()];
        assert!(excluded("kauditd_printk_skb: 6657 callbacks suppressed", &noise));
        assert!(excluded("iwlwifi: Missed Beacons exceeds threshold", &noise));
        assert!(!excluded("ponte.service: Failed with result 'exit-code'", &noise));
        assert!(!excluded("anything", &[]));
    }
}
