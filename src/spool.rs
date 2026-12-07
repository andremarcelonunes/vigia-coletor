//! A fila em disco: o que chegou e ainda não foi entregue ao vigia.
//!
//! Cada evento é uma linha num arquivo de segmento; um cursor diz até onde já foi entregue.
//! Um evento só deixa a fila depois de o vigia o aceitar, então o coletor pode cair, ou o
//! vigia ficar fora, sem perder nada do que já foi gravado. A fila tem teto: cheia, larga os
//! segmentos mais antigos e conta o que largou, em vez de encher o disco do cliente.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const SEGMENT_BYTES: u64 = 1 << 20;

/// Uma posição na fila: o segmento e quantos bytes dele já foram entregues.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Position {
    pub segment: u64,
    pub offset: u64,
}

pub struct Spool {
    dir: PathBuf,
    max_bytes: u64,
    /// O segmento em que se escreve, e o tamanho dele.
    writing: u64,
    written: u64,
    file: Option<File>,
    cursor: Position,
    /// Quantos eventos foram largados por a fila estar cheia.
    pub dropped: u64,
    /// Quantos eventos esperam entrega: contados ao abrir, e depois a cada um que entra e sai.
    pending: u64,
}

/// Quantas linhas inteiras há num segmento a partir de um ponto; 0 quando não se lê.
fn lines_from(path: &Path, offset: u64, until: Option<u64>) -> u64 {
    use std::io::Read;
    let Ok(mut f) = File::open(path) else { return 0 };
    if f.seek(SeekFrom::Start(offset)).is_err() {
        return 0;
    }
    let mut left = until.map(|u| u.saturating_sub(offset));
    let mut buf = vec![0u8; 64 << 10];
    let mut n = 0;
    loop {
        let want = left.map_or(buf.len(), |l| (l as usize).min(buf.len()));
        if want == 0 {
            break;
        }
        match f.read(&mut buf[..want]) {
            Ok(0) | Err(_) => break,
            Ok(got) => {
                n += buf[..got].iter().filter(|b| **b == b'\n').count() as u64;
                if let Some(l) = left.as_mut() {
                    *l -= got as u64;
                }
            }
        }
    }
    n
}

fn segment_path(dir: &Path, n: u64) -> PathBuf {
    dir.join(format!("{n:012}.q"))
}

fn segments(dir: &Path) -> io::Result<Vec<u64>> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir)? {
        let name = entry?.file_name();
        if let Some(n) = name.to_str().and_then(|s| s.strip_suffix(".q")).and_then(|s| s.parse().ok()) {
            out.push(n);
        }
    }
    out.sort_unstable();
    Ok(out)
}

impl Spool {
    /// Abre a fila em `dir`, criando-a se não existe, e retoma de onde parou.
    pub fn open(dir: &Path, max_bytes: u64) -> io::Result<Spool> {
        fs::create_dir_all(dir)?;
        let existing = segments(dir)?;
        let first = existing.first().copied().unwrap_or(0);
        let writing = existing.last().copied().unwrap_or(0);
        let written = fs::metadata(segment_path(dir, writing)).map(|m| m.len()).unwrap_or(0);
        // O cursor guardado só vale se aponta para um segmento que ainda existe.
        let mut cursor = Position { segment: first, offset: 0 };
        if let Ok(text) = fs::read_to_string(dir.join("cursor")) {
            let mut parts = text.split_whitespace().map(str::parse::<u64>);
            if let (Some(Ok(segment)), Some(Ok(offset))) = (parts.next(), parts.next()) {
                if segment >= first && segment <= writing {
                    cursor = Position { segment, offset };
                }
            }
        }
        let pending = existing.iter().filter(|n| **n >= cursor.segment)
            .map(|n| lines_from(&segment_path(dir, *n), if *n == cursor.segment { cursor.offset } else { 0 }, None)).sum();
        Ok(Spool { dir: dir.to_path_buf(), max_bytes: max_bytes.max(SEGMENT_BYTES), writing, written, file: None, cursor, dropped: 0, pending })
    }

    /// Guarda um evento. Só devolve depois de o sistema ter recebido os bytes.
    pub fn push(&mut self, line: &str) -> io::Result<()> {
        if self.written >= SEGMENT_BYTES {
            self.file = None;
            self.writing += 1;
            self.written = 0;
            self.trim()?;
        }
        if self.file.is_none() {
            self.file = Some(OpenOptions::new().create(true).append(true).open(segment_path(&self.dir, self.writing))?);
        }
        // A linha e a quebra dela vão ao sistema de uma vez só.
        let mut whole = Vec::with_capacity(line.len() + 1);
        whole.extend_from_slice(line.as_bytes());
        whole.push(b'\n');
        self.file.as_mut().expect("just opened").write_all(&whole)?;
        self.written += whole.len() as u64;
        self.pending += 1;
        Ok(())
    }

    /// Guarda vários eventos de uma vez: uma só ida ao sistema para todos. É o que deixa o
    /// coletor acompanhar uma rajada.
    pub fn push_all(&mut self, lines: &[String]) -> io::Result<()> {
        if lines.is_empty() {
            return Ok(());
        }
        if self.written >= SEGMENT_BYTES {
            self.file = None;
            self.writing += 1;
            self.written = 0;
            self.trim()?;
        }
        if self.file.is_none() {
            self.file = Some(OpenOptions::new().create(true).append(true).open(segment_path(&self.dir, self.writing))?);
        }
        let mut whole = Vec::with_capacity(lines.iter().map(|l| l.len() + 1).sum());
        for line in lines {
            whole.extend_from_slice(line.as_bytes());
            whole.push(b'\n');
        }
        self.file.as_mut().expect("just opened").write_all(&whole)?;
        self.written += whole.len() as u64;
        self.pending += lines.len() as u64;
        Ok(())
    }

    /// Larga os segmentos mais antigos enquanto a fila passa do teto.
    fn trim(&mut self) -> io::Result<()> {
        loop {
            let all = segments(&self.dir)?;
            let total: u64 = all.iter().map(|n| fs::metadata(segment_path(&self.dir, *n)).map(|m| m.len()).unwrap_or(0)).sum();
            let Some(&oldest) = all.first() else { return Ok(()) };
            if total + SEGMENT_BYTES <= self.max_bytes || oldest >= self.writing {
                return Ok(());
            }
            // O que ainda não tinha sido entregue desse segmento é o que se perde.
            let from = if self.cursor.segment == oldest { self.cursor.offset } else { 0 };
            if self.cursor.segment <= oldest {
                if let Ok(mut f) = File::open(segment_path(&self.dir, oldest)) {
                    f.seek(SeekFrom::Start(from))?;
                    let lost = BufReader::new(f).lines().count() as u64;
                    self.dropped += lost;
                    self.pending = self.pending.saturating_sub(lost);
                }
                self.cursor = Position { segment: oldest + 1, offset: 0 };
                self.save_cursor()?;
            }
            fs::remove_file(segment_path(&self.dir, oldest))?;
        }
    }

    /// Os próximos eventos a entregar, sem tirá-los da fila: as linhas, e a posição depois delas.
    pub fn peek(&self, max_lines: usize, max_bytes: usize) -> io::Result<(Vec<String>, Position)> {
        let mut lines = Vec::new();
        let mut at = self.cursor;
        let mut bytes = 0;
        while at.segment <= self.writing && lines.len() < max_lines && bytes < max_bytes {
            let file = match File::open(segment_path(&self.dir, at.segment)) {
                Ok(f) => f,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    if at.segment == self.writing {
                        break;
                    }
                    at = Position { segment: at.segment + 1, offset: 0 };
                    continue;
                }
                Err(e) => return Err(e),
            };
            let mut reader = BufReader::new(file);
            reader.seek(SeekFrom::Start(at.offset))?;
            let mut ended = true;
            loop {
                let mut line = String::new();
                let n = reader.read_line(&mut line)?;
                // Uma linha sem o fim ainda está sendo escrita: fica para a próxima vez.
                if n == 0 || !line.ends_with('\n') {
                    break;
                }
                at.offset += n as u64;
                line.pop();
                bytes += line.len();
                if !line.is_empty() {
                    lines.push(line);
                }
                if lines.len() >= max_lines || bytes >= max_bytes {
                    ended = false;
                    break;
                }
            }
            if ended && at.segment < self.writing {
                at = Position { segment: at.segment + 1, offset: 0 };
            } else {
                break;
            }
        }
        Ok((lines, at))
    }

    /// Dá por entregue tudo o que vem antes de `to`.
    pub fn commit(&mut self, to: Position) -> io::Result<()> {
        if to <= self.cursor {
            return Ok(());
        }
        // As linhas entregues: do cursor até `to`, segmento a segmento.
        let mut delivered = 0;
        for n in self.cursor.segment..=to.segment {
            let from = if n == self.cursor.segment { self.cursor.offset } else { 0 };
            let until = (n == to.segment).then_some(to.offset);
            delivered += lines_from(&segment_path(&self.dir, n), from, until);
        }
        self.pending = self.pending.saturating_sub(delivered);
        self.cursor = to;
        self.save_cursor()?;
        for n in segments(&self.dir)? {
            if n < to.segment {
                fs::remove_file(segment_path(&self.dir, n))?;
            }
        }
        Ok(())
    }

    fn save_cursor(&self) -> io::Result<()> {
        // Escrito ao lado e trocado de uma vez: um cursor pela metade nunca fica no lugar.
        let tmp = self.dir.join("cursor.tmp");
        fs::write(&tmp, format!("{} {}\n", self.cursor.segment, self.cursor.offset))?;
        fs::rename(tmp, self.dir.join("cursor"))
    }

    /// Quantos eventos esperam entrega.
    pub fn pending_events(&self) -> u64 {
        self.pending
    }

    /// Quantos bytes esperam entrega, por alto: o que está em disco menos o que já foi do primeiro segmento.
    pub fn pending_bytes(&self) -> u64 {
        let total: u64 = segments(&self.dir).unwrap_or_default().iter().map(|n| fs::metadata(segment_path(&self.dir, *n)).map(|m| m.len()).unwrap_or(0)).sum();
        total.saturating_sub(self.cursor.offset)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_many_events_in_one_go_as_it_keeps_them_one_by_one() {
        let dir = std::env::temp_dir().join(format!("vigia-coletor-spool-many-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut spool = Spool::open(&dir, 64 << 20).unwrap();
        spool.push("one").unwrap();
        spool.push_all(&["two".to_string(), "three".to_string()]).unwrap();
        spool.push_all(&[]).unwrap();
        spool.push("four").unwrap();
        let (lines, to) = spool.peek(10, 1 << 20).unwrap();
        assert_eq!(lines, ["one", "two", "three", "four"]);
        spool.commit(to).unwrap();
        // reaberta, continua de onde parou, e o que entra em lote vai para o fim
        drop(spool);
        let mut spool = Spool::open(&dir, 64 << 20).unwrap();
        spool.push_all(&["five".to_string()]).unwrap();
        assert_eq!(spool.peek(10, 1 << 20).unwrap().0, ["five"]);
        fs::remove_dir_all(&dir).unwrap();
    }

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("vigia-coletor-{}-{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn keeps_events_until_they_are_committed() {
        let dir = temp("keeps");
        let mut s = Spool::open(&dir, 64 << 20).unwrap();
        assert_eq!(s.peek(10, 1 << 20).unwrap().0, Vec::<String>::new());
        for i in 0..5 {
            s.push(&format!("{{\"n\":{i}}}")).unwrap();
        }
        let (lines, at) = s.peek(3, 1 << 20).unwrap();
        assert_eq!(lines, vec!["{\"n\":0}", "{\"n\":1}", "{\"n\":2}"]);
        // olhar não tira nada da fila
        assert_eq!(s.peek(3, 1 << 20).unwrap().0, lines);
        s.commit(at).unwrap();
        assert_eq!(s.peek(10, 1 << 20).unwrap().0, vec!["{\"n\":3}", "{\"n\":4}"]);
        // o limite de bytes também corta
        assert_eq!(s.peek(10, 1).unwrap().0, vec!["{\"n\":3}"]);
        // fechar e abrir retoma do mesmo ponto: nada entregue volta, nada pendente some
        drop(s);
        let mut s = Spool::open(&dir, 64 << 20).unwrap();
        let (lines, at) = s.peek(10, 1 << 20).unwrap();
        assert_eq!(lines, vec!["{\"n\":3}", "{\"n\":4}"]);
        s.push("{\"n\":5}").unwrap();
        s.commit(at).unwrap();
        assert_eq!(s.peek(10, 1 << 20).unwrap().0, vec!["{\"n\":5}"]);
        assert!(s.pending_bytes() > 0);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn counts_the_events_waiting_as_they_come_and_go_and_after_a_restart() {
        let dir = temp("counts");
        let mut s = Spool::open(&dir, 64 << 20).unwrap();
        assert_eq!(s.pending_events(), 0);
        s.push("a").unwrap();
        s.push_all(&["b".to_string(), "c".to_string(), "d".to_string()]).unwrap();
        assert_eq!(s.pending_events(), 4);
        let (lines, at) = s.peek(3, 1 << 20).unwrap();
        assert_eq!(lines.len(), 3);
        s.commit(at).unwrap();
        assert_eq!(s.pending_events(), 1);
        s.commit(at).unwrap();
        assert_eq!(s.pending_events(), 1, "the same position twice");
        s.push("e").unwrap();
        drop(s);
        let mut s = Spool::open(&dir, 64 << 20).unwrap();
        assert_eq!(s.pending_events(), 2, "counted again on opening");
        let (_, at) = s.peek(10, 1 << 20).unwrap();
        s.commit(at).unwrap();
        assert_eq!(s.pending_events(), 0);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rolls_over_segments_and_removes_the_delivered_ones() {
        let dir = temp("rolls");
        let mut s = Spool::open(&dir, 64 << 20).unwrap();
        let big = "x".repeat(300_000);
        for _ in 0..8 {
            s.push(&big).unwrap();
        }
        assert!(segments(&dir).unwrap().len() >= 2, "eight lines of 300 kB are in more than one segment");
        let mut delivered = 0;
        loop {
            let (lines, at) = s.peek(3, 64 << 20).unwrap();
            if lines.is_empty() {
                break;
            }
            delivered += lines.len();
            s.commit(at).unwrap();
        }
        assert_eq!(delivered, 8);
        assert_eq!(s.pending_events(), 0, "across segments");
        assert_eq!(segments(&dir).unwrap().len(), 1, "only the segment being written is left");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn drops_the_oldest_when_full_and_counts_it() {
        let dir = temp("full");
        // O teto mínimo é de um segmento: com dois megabytes cabem dois.
        let mut s = Spool::open(&dir, 2 << 20).unwrap();
        let line = "y".repeat(99_999);
        for _ in 0..60 {
            s.push(&line).unwrap();
        }
        assert!(s.dropped > 0, "six megabytes do not fit in two");
        let total: u64 = segments(&dir).unwrap().iter().map(|n| fs::metadata(segment_path(&dir, *n)).unwrap().len()).sum();
        assert!(total <= 3 << 20, "{total} bytes kept");
        // o que sobrou é o mais novo, inteiro, e a conta fecha
        let (lines, _) = s.peek(1000, 64 << 20).unwrap();
        assert_eq!(lines.len() as u64 + s.dropped, 60);
        assert_eq!(s.pending_events(), lines.len() as u64, "what was dropped no longer waits");
        assert!(lines.iter().all(|l| l.len() == 99_999));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_line_still_being_written_waits() {
        let dir = temp("partial");
        let mut s = Spool::open(&dir, 64 << 20).unwrap();
        s.push("whole").unwrap();
        // um coletor que caiu no meio de uma escrita deixa uma linha sem fim
        OpenOptions::new().append(true).open(segment_path(&dir, 0)).unwrap().write_all(b"half").unwrap();
        let (lines, at) = s.peek(10, 1 << 20).unwrap();
        assert_eq!(lines, vec!["whole"]);
        assert_eq!(at, Position { segment: 0, offset: 6 });
        // um cursor que aponta para o que não existe mais é ignorado
        fs::write(dir.join("cursor"), "999 5\n").unwrap();
        assert_eq!(Spool::open(&dir, 64 << 20).unwrap().peek(10, 1 << 20).unwrap().0, vec!["whole"]);
        fs::write(dir.join("cursor"), "lixo\n").unwrap();
        assert_eq!(Spool::open(&dir, 64 << 20).unwrap().peek(10, 1 << 20).unwrap().0, vec!["whole"]);
        fs::remove_dir_all(dir).unwrap();
    }
}
