//! Syslog: lê uma mensagem nos dois formatos que existem na prática (RFC 3164, o antigo, e
//! RFC 5424) e também o que não segue nenhum. Nada aqui confia no que veio da rede: uma
//! mensagem torta vira uma mensagem com menos campos, nunca um erro.

pub const FACILITIES: [&str; 24] = [
    "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv", "ftp", "ntp", "audit", "alert", "clock", "local0", "local1", "local2", "local3",
    "local4", "local5", "local6", "local7",
];
pub const SEVERITIES: [&str; 8] = ["emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"];

/// O número de uma severidade pelo nome, como o arquivo de configuração a escreve.
pub fn severity_number(name: &str) -> Option<u8> {
    let name = name.trim().to_ascii_lowercase();
    let name = match name.as_str() {
        "error" => "err",
        "warn" => "warning",
        "critical" => "crit",
        "emergency" => "emerg",
        other => other,
    };
    SEVERITIES.iter().position(|s| *s == name).map(|n| n as u8)
}

#[derive(Debug, PartialEq, Eq, Default)]
pub struct Message {
    pub facility: u8,
    pub severity: u8,
    /// O instante que a mensagem diz, se ela o diz por inteiro (só a RFC 5424 traz o ano).
    pub time: Option<String>,
    pub host: Option<String>,
    pub app: Option<String>,
    pub pid: Option<String>,
    pub msgid: Option<String>,
    pub text: String,
}

const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/// Uma mensagem de syslog. Os bytes que não são UTF-8 são trocados, não recusados.
pub fn parse(raw: &[u8]) -> Message {
    let whole = String::from_utf8_lossy(raw);
    let whole = whole.trim_end_matches(['\n', '\r', '\0']);
    let mut m = Message { facility: 1, severity: 5, ..Message::default() };
    let rest = match priority(whole) {
        Some((pri, rest)) => {
            m.facility = pri / 8;
            m.severity = pri % 8;
            rest
        }
        // Sem prioridade não é syslog de verdade: vale como user.notice, com o texto inteiro.
        None => {
            m.text = whole.to_string();
            return m;
        }
    };
    if let Some(after) = rest.strip_prefix("1 ") {
        if rfc5424(after, &mut m) {
            return m;
        }
    }
    rfc3164(rest, &mut m);
    m
}

/// `<PRI>` no começo: de 0 a 191.
fn priority(s: &str) -> Option<(u8, &str)> {
    let s = s.strip_prefix('<')?;
    let end = s.find('>')?;
    if end == 0 || end > 3 {
        return None;
    }
    let pri: u16 = s[..end].parse().ok()?;
    if pri > 191 {
        return None;
    }
    Some((pri as u8, &s[end + 1..]))
}

fn field(s: &str) -> Option<String> {
    if s == "-" || s.is_empty() {
        None
    } else {
        Some(s.to_string())
    }
}

/// `TIMESTAMP HOST APP PROCID MSGID SD MSG`, cada campo podendo ser `-`.
fn rfc5424(s: &str, m: &mut Message) -> bool {
    let mut parts = s.splitn(6, ' ');
    let (Some(time), Some(host), Some(app), Some(pid), Some(msgid), Some(rest)) = (parts.next(), parts.next(), parts.next(), parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    // O instante da RFC 5424 é uma data inteira; o que não parece uma fica de fora.
    if time != "-" && !(time.len() >= 20 && time.as_bytes()[4] == b'-' && time.contains('T')) {
        return false;
    }
    m.time = field(time);
    m.host = field(host);
    m.app = field(app);
    m.pid = field(pid);
    m.msgid = field(msgid);
    m.text = after_structured_data(rest).trim_start_matches('\u{feff}').to_string();
    true
}

/// Pula os dados estruturados (`-` ou `[id k="v"]...`) e devolve o texto que vem depois.
fn after_structured_data(s: &str) -> &str {
    if let Some(rest) = s.strip_prefix('-') {
        return rest.strip_prefix(' ').unwrap_or(rest);
    }
    let bytes = s.as_bytes();
    let (mut i, mut depth, mut quoted) = (0, 0u32, false);
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if quoted => i += 1,
            b'"' if depth > 0 => quoted = !quoted,
            b'[' if !quoted => depth += 1,
            b']' if !quoted && depth > 0 => {
                depth -= 1;
                if depth == 0 && bytes.get(i + 1) != Some(&b'[') {
                    let rest = &s[i + 1..];
                    return rest.strip_prefix(' ').unwrap_or(rest);
                }
            }
            _ if depth == 0 => return s, // não eram dados estruturados
            _ => {}
        }
        i += 1;
    }
    ""
}

/// `Mmm dd hh:mm:ss HOST TAG[PID]: MSG`, com quase tudo opcional.
fn rfc3164(s: &str, m: &mut Message) {
    let mut rest = s;
    // O instante antigo não tem ano nem fuso: não serve de data, e o coletor usa a da chegada.
    if rest.len() >= 16 && rest.get(..3).is_some_and(|month| MONTHS.contains(&month)) && rest.as_bytes()[3] == b' ' && rest.as_bytes()[9] == b':' && rest.as_bytes()[15] == b' ' {
        rest = &rest[16..];
        if let Some((host, after)) = rest.split_once(' ') {
            // Sem host, a primeira palavra já é a etiqueta, e termina em dois pontos.
            if !host.ends_with(':') && !host.contains('[') {
                m.host = field(host);
                rest = after;
            }
        }
    }
    // A etiqueta: até 48 caracteres sem espaço, terminada em dois pontos, com o pid entre colchetes.
    if let Some(colon) = rest.find(':') {
        let tag = &rest[..colon];
        if !tag.is_empty() && tag.len() <= 48 && !tag.contains(' ') {
            match tag.split_once('[') {
                Some((app, pid)) if pid.ends_with(']') => {
                    m.app = field(app);
                    m.pid = field(&pid[..pid.len() - 1]);
                }
                _ => m.app = field(tag),
            }
            rest = rest[colon + 1..].trim_start();
        }
    }
    m.text = rest.to_string();
}

/// Separa as mensagens de uma conexão TCP: contadas (`123 <...`) ou uma por linha. Devolve as
/// completas e deixa em `buffer` o que ainda não terminou.
pub fn frames(buffer: &mut Vec<u8>, max: usize) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        // Contada: dígitos, um espaço e exatamente esse tanto de bytes.
        let digits = buffer.iter().take_while(|b| b.is_ascii_digit()).count();
        if digits > 0 && digits <= 7 && buffer.get(digits) == Some(&b' ') {
            let len: usize = std::str::from_utf8(&buffer[..digits]).ok().and_then(|s| s.parse().ok()).unwrap_or(0);
            if len == 0 || len > max {
                buffer.clear(); // uma conta absurda: a conexão não tem mais conserto
                return out;
            }
            if buffer.len() < digits + 1 + len {
                return out;
            }
            out.push(buffer[digits + 1..digits + 1 + len].to_vec());
            buffer.drain(..digits + 1 + len);
            continue;
        }
        match buffer.iter().position(|b| *b == b'\n') {
            Some(end) => {
                if end > 0 {
                    out.push(buffer[..end].to_vec());
                }
                buffer.drain(..=end);
            }
            None => {
                if buffer.len() > max {
                    buffer.clear();
                }
                return out;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_old_format() {
        let m = parse(b"<34>Oct 11 22:14:15 mymachine su[230]: 'su root' failed for lonvick on /dev/pts/8\n");
        assert_eq!((m.facility, m.severity), (4, 2));
        assert_eq!(m.host.as_deref(), Some("mymachine"));
        assert_eq!((m.app.as_deref(), m.pid.as_deref()), (Some("su"), Some("230")));
        assert_eq!(m.text, "'su root' failed for lonvick on /dev/pts/8");
        assert_eq!(m.time, None, "the old timestamp has no year: it is not taken as a date");
        // um dia de um dígito vem com dois espaços
        let m = parse(b"<13>Feb  5 17:32:18 10.0.0.99 Use the BFG!");
        assert_eq!(m.host.as_deref(), Some("10.0.0.99"));
        assert_eq!((m.app, m.text.as_str()), (None, "Use the BFG!"));
        // sem instante e sem host, como muitos equipamentos mandam
        let m = parse(b"<189>%LINK-3-UPDOWN: Interface Gi0/1, changed state to down");
        assert_eq!((m.facility, m.severity), (23, 5));
        assert_eq!(m.app.as_deref(), Some("%LINK-3-UPDOWN"));
        assert_eq!(m.text, "Interface Gi0/1, changed state to down");
        // com instante e etiqueta, sem host
        let m = parse(b"<30>Oct 11 22:14:15 sshd[9]: ok");
        assert_eq!((m.host, m.app.as_deref(), m.pid.as_deref(), m.text.as_str()), (None, Some("sshd"), Some("9"), "ok"));
    }

    #[test]
    fn reads_the_new_format() {
        let m = parse("<165>1 2003-10-11T22:14:15.003Z mymachine.example.com evntslog - ID47 [exampleSDID@32473 iut=\"3\" eventSource=\"App [x] \\\"q\\\"\"][other@1 a=\"b\"] \u{feff}An application event".as_bytes());
        assert_eq!((m.facility, m.severity), (20, 5));
        assert_eq!(m.time.as_deref(), Some("2003-10-11T22:14:15.003Z"));
        assert_eq!(m.host.as_deref(), Some("mymachine.example.com"));
        assert_eq!((m.app.as_deref(), m.pid, m.msgid.as_deref()), (Some("evntslog"), None, Some("ID47")));
        assert_eq!(m.text, "An application event");
        let m = parse(b"<34>1 2003-10-11T22:14:15.003Z mymachine su - - - 'su root' failed");
        assert_eq!(m.text, "'su root' failed");
        let m = parse(b"<34>1 - - - - - -");
        assert_eq!((m.time, m.host, m.text.as_str()), (None, None, ""));
    }

    #[test]
    fn takes_whatever_comes_without_failing() {
        let m = parse(b"no priority at all");
        assert_eq!((m.facility, m.severity, m.text.as_str()), (1, 5, "no priority at all"));
        for raw in [&b""[..], b"<", b"<>", b"<999>x", b"<12", b"<1x>y", b"<34>1 not-a-date h a p m - text", b"<34>", b"\xff\xfe<3>\x00", b"<34>1 2003-10-11T22:14:15Z h a p m [unterminated \"x"] {
            let _ = parse(raw);
        }
        let m = parse(b"<34>1 not-a-date h a p m - text");
        assert_eq!(m.severity, 2, "what is not the new format is read as the old");
        assert_eq!(parse(b"<3>bytes \xff here").text, "bytes \u{fffd} here");
    }

    #[test]
    fn knows_severities_by_name() {
        assert_eq!(severity_number("Warning"), Some(4));
        assert_eq!(severity_number("error"), Some(3));
        assert_eq!(severity_number("debug"), Some(7));
        assert_eq!(severity_number("loud"), None);
    }

    #[test]
    fn splits_a_tcp_stream_into_messages() {
        let mut buf = b"<1>a\n<2>b\n<3>part".to_vec();
        assert_eq!(frames(&mut buf, 1024), vec![b"<1>a".to_vec(), b"<2>b".to_vec()]);
        assert_eq!(buf, b"<3>part");
        buf.extend_from_slice(b"ial\n\n");
        assert_eq!(frames(&mut buf, 1024), vec![b"<3>partial".to_vec()]);
        assert!(buf.is_empty());
        // contadas, que podem ter quebras de linha dentro
        let mut buf = b"6 <1>a\nb5 <2>cd3 <".to_vec();
        assert_eq!(frames(&mut buf, 1024), vec![b"<1>a\nb".to_vec(), b"<2>cd".to_vec()]);
        assert_eq!(buf, b"3 <");
        // o que passa do limite é largado, em vez de crescer sem fim
        let mut buf = vec![b'x'; 2000];
        assert!(frames(&mut buf, 1024).is_empty() && buf.is_empty());
        let mut buf = b"9999999 <1>".to_vec();
        assert!(frames(&mut buf, 1024).is_empty() && buf.is_empty());
    }
}
