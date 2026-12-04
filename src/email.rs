//! E-mail: o que basta de SMTP para uma ferramenta entregar uma mensagem, e a leitura da
//! mensagem entregue. É para o que só sabe avisar por e-mail. Não é um servidor de correio:
//! não repassa, não guarda caixa, não autentica; fica na rede de quem manda.

use crate::text;

/// O que responder a uma linha do cliente, e o que fazer depois.
#[derive(Debug, PartialEq, Eq)]
pub enum Reply {
    Line(&'static str),
    /// Começa o corpo: as linhas seguintes são da mensagem, até um ponto sozinho.
    StartData,
    /// A mensagem terminou e foi aceita.
    Accepted(Mail),
    Quit,
    /// O cliente pediu TLS, e há certificado: a conversa recomeça sob ele.
    StartTls,
}

#[derive(Debug, PartialEq, Eq, Default, Clone)]
pub struct Mail {
    pub from: String,
    pub to: Vec<String>,
    pub data: Vec<u8>,
}

/// Uma conversa SMTP, linha a linha. Não toca na rede: quem a usa lê e escreve.
#[derive(Default)]
pub struct Session {
    mail: Mail,
    has_from: bool,
    in_data: bool,
    max_bytes: usize,
    too_big: bool,
    /// Se a conversa pode passar para TLS: há certificado, e ela ainda está às claras.
    starttls: bool,
}

fn address(arg: &str) -> String {
    let arg = arg.trim();
    let inner = match (arg.find('<'), arg.find('>')) {
        (Some(a), Some(b)) if a < b => &arg[a + 1..b],
        _ => arg.split_whitespace().next().unwrap_or(""),
    };
    inner.trim().to_string()
}

impl Session {
    pub fn new(max_bytes: usize) -> Session {
        Session { max_bytes, ..Session::default() }
    }

    /// Uma conversa que oferece STARTTLS a quem se apresenta com EHLO.
    pub fn offering_tls(max_bytes: usize) -> Session {
        Session { max_bytes, starttls: true, ..Session::default() }
    }

    /// Uma linha do cliente, sem a quebra de linha.
    pub fn line(&mut self, line: &[u8]) -> Reply {
        if self.in_data {
            if line == b"." {
                self.in_data = false;
                self.has_from = false;
                let mail = std::mem::take(&mut self.mail);
                if std::mem::take(&mut self.too_big) {
                    return Reply::Line("552 message too large");
                }
                return Reply::Accepted(mail);
            }
            // Um ponto no começo de uma linha da mensagem vem dobrado.
            let line = if line.starts_with(b"..") { &line[1..] } else { line };
            if self.mail.data.len() + line.len() + 2 > self.max_bytes {
                self.too_big = true;
            } else {
                self.mail.data.extend_from_slice(line);
                self.mail.data.extend_from_slice(b"\r\n");
            }
            return Reply::Line("");
        }
        let text = String::from_utf8_lossy(line);
        let upper = text.to_ascii_uppercase();
        let arg = |prefix: &str| text.get(prefix.len()..).unwrap_or("").to_string();
        if upper.starts_with("EHLO") && self.starttls {
            Reply::Line("250-vigia-coletor\r\n250 STARTTLS")
        } else if upper == "STARTTLS" && self.starttls {
            Reply::StartTls
        } else if upper.starts_with("HELO") || upper.starts_with("EHLO") {
            Reply::Line("250 vigia-coletor")
        } else if upper.starts_with("MAIL FROM:") {
            self.mail = Mail { from: address(&arg("MAIL FROM:")), ..Mail::default() };
            self.has_from = true;
            Reply::Line("250 ok")
        } else if upper.starts_with("RCPT TO:") {
            if !self.has_from {
                return Reply::Line("503 MAIL first");
            }
            if self.mail.to.len() >= 100 {
                return Reply::Line("452 too many recipients");
            }
            self.mail.to.push(address(&arg("RCPT TO:")));
            Reply::Line("250 ok")
        } else if upper == "DATA" {
            if !self.has_from || self.mail.to.is_empty() {
                return Reply::Line("503 MAIL and RCPT first");
            }
            self.in_data = true;
            Reply::StartData
        } else if upper == "RSET" {
            self.mail = Mail::default();
            self.has_from = false;
            Reply::Line("250 ok")
        } else if upper == "NOOP" {
            Reply::Line("250 ok")
        } else if upper == "QUIT" {
            Reply::Quit
        } else if upper.starts_with("STARTTLS") || upper.starts_with("AUTH") {
            Reply::Line("502 not offered")
        } else {
            Reply::Line("500 not understood")
        }
    }
}

/// Uma mensagem lida: os cabeçalhos que importam e o corpo em texto.
#[derive(Debug, PartialEq, Eq, Default)]
pub struct Message {
    pub from: Option<String>,
    pub subject: String,
    pub date: Option<String>,
    pub id: Option<String>,
    pub body: String,
}

fn split(raw: &[u8]) -> (&[u8], &[u8]) {
    for (i, w) in raw.windows(4).enumerate() {
        if w == b"\r\n\r\n" {
            return (&raw[..i], &raw[i + 4..]);
        }
    }
    for (i, w) in raw.windows(2).enumerate() {
        if w == b"\n\n" {
            return (&raw[..i], &raw[i + 2..]);
        }
    }
    (raw, b"")
}

/// Os cabeçalhos de um bloco, com as linhas de continuação já juntas, e o nome em minúsculas.
fn headers(block: &[u8]) -> Vec<(String, String)> {
    let text = String::from_utf8_lossy(block);
    let mut out: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        if line.starts_with([' ', '\t']) {
            if let Some(last) = out.last_mut() {
                last.1.push(' ');
                last.1.push_str(line.trim());
            }
        } else if let Some((name, value)) = line.split_once(':') {
            out.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    out
}

fn get<'a>(hs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    hs.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
}

/// Um parâmetro de um cabeçalho, como `charset` ou `boundary`.
fn param(value: &str, name: &str) -> Option<String> {
    value.split(';').skip(1).find_map(|p| {
        let (k, v) = p.split_once('=')?;
        (k.trim().eq_ignore_ascii_case(name)).then(|| v.trim().trim_matches('"').to_string())
    })
}

/// O texto de uma parte: desfaz a codificação de transporte e o conjunto de caracteres.
fn part_text(hs: &[(String, String)], body: &[u8]) -> String {
    let encoding = get(hs, "content-transfer-encoding").unwrap_or("").trim().to_ascii_lowercase();
    let bytes = match encoding.as_str() {
        "base64" => text::base64(&String::from_utf8_lossy(body)).unwrap_or_else(|| body.to_vec()),
        "quoted-printable" => text::quoted_printable(body, false),
        _ => body.to_vec(),
    };
    let charset = get(hs, "content-type").and_then(|ct| param(ct, "charset")).unwrap_or_else(|| "utf-8".into());
    text::decode(&bytes, &charset)
}

/// O corpo em texto: o da mensagem, ou a primeira parte de texto de uma mensagem em partes.
fn body_text(hs: &[(String, String)], body: &[u8], depth: u8) -> String {
    let content_type = get(hs, "content-type").unwrap_or("text/plain").to_string();
    let kind = content_type.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    if kind.starts_with("multipart/") && depth < 4 {
        let Some(boundary) = param(&content_type, "boundary") else { return String::new() };
        let marker = format!("--{boundary}");
        let whole = String::from_utf8_lossy(body);
        let mut html = None;
        for piece in whole.split(marker.as_str()).skip(1) {
            if piece.starts_with("--") {
                break;
            }
            let piece = piece.trim_start_matches(['\r', '\n']);
            let (h, b) = split(piece.as_bytes());
            let part_headers = headers(h);
            let part_kind = get(&part_headers, "content-type").unwrap_or("text/plain").split(';').next().unwrap_or("").trim().to_ascii_lowercase();
            if part_kind == "text/plain" {
                return part_text(&part_headers, b);
            }
            if part_kind.starts_with("multipart/") {
                let inner = body_text(&part_headers, b, depth + 1);
                if !inner.is_empty() {
                    return inner;
                }
            }
            if part_kind == "text/html" && html.is_none() {
                html = Some(part_text(&part_headers, b));
            }
        }
        // Sem parte de texto puro, vale o HTML como veio: é melhor do que nada.
        return html.unwrap_or_default();
    }
    part_text(hs, body)
}

/// Lê uma mensagem como foi entregue.
pub fn parse(raw: &[u8]) -> Message {
    let (head, body) = split(raw);
    let hs = headers(head);
    Message {
        from: get(&hs, "from").map(|f| text::header(f)),
        subject: get(&hs, "subject").map(text::header).unwrap_or_default(),
        date: get(&hs, "date").map(str::to_string),
        id: get(&hs, "message-id").map(|v| v.trim_matches(['<', '>']).to_string()),
        body: body_text(&hs, body, 0).trim().to_string(),
    }
}

/// O que o assunto diz: se é a ida ou a volta, e do quê.
///
/// Um e-mail não tem campo de estado. As ferramentas o põem no assunto, quase sempre como
/// uma etiqueta no começo ("PROBLEM:", "[RESOLVED]", "RECOVERY -"). O assunto sem a etiqueta
/// é o que alerta: o mesmo na ida e na volta.
pub fn reading(subject: &str, recovered: &[String], problem: &[String]) -> (&'static str, String) {
    let lower = subject.to_lowercase();
    let state = if recovered.iter().any(|w| !w.is_empty() && lower.contains(w.as_str())) { "recovered" } else { "triggered" };
    let mut object = lower.clone();
    for word in recovered.iter().chain(problem.iter()).filter(|w| !w.is_empty()) {
        object = object.replace(word.as_str(), " ");
    }
    let object: String = object.chars().map(|c| if c.is_alphanumeric() || matches!(c, '.' | '-' | '_' | '/' | '%') { c } else { ' ' }).collect();
    let mut words: Vec<&str> = object.split_whitespace().collect();
    // "re" e "fw" de uma resposta ou de um encaminhamento não são parte do que alerta.
    while matches!(words.first(), Some(&"re") | Some(&"fw") | Some(&"fwd") | Some(&"enc")) {
        words.remove(0);
    }
    (state, words.join(" "))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(session: &mut Session, lines: &[&str]) -> Vec<Reply> {
        lines.iter().map(|l| session.line(l.as_bytes())).collect()
    }

    #[test]
    fn takes_a_message_through_smtp() {
        let mut s = Session::new(1 << 20);
        let replies = run(&mut s, &["EHLO tool.local", "MAIL FROM:<nagios@tool.local> SIZE=120", "RCPT TO:<noc@acme.com>", "RCPT TO: second@acme.com", "DATA"]);
        assert_eq!(replies, vec![Reply::Line("250 vigia-coletor"), Reply::Line("250 ok"), Reply::Line("250 ok"), Reply::Line("250 ok"), Reply::StartData]);
        run(&mut s, &["Subject: hi", "", "line one", "..starts with a dot", "DATA"]);
        match s.line(b".") {
            Reply::Accepted(mail) => {
                assert_eq!((mail.from.as_str(), mail.to.len(), mail.to[1].as_str()), ("nagios@tool.local", 2, "second@acme.com"));
                assert_eq!(mail.data, b"Subject: hi\r\n\r\nline one\r\n.starts with a dot\r\nDATA\r\n");
            }
            other => panic!("{other:?}"),
        }
        // a conexão serve para outra mensagem, e começa do zero
        assert_eq!(run(&mut s, &["DATA", "RCPT TO:<a@b>", "NOOP", "RSET", "QUIT"]), vec![Reply::Line("503 MAIL and RCPT first"), Reply::Line("503 MAIL first"), Reply::Line("250 ok"), Reply::Line("250 ok"), Reply::Quit]);
        // com certificado, o STARTTLS é oferecido a quem diz EHLO, e aceito
        let mut t = Session::offering_tls(1 << 20);
        assert_eq!(run(&mut t, &["HELO old", "EHLO tool.local", "starttls", "STARTTLS now"]), vec![Reply::Line("250 vigia-coletor"), Reply::Line("250-vigia-coletor\r\n250 STARTTLS"), Reply::StartTls, Reply::Line("502 not offered")]);
        assert_eq!(run(&mut s, &["STARTTLS", "AUTH LOGIN", "VRFY x", "\u{0}\u{1}"]), vec![Reply::Line("502 not offered"), Reply::Line("502 not offered"), Reply::Line("500 not understood"), Reply::Line("500 not understood")]);
    }

    #[test]
    fn refuses_a_message_that_is_too_large() {
        let mut s = Session::new(64);
        run(&mut s, &["HELO x", "MAIL FROM:<a@b>", "RCPT TO:<c@d>", "DATA"]);
        for _ in 0..10 {
            assert_eq!(s.line(&[b'x'; 40]), Reply::Line(""));
        }
        assert_eq!(s.line(b"."), Reply::Line("552 message too large"));
        // e a seguinte, pequena, passa
        run(&mut s, &["MAIL FROM:<a@b>", "RCPT TO:<c@d>", "DATA", "ok"]);
        assert!(matches!(s.line(b"."), Reply::Accepted(m) if m.data == b"ok\r\n"));
    }

    #[test]
    fn reads_a_plain_message() {
        let m = parse(b"From: Nagios <nagios@tool.local>\r\nSubject: =?UTF-8?B?UFJPQkxFTUE6IGRpc2NvIGNoZWlv?=\r\n =?UTF-8?Q?_em_db-1?=\r\nDate: Thu, 03 Dec 2026 10:00:00 -0300\r\nMessage-ID: <abc@tool.local>\r\nContent-Type: text/plain; charset=ISO-8859-1\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nServi=E7o parado=\r\n h=E1 5 min\r\n");
        assert_eq!(m.from.as_deref(), Some("Nagios <nagios@tool.local>"));
        assert_eq!(m.subject, "PROBLEMA: disco cheio em db-1");
        assert_eq!((m.date.as_deref(), m.id.as_deref()), (Some("Thu, 03 Dec 2026 10:00:00 -0300"), Some("abc@tool.local")));
        assert_eq!(m.body, "Serviço parado há 5 min");
        // sem cabeçalhos, ou só com eles, não quebra
        assert_eq!(parse(b"").subject, "");
        assert_eq!(parse(b"Subject: only\n\nbody with\nunix lines").body, "body with\nunix lines");
        assert_eq!(parse(b"no headers at all").body, "");
    }

    #[test]
    fn reads_the_text_part_of_a_message_in_parts() {
        let raw = b"Subject: alert\r\nContent-Type: multipart/alternative; boundary=\"XX\"\r\n\r\npreamble\r\n--XX\r\nContent-Type: text/html\r\n\r\n<b>html</b>\r\n--XX\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\nZGlzY28gY2hlaW8=\r\n--XX--\r\nepilogue";
        assert_eq!(parse(raw).body, "disco cheio");
        // só HTML: vale o HTML
        let html = b"Subject: a\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/html\r\n\r\n<p>x</p>\r\n--B--";
        assert_eq!(parse(html).body, "<p>x</p>");
        // partes dentro de partes
        let nested = b"Content-Type: multipart/mixed; boundary=A\r\n\r\n--A\r\nContent-Type: multipart/alternative; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\ninner\r\n--B--\r\n--A--";
        assert_eq!(parse(nested).body, "inner");
        assert_eq!(parse(b"Content-Type: multipart/mixed\r\n\r\nno boundary").body, "");
    }

    #[test]
    fn reads_the_state_and_the_object_from_the_subject() {
        let rec: Vec<String> = ["recovery", "resolved", "resolvido", "normalizado"].iter().map(|s| s.to_string()).collect();
        let prob: Vec<String> = ["problem", "problema", "alert", "critical", "firing"].iter().map(|s| s.to_string()).collect();
        assert_eq!(reading("PROBLEM: Disk full on db-1 (/var 97%)", &rec, &prob), ("triggered", "disk full on db-1 /var 97%".to_string()));
        assert_eq!(reading("RECOVERY: Disk full on db-1 (/var 97%)", &rec, &prob), ("recovered", "disk full on db-1 /var 97%".to_string()));
        assert_eq!(reading("RE: [RESOLVED] Link down sw-core", &rec, &prob).0, "recovered");
        assert_eq!(reading("RE: [RESOLVED] Link down sw-core", &rec, &prob).1, reading("[FIRING] Link down sw-core", &rec, &prob).1);
        assert_eq!(reading("Backup concluído", &rec, &prob), ("triggered", "backup concluído".to_string()));
        assert_eq!(reading("", &rec, &prob), ("triggered", String::new()));
    }
}
