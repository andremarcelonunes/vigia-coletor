//! O log de eventos do Windows, pela API do sistema. O coletor assina os canais pedidos e é
//! avisado a cada evento novo; um marcador guardado em disco diz até onde já leu, para não
//! perder nem repetir ao reiniciar.
//!
//! A leitura do XML de um evento não depende do sistema, e é testada em qualquer um; a
//! assinatura só existe no Windows.

use crate::json::Object;
use std::time::SystemTime;

/// O que um evento do Windows diz de si.
#[derive(Debug, PartialEq, Eq, Default)]
pub struct Record {
    pub host: String,
    pub log: String,
    pub provider: String,
    pub id: u64,
    pub level: u64,
    pub record: u64,
    pub time: String,
    /// Os dados que o evento carrega, juntos: é a mensagem de quem não tem texto registrado.
    pub data: String,
}

/// Desfaz o que o XML escapa.
pub fn unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let Some(end) = rest.find(';').filter(|e| *e <= 10) else {
            out.push('&');
            rest = &rest[1..];
            continue;
        };
        let name = &rest[1..end];
        let known = match name {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => name.strip_prefix("#x").and_then(|h| u32::from_str_radix(h, 16).ok()).or_else(|| name.strip_prefix('#').and_then(|d| d.parse().ok())).and_then(char::from_u32),
        };
        match known {
            Some(c) => {
                out.push(c);
                rest = &rest[end + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Onde começa `<tag` seguido de espaço, `>` ou `/`, e o resto depois do nome.
fn open<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let mut from = 0;
    while let Some(at) = xml[from..].find(&format!("<{tag}")) {
        let rest = &xml[from + at + 1 + tag.len()..];
        if rest.starts_with([' ', '>', '/', '\t', '\r', '\n']) {
            return Some(rest);
        }
        from += at + 1;
    }
    None
}

/// O texto dentro da primeira `<tag>`.
pub fn text(xml: &str, tag: &str) -> Option<String> {
    let rest = open(xml, tag)?;
    let close = rest.find('>')?;
    if rest[..close].ends_with('/') {
        return Some(String::new());
    }
    let body = &rest[close + 1..];
    Some(unescape(&body[..body.find(&format!("</{tag}>"))?]))
}

/// O valor de um atributo da primeira `<tag>`, entre aspas simples ou duplas.
pub fn attr(xml: &str, tag: &str, name: &str) -> Option<String> {
    let rest = open(xml, tag)?;
    let inside = &rest[..rest.find('>')?];
    let at = inside.find(&format!("{name}="))?;
    let value = &inside[at + name.len() + 1..];
    let quote = value.chars().next().filter(|q| *q == '\'' || *q == '"')?;
    let value = &value[1..];
    Some(unescape(&value[..value.find(quote)?]))
}

/// Lê o XML de um evento, como o sistema o entrega.
pub fn parse(xml: &str) -> Option<Record> {
    let system = &xml[xml.find("<System")?..xml.find("</System>")?];
    let mut data = Vec::new();
    let mut rest = &xml[xml.find("</System>")?..];
    while let Some(found) = open(rest, "Data") {
        let close = found.find('>')?;
        if found[..close].ends_with('/') {
            rest = &found[close..];
            continue;
        }
        let body = &found[close + 1..];
        let end = body.find("</Data>")?;
        let value = unescape(body[..end].trim());
        if !value.is_empty() && data.len() < 32 {
            data.push(value);
        }
        rest = &body[end..];
    }
    Some(Record {
        host: text(system, "Computer").unwrap_or_default(),
        log: text(system, "Channel").unwrap_or_default(),
        provider: attr(system, "Provider", "Name").unwrap_or_default(),
        id: text(system, "EventID")?.trim().parse().ok()?,
        level: text(system, "Level").and_then(|l| l.trim().parse().ok()).unwrap_or(0),
        record: text(system, "EventRecordID").and_then(|r| r.trim().parse().ok()).unwrap_or(0),
        time: attr(system, "TimeCreated", "SystemTime").unwrap_or_default(),
        data: data.join(" | "),
    })
}

/// Um evento do Windows, como vai para o vigia: a mesma forma que o script do PowerShell dá,
/// para a mesma fonte ler os dois.
pub fn event(collector: &str, r: &Record, message: &str, received: SystemTime) -> String {
    // Só a primeira linha da mensagem: o resto é o detalhe, que fica no próprio Windows.
    let first = message.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("");
    let first: String = if first.is_empty() { r.data.chars().take(2000).collect() } else { first.chars().take(2000).collect() };
    let mut data = Object::new();
    data.str("host", &r.host).str("log", &r.log).str("provider", &r.provider).uint("id", r.id).uint("level", r.level).str("message", &first).uint("record", r.record).str("time", &r.time);
    let mut o = Object::new();
    o.str("kind", "winlog").str("collector", collector).raw("data", &data.finish()).str("ts", &crate::event::rfc3339(received));
    o.finish()
}

/// A consulta que escolhe os eventos: os de nível 1 (crítico) até `max_level`.
pub fn query(max_level: u8) -> String {
    let levels: Vec<String> = (1..=max_level.clamp(1, 5)).map(|l| format!("Level={l}")).collect();
    format!("*[System[({})]]", levels.join(" or "))
}

/// Acompanha um canal até `stop` virar verdade, entregando cada evento novo a `on` com a
/// mensagem dele. O marcador em `bookmark` diz de onde continuar.
#[cfg(windows)]
pub fn follow(channel: &str, max_level: u8, bookmark: &std::path::Path, stop: &std::sync::atomic::AtomicBool, mut on: impl FnMut(&Record, &str)) -> std::io::Result<()> {
    use std::collections::HashMap;
    use std::io;
    use std::sync::atomic::Ordering;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_INSUFFICIENT_BUFFER};
    use windows_sys::Win32::System::EventLog::*;
    use windows_sys::Win32::System::Threading::{CreateEventW, ResetEvent, WaitForSingleObject};

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain([0]).collect()
    }
    // O XML de um evento ou de um marcador: pergunta-se o tamanho, e depois o conteúdo.
    unsafe fn render(handle: EVT_HANDLE, what: u32) -> Option<String> {
        let (mut used, mut count) = (0u32, 0u32);
        EvtRender(0, handle, what, 0, std::ptr::null_mut(), &mut used, &mut count);
        if GetLastError() != ERROR_INSUFFICIENT_BUFFER || used == 0 || used > 4 << 20 {
            return None;
        }
        let mut buffer = vec![0u16; used as usize / 2 + 1];
        if EvtRender(0, handle, what, (buffer.len() * 2) as u32, buffer.as_mut_ptr().cast(), &mut used, &mut count) == 0 {
            return None;
        }
        let len = buffer.iter().position(|c| *c == 0).unwrap_or(buffer.len());
        Some(String::from_utf16_lossy(&buffer[..len]))
    }
    // A mensagem de um evento, com o texto que quem o escreve registrou no sistema.
    unsafe fn message(publisher: EVT_HANDLE, event: EVT_HANDLE) -> Option<String> {
        if publisher == 0 {
            return None;
        }
        let mut used = 0u32;
        EvtFormatMessage(publisher, event, 0, 0, std::ptr::null(), EvtFormatMessageEvent, 0, std::ptr::null_mut(), &mut used);
        if GetLastError() != ERROR_INSUFFICIENT_BUFFER || used == 0 || used > 1 << 20 {
            return None;
        }
        let mut buffer = vec![0u16; used as usize + 1];
        if EvtFormatMessage(publisher, event, 0, 0, std::ptr::null(), EvtFormatMessageEvent, buffer.len() as u32, buffer.as_mut_ptr(), &mut used) == 0 {
            return None;
        }
        let len = buffer.iter().position(|c| *c == 0).unwrap_or(buffer.len());
        Some(String::from_utf16_lossy(&buffer[..len]))
    }

    unsafe {
        let signal = CreateEventW(std::ptr::null(), 1, 1, std::ptr::null());
        if signal == 0 {
            return Err(io::Error::last_os_error());
        }
        // Com um marcador guardado, continua de onde parou; sem ele, começa pelos eventos de agora.
        let saved = std::fs::read_to_string(bookmark).ok().filter(|x| x.contains("<BookmarkList"));
        let mut mark = saved.as_ref().map(|x| EvtCreateBookmark(wide(x).as_ptr())).unwrap_or(0);
        let (channel_w, query_w) = (wide(channel), wide(&query(max_level)));
        let mut subscription = 0;
        if mark != 0 {
            subscription = EvtSubscribe(0, signal, channel_w.as_ptr(), query_w.as_ptr(), mark, std::ptr::null(), None, EvtSubscribeStartAfterBookmark);
        }
        if subscription == 0 {
            subscription = EvtSubscribe(0, signal, channel_w.as_ptr(), query_w.as_ptr(), 0, std::ptr::null(), None, EvtSubscribeToFutureEvents);
        }
        if subscription == 0 {
            let error = io::Error::last_os_error();
            CloseHandle(signal);
            return Err(io::Error::new(error.kind(), format!("the event log {channel:?} cannot be followed: {error}")));
        }
        if mark == 0 {
            mark = EvtCreateBookmark(std::ptr::null());
        }
        let mut publishers: HashMap<String, EVT_HANDLE> = HashMap::new();
        let mut since_look = std::time::Instant::now();
        while !stop.load(Ordering::Relaxed) {
            // Avisado pelo sistema; e, de tempos em tempos, olha de qualquer jeito.
            let signaled = WaitForSingleObject(signal, 200) == 0;
            if !signaled && since_look.elapsed() < std::time::Duration::from_secs(5) {
                continue;
            }
            since_look = std::time::Instant::now();
            let mut read_any = false;
            loop {
                let mut events = [0isize; 16];
                let mut returned = 0u32;
                if EvtNext(subscription, events.len() as u32, events.as_mut_ptr(), 0, 0, &mut returned) == 0 {
                    ResetEvent(signal);
                    break;
                }
                for &event in &events[..returned as usize] {
                    if let Some(record) = render(event, EvtRenderEventXml).as_deref().and_then(parse) {
                        if publishers.len() > 256 {
                            publishers.drain().for_each(|(_, h)| {
                                if h != 0 {
                                    EvtClose(h);
                                }
                            });
                        }
                        let publisher = *publishers.entry(record.provider.clone()).or_insert_with(|| EvtOpenPublisherMetadata(0, wide(&record.provider).as_ptr(), std::ptr::null(), 0, 0));
                        let said = message(publisher, event).unwrap_or_default();
                        on(&record, &said);
                    }
                    if mark != 0 {
                        EvtUpdateBookmark(mark, event);
                    }
                    EvtClose(event);
                    read_any = true;
                }
            }
            // O marcador é gravado depois de os eventos estarem na fila: o que se repete depois
            // de uma queda é pouco, e nada se perde.
            if read_any && mark != 0 {
                if let Some(xml) = render(mark, EvtRenderBookmark) {
                    let beside = bookmark.with_extension("new");
                    let _ = std::fs::write(&beside, xml).and_then(|_| std::fs::rename(&beside, bookmark));
                }
            }
        }
        for (_, handle) in publishers {
            if handle != 0 {
                EvtClose(handle);
            }
        }
        if mark != 0 {
            EvtClose(mark);
        }
        EvtClose(subscription);
        CloseHandle(signal);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::UNIX_EPOCH;

    const XML: &str = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Service Control Manager' Guid='{555908d1-a6d7-4695-8e1e-26931d2012f4}' EventSourceName='Service Control Manager'/><EventID Qualifiers='49152'>7031</EventID><Version>0</Version><Level>2</Level><Task>0</Task><Opcode>0</Opcode><Keywords>0x8080000000000000</Keywords><TimeCreated SystemTime='2026-12-04T04:36:58.0204923Z'/><EventRecordID>88213</EventRecordID><Correlation/><Execution ProcessID='700' ThreadID='9000'/><Channel>System</Channel><Computer>SRV-APP-01.acme.local</Computer><Security/></System><EventData><Data Name='param1'>Print Spooler</Data><Data Name='param2'>1</Data><Data Name='empty'/><Data>a &lt;b&gt; &amp; &#39;c&#x27; &unknown; &</Data></EventData></Event>";

    #[test]
    fn reads_an_event_as_windows_renders_it() {
        let r = parse(XML).unwrap();
        assert_eq!(r, Record { host: "SRV-APP-01.acme.local".into(), log: "System".into(), provider: "Service Control Manager".into(), id: 7031, level: 2, record: 88213, time: "2026-12-04T04:36:58.0204923Z".into(), data: "Print Spooler | 1 | a <b> & 'c' &unknown; &".into() });
        // com a mensagem do sistema, vale a primeira linha dela; sem ela, os dados
        let at = UNIX_EPOCH;
        assert_eq!(
            event("srv", &r, "\r\nThe Print Spooler service terminated unexpectedly.\r\nIt has done this 1 time(s).", at),
            r#"{"kind":"winlog","collector":"srv","data":{"host":"SRV-APP-01.acme.local","log":"System","provider":"Service Control Manager","id":7031,"level":2,"message":"The Print Spooler service terminated unexpectedly.","record":88213,"time":"2026-12-04T04:36:58.0204923Z"},"ts":"1970-01-01T00:00:00.000Z"}"#
        );
        assert!(event("srv", &r, "", at).contains(r#""message":"Print Spooler | 1 | a <b> & 'c' &unknown; &""#));
        // aspas duplas, e um evento sem dados
        let other = r#"<Event><System><Provider Name="app"/><EventID>1</EventID><Level>4</Level><TimeCreated SystemTime="t"/><EventRecordID>2</EventRecordID><Channel>Application</Channel><Computer>h</Computer></System><UserData><X>y</X></UserData></Event>"#;
        assert_eq!(parse(other).unwrap(), Record { host: "h".into(), log: "Application".into(), provider: "app".into(), id: 1, level: 4, record: 2, time: "t".into(), data: String::new() });
        for bad in ["", "<Event></Event>", "<Event><System><EventID>x</EventID></System></Event>", "<Event><System><Provider Name='a'/></System></Event>"] {
            assert!(parse(bad).is_none(), "{bad}");
        }
        // `Channel` não é `ChannelX`
        assert_eq!(text("<ChannelX>no</ChannelX><Channel>yes</Channel>", "Channel").as_deref(), Some("yes"));
        assert_eq!(attr("<Provider Guid='g' Name='n'/>", "Provider", "Name").as_deref(), Some("n"));
    }

    #[test]
    fn asks_for_the_levels_wanted() {
        assert_eq!(query(1), "*[System[(Level=1)]]");
        assert_eq!(query(3), "*[System[(Level=1 or Level=2 or Level=3)]]");
        assert_eq!(query(0), "*[System[(Level=1)]]");
        assert_eq!(query(9), "*[System[(Level=1 or Level=2 or Level=3 or Level=4 or Level=5)]]");
    }
}
