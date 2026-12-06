//! JSON: o coletor monta objetos pequenos para enviar; ler, só o pouco que o sistema responde
//! (no Windows, o que o PowerShell escreve com `ConvertTo-Json`), com `parse`.

/// Escreve `s` como um texto JSON, com as aspas.
pub fn text(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Um objeto JSON montado campo a campo, numa linha só.
#[derive(Clone)]
pub struct Object {
    out: String,
    empty: bool,
}

impl Default for Object {
    fn default() -> Self {
        Self::new()
    }
}

impl Object {
    pub fn new() -> Self {
        Object { out: String::from("{"), empty: true }
    }

    fn key(&mut self, name: &str) {
        if !self.empty {
            self.out.push(',');
        }
        self.empty = false;
        text(&mut self.out, name);
        self.out.push(':');
    }

    pub fn str(&mut self, name: &str, value: &str) -> &mut Self {
        self.key(name);
        text(&mut self.out, value);
        self
    }

    /// Só escreve o campo se houver valor.
    pub fn opt(&mut self, name: &str, value: Option<&str>) -> &mut Self {
        if let Some(v) = value {
            self.str(name, v);
        }
        self
    }

    pub fn int(&mut self, name: &str, value: i64) -> &mut Self {
        self.key(name);
        self.out.push_str(&value.to_string());
        self
    }

    pub fn uint(&mut self, name: &str, value: u64) -> &mut Self {
        self.key(name);
        self.out.push_str(&value.to_string());
        self
    }

    /// Um valor já em JSON (outro objeto, `null`).
    pub fn raw(&mut self, name: &str, json: &str) -> &mut Self {
        self.key(name);
        self.out.push_str(json);
        self
    }

    pub fn finish(mut self) -> String {
        self.out.push('}');
        self.out
    }
}

/// Confere se `text` é um objeto JSON bem formado. O coletor não lê JSON: só precisa saber
/// se pode passar adiante, como está, o que um comando escreveu.
pub fn is_object(text: &str) -> bool {
    let b = text.trim().as_bytes();
    if b.first() != Some(&b'{') {
        return false;
    }
    let mut at = 0;
    value(b, &mut at, 0) && at == b.len()
}

fn skip(b: &[u8], at: &mut usize) {
    while *at < b.len() && matches!(b[*at], b' ' | b'\t' | b'\n' | b'\r') {
        *at += 1;
    }
}

fn string(b: &[u8], at: &mut usize) -> bool {
    if b.get(*at) != Some(&b'"') {
        return false;
    }
    *at += 1;
    while *at < b.len() {
        match b[*at] {
            b'"' => {
                *at += 1;
                return true;
            }
            b'\\' => match b.get(*at + 1) {
                Some(b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') => *at += 2,
                Some(b'u') if b.len() >= *at + 6 && b[*at + 2..*at + 6].iter().all(u8::is_ascii_hexdigit) => *at += 6,
                _ => return false,
            },
            c if c < 0x20 => return false,
            _ => *at += 1,
        }
    }
    false
}

/// Quantos níveis um objeto passado adiante pode ter: o gráfico de chamas de um perfil é uma
/// árvore funda (dois níveis por quadro, até `apm::profile::MAX_DEPTH` quadros).
const MAX_DEPTH: u8 = 240;

fn value(b: &[u8], at: &mut usize, depth: u8) -> bool {
    skip(b, at);
    if depth > MAX_DEPTH {
        return false;
    }
    let ok = match b.get(*at) {
        Some(b'{') => {
            *at += 1;
            skip(b, at);
            if b.get(*at) == Some(&b'}') {
                *at += 1;
            } else {
                loop {
                    skip(b, at);
                    if !string(b, at) {
                        return false;
                    }
                    skip(b, at);
                    if b.get(*at) != Some(&b':') {
                        return false;
                    }
                    *at += 1;
                    if !value(b, at, depth + 1) {
                        return false;
                    }
                    match b.get(*at) {
                        Some(b',') => *at += 1,
                        Some(b'}') => {
                            *at += 1;
                            break;
                        }
                        _ => return false,
                    }
                }
            }
            true
        }
        Some(b'[') => {
            *at += 1;
            skip(b, at);
            if b.get(*at) == Some(&b']') {
                *at += 1;
            } else {
                loop {
                    if !value(b, at, depth + 1) {
                        return false;
                    }
                    match b.get(*at) {
                        Some(b',') => *at += 1,
                        Some(b']') => {
                            *at += 1;
                            break;
                        }
                        _ => return false,
                    }
                }
            }
            true
        }
        Some(b'"') => string(b, at),
        Some(b't') if b[*at..].starts_with(b"true") => {
            *at += 4;
            true
        }
        Some(b'f') if b[*at..].starts_with(b"false") => {
            *at += 5;
            true
        }
        Some(b'n') if b[*at..].starts_with(b"null") => {
            *at += 4;
            true
        }
        Some(c) if *c == b'-' || c.is_ascii_digit() => {
            let start = *at;
            *at += 1;
            while *at < b.len() && (b[*at].is_ascii_digit() || matches!(b[*at], b'.' | b'e' | b'E' | b'+' | b'-')) {
                *at += 1;
            }
            // Um número é o que o próprio Rust lê como número.
            std::str::from_utf8(&b[start..*at]).is_ok_and(|n| n.parse::<f64>().is_ok() && !n.ends_with('.') && n != "-")
        }
        _ => false,
    };
    skip(b, at);
    ok
}

/// Um valor JSON lido. Os números ficam em `f64`: basta para bytes de disco e contagens.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Number(f64),
    Text(String),
    List(Vec<Value>),
    Map(Vec<(String, Value)>),
}

static NULL: Value = Value::Null;

impl Value {
    /// O campo de um objeto (`Null` quando não há, ou quando isto não é objeto).
    pub fn get(&self, key: &str) -> &Value {
        match self {
            Value::Map(fields) => fields.iter().find(|(k, _)| k == key).map(|(_, v)| v).unwrap_or(&NULL),
            _ => &NULL,
        }
    }

    /// Um número, também quando veio escrito como texto (`"42"`).
    pub fn number(&self) -> Option<f64> {
        match self {
            Value::Number(n) => Some(*n),
            Value::Text(t) => t.trim().parse::<f64>().ok().filter(|n| n.is_finite()),
            _ => None,
        }
    }

    pub fn text(&self) -> Option<&str> {
        match self {
            Value::Text(t) => Some(t),
            _ => None,
        }
    }

    /// Um sim ou não: `true`, `1`, `"True"`.
    pub fn bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            Value::Number(n) => Some(*n != 0.0),
            Value::Text(t) if t.eq_ignore_ascii_case("true") => Some(true),
            Value::Text(t) if t.eq_ignore_ascii_case("false") => Some(false),
            _ => None,
        }
    }

    /// Os itens de uma lista; um valor sozinho é uma lista de um, e nada é uma lista vazia
    /// (o PowerShell desfaz as listas de um item só).
    pub fn items(&self) -> Vec<&Value> {
        match self {
            Value::List(items) => items.iter().collect(),
            Value::Null => Vec::new(),
            other => vec![other],
        }
    }

    pub fn is_null(&self) -> bool {
        matches!(self, Value::Null)
    }
}

/// Lê um texto JSON inteiro (com uma marca de UTF-8 no início, se houver). `None` quando não é JSON.
pub fn parse(text: &str) -> Option<Value> {
    let b = text.trim_start_matches('\u{feff}').trim().as_bytes();
    let mut at = 0;
    let value = read(b, &mut at, 0)?;
    skip(b, &mut at);
    (at == b.len()).then_some(value)
}

fn read(b: &[u8], at: &mut usize, depth: u8) -> Option<Value> {
    skip(b, at);
    if depth > 32 {
        return None;
    }
    let value = match *b.get(*at)? {
        b'{' => {
            *at += 1;
            let mut fields = Vec::new();
            skip(b, at);
            if b.get(*at) == Some(&b'}') {
                *at += 1;
            } else {
                loop {
                    skip(b, at);
                    let key = read_string(b, at)?;
                    skip(b, at);
                    if b.get(*at) != Some(&b':') {
                        return None;
                    }
                    *at += 1;
                    fields.push((key, read(b, at, depth + 1)?));
                    skip(b, at);
                    match b.get(*at)? {
                        b',' => *at += 1,
                        b'}' => {
                            *at += 1;
                            break;
                        }
                        _ => return None,
                    }
                }
            }
            Value::Map(fields)
        }
        b'[' => {
            *at += 1;
            let mut items = Vec::new();
            skip(b, at);
            if b.get(*at) == Some(&b']') {
                *at += 1;
            } else {
                loop {
                    items.push(read(b, at, depth + 1)?);
                    skip(b, at);
                    match b.get(*at)? {
                        b',' => *at += 1,
                        b']' => {
                            *at += 1;
                            break;
                        }
                        _ => return None,
                    }
                }
            }
            Value::List(items)
        }
        b'"' => Value::Text(read_string(b, at)?),
        b't' if b[*at..].starts_with(b"true") => {
            *at += 4;
            Value::Bool(true)
        }
        b'f' if b[*at..].starts_with(b"false") => {
            *at += 5;
            Value::Bool(false)
        }
        b'n' if b[*at..].starts_with(b"null") => {
            *at += 4;
            Value::Null
        }
        c if c == b'-' || c.is_ascii_digit() => {
            let start = *at;
            *at += 1;
            while *at < b.len() && (b[*at].is_ascii_digit() || matches!(b[*at], b'.' | b'e' | b'E' | b'+' | b'-')) {
                *at += 1;
            }
            let n = std::str::from_utf8(&b[start..*at]).ok()?;
            if n.ends_with('.') {
                return None;
            }
            Value::Number(n.parse::<f64>().ok().filter(|n| n.is_finite())?)
        }
        _ => return None,
    };
    Some(value)
}

fn hex4(b: &[u8], at: usize) -> Option<u32> {
    let digits = std::str::from_utf8(b.get(at..at + 4)?).ok()?;
    u32::from_str_radix(digits, 16).ok()
}

fn read_string(b: &[u8], at: &mut usize) -> Option<String> {
    if b.get(*at) != Some(&b'"') {
        return None;
    }
    *at += 1;
    let mut out: Vec<u8> = Vec::new();
    loop {
        match *b.get(*at)? {
            b'"' => {
                *at += 1;
                return String::from_utf8(out).ok();
            }
            b'\\' => {
                let escaped = *b.get(*at + 1)?;
                *at += 2;
                let c = match escaped {
                    b'"' => '"',
                    b'\\' => '\\',
                    b'/' => '/',
                    b'b' => '\u{8}',
                    b'f' => '\u{c}',
                    b'n' => '\n',
                    b'r' => '\r',
                    b't' => '\t',
                    b'u' => {
                        let high = hex4(b, *at)?;
                        *at += 4;
                        // Fora do plano básico vem em dois pedaços (um par substituto).
                        let code = if (0xd800..0xdc00).contains(&high) && b.get(*at..*at + 2) == Some(b"\\u") {
                            let low = hex4(b, *at + 2).filter(|low| (0xdc00..0xe000).contains(low));
                            match low {
                                Some(low) => {
                                    *at += 6;
                                    0x10000 + ((high - 0xd800) << 10) + (low - 0xdc00)
                                }
                                None => 0xfffd,
                            }
                        } else {
                            high
                        };
                        char::from_u32(code).unwrap_or('\u{fffd}')
                    }
                    _ => return None,
                };
                let mut buffer = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buffer).as_bytes());
            }
            c if c < 0x20 => return None,
            c => {
                out.push(c);
                *at += 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_what_powershell_writes() {
        let text = "\u{feff}{\"os\":{\"Caption\":\"Microsoft Windows 11 Pro\",\"Free\":8123456,\"Boot\":1.7649e9},\"list\":[1,-2.5,true,null,\"Impress\\u00e3o \\\"A\\\" \\ud83d\\udda8\"],\"one\":{\"a\":\"x\"},\"e\":[],\"m\":{}}\r\n";
        let v = parse(text).unwrap();
        assert_eq!(v.get("os").get("Caption").text(), Some("Microsoft Windows 11 Pro"));
        assert_eq!(v.get("os").get("Free").number(), Some(8123456.0));
        assert_eq!(v.get("os").get("Boot").number(), Some(1.7649e9));
        let list = v.get("list").items();
        assert_eq!(list.len(), 5);
        assert_eq!((list[1].number(), list[2].bool(), list[3].is_null()), (Some(-2.5), Some(true), true));
        assert_eq!(list[4].text(), Some("Impressão \"A\" \u{1f5a8}"));
        // um objeto sozinho é uma lista de um; o que não há, lista vazia
        assert_eq!(v.get("one").items().len(), 1);
        assert!(v.get("nada").items().is_empty() && v.get("e").items().is_empty());
        assert!(v.get("nada").get("mais").is_null());
        assert_eq!(Value::Text("12".into()).number(), Some(12.0));
        assert_eq!(Value::Text("True".into()).bool(), Some(true));
        for bad in ["", "{", "{\"a\":1,}", "[1,]", "{\"a\" 1}", "\"x", "{\"a\":1} x", "01.", "{\"a\":\"\\q\"}", "{\"a\":\"\\u12\"}"] {
            assert_eq!(parse(bad), None, "{bad}");
        }
        assert_eq!(parse(" 42 "), Some(Value::Number(42.0)));
        let deep = format!("{}1{}", "[".repeat(100), "]".repeat(100));
        assert_eq!(parse(&deep), None);
    }

    #[test]
    fn escapes_what_json_does_not_take_raw() {
        let mut s = String::new();
        text(&mut s, "a\"b\\c\nd\te\u{1}f é");
        assert_eq!(s, "\"a\\\"b\\\\c\\nd\\te\\u0001f é\"");
    }

    #[test]
    fn builds_an_object_on_one_line() {
        let mut o = Object::new();
        o.str("a", "x").int("n", -3).uint("u", 7).opt("gone", None).opt("here", Some("y")).raw("v", "{\"k\":null}");
        assert_eq!(o.finish(), "{\"a\":\"x\",\"n\":-3,\"u\":7,\"here\":\"y\",\"v\":{\"k\":null}}");
        assert_eq!(Object::new().finish(), "{}");
    }

    #[test]
    fn tells_a_json_object_from_anything_else() {
        for good in [r#"{}"#, r#" {"a":1} "#, r#"{"a":"x\"y\\ \u00e9","b":[1,-2.5e3,true,false,null,{"c":[]}],"d":{}}"#, "{\"a\" : \n [ ] }"] {
            assert!(is_object(good), "{good}");
        }
        for bad in ["", "[]", "1", r#"{"a":1"#, r#"{"a":1}}"#, r#"{"a":1} x"#, r#"{a:1}"#, r#"{"a":}"#, r#"{"a":1,}"#, r#"{"a":"x}"#, r#"{"a":"\q"}"#, r#"{"a":01x}"#, r#"{"a":-}"#, r#"{"a":tru}"#, "{\"a\":\"line\nbreak\"}", r#"{"a":[1,]}"#, r#"{"a" 1}"#] {
            assert!(!is_object(bad), "{bad}");
        }
        // fundo demais é recusado, em vez de estourar a pilha
        let deep = format!("{{\"a\":{}1{}}}", "[".repeat(300), "]".repeat(300));
        assert!(!is_object(&deep));
        // o de um gráfico de chamas fundo passa
        let flame = format!("{{\"a\":{}1{}}}", "[".repeat(200), "]".repeat(200));
        assert!(is_object(&flame));
    }
}
