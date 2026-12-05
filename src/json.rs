//! JSON, só para escrever: o coletor monta objetos pequenos e nunca precisa ler um.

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

fn value(b: &[u8], at: &mut usize, depth: u8) -> bool {
    skip(b, at);
    if depth > 32 {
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

#[cfg(test)]
mod tests {
    use super::*;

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
        let deep = format!("{{\"a\":{}1{}}}", "[".repeat(100), "]".repeat(100));
        assert!(!is_object(&deep));
    }
}
