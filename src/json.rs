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
}
