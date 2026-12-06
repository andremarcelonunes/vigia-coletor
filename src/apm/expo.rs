//! O formato de texto do Prometheus (o que o Beyla expõe em `/metrics`): uma linha por série,
//! `nome{rótulo="valor",...} valor [instante]`. Os comentários (`# HELP`, `# TYPE`) e as
//! linhas que não se leem ficam de fora; uma linha torta não estraga as outras.

use std::collections::BTreeMap;

/// Uma série lida: o nome, os rótulos e o valor.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Line {
    pub name: String,
    pub labels: BTreeMap<String, String>,
    pub value: f64,
}

/// Todas as séries que se leem do texto.
pub(crate) fn parse(text: &str) -> Vec<Line> {
    text.lines().filter_map(line).collect()
}

fn line(raw: &str) -> Option<Line> {
    let raw = raw.trim();
    if raw.is_empty() || raw.starts_with('#') {
        return None;
    }
    let end = raw.find(|c: char| c == '{' || c.is_whitespace()).unwrap_or(raw.len());
    let name = &raw[..end];
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':') {
        return None;
    }
    let mut rest = &raw[end..];
    let mut labels = BTreeMap::new();
    if let Some(inside) = rest.strip_prefix('{') {
        let (pairs, after) = label_pairs(inside)?;
        labels = pairs;
        rest = after;
    }
    let value = number(rest.split_whitespace().next()?)?;
    Some(Line { name: name.to_string(), labels, value })
}

/// Os rótulos até a `}`, e o que sobra depois dela.
fn label_pairs(mut text: &str) -> Option<(BTreeMap<String, String>, &str)> {
    let mut labels = BTreeMap::new();
    loop {
        text = text.trim_start_matches(|c: char| c == ',' || c.is_whitespace());
        if let Some(after) = text.strip_prefix('}') {
            return Some((labels, after));
        }
        let eq = text.find('=')?;
        let key = text[..eq].trim();
        if key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return None;
        }
        let mut chars = text[eq + 1..].trim_start().char_indices();
        let quoted = &text[eq + 1..].trim_start();
        if chars.next()?.1 != '"' {
            return None;
        }
        let mut value = String::new();
        let mut escaped = false;
        let mut close = None;
        for (i, c) in chars {
            match (escaped, c) {
                (true, 'n') => { value.push('\n'); escaped = false; }
                (true, c) => { value.push(c); escaped = false; }
                (false, '\\') => escaped = true,
                (false, '"') => { close = Some(i); break; }
                (false, c) => value.push(c),
            }
        }
        labels.insert(key.to_string(), value);
        text = &quoted[close? + 1..];
    }
}

/// Um valor: um número, `+Inf`, `-Inf` ou `NaN`.
fn number(text: &str) -> Option<f64> {
    match text {
        "+Inf" | "Inf" => Some(f64::INFINITY),
        "-Inf" => Some(f64::NEG_INFINITY),
        "NaN" => Some(f64::NAN),
        _ => text.parse().ok(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_series_labels_and_special_values() {
        let text = "# HELP x y\n# TYPE http_server_request_duration_seconds histogram\n\
            http_server_request_duration_seconds_bucket{http_route=\"/frete/*\",k8s_namespace_name=\"loja\",le=\"+Inf\"} 12\n\
            traces_service_graph_request_total{client=\"web\",server=\"a\\\"b\\\\c\\nd\"} 3 1764583200000\n\
            up 1\n\
            torta{sem_fim=\"x} 2\n\
            nan_aqui NaN\n\
            outra{a=\"1\",} 4.5e-1\n";
        let lines = parse(text);
        assert_eq!(lines.len(), 5, "{lines:?}");
        assert_eq!(lines[0].name, "http_server_request_duration_seconds_bucket");
        assert_eq!((lines[0].labels["le"].as_str(), lines[0].labels["http_route"].as_str(), lines[0].value), ("+Inf", "/frete/*", 12.0));
        assert_eq!(lines[1].labels["server"], "a\"b\\c\nd");
        assert_eq!((lines[2].name.as_str(), lines[2].labels.len(), lines[2].value), ("up", 0, 1.0));
        assert!(lines[3].value.is_nan());
        assert_eq!((lines[4].labels["a"].as_str(), lines[4].value), ("1", 0.45));
        assert_eq!(number("+Inf"), Some(f64::INFINITY));
    }
}
