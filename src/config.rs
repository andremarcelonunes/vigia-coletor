//! A configuração do coletor: um arquivo de `chave = valor`, curto o bastante para ser
//! gerado por uma tela e lido por uma pessoa.

use crate::syslog::severity_number;
use std::net::SocketAddr;
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Input {
    pub udp: Option<SocketAddr>,
    pub tcp: Option<SocketAddr>,
    /// A fonte do vigia para onde vai o que chega aqui, e a chave dela.
    pub source: String,
    pub key: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Onde o vigia responde, sem a rota: `https://vigia.empresa.com/api`.
    pub vigia: String,
    /// O nome deste coletor, que vai em cada evento.
    pub name: String,
    pub dir: PathBuf,
    pub queue_bytes: u64,
    pub syslog: Option<Input>,
    /// Só o que for desta severidade ou mais grave segue (0 é a mais grave).
    pub syslog_min: u8,
    pub snmp: Option<Input>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Invalid(pub String);

impl std::fmt::Display for Invalid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Lê a configuração. `read` busca o conteúdo de um arquivo de chave, citado por `*.key_file`.
pub fn parse(text: &str, read: &dyn Fn(&str) -> Option<String>) -> Result<Config, Invalid> {
    let mut seen = std::collections::BTreeMap::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(Invalid(format!("line {}: expected `name = value`", n + 1)));
        };
        let (key, value) = (key.trim(), value.trim());
        const KNOWN: [&str; 15] = [
            "vigia", "name", "dir", "queue.max_mb", "syslog.udp", "syslog.tcp", "syslog.source", "syslog.key", "syslog.key_file", "syslog.min_severity", "snmp.udp", "snmp.source", "snmp.key",
            "snmp.key_file", "snmp.tcp",
        ];
        if !KNOWN.contains(&key) || key == "snmp.tcp" {
            return Err(Invalid(format!("line {}: `{key}` is not a setting of the collector", n + 1)));
        }
        if seen.insert(key.to_string(), value.to_string()).is_some() {
            return Err(Invalid(format!("line {}: `{key}` is set twice", n + 1)));
        }
    }
    let get = |key: &str| seen.get(key).filter(|v| !v.is_empty()).cloned();
    let need = |key: &str| get(key).ok_or_else(|| Invalid(format!("`{key}` is required")));
    let addr = |key: &str| -> Result<Option<SocketAddr>, Invalid> {
        get(key).map(|v| v.parse().map_err(|_| Invalid(format!("`{key}`: {v:?} is not an address like 0.0.0.0:514")))).transpose()
    };
    let vigia = need("vigia")?.trim_end_matches('/').to_string();
    if !(vigia.starts_with("https://") || vigia.starts_with("http://")) {
        return Err(Invalid("`vigia` is an address starting with https://".into()));
    }
    let input = |prefix: &str, default_source: &str| -> Result<Option<Input>, Invalid> {
        let (udp, tcp) = (addr(&format!("{prefix}.udp"))?, if prefix == "syslog" { addr("syslog.tcp")? } else { None });
        if udp.is_none() && tcp.is_none() {
            return Ok(None);
        }
        let key = match (get(&format!("{prefix}.key")), get(&format!("{prefix}.key_file"))) {
            (Some(_), Some(_)) => return Err(Invalid(format!("`{prefix}.key` and `{prefix}.key_file`: give one of them"))),
            (Some(k), None) => k,
            (None, Some(path)) => read(&path).map(|k| k.trim().to_string()).filter(|k| !k.is_empty()).ok_or_else(|| Invalid(format!("`{prefix}.key_file`: {path} could not be read, or is empty")))?,
            (None, None) => return Err(Invalid(format!("`{prefix}.key` is required: the key of the source in vigia"))),
        };
        let source = get(&format!("{prefix}.source")).unwrap_or_else(|| default_source.to_string());
        if source.contains('/') || source.contains(' ') || source.contains('?') {
            return Err(Invalid(format!("`{prefix}.source`: {source:?} is not the name of a source")));
        }
        Ok(Some(Input { udp, tcp, source, key }))
    };
    let (syslog, snmp) = (input("syslog", "syslog")?, input("snmp", "snmp")?);
    if syslog.is_none() && snmp.is_none() {
        return Err(Invalid("nothing to listen to: set `syslog.udp`, `syslog.tcp` or `snmp.udp`".into()));
    }
    let syslog_min = match get("syslog.min_severity") {
        Some(name) => severity_number(&name).ok_or_else(|| Invalid(format!("`syslog.min_severity`: {name:?} is not a severity (emerg, alert, crit, err, warning, notice, info, debug)")))?,
        None => 4,
    };
    let queue_mb: u64 = match get("queue.max_mb") {
        Some(v) => v.parse().ok().filter(|n| (1..=65_536).contains(n)).ok_or_else(|| Invalid(format!("`queue.max_mb`: {v:?} is not a number of megabytes")))?,
        None => 256,
    };
    Ok(Config { vigia, name: get("name").unwrap_or_else(|| "coletor".into()), dir: PathBuf::from(need("dir")?), queue_bytes: queue_mb << 20, syslog, syslog_min, snmp })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_files(_: &str) -> Option<String> {
        None
    }

    #[test]
    fn reads_a_whole_configuration() {
        let c = parse(
            "# o coletor do datacenter\nvigia = https://vigia.acme.com/api/\nname = dc-sp\ndir = /var/lib/vigia-coletor\nqueue.max_mb = 64\n\nsyslog.udp = 0.0.0.0:514\nsyslog.tcp = 0.0.0.0:6514\nsyslog.key = vgk_a_b\nsyslog.min_severity = error\nsnmp.udp = 0.0.0.0:162\nsnmp.source = rede\nsnmp.key_file = /etc/vigia/snmp.key\n",
            &|path| (path == "/etc/vigia/snmp.key").then(|| "vgk_c_d\n".to_string()),
        )
        .unwrap();
        assert_eq!(c.vigia, "https://vigia.acme.com/api");
        assert_eq!((c.name.as_str(), c.queue_bytes, c.syslog_min), ("dc-sp", 64 << 20, 3));
        let s = c.syslog.unwrap();
        assert_eq!((s.udp.unwrap().port(), s.tcp.unwrap().port(), s.source.as_str(), s.key.as_str()), (514, 6514, "syslog", "vgk_a_b"));
        let n = c.snmp.unwrap();
        assert_eq!((n.udp.unwrap().port(), n.tcp, n.source.as_str(), n.key.as_str()), (162, None, "rede", "vgk_c_d"));
        // o mínimo: um destino, uma pasta e uma entrada
        let c = parse("vigia=http://127.0.0.1:8080\ndir=/tmp/q\nsnmp.udp=127.0.0.1:1162\nsnmp.key=k", &no_files).unwrap();
        assert_eq!((c.name.as_str(), c.queue_bytes, c.syslog_min, c.syslog), ("coletor", 256 << 20, 4, None));
    }

    #[test]
    fn says_what_is_wrong() {
        let base = "vigia = https://v\ndir = /q\n";
        for (text, want) in [
            ("dir = /q\nsnmp.udp = 0.0.0.0:162\nsnmp.key = k", "`vigia` is required"),
            ("vigia = v.acme.com\ndir = /q\nsnmp.udp = 0.0.0.0:162\nsnmp.key = k", "starting with https://"),
            ("vigia = https://v\nsnmp.udp = 0.0.0.0:162\nsnmp.key = k", "`dir` is required"),
            (base, "nothing to listen to"),
            (&format!("{base}syslog.udp = 514\nsyslog.key = k"), "is not an address"),
            (&format!("{base}syslog.udp = 0.0.0.0:514"), "`syslog.key` is required"),
            (&format!("{base}syslog.udp = 0.0.0.0:514\nsyslog.key = k\nsyslog.key_file = f"), "give one of them"),
            (&format!("{base}syslog.udp = 0.0.0.0:514\nsyslog.key_file = /nope"), "could not be read"),
            (&format!("{base}syslog.udp = 0.0.0.0:514\nsyslog.key = k\nsyslog.min_severity = loud"), "is not a severity"),
            (&format!("{base}syslog.udp = 0.0.0.0:514\nsyslog.key = k\nsyslog.source = a/b"), "is not the name of a source"),
            (&format!("{base}syslog.udp = 0.0.0.0:514\nsyslog.key = k\nqueue.max_mb = lots"), "is not a number of megabytes"),
            (&format!("{base}snmp.tcp = 0.0.0.0:162"), "is not a setting"),
            (&format!("{base}colour = blue"), "line 3: `colour` is not a setting"),
            (&format!("{base}name = a\nname = b"), "`name` is set twice"),
            (&format!("{base}just words"), "expected `name = value`"),
        ] {
            match parse(text, &no_files) {
                Err(Invalid(said)) => assert!(said.contains(want), "{text:?}: said {said:?}, want {want:?}"),
                Ok(c) => panic!("{text:?} was taken: {c:?}"),
            }
        }
    }
}
