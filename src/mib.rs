//! MIBs: lê os arquivos de MIB de um diretório e tira deles o nome de cada notificação.
//!
//! Não é um compilador de MIB. Lê o que basta: as definições que dão a um nome um lugar na
//! árvore (`nome ... ::= { pai número }`) e quais delas são notificações (`NOTIFICATION-TYPE`,
//! e as `TRAP-TYPE` da versão 1). O que não entende, pula: um arquivo torto não derruba nada.

use std::collections::HashMap;

#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Notification {
    pub oid: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Word(String),
    Number(u64),
    Open,
    Close,
    Assign,
    Other,
}

fn tokens(text: &str) -> Vec<Token> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        match c {
            // Um comentário vai de "--" até o fim da linha, ou até o próximo "--".
            b'-' if bytes.get(i + 1) == Some(&b'-') => {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' && !(bytes[i] == b'-' && bytes.get(i + 1) == Some(&b'-')) {
                    i += 1;
                }
                if i < bytes.len() && bytes[i] == b'-' {
                    i += 2;
                }
                continue;
            }
            b'"' => {
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    i += 1;
                }
            }
            b'{' => out.push(Token::Open),
            b'}' => out.push(Token::Close),
            b':' if bytes[i..].starts_with(b"::=") => {
                out.push(Token::Assign);
                i += 2;
            }
            c if c.is_ascii_digit() => {
                let start = i;
                while i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit() {
                    i += 1;
                }
                out.push(text[start..=i].parse().map(Token::Number).unwrap_or(Token::Other));
            }
            c if c.is_ascii_alphabetic() => {
                let start = i;
                while i + 1 < bytes.len() && (bytes[i + 1].is_ascii_alphanumeric() || bytes[i + 1] == b'-' || bytes[i + 1] == b'_') && !(bytes[i + 1] == b'-' && bytes.get(i + 2) == Some(&b'-')) {
                    i += 1;
                }
                out.push(Token::Word(text[start..=i].to_string()));
            }
            c if c.is_ascii_whitespace() => {}
            _ => out.push(Token::Other),
        }
        i += 1;
    }
    out
}

/// O que um nome é na árvore: de quem pende, e por quais números.
struct Node {
    parent: String,
    path: Vec<u64>,
}

const KINDS: [&str; 10] = ["OBJECT-TYPE", "MODULE-IDENTITY", "NOTIFICATION-TYPE", "OBJECT-IDENTITY", "NOTIFICATION-GROUP", "OBJECT-GROUP", "MODULE-COMPLIANCE", "AGENT-CAPABILITIES", "TRAP-TYPE", "OBJECT"];

/// As raízes que toda MIB supõe, sem que estejam definidas em arquivo nenhum.
fn roots() -> HashMap<String, String> {
    [
        ("ccitt", "0"), ("iso", "1"), ("joint-iso-ccitt", "2"), ("org", "1.3"), ("dod", "1.3.6"), ("internet", "1.3.6.1"), ("directory", "1.3.6.1.1"), ("mgmt", "1.3.6.1.2"), ("mib-2", "1.3.6.1.2.1"),
        ("transmission", "1.3.6.1.2.1.10"), ("experimental", "1.3.6.1.3"), ("private", "1.3.6.1.4"), ("enterprises", "1.3.6.1.4.1"), ("security", "1.3.6.1.5"), ("snmpV2", "1.3.6.1.6"),
        ("snmpDomains", "1.3.6.1.6.1"), ("snmpProxys", "1.3.6.1.6.2"), ("snmpModules", "1.3.6.1.6.3"), ("zeroDotZero", "0.0"),
    ]
    .into_iter()
    .map(|(a, b)| (a.to_string(), b.to_string()))
    .collect()
}

/// Lê `{ pai nome(n) n ... }` a partir da chave de abertura.
fn braces(toks: &[Token], mut i: usize) -> Option<(String, Vec<u64>, usize)> {
    let mut parent = None;
    let mut path = Vec::new();
    i += 1;
    while i < toks.len() {
        match &toks[i] {
            Token::Close => break,
            Token::Word(w) if parent.is_none() && path.is_empty() => parent = Some(w.clone()),
            Token::Number(n) => path.push(*n),
            // nome(n): o nome é enfeite, o número é o que vale
            Token::Word(_) | Token::Other => {}
            _ => return None,
        }
        i += 1;
    }
    if i >= toks.len() || path.is_empty() || path.len() > 32 {
        return None;
    }
    // Um caminho que começa por número não pende de nome nenhum.
    Some((parent.unwrap_or_default(), path, i))
}

/// Os objetos das MIBs: o nome de cada variável que uma trap carrega e, onde o valor é um
/// número com significado (`ifOperStatus`: 1 é `up`, 2 é `down`), o que cada número quer dizer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Objects(HashMap<String, (String, Vec<(i64, String)>)>);

impl Objects {
    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn insert(&mut self, oid: &str, name: &str, values: &[(i64, &str)]) {
        self.0.insert(oid.to_string(), (name.to_string(), values.iter().map(|(n, v)| (*n, v.to_string())).collect()));
    }

    /// O nome de uma variável, com a instância que a trap deu (`ifOperStatus.7`), e o que os
    /// números dela querem dizer. A variável vem com a instância no fim do OID: procura-se
    /// tirando números do fim, até achar o objeto.
    pub fn name(&self, oid: &str) -> Option<(String, &[(i64, String)])> {
        let mut end = oid.len();
        for _ in 0..24 {
            if let Some((name, values)) = self.0.get(&oid[..end]) {
                return Some((format!("{name}{}", &oid[end..]), values));
            }
            end = oid[..end].rfind('.')?;
        }
        None
    }
}

/// O que se tira das MIBs: as notificações e os objetos.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Catalog {
    pub notifications: Vec<Notification>,
    pub objects: Objects,
}

/// Lê `{ up(1), down(2) }` a partir da chave de abertura: os números e o que querem dizer.
fn enumeration(toks: &[Token], mut i: usize) -> (Vec<(i64, String)>, usize) {
    let mut out = Vec::new();
    i += 1;
    while i < toks.len() && toks[i] != Token::Close {
        if let (Token::Word(w), Some(Token::Other), Some(Token::Number(n))) = (&toks[i], toks.get(i + 1), toks.get(i + 2)) {
            if out.len() < 512 {
                out.push((*n as i64, w.clone()));
            }
            i += 2;
        }
        i += 1;
    }
    (out, i)
}

/// As notificações definidas nos textos de MIB dados, com o OID de cada uma.
pub fn notifications(texts: &[String]) -> Vec<Notification> {
    read(texts).notifications
}

/// As notificações e os objetos definidos nos textos de MIB dados. A ordem dos arquivos não
/// importa: os nomes são resolvidos depois de todos lidos.
pub fn read(texts: &[String]) -> Catalog {
    // O tipo de um objeto: os números ditos ali mesmo, ou o nome de um tipo definido à parte.
    enum Syntax {
        Values(Vec<(i64, String)>),
        Named(String),
    }
    let mut objects: Vec<(String, Option<Syntax>)> = Vec::new();
    let mut types: HashMap<String, Vec<(i64, String)>> = HashMap::new();
    let mut nodes: HashMap<String, Node> = HashMap::new();
    let mut found: Vec<(String, Option<(String, u64)>)> = Vec::new(); // nome, e para TRAP-TYPE: (enterprise, número)
    for text in texts {
        let toks = tokens(text);
        let mut current: Option<(String, &str)> = None;
        let mut enterprise: Option<String> = None;
        let mut syntax: Option<Syntax> = None;
        // Um tipo sendo definido (`IfOperStatus ::= TEXTUAL-CONVENTION ... SYNTAX INTEGER { ... }`).
        let mut defining: Option<String> = None;
        let mut i = 0;
        while i < toks.len() {
            match &toks[i] {
                Token::Word(w) if w == "SYNTAX" => {
                    let values = match (toks.get(i + 1), toks.get(i + 2)) {
                        (Some(Token::Word(_)), Some(Token::Open)) => {
                            let (values, end) = enumeration(&toks, i + 2);
                            i = end;
                            Some(Syntax::Values(values))
                        }
                        (Some(Token::Word(t)), _) => Some(Syntax::Named(t.clone())),
                        _ => None,
                    };
                    match (&current, defining.take(), values) {
                        (Some((_, "OBJECT-TYPE")), _, v) => syntax = v,
                        (None, Some(name), Some(Syntax::Values(v))) if !v.is_empty() => {
                            types.insert(name, v);
                        }
                        _ => {}
                    }
                }
                // Um tipo: `Nome ::= TEXTUAL-CONVENTION`, ou `Nome ::= INTEGER { ... }` direto.
                Token::Word(w) if current.is_none() && w.starts_with(|c: char| c.is_ascii_uppercase()) && toks.get(i + 1) == Some(&Token::Assign) => {
                    match (toks.get(i + 2), toks.get(i + 3)) {
                        (Some(Token::Word(t)), _) if t == "TEXTUAL-CONVENTION" => defining = Some(w.clone()),
                        (Some(Token::Word(_)), Some(Token::Open)) => {
                            let (values, end) = enumeration(&toks, i + 3);
                            if !values.is_empty() {
                                types.insert(w.clone(), values);
                            }
                            i = end;
                        }
                        _ => {}
                    }
                }
                Token::Word(w) if w.starts_with(|c: char| c.is_ascii_lowercase()) => {
                    if let Some(Token::Word(next)) = toks.get(i + 1) {
                        if let Some(kind) = KINDS.iter().find(|k| *k == next) {
                            // "OBJECT" só vale seguido de "IDENTIFIER".
                            if *kind != "OBJECT" || matches!(toks.get(i + 2), Some(Token::Word(t)) if t == "IDENTIFIER") {
                                current = Some((w.clone(), kind));
                                enterprise = None;
                                syntax = None;
                            }
                        }
                    }
                }
                Token::Word(w) if w == "ENTERPRISE" => {
                    if let Some(Token::Word(e)) = toks.get(i + 1) {
                        enterprise = Some(e.clone());
                    }
                }
                Token::Assign => {
                    if let Some((name, kind)) = current.take() {
                        match (toks.get(i + 1), kind) {
                            (Some(Token::Open), _) => {
                                if let Some((parent, path, end)) = braces(&toks, i + 1) {
                                    if kind == "NOTIFICATION-TYPE" {
                                        found.push((name.clone(), None));
                                    }
                                    if kind == "OBJECT-TYPE" {
                                        objects.push((name.clone(), syntax.take()));
                                    }
                                    nodes.insert(name, Node { parent, path });
                                    i = end;
                                }
                            }
                            // A trap da versão 1 é um número sob a empresa: empresa.0.número.
                            (Some(Token::Number(n)), "TRAP-TYPE") => {
                                if let Some(e) = enterprise.take() {
                                    found.push((name, Some((e, *n))));
                                }
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }
    let roots = roots();
    // O OID de um nome: o do pai, seguido do caminho. Com limite, para um ciclo não girar para sempre.
    fn resolve(name: &str, nodes: &HashMap<String, Node>, roots: &HashMap<String, String>, depth: u8) -> Option<String> {
        if let Some(oid) = roots.get(name) {
            return Some(oid.clone());
        }
        if depth > 40 {
            return None;
        }
        let node = nodes.get(name)?;
        let path = node.path.iter().map(u64::to_string).collect::<Vec<_>>().join(".");
        if node.parent.is_empty() {
            return Some(path);
        }
        Some(format!("{}.{}", resolve(&node.parent, nodes, roots, depth + 1)?, path))
    }
    let mut out: Vec<Notification> = found
        .into_iter()
        .filter_map(|(name, trap)| {
            let oid = match trap {
                None => resolve(&name, &nodes, &roots, 0)?,
                Some((enterprise, n)) => format!("{}.0.{n}", resolve(&enterprise, &nodes, &roots, 0)?),
            };
            Some(Notification { oid, name })
        })
        .collect();
    out.sort_by(|a, b| a.oid.cmp(&b.oid).then(a.name.cmp(&b.name)));
    out.dedup();
    let mut named = Objects::default();
    for (name, syntax) in objects {
        let Some(oid) = resolve(&name, &nodes, &roots, 0) else { continue };
        let values = match syntax {
            Some(Syntax::Values(v)) => v,
            Some(Syntax::Named(t)) => types.get(&t).cloned().unwrap_or_default(),
            None => Vec::new(),
        };
        named.0.insert(oid, (name, values));
    }
    Catalog { notifications: out, objects: named }
}

/// As terminações que dizem que uma notificação é a volta de outra, e as que só dizem a ida.
const RECOVERY: [&str; 9] = ["Up", "Clear", "Cleared", "Ok", "OK", "Normal", "Recovered", "Restored", "Resolved"];
const PROBLEM: [&str; 10] = ["Down", "Raise", "Raised", "Set", "Fail", "Failed", "Failure", "Alarm", "Fault", "Exceeded"];

/// O que o nome de uma notificação sugere: o que alerta, e se é a ida ou a volta.
///
/// É um palpite pelo nome (`bgpPeerDown` e `bgpPeerUp` falam do mesmo `bgpPeer`), e erra
/// quando o fabricante não segue esse costume: o arquivo de nomes corrige caso a caso.
pub fn reading(name: &str) -> (String, &'static str) {
    for suffix in RECOVERY {
        if let Some(stem) = name.strip_suffix(suffix).filter(|s| !s.is_empty()) {
            return (stem.to_string(), "recovered");
        }
    }
    for suffix in PROBLEM {
        if let Some(stem) = name.strip_suffix(suffix).filter(|s| !s.is_empty()) {
            return (stem.to_string(), "triggered");
        }
    }
    (name.to_string(), "triggered")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_objects_and_what_their_numbers_mean() {
        let text = r#"
            ACME-MIB DEFINITIONS ::= BEGIN
            acme OBJECT IDENTIFIER ::= { enterprises 99999 }
            AcmeState ::= TEXTUAL-CONVENTION
                STATUS current
                DESCRIPTION "the state { of(9) } a thing"
                SYNTAX INTEGER { ok(1), failed(2) }
            AcmeLevel ::= INTEGER { low(1), high(2) }
            acmeFanTable OBJECT-TYPE SYNTAX SEQUENCE OF AcmeFanEntry MAX-ACCESS not-accessible STATUS current DESCRIPTION "fans" ::= { acme 1 }
            acmeFanStatus OBJECT-TYPE
                SYNTAX INTEGER { up(1), down(2), -- commented(3)
                                 testing(3) }
                MAX-ACCESS read-only STATUS current DESCRIPTION "x" ::= { acmeFanTable 1 4 }
            acmeFanState OBJECT-TYPE SYNTAX AcmeState MAX-ACCESS read-only STATUS current DESCRIPTION "x" ::= { acmeFanTable 1 5 }
            acmeFanLevel OBJECT-TYPE SYNTAX AcmeLevel MAX-ACCESS read-only STATUS current DESCRIPTION "x" ::= { acmeFanTable 1 6 }
            acmeFanName OBJECT-TYPE SYNTAX DisplayString (SIZE (0..255)) MAX-ACCESS read-only STATUS current DESCRIPTION "x" ::= { acmeFanTable 1 2 }
            acmeFanDown NOTIFICATION-TYPE OBJECTS { acmeFanStatus } STATUS current DESCRIPTION "x" ::= { acme 0 1 }
            END"#;
        let catalog = read(&[text.to_string()]);
        assert_eq!(catalog.notifications, vec![Notification { oid: "1.3.6.1.4.1.99999.0.1".into(), name: "acmeFanDown".into() }]);
        let o = &catalog.objects;
        assert_eq!(o.len(), 5);
        let (name, values) = o.name("1.3.6.1.4.1.99999.1.1.4.7").unwrap();
        assert_eq!((name.as_str(), values), ("acmeFanStatus.7", &[(1, "up".to_string()), (2, "down".to_string()), (3, "testing".to_string())][..]));
        assert_eq!(o.name("1.3.6.1.4.1.99999.1.1.5.7.2").unwrap(), ("acmeFanState.7.2".to_string(), &[(1, "ok".to_string()), (2, "failed".to_string())][..]));
        assert_eq!(o.name("1.3.6.1.4.1.99999.1.1.6").unwrap().1.len(), 2);
        assert_eq!(o.name("1.3.6.1.4.1.99999.1.1.2.1").unwrap(), ("acmeFanName.1".to_string(), &[][..]));
        assert_eq!(o.name("1.3.6.1.4.1.99998.1"), None);
        assert_eq!(o.name("nothing"), None);
    }

    const ACME: &str = r#"
ACME-MIB DEFINITIONS ::= BEGIN
IMPORTS enterprises, NOTIFICATION-TYPE FROM SNMPv2-SMI;   -- um comentário -- acmeNada OBJECT IDENTIFIER ::= { enterprises 1 }
acme MODULE-IDENTITY
    LAST-UPDATED "202612040000Z"
    DESCRIPTION "Tem ::= { enterprises 9 } dentro de aspas, que não vale"
    ::= { enterprises 99999 }
acmeTraps      OBJECT IDENTIFIER ::= { acme 0 }
acmeObjects    OBJECT IDENTIFIER ::= { acme products(2) 7 }
AcmeState ::= TEXTUAL-CONVENTION STATUS current SYNTAX INTEGER { up(1), down(2) }
acmeFanStatus OBJECT-TYPE
    SYNTAX INTEGER { ok(1), failed(2) }
    MAX-ACCESS read-only
    ::= { acmeObjects 1 }
acmeFanFailed NOTIFICATION-TYPE
    OBJECTS { acmeFanStatus }
    STATUS current
    DESCRIPTION "A fan failed."
    ::= { acmeTraps 1 }
acmeFanOk NOTIFICATION-TYPE
    STATUS current
    ::= { acmeTraps 2 }
END
"#;

    const OLD: &str = r#"
OLD-MIB DEFINITIONS ::= BEGIN
oldCo OBJECT IDENTIFIER ::= { iso org(3) dod(6) internet(1) private(4) enterprises(1) 4242 }
oldLinkLost TRAP-TYPE
    ENTERPRISE oldCo
    VARIABLES { ifIndex }
    DESCRIPTION "v1"
    ::= 7
lost NOTIFICATION-TYPE ::= { nowhere 1 }
loopA OBJECT IDENTIFIER ::= { loopB 1 }
loopB OBJECT IDENTIFIER ::= { loopA 1 }
looped NOTIFICATION-TYPE ::= { loopA 5 }
END
"#;

    #[test]
    fn finds_the_notifications_and_where_they_hang() {
        let got = notifications(&[OLD.to_string(), ACME.to_string()]);
        assert_eq!(
            got,
            vec![
                Notification { oid: "1.3.6.1.4.1.4242.0.7".into(), name: "oldLinkLost".into() },
                Notification { oid: "1.3.6.1.4.1.99999.0.1".into(), name: "acmeFanFailed".into() },
                Notification { oid: "1.3.6.1.4.1.99999.0.2".into(), name: "acmeFanOk".into() },
            ],
            "the one under an unknown parent and the one in a loop are left out"
        );
        // o que não é MIB não quebra nada
        for junk in ["", "::= ::= {", "{ { { 1 2 3", "x OBJECT IDENTIFIER ::= {", "\"never closes", "-- só comentário", "a NOTIFICATION-TYPE ::= { }"] {
            assert!(notifications(&[junk.to_string()]).is_empty(), "{junk:?}");
        }
    }

    #[test]
    fn guesses_the_object_and_the_state_from_the_name() {
        assert_eq!(reading("acmeFanFailed"), ("acmeFan".into(), "triggered"));
        assert_eq!(reading("acmeFanOk"), ("acmeFan".into(), "recovered"));
        assert_eq!(reading("bgpPeerDown").0, reading("bgpPeerUp").0);
        assert_eq!(reading("linkUp"), ("link".into(), "recovered"));
        assert_eq!(reading("coldStart"), ("coldStart".into(), "triggered"));
        assert_eq!(reading("Up"), ("Up".into(), "triggered"), "a name that is only the ending is not split");
    }

    /// Contra as MIBs de verdade que o net-snmp instala, onde houver.
    #[test]
    fn reads_the_real_mibs_of_this_machine() {
        let dir = std::path::Path::new("/usr/share/snmp/mibs");
        // Algumas distribuições têm o diretório quase vazio, sem as MIBs das RFCs.
        if !dir.join("IF-MIB.txt").exists() || !dir.join("SNMPv2-MIB.txt").exists() {
            eprintln!("skipped: the standard MIBs are not in /usr/share/snmp/mibs");
            return;
        }
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        let texts: Vec<String> = entries.flatten().filter_map(|e| std::fs::read(e.path()).ok()).map(|b| String::from_utf8_lossy(&b).into_owned()).collect();
        let got = notifications(&texts);
        let oid_of = |name: &str| got.iter().find(|n| n.name == name).map(|n| n.oid.as_str());
        // Valores que as RFCs fixam, e que não dependem de quem escreveu este código.
        assert_eq!(oid_of("linkDown"), Some("1.3.6.1.6.3.1.1.5.3"));
        assert_eq!(oid_of("linkUp"), Some("1.3.6.1.6.3.1.1.5.4"));
        assert_eq!(oid_of("coldStart"), Some("1.3.6.1.6.3.1.1.5.1"));
        assert_eq!(oid_of("authenticationFailure"), Some("1.3.6.1.6.3.1.1.5.5"));
        if texts.iter().any(|t| t.contains("RMON-MIB DEFINITIONS")) {
            assert_eq!(oid_of("risingAlarm"), Some("1.3.6.1.2.1.16.0.1"));
        }
        assert!(got.len() >= 10, "only {} notifications found", got.len());
        // nenhum OID sai torto
        assert!(got.iter().all(|n| n.oid.split('.').all(|p| p.parse::<u64>().is_ok())));
    }
}
