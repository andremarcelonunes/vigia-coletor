//! Traps e INFORMs SNMP v1, v2c e v3: decodifica o BER de um datagrama e devolve o que ele
//! diz, com a resposta a mandar quando ele espera uma.
//!
//! Tudo aqui lê bytes vindos da rede, de quem quer que os mande. Cada comprimento é
//! conferido contra o que de fato chegou, a profundidade é limitada, e o que não se entende
//! é um erro, nunca uma leitura fora do datagrama.

use crate::usm::User;

#[derive(Debug, PartialEq, Eq)]
pub enum Value {
    Int(i64),
    Uint(u64),
    Text(String),
    /// Bytes que não são texto, em hexadecimal.
    Bytes(String),
    Oid(String),
    Ip(String),
    Null,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Trap {
    /// "1", "2c" ou "3".
    pub version: &'static str,
    /// O que aconteceu, como um OID: o da v2c, ou o equivalente de uma trap v1 (RFC 3584).
    pub trap_oid: String,
    /// Só na v1: quem a fabricou, e o endereço que o agente diz ter.
    pub enterprise: Option<String>,
    pub agent: Option<String>,
    pub uptime: Option<u64>,
    pub vars: Vec<(String, Value)>,
    /// Um INFORM espera resposta: é o datagrama a devolver a quem o mandou.
    pub reply: Option<Vec<u8>>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Malformed(pub &'static str);

const SEQUENCE: u8 = 0x30;
const SYS_UPTIME: &str = "1.3.6.1.2.1.1.3.0";
const SNMP_TRAP_OID: &str = "1.3.6.1.6.3.1.1.4.1.0";

/// Um leitor sobre um pedaço do datagrama.
struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    fn done(&self) -> bool {
        self.data.is_empty()
    }

    /// O próximo elemento: a etiqueta e o conteúdo.
    fn next(&mut self) -> Result<(u8, &'a [u8]), Malformed> {
        let (&tag, rest) = self.data.split_first().ok_or(Malformed("truncated"))?;
        if tag & 0x1f == 0x1f {
            return Err(Malformed("a tag in several bytes"));
        }
        let (&first, rest) = rest.split_first().ok_or(Malformed("truncated"))?;
        let (len, rest) = if first < 0x80 {
            (first as usize, rest)
        } else {
            let n = (first & 0x7f) as usize;
            if n == 0 || n > 4 || rest.len() < n {
                return Err(Malformed("a length that cannot be read"));
            }
            (rest[..n].iter().fold(0usize, |acc, b| (acc << 8) | *b as usize), &rest[n..])
        };
        if len > rest.len() {
            return Err(Malformed("a length longer than the datagram"));
        }
        let (content, rest) = rest.split_at(len);
        self.data = rest;
        Ok((tag, content))
    }

    fn expect(&mut self, tag: u8, what: &'static str) -> Result<&'a [u8], Malformed> {
        match self.next()? {
            (t, content) if t == tag => Ok(content),
            _ => Err(Malformed(what)),
        }
    }
}

fn integer(content: &[u8]) -> Result<i64, Malformed> {
    if content.is_empty() || content.len() > 8 {
        return Err(Malformed("an integer of no size, or too large"));
    }
    let negative = content[0] & 0x80 != 0;
    Ok(content.iter().fold(if negative { -1i64 } else { 0 }, |acc, b| (acc << 8) | *b as i64))
}

fn unsigned(content: &[u8]) -> Result<u64, Malformed> {
    // Um zero à frente evita que o número pareça negativo: até nove bytes.
    let content = if content.len() > 1 && content[0] == 0 { &content[1..] } else { content };
    if content.is_empty() || content.len() > 8 {
        return Err(Malformed("a counter of no size, or too large"));
    }
    Ok(content.iter().fold(0u64, |acc, b| (acc << 8) | *b as u64))
}

fn oid(content: &[u8]) -> Result<String, Malformed> {
    if content.is_empty() || content.len() > 128 {
        return Err(Malformed("an OID of no size, or too long"));
    }
    let mut parts: Vec<u64> = Vec::new();
    let mut value: u64 = 0;
    for (i, b) in content.iter().enumerate() {
        if value > (u64::MAX >> 7) {
            return Err(Malformed("an OID with a number too large"));
        }
        value = (value << 7) | (*b & 0x7f) as u64;
        if b & 0x80 == 0 {
            if parts.is_empty() {
                // Os dois primeiros números vêm juntos num só.
                let first = if value < 40 { 0 } else if value < 80 { 1 } else { 2 };
                parts.push(first);
                parts.push(value - first * 40);
            } else {
                parts.push(value);
            }
            value = 0;
        } else if i == content.len() - 1 {
            return Err(Malformed("an OID cut short"));
        }
    }
    Ok(parts.iter().map(u64::to_string).collect::<Vec<_>>().join("."))
}

fn ip(content: &[u8]) -> Result<String, Malformed> {
    match content {
        [a, b, c, d] => Ok(format!("{a}.{b}.{c}.{d}")),
        _ => Err(Malformed("an address that is not four bytes")),
    }
}

fn hex(content: &[u8]) -> String {
    content.iter().map(|b| format!("{b:02x}")).collect()
}

fn value(tag: u8, content: &[u8]) -> Result<Value, Malformed> {
    Ok(match tag {
        0x02 => Value::Int(integer(content)?),
        0x04 => match std::str::from_utf8(content) {
            // Um texto é o que se pode ler: sem caracteres de controle, a não ser os de espaço.
            Ok(s) if !s.chars().any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t')) => Value::Text(s.to_string()),
            _ => Value::Bytes(hex(content)),
        },
        0x05 | 0x80 | 0x81 | 0x82 => Value::Null,
        0x06 => Value::Oid(oid(content)?),
        0x40 => Value::Ip(ip(content)?),
        0x41 | 0x42 | 0x43 | 0x46 | 0x47 => Value::Uint(unsigned(content)?),
        0x44 => Value::Bytes(hex(content)),
        _ => return Err(Malformed("a value of a kind that is not known")),
    })
}

fn varbinds(content: &[u8]) -> Result<Vec<(String, Value)>, Malformed> {
    let mut list = Reader { data: content };
    let mut out = Vec::new();
    while !list.done() {
        if out.len() == 256 {
            return Err(Malformed("more variables than a trap carries"));
        }
        let mut one = Reader { data: list.expect(SEQUENCE, "a variable that is not a sequence")? };
        let name = oid(one.expect(0x06, "a variable with no name")?)?;
        let (tag, content) = one.next()?;
        out.push((name, value(tag, content)?));
    }
    Ok(out)
}

/// O que uma notificação (v2c ou v3) diz: o que é, há quanto tempo o equipamento está no ar, e as variáveis.
fn notification(pdu: &mut Reader) -> Result<(String, Option<u64>, Vec<(String, Value)>), Malformed> {
    pdu.expect(0x02, "a notification with no request id")?;
    pdu.expect(0x02, "a notification with no error status")?;
    pdu.expect(0x02, "a notification with no error index")?;
    let mut vars = varbinds(pdu.expect(SEQUENCE, "a notification with no variables")?)?;
    let mut uptime = None;
    let mut trap_oid = None;
    vars.retain(|(name, v)| match (name.as_str(), v) {
        (SYS_UPTIME, Value::Uint(t)) => {
            uptime = Some(*t);
            false
        }
        (SNMP_TRAP_OID, Value::Oid(o)) => {
            trap_oid = Some(o.clone());
            false
        }
        _ => true,
    });
    Ok((trap_oid.ok_or(Malformed("a notification that does not say what it is"))?, uptime, vars))
}

/// O coletor como autoridade de SNMP v3: quem recebe um INFORM é quem dá o identificador e o
/// relógio da conversa (RFC 3414). `unique` nunca se repete enquanto o coletor está no ar.
#[derive(Debug, Clone, Copy)]
pub struct Authority<'a> {
    pub id: &'a [u8],
    pub boots: u32,
    pub time: u32,
    pub unique: u64,
}

/// O que um datagrama pede do coletor.
#[derive(Debug, PartialEq, Eq)]
pub enum Got {
    /// Uma notificação, a guardar; e, se foi um INFORM, com a resposta a mandar.
    Trap(Trap),
    /// Só uma resposta a mandar: quem vai enviar um INFORM pergunta antes quem o coletor é,
    /// e é corrigido quando o relógio dele está fora.
    Reply(Vec<u8>),
}

fn ber(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match content.len() {
        n if n < 0x80 => out.push(n as u8),
        n if n < 0x100 => out.extend([0x81, n as u8]),
        n => out.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend(content);
    out
}

fn ber_uint(tag: u8, n: u64) -> Vec<u8> {
    let bytes = n.to_be_bytes();
    let first = bytes.iter().position(|b| *b != 0).unwrap_or(7);
    // Um zero à frente quando o primeiro bit está ligado: o número é positivo.
    let mut content = if bytes[first] & 0x80 != 0 { vec![0] } else { Vec::new() };
    content.extend(&bytes[first..]);
    ber(tag, &content)
}

pub(crate) fn poll_oid(parts: &[u32]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for mut part in std::iter::once(parts[0] * 40 + parts[1]).chain(parts[2..].iter().copied()) {
        let mut encoded = [0; 5];
        let mut position = 4;
        encoded[position] = (part & 127) as u8;
        part >>= 7;
        while part != 0 {
            position -= 1;
            encoded[position] = (part & 127) as u8 | 128;
            part >>= 7;
        }
        bytes.extend_from_slice(&encoded[position..]);
    }
    bytes
}

pub(crate) fn poll_packet(community: &str, kind: u8, id: u32, count: u8, variables: &[u8]) -> Vec<u8> {
    let mut pdu = ber_uint(2, id as u64);
    pdu.extend(ber_uint(2, 0));
    pdu.extend(ber_uint(2, count as u64));
    pdu.extend(ber(SEQUENCE, variables));
    let mut message = ber_uint(2, 1);
    message.extend(ber(4, community.as_bytes()));
    message.extend(ber(kind, &pdu));
    ber(SEQUENCE, &message)
}

pub(crate) fn poll_request(community: &str, id: u32, bulk: u8, oids: &[&[u32]]) -> Vec<u8> {
    let mut list = Vec::new();
    for parts in oids {
        let mut binding = ber(6, &poll_oid(parts));
        binding.extend([5, 0]);
        list.extend(ber(SEQUENCE, &binding));
    }
    poll_packet(community, if bulk == 0 { 0xa0 } else { 0xa5 }, id, bulk, &list)
}

pub(crate) fn poll_response(packet: &[u8], community: &str, id: u32) -> Result<Vec<(String, Value)>, Malformed> {
    let invalid = Malformed("unexpected SNMP poll response");
    let mut outer = Reader { data: packet };
    let mut message = Reader { data: outer.expect(SEQUENCE, invalid.0)? };
    if !outer.done() || integer(message.expect(2, invalid.0)?)? != 1 ||
        message.expect(4, invalid.0)? != community.as_bytes() {
        return Err(invalid);
    }
    let mut pdu = Reader { data: message.expect(0xa2, invalid.0)? };
    if !message.done() || integer(pdu.expect(2, invalid.0)?)? != id as i64 ||
        integer(pdu.expect(2, invalid.0)?)? != 0 || integer(pdu.expect(2, invalid.0)?)? != 0 {
        return Err(invalid);
    }
    let variables = varbinds(pdu.expect(SEQUENCE, invalid.0)?)?;
    if !pdu.done() {
        return Err(invalid);
    }
    Ok(variables)
}

// usmStatsNotInTimeWindows e usmStatsUnknownEngineIDs, de 1.3.6.1.6.3.15.1.1.
const NOT_IN_TIME_WINDOW: u8 = 2;
const UNKNOWN_ENGINE: u8 = 4;
/// Quanto o relógio de quem manda pode diferir do do coletor, em segundos (RFC 3414, 2.2.3).
const TIME_WINDOW: u64 = 150;
const MAX_REPLY: usize = 60_000;

/// Um relatório: o que a norma manda responder a quem errou o identificador ou o relógio.
fn report(a: &Authority, request: &[u8], which: u8) -> Vec<u8> {
    let var = ber(SEQUENCE, &[ber(0x06, &[0x2b, 6, 1, 6, 3, 15, 1, 1, which, 0]), ber_uint(0x41, a.unique & 0x7fff_ffff)].concat());
    let pdu = ber(0xa8, &[ber(0x02, request), ber(0x02, &[0]), ber(0x02, &[0]), ber(SEQUENCE, &var)].concat());
    ber(SEQUENCE, &[ber(0x04, a.id), ber(0x04, &[]), pdu].concat())
}

/// Monta uma mensagem v3 do coletor, com a segurança do usuário: assinada se `sign`, e
/// cifrada se `encrypt`. `scoped` é o conteúdo, já como sequência.
fn message(id: &[u8], a: &Authority, name: &[u8], user: Option<&User>, sign: bool, encrypt: bool, scoped: Vec<u8>) -> Result<Vec<u8>, Malformed> {
    let (data, salt) = match (encrypt, user) {
        (true, Some(user)) => {
            let (secret, salt) = user.encrypt(a.id, a.boots, a.time, a.unique, &scoped).map_err(Malformed)?;
            (ber(0x04, &secret), salt.to_vec())
        }
        _ => (scoped, Vec::new()),
    };
    let tag_len = match (sign, user.and_then(|u| u.auth.as_ref())) {
        (true, Some((how, _))) => how.tag_len(),
        _ => 0,
    };
    let (tag, salt) = (ber(0x04, &vec![0; tag_len]), ber(0x04, &salt));
    let security = ber(SEQUENCE, &[ber(0x04, a.id), ber_uint(0x02, a.boots as u64), ber_uint(0x02, a.time as u64), ber(0x04, name), tag, salt.clone()].concat());
    let header = ber(SEQUENCE, &[ber(0x02, id), ber_uint(0x02, 65_507), ber(0x04, &[(sign as u8) | (encrypt as u8) << 1]), ber(0x02, &[3])].concat());
    let mut whole = ber(SEQUENCE, &[ber(0x02, &[3]), header, ber(0x04, &security), data.clone()].concat());
    if whole.len() > MAX_REPLY {
        return Err(Malformed("a v3 INFORM too large to answer"));
    }
    if let (true, Some(user)) = (tag_len > 0, user) {
        // A assinatura é sobre a mensagem inteira, com o campo dela ainda zerado; ele fica
        // logo antes do sal e do conteúdo.
        let at = whole.len() - data.len() - salt.len() - tag_len;
        let signature = user.sign(a.id, &whole).ok_or(Malformed("the user has no authentication key"))?;
        whole[at..at + tag_len].copy_from_slice(&signature);
    }
    Ok(whole)
}

/// Uma mensagem v3: confere o usuário, decifra se for o caso, e lê a notificação de dentro.
/// Com `authority`, o coletor também responde a INFORMs: diz quem é a quem pergunta, confere
/// o relógio de quem assina, e devolve a resposta com a mesma segurança.
fn v3(datagram: &[u8], msg: &mut Reader, users: &[User], authority: Option<&Authority>) -> Result<Got, Malformed> {
    let mut global = Reader { data: msg.expect(SEQUENCE, "a v3 message with no header")? };
    let id = global.expect(0x02, "a v3 message with no id")?;
    global.expect(0x02, "a v3 message with no size")?;
    let flags = *global.expect(0x04, "a v3 message with no flags")?.first().ok_or(Malformed("a v3 message with no flags"))?;
    if integer(global.expect(0x02, "a v3 message with no security model")?)? != 3 {
        return Err(Malformed("a v3 message under a security model that is not the user-based one"));
    }
    let (signed, encrypted) = (flags & 1 != 0, flags & 2 != 0);
    let mut outer = Reader { data: msg.expect(0x04, "a v3 message with no security parameters")? };
    let mut security = Reader { data: outer.expect(SEQUENCE, "security parameters that are not a sequence")? };
    let engine = security.expect(0x04, "no engine id")?;
    let boots = unsigned(security.expect(0x02, "no engine boots")?)?;
    let time = unsigned(security.expect(0x02, "no engine time")?)?;
    let name = security.expect(0x04, "no user name")?;
    let tag = security.expect(0x04, "no authentication parameters")?;
    let salt = security.expect(0x04, "no privacy parameters")?;
    // Quem vai mandar um INFORM pergunta primeiro quem o coletor é, com o identificador vazio.
    if let (Some(a), true, false) = (authority, engine.is_empty(), signed) {
        if flags & 4 == 0 {
            return Err(Malformed("a v3 message with no engine id, that asks for no report"));
        }
        // O número do pedido só se lê quando o conteúdo veio às claras.
        let request = Reader { data: msg.data }.expect(SEQUENCE, "").ok().and_then(|scoped| {
            let mut scoped = Reader { data: scoped };
            scoped.next().ok()?;
            scoped.next().ok()?;
            Reader { data: scoped.next().ok()?.1 }.expect(0x02, "").ok()
        });
        return Ok(Got::Reply(message(id, a, name, None, false, false, report(a, request.unwrap_or(&[0]), UNKNOWN_ENGINE))?));
    }
    let ours = authority.filter(|a| a.id == engine);
    let user = users.iter().find(|u| u.name.as_bytes() == name).ok_or(Malformed("a v3 message from a user that is not known"))?;
    // Quem tem senha tem de usá-la: uma mensagem sem assinatura, de um usuário que assina, é recusada.
    if user.auth.is_some() != signed || user.privacy.is_some() != encrypted {
        return Err(Malformed("a v3 message with less security than its user has"));
    }
    if signed {
        // A assinatura é sobre a mensagem inteira, com o próprio campo dela zerado.
        let at = tag.as_ptr() as usize - datagram.as_ptr() as usize;
        let mut zeroed = datagram.to_vec();
        zeroed[at..at + tag.len()].fill(0);
        if !user.authentic(engine, &zeroed, tag) {
            return Err(Malformed("a v3 message whose authentication is wrong"));
        }
        // Dirigida ao coletor e assinada: o relógio tem de ser o dele, ou a mensagem pode
        // ser uma antiga repetida. Quem erra é corrigido, com a resposta assinada.
        if let Some(a) = ours {
            if boots != a.boots as u64 || time.abs_diff(a.time as u64) > TIME_WINDOW {
                return Ok(Got::Reply(message(id, a, name, Some(user), true, false, report(a, &[0], NOT_IN_TIME_WINDOW))?));
            }
        }
    }
    // O que vem dentro: o contexto e a notificação. De um INFORM sai também o conteúdo da resposta.
    let inside = |mut scoped: Reader| -> Result<(Trap, Option<Vec<u8>>), Malformed> {
        let context_engine = scoped.expect(0x04, "no context engine")?;
        let context_name = scoped.expect(0x04, "no context name")?;
        let (kind, content) = scoped.next()?;
        if kind != 0xa7 && kind != 0xa6 {
            return Err(Malformed("a v3 message that is not a trap"));
        }
        // Um INFORM só se responde como autoridade: tem de vir dirigido ao coletor.
        if kind == 0xa6 && ours.is_none() {
            return Err(Malformed(INFORM_V3));
        }
        let (trap_oid, uptime, vars) = notification(&mut Reader { data: content })?;
        // A resposta é o próprio pedido, trocada a etiqueta para a de resposta.
        let answer = (kind == 0xa6).then(|| ber(SEQUENCE, &[ber(0x04, context_engine), ber(0x04, context_name), ber(0xa2, content)].concat()));
        Ok((Trap { version: "3", trap_oid, enterprise: None, agent: None, uptime, vars, reply: None }, answer))
    };
    let (mut trap, answer) = if !encrypted {
        inside(Reader { data: msg.expect(SEQUENCE, "a v3 message with no data")? })?
    } else {
        let data = msg.expect(0x04, "a v3 message that says it is encrypted, and is not")?;
        let plain = user.decrypt(engine, boots as u32, time as u32, salt, data).map_err(Malformed)?;
        // Com a senha errada, o que sai da cifra é ruído, e a leitura dele falha de um jeito
        // qualquer: o que se diz é o que aconteceu, e não onde o ruído deixou de fazer sentido.
        let read = Reader { data: &plain }.expect(SEQUENCE, "").and_then(|scoped| inside(Reader { data: scoped }));
        read.map_err(|e| if e.0 == INFORM_V3 { e } else { Malformed("a v3 message that does not decrypt to a trap: the privacy password may be wrong") })?
    };
    if let (Some(answer), Some(a)) = (answer, ours) {
        trap.reply = Some(message(id, a, name, Some(user), signed, encrypted, answer)?);
    }
    Ok(Got::Trap(trap))
}

const INFORM_V3: &str = "a v3 INFORM that is not addressed to this collector's engine; the sender must ask it who it is first, as the standard says";

/// Lê um datagrama recebido na porta de traps, como autoridade de SNMP v3 se `authority` é
/// dada: é o que deixa responder a INFORMs v3.
pub fn receive(datagram: &[u8], users: &[User], authority: Option<&Authority>) -> Result<Got, Malformed> {
    let mut top = Reader { data: datagram };
    let mut msg = Reader { data: top.expect(SEQUENCE, "not an SNMP message")? };
    if integer(msg.expect(0x02, "a message with no version")?)? == 3 {
        if users.is_empty() {
            return Err(Malformed("SNMP v3, and no user is configured"));
        }
        return v3(datagram, &mut msg, users, authority);
    }
    parse(datagram, users).map(Got::Trap)
}

/// Lê um datagrama recebido na porta de traps. `users` são os usuários de SNMP v3.
pub fn parse(datagram: &[u8], users: &[User]) -> Result<Trap, Malformed> {
    let mut top = Reader { data: datagram };
    let mut msg = Reader { data: top.expect(SEQUENCE, "not an SNMP message")? };
    let version = integer(msg.expect(0x02, "a message with no version")?)?;
    if version == 3 {
        // Sem autoridade, só traps: um INFORM v3 é recusado.
        return match receive(datagram, users, None)? {
            Got::Trap(trap) => Ok(trap),
            Got::Reply(_) => Err(Malformed("a v3 message that is not a trap")),
        };
    }
    msg.expect(0x04, "a message with no community")?;
    let pdu_at = datagram.len() - msg.data.len() - top.data.len();
    let (tag, content) = msg.next()?;
    let mut pdu = Reader { data: content };
    match (version, tag) {
        (0, 0xa4) => {
            let enterprise = oid(pdu.expect(0x06, "a v1 trap with no enterprise")?)?;
            let agent = ip(pdu.expect(0x40, "a v1 trap with no agent address")?)?;
            let generic = integer(pdu.expect(0x02, "a v1 trap with no generic type")?)?;
            let specific = integer(pdu.expect(0x02, "a v1 trap with no specific type")?)?;
            let uptime = unsigned(pdu.expect(0x43, "a v1 trap with no time")?)?;
            let vars = varbinds(pdu.expect(SEQUENCE, "a v1 trap with no variables")?)?;
            // Como a RFC 3584 traduz uma trap v1 para o OID de uma notificação.
            let trap_oid = match generic {
                0..=5 => format!("1.3.6.1.6.3.1.1.5.{}", generic + 1),
                _ => format!("{enterprise}.0.{specific}"),
            };
            Ok(Trap { version: "1", trap_oid, enterprise: Some(enterprise), agent: Some(agent), uptime: Some(uptime), vars, reply: None })
        }
        (1, 0xa7) | (1, 0xa6) => {
            let (trap_oid, uptime, vars) = notification(&mut pdu)?;
            // Um INFORM é respondido com ele mesmo, trocada a etiqueta para a de resposta.
            let reply = (tag == 0xa6).then(|| {
                let mut copy = datagram.to_vec();
                copy[pdu_at] = 0xa2;
                copy
            });
            Ok(Trap { version: "2c", trap_oid, enterprise: None, agent: None, uptime, vars, reply })
        }
        _ => Err(Malformed("a message that is not a trap")),
    }
}

/// Lê um datagrama v1 ou v2c, para quem não tem usuários de v3.
pub fn parse_one(datagram: &[u8]) -> Result<Trap, Malformed> {
    parse(datagram, &[])
}

/// O nome das notificações que todo equipamento manda (RFC 3418 e 2863), e o que dizem do
/// objeto: o que alerta, e se é a ida ou a volta.
pub fn standard(trap_oid: &str) -> Option<(&'static str, &'static str, &'static str)> {
    Some(match trap_oid {
        "1.3.6.1.6.3.1.1.5.1" => ("coldStart", "start", "triggered"),
        "1.3.6.1.6.3.1.1.5.2" => ("warmStart", "start", "triggered"),
        "1.3.6.1.6.3.1.1.5.3" => ("linkDown", "link", "triggered"),
        "1.3.6.1.6.3.1.1.5.4" => ("linkUp", "link", "recovered"),
        "1.3.6.1.6.3.1.1.5.5" => ("authenticationFailure", "authentication", "triggered"),
        "1.3.6.1.6.3.1.1.5.6" => ("egpNeighborLoss", "egp", "triggered"),
        _ => return None,
    })
}

#[cfg(test)]
pub mod tests {
    use super::*;

    #[test]
    fn poll_checks_the_response_and_preserves_counter64() {
        let counter = [0, 255, 255, 255, 255, 255, 255, 255, 255];
        let oid = "1.3.6.1.2.1.31.1.1.1.6.1026";
        let binding = var(oid, 0x46, &counter);
        let answer = poll_packet("test", 0xa5, 17, 0, &binding);
        assert!(poll_response(&answer, "test", 17).is_err());
        let answer = poll_packet("test", 0xa2, 17, 0, &binding);
        assert_eq!(poll_response(&answer, "test", 17).unwrap(), vec![(oid.into(), Value::Uint(u64::MAX))]);
        assert!(poll_response(&answer, "other", 17).is_err());
        assert!(poll_response(&answer, "test", 18).is_err());
        assert!(poll_response(&answer[..answer.len() - 1], "test", 17).is_err());
    }

    #[test]
    fn getbulk_request_matches_ber_fixture() {
        let packet = poll_request("test", 7, 16, &[&[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 6]]);
        let expected = poll_packet("test", 0xa5, 7, 16, &var("1.3.6.1.2.1.31.1.1.1.6", 5, &[]));
        assert_eq!(packet, expected);
    }

    /// Monta um elemento BER, para os testes escreverem datagramas sem contar bytes à mão.
    pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if content.len() < 0x80 {
            out.push(content.len() as u8);
        } else if content.len() < 0x100 {
            out.extend([0x81, content.len() as u8]);
        } else {
            out.extend([0x82, (content.len() >> 8) as u8, content.len() as u8]);
        }
        out.extend(content);
        out
    }

    pub fn oid_bytes(dotted: &str) -> Vec<u8> {
        let parts: Vec<u64> = dotted.split('.').map(|p| p.parse().unwrap()).collect();
        let mut out = vec![(parts[0] * 40 + parts[1]) as u8];
        for &p in &parts[2..] {
            let mut chunk = vec![(p & 0x7f) as u8];
            let mut rest = p >> 7;
            while rest > 0 {
                chunk.push((rest & 0x7f) as u8 | 0x80);
                rest >>= 7;
            }
            chunk.reverse();
            out.extend(chunk);
        }
        out
    }

    pub fn var(name: &str, tag: u8, content: &[u8]) -> Vec<u8> {
        tlv(SEQUENCE, &[tlv(0x06, &oid_bytes(name)), tlv(tag, content)].concat())
    }

    pub fn v2c(pdu_tag: u8, trap: &str, more: &[Vec<u8>]) -> Vec<u8> {
        let mut vars = vec![var(SYS_UPTIME, 0x43, &[0x01, 0x02, 0x03]), var(SNMP_TRAP_OID, 0x06, &oid_bytes(trap))];
        vars.extend(more.iter().cloned());
        let pdu = [tlv(0x02, &[0x12, 0x34]), tlv(0x02, &[0]), tlv(0x02, &[0]), tlv(SEQUENCE, &vars.concat())].concat();
        tlv(SEQUENCE, &[tlv(0x02, &[1]), tlv(0x04, b"public"), tlv(pdu_tag, &pdu)].concat())
    }

    pub fn v1(enterprise: &str, generic: u8, specific: u8, more: &[Vec<u8>]) -> Vec<u8> {
        let pdu = [tlv(0x06, &oid_bytes(enterprise)), tlv(0x40, &[10, 0, 0, 7]), tlv(0x02, &[generic]), tlv(0x02, &[specific]), tlv(0x43, &[0x2a]), tlv(SEQUENCE, &more.concat())].concat();
        tlv(SEQUENCE, &[tlv(0x02, &[0]), tlv(0x04, b"public"), tlv(0xa4, &pdu)].concat())
    }

    fn parse_none(datagram: &[u8]) -> Result<Trap, Malformed> {
        parse(datagram, &[])
    }

    #[test]
    fn reads_a_v2c_trap() {
        let t = parse_none(&v2c(
            0xa7,
            "1.3.6.1.6.3.1.1.5.3",
            &[
                var("1.3.6.1.2.1.2.2.1.1.3", 0x02, &[3]),
                var("1.3.6.1.2.1.2.2.1.2.3", 0x04, b"GigabitEthernet0/3"),
                var("1.3.6.1.2.1.2.2.1.6.3", 0x04, &[0x00, 0x1b, 0x21, 0xff]),
                var("1.3.6.1.4.1.9.2.1.5", 0x40, &[192, 168, 1, 9]),
                var("1.3.6.1.4.1.9.9.9", 0x46, &[0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
                var("1.3.6.1.4.1.9.9.8", 0x02, &[0xff, 0xfe]),
                var("1.3.6.1.4.1.9.9.7", 0x05, &[]),
            ],
        ))
        .unwrap();
        assert_eq!((t.version, t.trap_oid.as_str(), t.uptime), ("2c", "1.3.6.1.6.3.1.1.5.3", Some(0x010203)));
        assert_eq!((t.enterprise, t.reply), (None, None));
        let got: Vec<_> = t.vars.iter().map(|(n, v)| (n.as_str(), v)).collect();
        assert_eq!(
            got,
            vec![
                ("1.3.6.1.2.1.2.2.1.1.3", &Value::Int(3)),
                ("1.3.6.1.2.1.2.2.1.2.3", &Value::Text("GigabitEthernet0/3".into())),
                ("1.3.6.1.2.1.2.2.1.6.3", &Value::Bytes("001b21ff".into())),
                ("1.3.6.1.4.1.9.2.1.5", &Value::Ip("192.168.1.9".into())),
                ("1.3.6.1.4.1.9.9.9", &Value::Uint(u64::MAX)),
                ("1.3.6.1.4.1.9.9.8", &Value::Int(-2)),
                ("1.3.6.1.4.1.9.9.7", &Value::Null),
            ]
        );
        assert_eq!(standard(&t.trap_oid), Some(("linkDown", "link", "triggered")));
        assert_eq!(standard("1.3.6.1.6.3.1.1.5.4"), Some(("linkUp", "link", "recovered")));
        assert_eq!(standard("1.3.6.1.4.1.9.0.1"), None);
    }

    // Um INFORM v3 como um equipamento o mandaria ao coletor, com o relógio que ele acha que o coletor tem.
    fn inform_v3(user: &User, engine: &[u8], boots: u32, time: u32) -> Vec<u8> {
        let vars = [var(SYS_UPTIME, 0x43, &[0x2a]), var(SNMP_TRAP_OID, 0x06, &oid_bytes("1.3.6.1.6.3.1.1.5.3"))].concat();
        let pdu = tlv(0xa6, &[tlv(0x02, &[0x12, 0x34]), tlv(0x02, &[0]), tlv(0x02, &[0]), tlv(SEQUENCE, &vars)].concat());
        let scoped = tlv(SEQUENCE, &[tlv(0x04, engine), tlv(0x04, b""), pdu].concat());
        let as_sender = Authority { id: engine, boots, time, unique: 99 };
        message(&[0x55], &as_sender, user.name.as_bytes(), Some(user), user.auth.is_some(), user.privacy.is_some(), scoped).unwrap()
    }

    // Abre uma mensagem do coletor: as etiquetas do cabeçalho, quem assina, e o conteúdo às claras.
    fn open(reply: &[u8], user: Option<&User>, engine: &[u8]) -> (u8, Vec<u8>) {
        let mut top = Reader { data: reply };
        let mut msg = Reader { data: top.expect(SEQUENCE, "").unwrap() };
        msg.expect(0x02, "").unwrap();
        let mut global = Reader { data: msg.expect(SEQUENCE, "").unwrap() };
        assert_eq!(global.expect(0x02, "").unwrap(), [0x55], "the message id is echoed");
        global.expect(0x02, "").unwrap();
        let flags = global.expect(0x04, "").unwrap()[0];
        let mut security = Reader { data: Reader { data: msg.expect(0x04, "").unwrap() }.expect(SEQUENCE, "").unwrap() };
        assert_eq!(security.expect(0x04, "").unwrap(), engine);
        let (boots, time) = (unsigned(security.expect(0x02, "").unwrap()).unwrap(), unsigned(security.expect(0x02, "").unwrap()).unwrap());
        security.expect(0x04, "").unwrap();
        let (tag, salt) = (security.expect(0x04, "").unwrap(), security.expect(0x04, "").unwrap());
        if flags & 1 != 0 {
            let at = tag.as_ptr() as usize - reply.as_ptr() as usize;
            let mut zeroed = reply.to_vec();
            zeroed[at..at + tag.len()].fill(0);
            assert!(user.unwrap().authentic(engine, &zeroed, tag), "the reply is signed by the user");
        }
        let scoped = if flags & 2 != 0 { user.unwrap().decrypt(engine, boots as u32, time as u32, salt, msg.expect(0x04, "").unwrap()).unwrap() } else { tlv(SEQUENCE, msg.expect(SEQUENCE, "").unwrap()) };
        let mut inner = Reader { data: Reader { data: &scoped }.expect(SEQUENCE, "").unwrap() };
        inner.next().unwrap();
        inner.next().unwrap();
        let (kind, content) = inner.next().unwrap();
        (kind, content.to_vec())
    }

    #[test]
    fn answers_a_v3_inform_as_the_authority() {
        use crate::usm::{Auth, Privacy};
        let engine = [0x80, 0, 0, 0, 5, 1, 2, 3, 4, 5, 6, 7, 8];
        let now = Authority { id: &engine, boots: 3, time: 1000, unique: 7 };
        let users = [User::new("cifrado", Some((Auth::Sha1, "authpass123")), Some((Privacy::Aes128, "privpass123"))).unwrap(), User::new("antigo", Some((Auth::Md5, "authpass123")), Some((Privacy::Des, "privpass123"))).unwrap(), User::new("assinado", Some((Auth::Sha256, "authpass123")), None).unwrap(), User::new("aberto", None, None).unwrap()];
        for user in &users {
            // dentro da janela do relógio: o evento, e a resposta com a mesma segurança
            let Got::Trap(trap) = receive(&inform_v3(user, &engine, 3, 1000 - 150), &users, Some(&now)).unwrap() else { panic!("{}: not a trap", user.name) };
            assert_eq!((trap.version, trap.trap_oid.as_str(), trap.uptime), ("3", "1.3.6.1.6.3.1.1.5.3", Some(0x2a)));
            let (kind, pdu) = open(&trap.reply.unwrap(), Some(user), &engine);
            assert_eq!((kind, &pdu[..4]), (0xa2, &[0x02, 2, 0x12, 0x34][..]), "{}: the response repeats the request", user.name);
            // sem autoridade, ou dirigido a outro, um INFORM não se responde
            assert!(parse(&inform_v3(user, &engine, 3, 1000), &users).unwrap_err().0.contains("INFORM"));
            assert!(receive(&inform_v3(user, &[0x80, 9, 9, 9, 9], 3, 1000), &users, Some(&now)).unwrap_err().0.contains("not addressed"));
        }
        // Fora da janela, ou de outra subida do coletor: nada é guardado, e quem assinou é corrigido.
        for (boots, time) in [(3, 1000 - 151), (3, 1000 + 151), (2, 1000), (4, 1000)] {
            let Got::Reply(reply) = receive(&inform_v3(&users[0], &engine, boots, time), &users, Some(&now)).unwrap() else { panic!("a replayed INFORM was taken") };
            let (kind, pdu) = open(&reply, Some(&users[0]), &engine);
            assert_eq!(kind, 0xa8);
            assert!(pdu.windows(10).any(|w| w == [0x2b, 6, 1, 6, 3, 15, 1, 1, 2, 0]), "usmStatsNotInTimeWindows");
        }
        // Quem não assina não tem relógio a conferir.
        assert!(matches!(receive(&inform_v3(&users[3], &engine, 0, 0), &users, Some(&now)).unwrap(), Got::Trap(_)));
        // A pergunta de quem ainda não sabe quem o coletor é: sem identificador, sem usuário, pedindo relatório.
        let ask = |flags: u8| {
            let scoped = tlv(SEQUENCE, &[tlv(0x04, b""), tlv(0x04, b""), tlv(0xa0, &[tlv(0x02, &[0x77]), tlv(0x02, &[0]), tlv(0x02, &[0]), tlv(SEQUENCE, &[])].concat())].concat());
            let security = tlv(SEQUENCE, &[tlv(0x04, b""), tlv(0x02, &[0]), tlv(0x02, &[0]), tlv(0x04, b""), tlv(0x04, b""), tlv(0x04, b"")].concat());
            tlv(SEQUENCE, &[tlv(0x02, &[3]), tlv(SEQUENCE, &[tlv(0x02, &[0x55]), tlv(0x02, &[0x05, 0xdc]), tlv(0x04, &[flags]), tlv(0x02, &[3])].concat()), tlv(0x04, &security), scoped].concat())
        };
        let Got::Reply(reply) = receive(&ask(4), &users, Some(&now)).unwrap() else { panic!("the question was not answered") };
        let (kind, pdu) = open(&reply, None, &engine);
        assert_eq!((kind, &pdu[..3]), (0xa8, &[0x02, 1, 0x77][..]));
        assert!(pdu.windows(10).any(|w| w == [0x2b, 6, 1, 6, 3, 15, 1, 1, 4, 0]), "usmStatsUnknownEngineIDs");
        // quem não pede relatório não recebe, e sem autoridade a pergunta não é uma trap
        assert!(receive(&ask(0), &users, Some(&now)).is_err());
        assert!(receive(&ask(4), &users, None).is_err());
        // os números do cabeçalho, como o BER os quer
        assert_eq!((ber_uint(2, 0), ber_uint(2, 127), ber_uint(2, 128), ber_uint(2, 65_507)), (vec![2, 1, 0], vec![2, 1, 127], vec![2, 2, 0, 128], vec![2, 3, 0, 0xff, 0xe3]));
    }

    #[test]
    fn answers_an_inform_with_itself() {
        let datagram = v2c(0xa6, "1.3.6.1.4.1.8072.2.3.0.1", &[]);
        let t = parse_none(&datagram).unwrap();
        let reply = t.reply.unwrap();
        assert_eq!(reply.len(), datagram.len());
        let changed: Vec<_> = (0..reply.len()).filter(|&i| reply[i] != datagram[i]).collect();
        assert_eq!(changed.len(), 1, "only the tag of the PDU changes");
        assert_eq!((datagram[changed[0]], reply[changed[0]]), (0xa6, 0xa2));
        // a resposta não é, ela mesma, uma trap
        assert!(parse_none(&reply).is_err());
    }

    #[test]
    fn reads_a_v1_trap_as_the_notification_it_is() {
        let t = parse_none(&v1("1.3.6.1.4.1.9.1.516", 2, 0, &[var("1.3.6.1.2.1.2.2.1.1.5", 0x02, &[5])])).unwrap();
        assert_eq!((t.version, t.trap_oid.as_str()), ("1", "1.3.6.1.6.3.1.1.5.3"));
        assert_eq!((t.enterprise.as_deref(), t.agent.as_deref(), t.uptime), (Some("1.3.6.1.4.1.9.1.516"), Some("10.0.0.7"), Some(42)));
        assert_eq!(t.vars.len(), 1);
        // a específica de um fabricante: enterprise.0.specific
        let t = parse_none(&v1("1.3.6.1.4.1.2636.4.1", 6, 7, &[])).unwrap();
        assert_eq!(t.trap_oid, "1.3.6.1.4.1.2636.4.1.0.7");
        // um OID com um número grande, em vários bytes
        assert_eq!(oid(&oid_bytes("1.3.6.1.4.1.311.21.20.999999")).unwrap(), "1.3.6.1.4.1.311.21.20.999999");
        assert_eq!(oid(&[0x88, 0x37]).unwrap(), "2.999");
    }

    #[test]
    fn refuses_what_is_not_a_trap_without_reading_past_it() {
        let good = v2c(0xa7, "1.3.6.1.6.3.1.1.5.3", &[var("1.3.6.1.2.1.2.2.1.2.3", 0x04, b"eth0")]);
        assert!(parse_none(&good).is_ok());
        // cortado em qualquer ponto, é recusado, e nunca derruba o processo
        for cut in 0..good.len() {
            assert!(parse_none(&good[..cut]).is_err(), "cut at {cut}");
        }
        // cada byte trocado, um a um: pode ser recusado ou lido, mas não pode quebrar
        for i in 0..good.len() {
            for bad in [0x00, 0x7f, 0x80, 0x84, 0xff] {
                let mut copy = good.clone();
                copy[i] = bad;
                let _ = parse_none(&copy);
            }
        }
        for (what, datagram) in [
            ("a get request", tlv(SEQUENCE, &[tlv(0x02, &[1]), tlv(0x04, b"public"), tlv(0xa0, &[])].concat())),
            ("v3", tlv(SEQUENCE, &[tlv(0x02, &[3]), tlv(0x04, b""), tlv(0xa7, &[])].concat())),
            ("no trap OID", tlv(SEQUENCE, &[tlv(0x02, &[1]), tlv(0x04, b"c"), tlv(0xa7, &[tlv(0x02, &[1]), tlv(0x02, &[0]), tlv(0x02, &[0]), tlv(SEQUENCE, &[])].concat())].concat())),
            ("a length past the end", vec![0x30, 0x84, 0xff, 0xff, 0xff, 0xff, 0x02]),
            ("an indefinite length", vec![0x30, 0x80, 0x02, 0x01, 0x01]),
            ("not BER at all", b"<34>Oct 11 22:14:15 host app: hello".to_vec()),
            ("empty", vec![]),
        ] {
            assert!(parse_none(&datagram).is_err(), "{what}");
        }
        assert_eq!(parse_none(&tlv(SEQUENCE, &[tlv(0x02, &[3]), tlv(0x04, b""), tlv(0xa7, &[])].concat())), Err(Malformed("SNMP v3, and no user is configured")));
        // variáveis demais
        let many: Vec<Vec<u8>> = (0..300).map(|_| var("1.3.6.1.2.1.1.1.0", 0x05, &[])).collect();
        assert!(parse_none(&v2c(0xa7, "1.3.6.1.6.3.1.1.5.3", &many)).is_err());
    }
}
