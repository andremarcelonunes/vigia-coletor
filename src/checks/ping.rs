//! O ping, pelo `ping` do sistema: sem soquete cru, que pediria privilégio. A saída é lida em
//! inglês e em português (Linux, macOS e Windows): a perda e o tempo médio.

use super::{Outcome, State};
use crate::config::Check;
use std::time::Duration;

/// O que a saída do `ping` diz: a perda em % e o tempo médio, quando houve resposta.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Ping {
    pub loss: f64,
    pub rtt_ms: Option<f64>,
}

/// Os argumentos do `ping` deste sistema: `count` pacotes, 2 s de espera por resposta, sem
/// resolver o nome de volta.
pub(crate) fn args(host: &str, count: u32) -> Vec<String> {
    let count = count.to_string();
    if cfg!(windows) {
        vec!["-n".into(), count, "-w".into(), "2000".into(), host.into()]
    } else if cfg!(target_os = "macos") {
        // No macOS, o -W é em milissegundos.
        vec!["-n".into(), "-c".into(), count, "-W".into(), "2000".into(), host.into()]
    } else {
        vec!["-n".into(), "-c".into(), count, "-W".into(), "2".into(), host.into()]
    }
}

/// O primeiro número (com ponto ou vírgula decimal) de `text`.
fn first_number(text: &str) -> Option<f64> {
    let start = text.find(|c: char| c.is_ascii_digit())?;
    let rest = &text[start..];
    let end = rest.find(|c: char| !(c.is_ascii_digit() || c == '.' || c == ',')).unwrap_or(rest.len());
    rest[..end].trim_end_matches(['.', ',']).replace(',', ".").parse().ok()
}

/// O número logo antes de `%` numa linha.
fn percent(line: &str) -> Option<f64> {
    let at = line.find('%')?;
    let before = &line[..at];
    let start = before.rfind(|c: char| !(c.is_ascii_digit() || c == '.' || c == ',')).map(|i| i + 1).unwrap_or(0);
    before[start..].replace(',', ".").parse().ok()
}

/// Lê a saída do `ping`: Linux (iputils, busybox), macOS e Windows, em inglês ou português.
pub(crate) fn parse(output: &str) -> Option<Ping> {
    let mut loss = None;
    let mut rtt = None;
    // O Windows: "Sent = 3" / "Enviados = 3", e as respostas de verdade têm TTL ("Destination
    // host unreachable" conta como recebido para ele, e não é resposta).
    let mut sent = None;
    let mut ttl_replies = 0u32;
    for line in output.lines() {
        let lower = line.to_lowercase();
        if lower.contains("ttl=") {
            ttl_replies += 1;
        }
        if lower.contains("loss") || lower.contains("perda") {
            if let Some(p) = percent(line) {
                loss = Some(p);
            }
        }
        if let Some(i) = lower.find("sent =").or_else(|| lower.find("enviados =")) {
            sent = first_number(&lower[i..]);
        }
        // Linux e macOS: "rtt min/avg/max/mdev = 0.03/0.04/0.05/0.01 ms",
        // "round-trip min/avg/max/stddev = ...", "rtt mín/méd/máx/mdev = ...".
        if (lower.contains("min/") || lower.contains("mín/")) && lower.contains('=') {
            let values = line.split('=').nth(1).unwrap_or("");
            rtt = values.trim().split('/').nth(1).and_then(first_number);
        }
        // Windows: "Average = 12ms" / "Média = 12ms" (a página de código pode estragar o "é").
        if let Some(i) = lower.find("average =").or_else(|| lower.find("dia =")) {
            rtt = first_number(&line[i..]);
        }
    }
    let mut loss = loss?;
    if let Some(sent) = sent.filter(|s| *s > 0.0) {
        let real = (sent - f64::from(ttl_replies)).max(0.0) / sent * 100.0;
        if real > loss {
            loss = real.round();
        }
        if ttl_replies == 0 {
            rtt = None;
        }
    }
    Some(Ping { loss, rtt_ms: if loss >= 100.0 { None } else { rtt } })
}

/// O estado de um ping: tudo perdido é crítico, uma parte é aviso.
pub(crate) fn judge(p: &Ping) -> (State, String) {
    let shown = if p.loss.fract() == 0.0 { format!("{}", p.loss as i64) } else { format!("{:.1}", p.loss) };
    if p.loss >= 100.0 {
        (State::Critical, "perda 100%".into())
    } else if p.loss > 0.0 {
        (State::Warning, format!("perda {shown}%"))
    } else {
        (State::Ok, String::new())
    }
}

/// O motivo e o estado quando o `ping` não deu a linha da perda: o erro dele (primeira linha,
/// 120 caracteres). Nome desconhecido é do alvo (crítico); sem permissão ou sem o programa é
/// da máquina do coletor (`unknown`, não deu para medir).
pub(crate) fn no_output_reason(out: &str, err: &str) -> (State, String) {
    let line: String = err.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("").chars().take(120).collect();
    let lower = line.to_lowercase();
    let unknown_name = ["unknown host", "host not found", "name or service not known", "temporary failure in name resolution", "could not find host", "nome ou serviço desconhecido", "host desconhecido", "cannot resolve"]
        .iter()
        .any(|m| lower.contains(m));
    let no_permission = ["operation not permitted", "permission denied", "access is denied", "acesso negado"].iter().any(|m| lower.contains(m));
    let no_binary = ["not found", "no such file", "não encontrado"].iter().any(|m| lower.contains(m));
    let local = |what: &str| (State::Unknown, format!("{}: {what}", super::UNMEASURED));
    if unknown_name {
        (State::Critical, format!("ping falhou: {line} (nome não resolveu)"))
    } else if no_permission {
        local("ping sem permissão (CAP_NET_RAW)")
    } else if no_binary {
        local("ping não encontrado nesta máquina")
    } else if !line.is_empty() {
        (State::Critical, format!("ping falhou: {line}"))
    } else if out.trim().is_empty() {
        (State::Critical, "ping sem saída".to_string())
    } else {
        (State::Critical, "saída do ping não entendida".to_string())
    }
}

pub(crate) fn check(check: &Check) -> Outcome {
    let args = args(&check.target, check.count);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    // O prazo do comando: o da verificação, ou o que os pacotes pedem (2 s cada, e um pouco).
    let wait = Duration::from_secs(check.timeout.max(u64::from(check.count) * 2 + 2));
    let Some(ran) = crate::host_inventory::run_for("ping", &args, wait) else {
        return Outcome::unknown("ping não rodou (ausente?) ou passou do prazo");
    };
    let Some(p) = parse(&ran.out) else {
        // Sem a linha da perda: o nome não resolveu, ou o ping não entendeu o alvo.
        let (state, reason) = no_output_reason(&ran.out, &ran.err);
        let mut out = Outcome::ok();
        out.fail(state, reason);
        return out;
    };
    let mut out = Outcome::ok();
    let (state, reason) = judge(&p);
    out.fail(state, reason);
    out.response_ms = p.rtt_ms.map(|ms| ms.round() as u64);
    out.fields.push(("loss_percent", super::number(p.loss)));
    if let Some(rtt) = p.rtt_ms {
        out.fields.push(("rtt_ms", super::number(rtt)));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINUX: &str = "PING 10.0.0.1 (10.0.0.1) 56(84) bytes of data.\n64 bytes from 10.0.0.1: icmp_seq=1 ttl=64 time=0.412 ms\n\n--- 10.0.0.1 ping statistics ---\n3 packets transmitted, 3 received, 0% packet loss, time 2003ms\nrtt min/avg/max/mdev = 0.312/0.412/0.512/0.081 ms\n";
    const LINUX_LOSS: &str = "--- 10.0.0.9 ping statistics ---\n3 packets transmitted, 0 received, +3 errors, 100% packet loss, time 2042ms\n";
    const LINUX_PT: &str = "--- 10.0.0.1 estatísticas de ping ---\n3 pacotes transmitidos, 2 recebidos, 33,3333% de perda de pacote, tempo 2003ms\nrtt mín/méd/máx/mdev = 1,100/2,200/3,300/0,500 ms\n";
    const BUSYBOX: &str = "--- 10.0.0.1 ping statistics ---\n3 packets transmitted, 3 packets received, 0% packet loss\nround-trip min/avg/max = 0.123/0.456/0.789 ms\n";
    const MACOS: &str = "PING 192.168.0.1 (192.168.0.1): 56 data bytes\n64 bytes from 192.168.0.1: icmp_seq=0 ttl=64 time=3.120 ms\n\n--- 192.168.0.1 ping statistics ---\n3 packets transmitted, 2 packets received, 33.3% packet loss\nround-trip min/avg/max/stddev = 2.981/3.051/3.120/0.069 ms\n";
    const WINDOWS_EN: &str = "\r\nPinging 10.0.0.1 with 32 bytes of data:\r\nReply from 10.0.0.1: bytes=32 time=1ms TTL=64\r\nReply from 10.0.0.1: bytes=32 time=2ms TTL=64\r\nReply from 10.0.0.1: bytes=32 time<1ms TTL=64\r\n\r\nPing statistics for 10.0.0.1:\r\n    Packets: Sent = 3, Received = 3, Lost = 0 (0% loss),\r\nApproximate round trip times in milli-seconds:\r\n    Minimum = 0ms, Maximum = 2ms, Average = 1ms\r\n";
    const WINDOWS_PT: &str = "\r\nDisparando 10.0.0.1 com 32 bytes de dados:\r\nResposta de 10.0.0.1: bytes=32 tempo=14ms TTL=64\r\nResposta de 10.0.0.1: bytes=32 tempo=16ms TTL=64\r\nEsgotado o tempo limite do pedido.\r\n\r\nEstatísticas do Ping para 10.0.0.1:\r\n    Pacotes: Enviados = 3, Recebidos = 2, Perdidos = 1 (33% de perda),\r\nAproximar um número redondo de vezes em milissegundos:\r\n    Mínimo = 14ms, Máximo = 16ms, Média = 15ms\r\n";
    const WINDOWS_PT_CP850: &str = "    Pacotes: Enviados = 3, Recebidos = 3, Perdidos = 0 (0% de perda),\r\nResposta de 10.0.0.1: bytes=32 tempo=7ms TTL=64\r\nResposta de 10.0.0.1: bytes=32 tempo=7ms TTL=64\r\nResposta de 10.0.0.1: bytes=32 tempo=8ms TTL=64\r\n    M\u{FFFD}nimo = 7ms, M\u{FFFD}ximo = 8ms, M\u{FFFD}dia = 7ms\r\n";
    const WINDOWS_UNREACHABLE: &str = "Reply from 10.0.0.254: Destination host unreachable.\r\nReply from 10.0.0.254: Destination host unreachable.\r\nReply from 10.0.0.254: Destination host unreachable.\r\n\r\nPing statistics for 10.0.0.9:\r\n    Packets: Sent = 3, Received = 3, Lost = 0 (0% loss),\r\n";

    #[test]
    fn ping_outputs_are_read_in_english_and_portuguese() {
        assert_eq!(parse(LINUX), Some(Ping { loss: 0.0, rtt_ms: Some(0.412) }));
        assert_eq!(parse(LINUX_LOSS), Some(Ping { loss: 100.0, rtt_ms: None }));
        assert_eq!(parse(LINUX_PT), Some(Ping { loss: 33.3333, rtt_ms: Some(2.2) }));
        assert_eq!(parse(BUSYBOX), Some(Ping { loss: 0.0, rtt_ms: Some(0.456) }));
        assert_eq!(parse(MACOS), Some(Ping { loss: 33.3, rtt_ms: Some(3.051) }));
        assert_eq!(parse(WINDOWS_EN), Some(Ping { loss: 0.0, rtt_ms: Some(1.0) }));
        assert_eq!(parse(WINDOWS_PT), Some(Ping { loss: 33.0, rtt_ms: Some(15.0) }));
        assert_eq!(parse(WINDOWS_PT_CP850), Some(Ping { loss: 0.0, rtt_ms: Some(7.0) }));
        // o Windows conta "host inalcançável" como recebido: sem TTL, é perda
        assert_eq!(parse(WINDOWS_UNREACHABLE), Some(Ping { loss: 100.0, rtt_ms: None }));
        assert_eq!(parse("ping: unknown host nada.invalid\n"), None);
        assert_eq!(parse(""), None);
    }

    #[test]
    fn the_reason_comes_from_the_stderr() {
        let unmeasured = |what: &str| (State::Unknown, format!("não deu para medir: {what}"));
        // falha da máquina: não é queda do alvo
        assert_eq!(no_output_reason("", "ping: socket: Operation not permitted\n"), unmeasured("ping sem permissão (CAP_NET_RAW)"));
        assert_eq!(no_output_reason("", "ping: icmp open socket: Permission denied\n"), unmeasured("ping sem permissão (CAP_NET_RAW)"));
        assert_eq!(no_output_reason("", "sh: ping: command not found\n"), unmeasured("ping não encontrado nesta máquina"));
        // resposta sobre o alvo: o nome dele não resolve
        assert_eq!(no_output_reason("", "ping: nada.invalid: Name or service not known\n"), (State::Critical, "ping falhou: ping: nada.invalid: Name or service not known (nome não resolveu)".into()));
        assert_eq!(no_output_reason("", "\n  ping: unknown host x\nmais\n"), (State::Critical, "ping falhou: ping: unknown host x (nome não resolveu)".into()));
        assert_eq!(no_output_reason("", "ping: cannot resolve x: Host not found\n").0, State::Critical);
        assert_eq!(no_output_reason("", ""), (State::Critical, "ping sem saída".into()));
        assert_eq!(no_output_reason("lixo", ""), (State::Critical, "saída do ping não entendida".into()));
        let long = "e".repeat(300);
        assert_eq!(no_output_reason("", &long).1.chars().count(), "ping falhou: ".chars().count() + 120);
    }

    #[test]
    fn loss_decides_the_state() {
        assert_eq!(judge(&Ping { loss: 100.0, rtt_ms: None }), (State::Critical, "perda 100%".into()));
        assert_eq!(judge(&Ping { loss: 33.3, rtt_ms: Some(2.0) }), (State::Warning, "perda 33.3%".into()));
        assert_eq!(judge(&Ping { loss: 33.0, rtt_ms: Some(2.0) }), (State::Warning, "perda 33%".into()));
        assert_eq!(judge(&Ping { loss: 0.0, rtt_ms: Some(2.0) }).0, State::Ok);
    }

    #[test]
    fn the_loopback_answers_the_system_ping() {
        use crate::config::CheckKind;
        let out = check(&Check::new("local", CheckKind::Ping, "127.0.0.1"));
        // Numa máquina sem `ping` (um contêiner mínimo), não há o que conferir.
        if out.state == State::Unknown || out.reason.starts_with("ping não rodou") || out.reason.starts_with("ping sem saída") || out.reason.starts_with("ping falhou") {
            return;
        }
        assert_eq!(out.state, State::Ok, "{out:?}");
        assert_eq!(out.field("loss_percent"), Some("0"));
        assert!(out.field("rtt_ms").is_some());
    }

    #[test]
    fn the_arguments_never_let_the_host_be_an_option() {
        let a = args("10.0.0.1", 3);
        assert_eq!(a.last().map(String::as_str), Some("10.0.0.1"));
        assert!(a.contains(&"3".to_string()));
    }
}
