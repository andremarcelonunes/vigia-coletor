//! Textos como chegam por e-mail e em arquivos de certificado: base64, quoted-printable,
//! cabeçalhos codificados (RFC 2047) e Latin-1. Tudo tolerante: o que não se decodifica
//! fica como veio, porque a entrada é de quem quer que a mande.

/// Decodifica base64, ignorando espaços e quebras de linha. `None` se há algo que não é base64.
pub fn base64(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in input.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' | b' ' | b'\r' | b'\n' | b'\t' => continue,
            _ => return None,
        };
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// Decodifica quoted-printable. `underscore_is_space` vale para cabeçalhos (RFC 2047).
pub fn quoted_printable(input: &[u8], underscore_is_space: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        match input[i] {
            b'=' => {
                let hex = |b: u8| (b as char).to_digit(16);
                match (input.get(i + 1).copied(), input.get(i + 2).copied()) {
                    (Some(a), Some(b)) if hex(a).is_some() && hex(b).is_some() => {
                        out.push((hex(a).unwrap() * 16 + hex(b).unwrap()) as u8);
                        i += 2;
                    }
                    // Um "=" no fim da linha junta esta linha com a seguinte.
                    (Some(b'\r'), Some(b'\n')) => i += 2,
                    (Some(b'\n'), _) => i += 1,
                    _ => out.push(b'='),
                }
            }
            b'_' if underscore_is_space => out.push(b' '),
            b => out.push(b),
        }
        i += 1;
    }
    out
}

/// Bytes num conjunto de caracteres, como texto. O que não é UTF-8 nem Latin-1 conhecido é lido como UTF-8 com trocas.
pub fn decode(bytes: &[u8], charset: &str) -> String {
    match charset.trim().trim_matches('"').to_ascii_lowercase().as_str() {
        "iso-8859-1" | "latin1" | "iso-8859-15" | "windows-1252" | "us-ascii" if std::str::from_utf8(bytes).is_err() => bytes.iter().map(|b| *b as char).collect(),
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
}

/// Decodifica as palavras `=?charset?B|Q?texto?=` de um cabeçalho.
pub fn header(value: &str) -> String {
    let mut out = String::new();
    let mut rest = value;
    let mut after_word = false;
    while let Some(start) = rest.find("=?") {
        let word = &rest[start + 2..];
        let mut parts = word.splitn(3, '?');
        // Uma palavra que não se fecha não é uma palavra codificada: o resto segue como veio.
        let (Some(charset), Some(kind), Some(tail)) = (parts.next(), parts.next(), parts.next()) else { break };
        let Some(end) = tail.find("?=") else { break };
        let before = &rest[..start];
        // O espaço entre duas palavras codificadas não faz parte do texto.
        if !(after_word && before.trim().is_empty()) {
            out.push_str(before);
        }
        let decoded = match kind {
            "B" | "b" => base64(&tail[..end]),
            "Q" | "q" => Some(quoted_printable(tail[..end].as_bytes(), true)),
            _ => None,
        };
        let whole = &rest[start..rest.len() - tail.len() + end + 2];
        match decoded {
            Some(bytes) => out.push_str(&decode(&bytes, charset)),
            None => out.push_str(whole),
        }
        rest = &tail[end + 2..];
        after_word = true;
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_base64() {
        assert_eq!(base64("aGVsbG8gd29ybGQ=").unwrap(), b"hello world");
        assert_eq!(base64("aGVs\r\nbG8=\n").unwrap(), b"hello");
        assert_eq!(base64("YQ").unwrap(), b"a");
        assert_eq!(base64("").unwrap(), b"");
        assert_eq!(base64("not*base64"), None);
    }

    #[test]
    fn decodes_quoted_printable() {
        assert_eq!(quoted_printable(b"caf=C3=A9 =3D ok", false), "café = ok".as_bytes());
        assert_eq!(quoted_printable(b"one=\r\ntwo=\nthree", false), b"onetwothree");
        assert_eq!(quoted_printable(b"a_b", true), b"a b");
        assert_eq!(quoted_printable(b"a_b", false), b"a_b");
        // o que não é uma sequência válida fica como veio
        assert_eq!(quoted_printable(b"100%=ZZ=", false), b"100%=ZZ=");
    }

    #[test]
    fn decodes_headers() {
        assert_eq!(header("=?UTF-8?B?UFJPQkxFTUE6IGRpc2NvIGNoZWlv?="), "PROBLEMA: disco cheio");
        assert_eq!(header("=?utf-8?Q?Servi=C3=A7o_fora?= do ar"), "Serviço fora do ar");
        assert_eq!(header("=?ISO-8859-1?Q?Servi=E7o?= =?ISO-8859-1?Q?_fora?="), "Serviço fora");
        assert_eq!(header("plain subject"), "plain subject");
        assert_eq!(header("broken =?UTF-8?B?never ends"), "broken =?UTF-8?B?never ends");
        assert_eq!(header("odd =?UTF-8?X?abc?= kind"), "odd =?UTF-8?X?abc?= kind");
        assert_eq!(decode(&[0x53, 0xe7], "ISO-8859-1"), "Sç");
        assert_eq!(decode("ç".as_bytes(), "utf-8"), "ç");
    }
}
