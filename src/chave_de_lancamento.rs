//! A chave de lançamento: a pública, Ed25519, com que o coletor confere que um programa novo
//! foi assinado por quem lança o coletor. O vigia não tem a privada; um vigia comprometido, ou
//! alguém no caminho, não consegue fazer um programa que passe aqui.
//!
//! Como ela entra no programa: `packaging/lancamento.pub` é texto, os 32 bytes da chave em
//! base64 (o que `packaging/gerar-chave.sh` escreve), lido na construção com `include_str!` e
//! decodificado ao conferir. Texto, e não os bytes crus, para que a chave se leia e se compare
//! a olho, num diff ou ao lado do arquivo de quem lança. Trocar a chave é trocar esse arquivo e
//! lançar um pacote novo. A máquina pode pôr outra no lugar (`collector.update_key_file`), para
//! um laboratório ou para quem lança o próprio coletor.

use ed25519_dalek::{Signature, VerifyingKey};

/// A chave pública compilada, em base64, como está em `packaging/lancamento.pub`.
const COMPILADA: &str = include_str!("../packaging/lancamento.pub");

/// O motivo da recusa, como o vigia o vê em `status.error`.
pub const NAO_ASSINADO: &str = "the program offered is not signed by the release key";

/// Uma chave pública dada em base64: 32 bytes, ou `None`.
pub fn ler(base64: &str) -> Option<[u8; 32]> {
    crate::text::base64(base64.trim())?.try_into().ok()
}

/// A chave compilada no programa.
pub fn compilada() -> [u8; 32] {
    // Conferida por um teste: um arquivo que não decodifica não chega a um lançamento.
    ler(COMPILADA).expect("packaging/lancamento.pub is not a 32-byte key in base64")
}

/// Confere que `assinatura` é a assinatura Ed25519 de `bytes` com a chave dada. Estrita: recusa
/// também as assinaturas maleáveis e as chaves fracas, que nenhum lançamento produz.
pub fn confere(chave: &[u8; 32], bytes: &[u8], assinatura: &[u8]) -> Result<(), String> {
    let assinatura: [u8; 64] = assinatura.try_into().map_err(|_| NAO_ASSINADO.to_string())?;
    let chave = VerifyingKey::from_bytes(chave).map_err(|_| "the release key is not an Ed25519 public key".to_string())?;
    chave.verify_strict(bytes, &Signature::from_bytes(&assinatura)).map_err(|_| NAO_ASSINADO.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn the_compiled_key_reads() {
        assert_eq!(compilada().len(), 32);
        assert_eq!(ler("  AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"), Some([0; 32]));
        assert_eq!(ler("AAAA"), None);
        assert_eq!(ler("não é base64"), None);
    }

    #[test]
    fn only_a_signature_of_the_key_over_these_bytes_verifies() {
        let chave = SigningKey::from_bytes(&[7; 32]);
        let publica = chave.verifying_key().to_bytes();
        let programa = b"#!/bin/sh\necho 'vigia-coletor 9.9.9'\n";
        let assinatura = chave.sign(programa).to_bytes();
        assert_eq!(confere(&publica, programa, &assinatura), Ok(()));
        // de outra chave
        let outra = SigningKey::from_bytes(&[8; 32]).sign(programa).to_bytes();
        assert_eq!(confere(&publica, programa, &outra), Err(NAO_ASSINADO.into()));
        assert_eq!(confere(&SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes(), programa, &assinatura), Err(NAO_ASSINADO.into()));
        // bytes alterados
        let mut alterado = programa.to_vec();
        alterado[3] ^= 1;
        assert_eq!(confere(&publica, &alterado, &assinatura), Err(NAO_ASSINADO.into()));
        // um .sig de outro tamanho
        assert_eq!(confere(&publica, programa, &assinatura[..63]), Err(NAO_ASSINADO.into()));
        assert_eq!(confere(&publica, programa, &[assinatura.as_slice(), &[0]].concat()), Err(NAO_ASSINADO.into()));
        assert_eq!(confere(&publica, programa, &[]), Err(NAO_ASSINADO.into()));
    }

    #[test]
    fn verifies_what_openssl_signs() {
        // O primeiro vetor da RFC 8032 (mensagem vazia): é o Ed25519 que o `openssl pkeyutl -rawin` faz.
        let publica: [u8; 32] = hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a").try_into().unwrap();
        let assinatura = hex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
        assert_eq!(confere(&publica, b"", &assinatura), Ok(()));
        assert!(confere(&publica, b"x", &assinatura).is_err());
    }
}
