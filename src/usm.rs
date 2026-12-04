//! SNMP v3, o modelo de segurança por usuário (USM): confere quem mandou e decifra o que
//! mandou. É o que as RFC 3414 (MD5, SHA-1, DES), 3826 (AES) e 7860 (SHA-2) descrevem.
//!
//! O coletor recebe traps: quem manda é a autoridade, e a chave de cada usuário é derivada
//! da senha e do identificador do equipamento que mandou.

use aes::cipher::{generic_array::GenericArray, BlockDecrypt, BlockEncrypt, KeyInit};
use md5::Md5;
use sha1::{Digest, Sha1};
use sha2::{Sha224, Sha256, Sha384, Sha512};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Auth {
    Md5,
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Privacy {
    Des,
    Aes128,
    Aes192,
    Aes256,
}

impl Auth {
    pub fn named(name: &str) -> Option<Auth> {
        Some(match name.trim().to_ascii_lowercase().replace('-', "").as_str() {
            "md5" => Auth::Md5,
            "sha" | "sha1" => Auth::Sha1,
            "sha224" => Auth::Sha224,
            "sha256" => Auth::Sha256,
            "sha384" => Auth::Sha384,
            "sha512" => Auth::Sha512,
            _ => return None,
        })
    }

    fn digest(self, parts: &[&[u8]]) -> Vec<u8> {
        macro_rules! with {
            ($h:ty) => {{
                let mut h = <$h>::new();
                for p in parts {
                    h.update(p);
                }
                h.finalize().to_vec()
            }};
        }
        match self {
            Auth::Md5 => with!(Md5),
            Auth::Sha1 => with!(Sha1),
            Auth::Sha224 => with!(Sha224),
            Auth::Sha256 => with!(Sha256),
            Auth::Sha384 => with!(Sha384),
            Auth::Sha512 => with!(Sha512),
        }
    }

    /// O bloco do resumo, que o HMAC usa.
    fn block(self) -> usize {
        match self {
            Auth::Sha384 | Auth::Sha512 => 128,
            _ => 64,
        }
    }

    /// Quantos bytes do HMAC vão na mensagem.
    pub fn tag_len(self) -> usize {
        match self {
            Auth::Md5 | Auth::Sha1 => 12,
            Auth::Sha224 => 16,
            Auth::Sha256 => 24,
            Auth::Sha384 => 32,
            Auth::Sha512 => 48,
        }
    }

    fn hmac(self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        let mut k = if key.len() > self.block() { self.digest(&[key]) } else { key.to_vec() };
        k.resize(self.block(), 0);
        let inner: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
        let outer: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
        let mut first: Vec<&[u8]> = vec![&inner];
        first.extend_from_slice(parts);
        let digest = self.digest(&first);
        self.digest(&[&outer, &digest])
    }

    /// A chave de uma senha, antes de ser amarrada a um equipamento: o resumo da senha
    /// repetida até um megabyte.
    pub fn password_key(self, password: &[u8]) -> Vec<u8> {
        let mut stream = Vec::with_capacity(1_048_576 + password.len());
        while stream.len() < 1_048_576 {
            stream.extend_from_slice(password);
        }
        stream.truncate(1_048_576);
        self.digest(&[&stream])
    }

    /// A chave para um equipamento: a da senha, amarrada ao identificador dele.
    pub fn localize(self, key: &[u8], engine: &[u8]) -> Vec<u8> {
        self.digest(&[key, engine, key])
    }
}

impl Privacy {
    pub fn named(name: &str) -> Option<Privacy> {
        Some(match name.trim().to_ascii_lowercase().replace('-', "").as_str() {
            "des" => Privacy::Des,
            "aes" | "aes128" => Privacy::Aes128,
            "aes192" => Privacy::Aes192,
            "aes256" => Privacy::Aes256,
            _ => return None,
        })
    }

    /// Quantos bytes da chave do usuário a cifra consome.
    pub fn key_len(self) -> usize {
        match self {
            Privacy::Des | Privacy::Aes128 => 16,
            Privacy::Aes192 => 24,
            Privacy::Aes256 => 32,
        }
    }
}

/// Um usuário, com as chaves das senhas já calculadas. As senhas não ficam guardadas.
#[derive(Clone, PartialEq, Eq)]
pub struct User {
    pub name: String,
    pub auth: Option<(Auth, Vec<u8>)>,
    pub privacy: Option<(Privacy, Vec<u8>)>,
}

impl std::fmt::Debug for User {
    // As chaves não aparecem em mensagem nenhuma.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "User({:?}, auth: {:?}, privacy: {:?})", self.name, self.auth.as_ref().map(|a| a.0), self.privacy.as_ref().map(|p| p.0))
    }
}

impl User {
    /// Um usuário a partir das senhas. Sem autenticação não há cifra, como a norma manda.
    pub fn new(name: &str, auth: Option<(Auth, &str)>, privacy: Option<(Privacy, &str)>) -> Result<User, String> {
        if name.is_empty() || name.len() > 32 {
            return Err("a user name has from 1 to 32 characters".into());
        }
        let Some((how, password)) = auth else {
            if privacy.is_some() {
                return Err(format!("user {name}: privacy needs authentication"));
            }
            return Ok(User { name: name.into(), auth: None, privacy: None });
        };
        if password.len() < 8 {
            return Err(format!("user {name}: a password has at least 8 characters"));
        }
        let privacy = match privacy {
            Some((cipher, password)) => {
                if password.len() < 8 {
                    return Err(format!("user {name}: a password has at least 8 characters"));
                }
                // A chave da cifra sai do mesmo resumo da autenticação: tem de ser longa o bastante.
                if how.digest(&[]).len() < cipher.key_len() {
                    return Err(format!("user {name}: {cipher:?} needs a longer key than {how:?} gives; use a longer hash (the extensions that stretch the key are not standard)"));
                }
                Some((cipher, how.password_key(password.as_bytes())))
            }
            None => None,
        };
        Ok(User { name: name.into(), auth: Some((how, how.password_key(password.as_bytes()))), privacy })
    }

    /// Confere a autenticação de uma mensagem. `zeroed` é a mensagem com o campo da
    /// autenticação zerado; `tag` é o que veio nesse campo.
    pub fn authentic(&self, engine: &[u8], zeroed: &[u8], tag: &[u8]) -> bool {
        let Some(want) = self.sign(engine, zeroed) else { return false };
        // Comparado inteiro, para o tempo não dizer onde difere.
        tag.len() == want.len() && tag.iter().zip(want).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
    }

    /// A autenticação de uma mensagem que o coletor manda: `zeroed` é a mensagem com o campo
    /// da autenticação zerado.
    pub fn sign(&self, engine: &[u8], zeroed: &[u8]) -> Option<Vec<u8>> {
        let (how, key) = self.auth.as_ref()?;
        let mut tag = how.hmac(&how.localize(key, engine), &[zeroed]);
        tag.truncate(how.tag_len());
        Some(tag)
    }

    /// Cifra o corpo de uma mensagem que o coletor manda, e devolve com ele o sal usado, que
    /// vai nos parâmetros de privacidade. `unique` nunca se repete enquanto o coletor está no ar.
    pub fn encrypt(&self, engine: &[u8], boots: u32, time: u32, unique: u64, data: &[u8]) -> Result<(Vec<u8>, [u8; 8]), &'static str> {
        let (Some((how, _)), Some((cipher, key))) = (&self.auth, &self.privacy) else { return Err("the user has no privacy key") };
        let key = how.localize(key, engine);
        let mut out = data.to_vec();
        let mut salt = unique.to_be_bytes();
        match cipher {
            Privacy::Des => {
                // O sal do DES começa pelas reinicializações (RFC 3414, 8.1.1.1).
                salt[..4].copy_from_slice(&boots.to_be_bytes());
                out.resize(out.len().div_ceil(8) * 8, 0);
                let des = des::Des::new(GenericArray::from_slice(&key[..8]));
                let mut previous: Vec<u8> = key[8..16].iter().zip(salt).map(|(a, b)| a ^ b).collect();
                for block in out.chunks_mut(8) {
                    block.iter_mut().zip(&previous).for_each(|(b, p)| *b ^= p);
                    des.encrypt_block(GenericArray::from_mut_slice(block));
                    previous = block.to_vec();
                }
            }
            aes => {
                let mut iv = [0u8; 16];
                iv[..4].copy_from_slice(&boots.to_be_bytes());
                iv[4..8].copy_from_slice(&time.to_be_bytes());
                iv[8..].copy_from_slice(&salt);
                let key = &key[..aes.key_len()];
                let encrypt = |block: &mut [u8; 16]| match aes {
                    Privacy::Aes128 => aes::Aes128::new(GenericArray::from_slice(key)).encrypt_block(GenericArray::from_mut_slice(block)),
                    Privacy::Aes192 => aes::Aes192::new(GenericArray::from_slice(key)).encrypt_block(GenericArray::from_mut_slice(block)),
                    _ => aes::Aes256::new(GenericArray::from_slice(key)).encrypt_block(GenericArray::from_mut_slice(block)),
                };
                for block in out.chunks_mut(16) {
                    let mut stream = iv;
                    encrypt(&mut stream);
                    block.iter_mut().zip(stream).for_each(|(b, s)| *b ^= s);
                    iv[..block.len()].copy_from_slice(block);
                }
            }
        }
        Ok((out, salt))
    }

    /// Decifra o corpo de uma mensagem.
    pub fn decrypt(&self, engine: &[u8], boots: u32, time: u32, salt: &[u8], data: &[u8]) -> Result<Vec<u8>, &'static str> {
        let (Some((how, _)), Some((cipher, key))) = (&self.auth, &self.privacy) else { return Err("the user has no privacy key") };
        let key = how.localize(key, engine);
        if salt.len() != 8 {
            return Err("privacy parameters that are not 8 bytes");
        }
        let mut out = data.to_vec();
        match cipher {
            Privacy::Des => {
                if data.is_empty() || data.len() % 8 != 0 {
                    return Err("DES data that is not whole blocks");
                }
                let des = des::Des::new(GenericArray::from_slice(&key[..8]));
                // O vetor inicial é a segunda metade da chave, misturada com o sal.
                let mut previous: Vec<u8> = key[8..16].iter().zip(salt).map(|(a, b)| a ^ b).collect();
                for block in out.chunks_mut(8) {
                    let cipher_block = block.to_vec();
                    des.decrypt_block(GenericArray::from_mut_slice(block));
                    block.iter_mut().zip(&previous).for_each(|(b, p)| *b ^= p);
                    previous = cipher_block;
                }
            }
            aes => {
                let mut iv = [0u8; 16];
                iv[..4].copy_from_slice(&boots.to_be_bytes());
                iv[4..8].copy_from_slice(&time.to_be_bytes());
                iv[8..].copy_from_slice(salt);
                let key = &key[..aes.key_len()];
                let encrypt = |block: &mut [u8; 16]| match aes {
                    Privacy::Aes128 => aes::Aes128::new(GenericArray::from_slice(key)).encrypt_block(GenericArray::from_mut_slice(block)),
                    Privacy::Aes192 => aes::Aes192::new(GenericArray::from_slice(key)).encrypt_block(GenericArray::from_mut_slice(block)),
                    _ => aes::Aes256::new(GenericArray::from_slice(key)).encrypt_block(GenericArray::from_mut_slice(block)),
                };
                // CFB: cada bloco é o cifrado misturado com a cifra do bloco cifrado anterior.
                for block in out.chunks_mut(16) {
                    let mut stream = iv;
                    encrypt(&mut stream);
                    let cipher_block = block.to_vec();
                    block.iter_mut().zip(stream).for_each(|(b, s)| *b ^= s);
                    iv[..cipher_block.len()].copy_from_slice(&cipher_block);
                }
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    // Os vetores do apêndice A.3 da RFC 3414.
    #[test]
    fn derives_keys_as_the_rfc_shows() {
        let engine = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let md5 = Auth::Md5.password_key(b"maplesyrup");
        assert_eq!(hex(&md5), "9faf3283884e92834ebc9847d8edd963");
        assert_eq!(hex(&Auth::Md5.localize(&md5, &engine)), "526f5eed9fcce26f8964c2930787d82b");
        let sha = Auth::Sha1.password_key(b"maplesyrup");
        assert_eq!(hex(&sha), "9fb5cc0381497b3793528939ff788d5d79145211");
        assert_eq!(hex(&Auth::Sha1.localize(&sha, &engine)), "6695febc9288e36282235fc7151f128497b38f3f");
    }

    // RFC 2202, caso 1 (SHA-1), e RFC 4231, caso 2 (SHA-256).
    #[test]
    fn computes_hmac_as_the_rfcs_show() {
        assert_eq!(hex(&Auth::Sha1.hmac(&[0x0b; 20], &[b"Hi There"])), "b617318655057264e28bc0b6fb378c8ef146be00");
        assert_eq!(hex(&Auth::Sha256.hmac(b"Jefe", &[b"what do ya want ", b"for nothing?"])), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
        assert_eq!(hex(&Auth::Md5.hmac(b"Jefe", &[b"what do ya want for nothing?"])), "750c783e6ab0b503eaa86e310a5db738");
        // uma chave maior que o bloco é resumida antes
        assert_eq!(hex(&Auth::Sha1.hmac(&[0xaa; 80], &[b"Test Using Larger Than Block-Size Key - Hash Key First"])), "aa4ae5e15272d00e95705637ce8a3b55ed402112");
    }

    #[test]
    fn what_it_encrypts_it_decrypts() {
        let engine = [0x80, 0, 0, 0, 5, 1, 2, 3, 4, 5, 6, 7, 8];
        for (auth, cipher) in [(Auth::Md5, Privacy::Des), (Auth::Sha1, Privacy::Aes128), (Auth::Sha256, Privacy::Aes256), (Auth::Sha512, Privacy::Aes192)] {
            let user = User::new("u", Some((auth, "authpass123")), Some((cipher, "privpass123"))).unwrap();
            for text in [&b"exactly sixteen!"[..], b"seventeen bytes!!", b"x"] {
                let (secret, salt) = user.encrypt(&engine, 7, 1000, 0x0102030405060708, text).unwrap();
                assert_ne!(&secret[..text.len().min(secret.len())], text, "{cipher:?}");
                let plain = user.decrypt(&engine, 7, 1000, &salt, &secret).unwrap();
                assert_eq!(&plain[..text.len()], text, "{cipher:?}");
            }
        }
        let open = User::new("u", Some((Auth::Sha1, "authpass123")), None).unwrap();
        assert!(open.encrypt(&engine, 1, 1, 1, b"x").is_err());
        assert_eq!(open.sign(&engine, b"message").unwrap().len(), 12);
        assert!(User::new("u", None, None).unwrap().sign(&engine, b"message").is_none());
    }

    #[test]
    fn names_and_users() {
        assert_eq!((Auth::named("SHA"), Auth::named("sha-256"), Auth::named("md5"), Auth::named("crc")), (Some(Auth::Sha1), Some(Auth::Sha256), Some(Auth::Md5), None));
        assert_eq!((Privacy::named("AES"), Privacy::named("aes-256"), Privacy::named("des"), Privacy::named("rot13")), (Some(Privacy::Aes128), Some(Privacy::Aes256), Some(Privacy::Des), None));
        assert!(User::new("ops", Some((Auth::Sha1, "authpass123")), Some((Privacy::Aes128, "privpass123"))).is_ok());
        assert!(User::new("ro", None, None).is_ok());
        for (bad, want) in [
            (User::new("", None, None), "1 to 32"),
            (User::new("u", Some((Auth::Sha1, "short")), None), "at least 8"),
            (User::new("u", Some((Auth::Sha1, "authpass123")), Some((Privacy::Aes128, "short"))), "at least 8"),
            (User::new("u", None, Some((Privacy::Aes128, "privpass123"))), "needs authentication"),
            (User::new("u", Some((Auth::Sha1, "authpass123")), Some((Privacy::Aes256, "privpass123"))), "longer key"),
        ] {
            assert!(bad.unwrap_err().contains(want), "{want}");
        }
        assert!(User::new("u", Some((Auth::Sha256, "authpass123")), Some((Privacy::Aes256, "privpass123"))).is_ok());
        // as chaves não saem em mensagem nenhuma
        let shown = format!("{:?}", User::new("ops", Some((Auth::Sha1, "authpass123")), Some((Privacy::Aes128, "privpass123"))).unwrap());
        assert_eq!(shown, r#"User("ops", auth: Some(Sha1), privacy: Some(Aes128))"#);
    }

    #[test]
    fn checks_who_sent_and_refuses_anyone_else() {
        let user = User::new("ops", Some((Auth::Sha1, "authpass123")), None).unwrap();
        let engine = [0x80, 0, 0, 0, 1, 2, 3, 4];
        let message = b"the message with the tag zeroed";
        let key = Auth::Sha1.localize(&Auth::Sha1.password_key(b"authpass123"), &engine);
        let tag = &Auth::Sha1.hmac(&key, &[message])[..12];
        assert!(user.authentic(&engine, message, tag));
        assert!(!user.authentic(&engine, b"another message", tag));
        assert!(!user.authentic(&[9, 9, 9], message, tag), "the key is bound to the device");
        assert!(!user.authentic(&engine, message, &tag[..11]));
        assert!(!User::new("ops", Some((Auth::Sha1, "otherpass123")), None).unwrap().authentic(&engine, message, tag));
        assert!(!User::new("ro", None, None).unwrap().authentic(&engine, message, tag));
    }
}
