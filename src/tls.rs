//! TLS na entrada: para o syslog e o e-mail de quem não manda às claras. O coletor mostra um
//! certificado, que quem manda confere; não pede certificado a ninguém.

use std::io::{self, Read, Write};
use std::net::TcpStream;

/// Uma conexão, às claras ou sob TLS: quem lê e escreve nela não precisa saber qual.
pub enum Conn {
    Plain(TcpStream),
    #[cfg(feature = "tls")]
    Tls(Box<rustls::StreamOwned<rustls::ServerConnection, TcpStream>>),
}

impl Read for Conn {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Conn::Plain(s) => s.read(buf),
            #[cfg(feature = "tls")]
            Conn::Tls(s) => match s.read(buf) {
                // Quem fecha sem se despedir fechou: para o coletor, é o fim da conversa.
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(0),
                other => other,
            },
        }
    }
}

impl Write for Conn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Conn::Plain(s) => s.write(buf),
            #[cfg(feature = "tls")]
            Conn::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Conn::Plain(s) => s.flush(),
            #[cfg(feature = "tls")]
            Conn::Tls(s) => s.flush(),
        }
    }
}

/// A chave privada de um arquivo PEM, em DER, com o formato em que veio: `PRIVATE KEY`
/// (PKCS#8), `RSA PRIVATE KEY` (PKCS#1) ou `EC PRIVATE KEY` (SEC1).
pub fn private_key(pem: &str) -> Result<(&'static str, Vec<u8>), String> {
    for (label, kind) in [("PRIVATE KEY", "pkcs8"), ("RSA PRIVATE KEY", "pkcs1"), ("EC PRIVATE KEY", "sec1")] {
        let (begin, end) = (format!("-----BEGIN {label}-----"), format!("-----END {label}-----"));
        if let Some(start) = pem.find(&begin) {
            let after = &pem[start + begin.len()..];
            let stop = after.find(&end).ok_or("a private key that does not end")?;
            let der = crate::text::base64(&after[..stop]).filter(|d| !d.is_empty()).ok_or("a private key that is not base64")?;
            return Ok((kind, der));
        }
    }
    if pem.contains("ENCRYPTED PRIVATE KEY") {
        return Err("the private key is protected by a password, which the collector cannot ask for: use one that is not".into());
    }
    Err("no private key in the file: it must be PEM, with BEGIN PRIVATE KEY lines".into())
}

/// Quem recebe conexões sob TLS, com o certificado e a chave do coletor.
pub struct Acceptor {
    #[cfg(feature = "tls")]
    config: std::sync::Arc<rustls::ServerConfig>,
}

impl Acceptor {
    #[cfg(feature = "tls")]
    pub fn new(cert_pem: &str, key_pem: &str, client_ca_pem: Option<&str>) -> Result<Acceptor, String> {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};
        let certs: Vec<CertificateDer<'static>> = crate::sink::certificates(cert_pem)?.into_iter().map(CertificateDer::from).collect();
        let key = match private_key(key_pem)? {
            ("pkcs8", der) => PrivateKeyDer::Pkcs8(der.into()),
            ("pkcs1", der) => PrivateKeyDer::Pkcs1(der.into()),
            (_, der) => PrivateKeyDer::Sec1(der.into()),
        };
        // O mesmo provedor de criptografia do cliente HTTP (ver `sink`).
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let provider = std::sync::Arc::new(provider);
        let builder = rustls::ServerConfig::builder_with_provider(provider.clone()).with_safe_default_protocol_versions().map_err(|e| e.to_string())?;
        let builder = match client_ca_pem {
            // Com as autoridades dadas, só entra quem mostra um certificado que elas assinaram.
            Some(pem) => {
                let mut roots = rustls::RootCertStore::empty();
                for der in crate::sink::certificates(pem)? {
                    roots.add(CertificateDer::from(der)).map_err(|e| format!("a certificate of the client authorities is not accepted: {e}"))?;
                }
                let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(std::sync::Arc::new(roots), provider).build().map_err(|e| format!("the client authorities cannot be used: {e}"))?;
                builder.with_client_cert_verifier(verifier)
            }
            None => builder.with_no_client_auth(),
        };
        let config = builder
            .with_single_cert(certs, key)
            .map_err(|e| format!("the certificate and the key cannot be used together: {e} (the key is RSA, ECDSA or Ed25519, with no password; an EC key names its curve)"))?;
        Ok(Acceptor { config: std::sync::Arc::new(config) })
    }

    #[cfg(not(feature = "tls"))]
    pub fn new(cert_pem: &str, key_pem: &str, client_ca_pem: Option<&str>) -> Result<Acceptor, String> {
        crate::sink::certificates(cert_pem)?;
        if let Some(pem) = client_ca_pem {
            crate::sink::certificates(pem)?;
        }
        private_key(key_pem)?;
        Err("this build has no TLS, so it cannot take connections under it".into())
    }

    /// Põe uma conexão recém-aceita sob TLS. O aperto de mãos acontece nas primeiras leituras.
    #[cfg(feature = "tls")]
    pub fn accept(&self, stream: TcpStream) -> io::Result<Conn> {
        let session = rustls::ServerConnection::new(self.config.clone()).map_err(io::Error::other)?;
        Ok(Conn::Tls(Box::new(rustls::StreamOwned::new(session, stream))))
    }

    #[cfg(not(feature = "tls"))]
    pub fn accept(&self, _: TcpStream) -> io::Result<Conn> {
        Err(io::Error::other("no TLS in this build"))
    }

    /// Passa para TLS uma conversa que começou às claras, como o STARTTLS pede.
    pub fn upgrade(&self, conn: Conn) -> io::Result<Conn> {
        match conn {
            Conn::Plain(stream) => self.accept(stream),
            #[cfg(feature = "tls")]
            already => Ok(already),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CERT: &str = include_str!("../tests/tls/cert.pem");
    const KEY: &str = include_str!("../tests/tls/key.pem");

    #[test]
    fn reads_a_private_key_in_the_formats_there_are() {
        assert_eq!(private_key(KEY).unwrap().0, "pkcs8");
        assert_eq!(private_key("-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----").unwrap(), ("pkcs1", vec![0, 0, 0]));
        assert_eq!(private_key("x\n-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n").unwrap().0, "sec1");
        for (bad, want) in [("", "no private key"), (CERT, "no private key"), ("-----BEGIN PRIVATE KEY-----\nAAAA", "does not end"), ("-----BEGIN PRIVATE KEY-----\n***\n-----END PRIVATE KEY-----", "not base64"), ("-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----", "protected by a password")] {
            assert!(private_key(bad).unwrap_err().contains(want), "{bad:?}");
        }
    }

    #[cfg(feature = "tls")]
    #[test]
    fn takes_a_certificate_with_its_key_and_refuses_a_mismatch() {
        assert!(Acceptor::new(CERT, KEY, None).is_ok());
        assert!(Acceptor::new(CERT, KEY, Some("not pem")).err().unwrap().contains("no certificate"));
        assert!(Acceptor::new("not pem", KEY, None).err().unwrap().contains("no certificate"));
        assert!(Acceptor::new(CERT, CERT, None).err().unwrap().contains("no private key"));
        // uma chave que não é a do certificado, ou que não é chave
        assert!(Acceptor::new(CERT, "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----", None).err().unwrap().contains("cannot be used together"));
    }
}
