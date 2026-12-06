//! A porta de saída: para onde os eventos vão. O coletor inteiro fala só com `Sink`; quem a
//! implementa é o adaptador HTTP, e, nos testes, o que o teste quiser.

use std::time::Duration;

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// O destino ficou com os eventos.
    Accepted,
    /// Não ficou, mas pode ficar depois: fora do ar, ocupado, sem rede.
    Later(String),
    /// Recusou a chave. Os eventos ficam na fila: é a configuração que está errada.
    Unauthorized(String),
    /// Recusou os eventos em si, e recusaria de novo: não adianta guardar.
    Refused(String),
}

pub trait Sink: Send + Sync {
    /// Entrega um lote de eventos, um JSON por linha, a uma fonte do vigia.
    fn send(&self, source: &str, key: &str, body: &[u8]) -> Outcome;

    /// Pergunta ao vigia o que ele tem para este coletor (`GET <path>`, como os pedidos de
    /// perfil). Quem não fala com um vigia de verdade não tem o que responder.
    fn ask(&self, _path: &str, _key: &str) -> Result<String, String> {
        Err("this destination does not answer questions".into())
    }
}

/// O vigia, por HTTP ou HTTPS.
pub struct Http {
    base: String,
    agent: ureq::Agent,
}

impl Http {
    /// O vigia em `base`. `proxy` é um proxy HTTP por onde sair; `ca_pem` são autoridades
    /// certificadoras a aceitar além das públicas, para o vigia com certificado da casa.
    pub fn new(base: &str, proxy: Option<&str>, ca_pem: Option<&str>) -> Result<Http, String> {
        let mut builder = ureq::AgentBuilder::new().timeout_connect(Duration::from_secs(10)).timeout(Duration::from_secs(30)).user_agent(concat!("vigia-coletor/", env!("CARGO_PKG_VERSION")));
        if let Some(proxy) = proxy {
            builder = builder.proxy(ureq::Proxy::new(proxy).map_err(|e| format!("the proxy {proxy:?} cannot be used: {e}"))?);
        }
        if let Some(pem) = ca_pem {
            builder = with_authorities(builder, pem)?;
        }
        Ok(Http { base: base.trim_end_matches('/').to_string(), agent: builder.build() })
    }
}

/// Os certificados de um arquivo PEM, em DER.
pub fn certificates(pem: &str) -> Result<Vec<Vec<u8>>, String> {
    let mut out = Vec::new();
    let mut rest = pem;
    while let Some(start) = rest.find("-----BEGIN CERTIFICATE-----") {
        let after = &rest[start + 27..];
        let end = after.find("-----END CERTIFICATE-----").ok_or("a certificate that does not end")?;
        let der = crate::text::base64(&after[..end]).filter(|d| !d.is_empty()).ok_or("a certificate that is not base64")?;
        out.push(der);
        rest = &after[end + 25..];
    }
    if out.is_empty() {
        return Err("no certificate in the file: it must be PEM, with BEGIN CERTIFICATE lines".into());
    }
    Ok(out)
}

/// O cliente HTTP com as autoridades de `pem` além das públicas: também o da API do Kubernetes.
#[cfg(feature = "tls")]
pub(crate) fn with_authorities(builder: ureq::AgentBuilder, pem: &str) -> Result<ureq::AgentBuilder, String> {
    use std::sync::Arc;
    // As públicas continuam valendo: o arquivo acrescenta, não substitui.
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for der in certificates(pem)? {
        roots.add(rustls::pki_types::CertificateDer::from(der)).map_err(|e| format!("a certificate of the file is not accepted: {e}"))?;
    }
    // O mesmo provedor de criptografia que o cliente HTTP usa. A biblioteca o marca como
    // antigo por não ter algoritmos pós-quânticos; trocá-lo é trocar o do cliente junto.
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(builder.tls_config(Arc::new(config)))
}

#[cfg(not(feature = "tls"))]
pub(crate) fn with_authorities(_: ureq::AgentBuilder, pem: &str) -> Result<ureq::AgentBuilder, String> {
    certificates(pem)?;
    Err("this build has no TLS, so a file of certificate authorities has no use".into())
}

impl Sink for Http {
    fn send(&self, source: &str, key: &str, body: &[u8]) -> Outcome {
        let url = format!("{}/in/{}", self.base, source);
        let request = self.agent.post(&url).set("Authorization", &format!("Bearer {key}")).set("Content-Type", "application/json");
        match request.send_bytes(body) {
            Ok(_) => Outcome::Accepted,
            Err(ureq::Error::Status(code, response)) => {
                let said = response.into_string().unwrap_or_default();
                let said = format!("HTTP {code}: {}", said.trim().chars().take(200).collect::<String>());
                match code {
                    401 | 403 => Outcome::Unauthorized(said),
                    // Pedido que o destino não aceita como está: mandar de novo não muda a resposta.
                    400 | 404 | 413 | 415 | 422 => Outcome::Refused(said),
                    _ => Outcome::Later(said),
                }
            }
            Err(other) => Outcome::Later(other.to_string()),
        }
    }

    fn ask(&self, path: &str, key: &str) -> Result<String, String> {
        self.asked(path, key)
    }
}

impl Http {
    fn asked(&self, path: &str, key: &str) -> Result<String, String> {
        let url = format!("{}{path}", self.base);
        let request = self.agent.get(&url).timeout(Duration::from_secs(10)).set("Authorization", &format!("Bearer {key}")).set("Accept", "application/json");
        match request.call() {
            Ok(response) if response.status() == 204 => Ok(String::new()),
            Ok(response) => {
                use std::io::Read;
                let mut body = String::new();
                response.into_reader().take(4 << 20).read_to_string(&mut body).map_err(|e| e.to_string())?;
                Ok(body)
            }
            Err(ureq::Error::Status(code, response)) => Err(format!("HTTP {code}: {}", response.into_string().unwrap_or_default().trim().chars().take(200).collect::<String>())),
            Err(other) => Err(other.to_string()),
        }
    }
}

impl crate::manage::Control for Http {
    fn sync(&self, name: &str, key: &str, status: &str) -> Result<crate::manage::Told, String> {
        let url = format!("{}/collectors/{}/sync", self.base, name);
        // Mais curto que o envio de eventos: é quem segura a parada do coletor.
        let request = self.agent.post(&url).timeout(Duration::from_secs(10)).set("Authorization", &format!("Bearer {key}")).set("Content-Type", "application/json");
        match request.send_string(status) {
            Ok(response) => {
                let version = response.header("X-Vigia-Collector-Version").and_then(|v| v.trim().parse().ok()).ok_or("the answer has no version: is this address vigia's?")?;
                let program = response.header("X-Vigia-Collector-Program").map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
                let config = if response.status() == 204 { None } else { Some(response.into_string().map_err(|e| e.to_string())?) };
                Ok(crate::manage::Told { version, config, program })
            }
            Err(ureq::Error::Status(code, response)) => {
                let said = response.into_string().unwrap_or_default();
                Err(format!("HTTP {code}: {}", said.trim().chars().take(200).collect::<String>()))
            }
            Err(other) => Err(other.to_string()),
        }
    }

    fn program(&self, name: &str, key: &str, system: &str, arch: &str) -> Result<crate::manage::Program, String> {
        use std::io::Read;
        let url = format!("{}/collectors/{}/program", self.base, name);
        let request = self.agent.get(&url).timeout(Duration::from_secs(120)).query("os", system).query("arch", arch).set("Authorization", &format!("Bearer {key}"));
        match request.call() {
            Ok(response) => {
                let sum = response.header("X-Vigia-Collector-Program-Sha256").map(str::to_string).ok_or("the answer does not say the SHA-256 of the program")?;
                // Sem assinatura, ou uma que não é base64: vazia, e recusada ao conferir.
                let signature = response.header("X-Vigia-Collector-Program-Signature").and_then(crate::text::base64).unwrap_or_default();
                // Um teto: um programa do coletor tem poucos megabytes.
                let mut bytes = Vec::new();
                response.into_reader().take(64 << 20).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
                Ok(crate::manage::Program { bytes, sha256: sum, signature })
            }
            Err(ureq::Error::Status(code, response)) => Err(format!("HTTP {code}: {}", response.into_string().unwrap_or_default().trim().chars().take(200).collect::<String>())),
            Err(other) => Err(other.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Um certificado de teste, autoassinado, que não protege nada.
    const PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIBfTCCASOgAwIBAgIUfXoQm0yXv0m7m3wq7l6yJ4b3mXkwCgYIKoZIzj0EAwIwFDES\nMBAGA1UEAwwJdGVzdGUtY2EwHhcNMjYxMjA0MDAwMDAwWhcNMzYxMjAxMDAwMDAwWjAU\nMRIwEAYDVQQDDAl0ZXN0ZS1jYTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABFv3\n-----END CERTIFICATE-----\n";

    #[test]
    fn reads_the_certificates_of_a_pem_file() {
        let two = format!("texto antes\n{PEM}no meio\n{PEM}");
        let certs = certificates(&two).unwrap();
        assert_eq!(certs.len(), 2);
        assert_eq!(certs[0][0], 0x30, "DER starts with a sequence");
        assert_eq!(certs[0], certs[1]);
        for (bad, want) in [("", "no certificate"), ("just text", "no certificate"), ("-----BEGIN CERTIFICATE-----\nAAAA", "does not end"), ("-----BEGIN CERTIFICATE-----\n***\n-----END CERTIFICATE-----", "not base64")] {
            assert!(certificates(bad).unwrap_err().contains(want), "{bad:?}");
        }
    }

    #[test]
    fn refuses_a_proxy_or_authorities_it_cannot_use() {
        assert!(Http::new("https://v", None, None).is_ok());
        assert!(Http::new("https://v", Some("http://proxy.local:3128"), None).is_ok());
        // a forma do proxy é conferida na configuração, que exige http://
        assert!(Http::new("https://v", None, Some("not pem")).err().unwrap().contains("no certificate"));
        // um arquivo com forma de certificado, mas que não é um, é recusado ao subir, e não ao enviar
        assert!(Http::new("https://v", None, Some(PEM)).is_err());
    }
}
