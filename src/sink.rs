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
}

/// O vigia, por HTTP ou HTTPS.
pub struct Http {
    base: String,
    agent: ureq::Agent,
}

impl Http {
    pub fn new(base: &str) -> Http {
        let agent = ureq::AgentBuilder::new().timeout_connect(Duration::from_secs(10)).timeout(Duration::from_secs(30)).user_agent(concat!("vigia-coletor/", env!("CARGO_PKG_VERSION"))).build();
        Http { base: base.trim_end_matches('/').to_string(), agent }
    }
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
}
