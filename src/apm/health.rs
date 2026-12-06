//! Como estão o Beyla e o perfilador ao lado do coletor, dito no estado que ele manda ao vigia
//! (o `error` de `POST /collectors/<nome>/sync`, que `GET /collectors` mostra): quem instala vê
//! ali, sem abrir o log do pod, que um dos dois não está servindo e o que fazer.

use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Sem pilha nenhuma do perfilador por este tempo, ele não está amostrando: ele manda a cada 5 s
/// (`reporter_interval`), mesmo com o nó parado (os processos dele mesmo).
pub(crate) const PROFILER_QUIET: Duration = Duration::from_secs(5 * 60);
/// O Beyla leva um minuto ou mais para abrir a porta ao subir: só se diz que não responde
/// depois de falhar por este tempo seguido.
pub(crate) const BEYLA_QUIET: Duration = Duration::from_secs(2 * 60);

#[derive(Debug)]
struct State {
    /// Por que a última leitura do Beyla falhou, e desde quando falha; `None` quando respondeu.
    beyla: Option<(String, Instant)>,
    /// O Beyla já respondeu alguma vez desde que o coletor subiu?
    answered: bool,
    /// O perfilador é esperado (`apm.profiles`), e quando chegou a última pilha dele.
    profiler: bool,
    stacks: Option<Instant>,
    since: Instant,
}

#[derive(Debug)]
pub(crate) struct Health(Mutex<State>);

impl Health {
    pub(crate) fn new(profiler: bool, now: Instant) -> Health {
        Health(Mutex::new(State { beyla: None, answered: false, profiler, stacks: None, since: now }))
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A leitura do Beyla em `at`: `Ok` respondeu; `Err`, o endereço e o motivo.
    pub(crate) fn beyla(&self, read: Result<(), String>, at: Instant) {
        let mut s = self.state();
        s.beyla = match read {
            Ok(()) => {
                s.answered = true;
                None
            }
            Err(why) => Some((why, s.beyla.as_ref().map_or(at, |(_, since)| *since))),
        };
    }

    /// Chegou um pedido do perfilador com pilhas.
    pub(crate) fn stacks(&self, at: Instant) {
        self.state().stacks = Some(at);
    }

    /// O que diz que o Beyla ou o perfilador não sobem por falta de permissão, para o
    /// diagnóstico do nó (`preflight`): o Beyla que nunca respondeu nos `BEYLA_QUIET` depois de
    /// o coletor subir (o motivo da última leitura), e o perfilador esperado calado por
    /// `PROFILER_QUIET`. Um Beyla que respondeu e depois parou não é permissão.
    pub(crate) fn silent(&self, now: Instant) -> (Option<String>, bool) {
        let s = self.state();
        let beyla = s.beyla.as_ref().filter(|_| !s.answered && now.saturating_duration_since(s.since) >= BEYLA_QUIET).map(|(why, _)| why.clone());
        let profiler = s.profiler && now.saturating_duration_since(s.stacks.unwrap_or(s.since)) >= PROFILER_QUIET;
        (beyla, profiler)
    }

    /// O que não está bem, numa linha para quem instala; `None` quando tudo serve.
    pub(crate) fn problem(&self, now: Instant) -> Option<String> {
        let s = self.state();
        let mut out = Vec::new();
        if let Some((why, _)) = s.beyla.as_ref().filter(|(_, since)| now.saturating_duration_since(*since) >= BEYLA_QUIET) {
            // Ao subir pela primeira vez o Beyla pode levar minutos instrumentando: aguarda-se.
            if s.answered {
                out.push(format!("APM: {why}; veja o log do contêiner beyla (sem as capacidades ou sem eBPF no kernel, talvez precise do nível 2)"));
            } else {
                out.push(format!("APM: aguardando o Beyla ({why}); se não responder, veja o log do contêiner beyla"));
            }
        }
        if s.profiler {
            let quiet = now.saturating_duration_since(s.stacks.unwrap_or(s.since));
            if quiet >= PROFILER_QUIET {
                let what = if s.stacks.is_none() { "perfilador nunca enviou pilhas".to_string() } else { format!("perfilador sem enviar pilhas há {} min", quiet.as_secs() / 60) };
                out.push(format!("APM: {what}: veja o log do contêiner profiler; talvez precise do nível 2 (SYS_ADMIN); os perfis saem unsupported, as métricas seguem"));
            }
        }
        (!out.is_empty()).then(|| out.join("; "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn beyla_silent_and_profiler_quiet_are_told_and_clear_when_they_come_back() {
        let t0 = Instant::now();
        let h = Health::new(true, t0);
        assert_eq!(h.problem(t0), None);
        assert_eq!(h.problem(t0 + Duration::from_secs(299)), None);
        // nunca mandou nada em 5 minutos
        let p = h.problem(t0 + PROFILER_QUIET).unwrap();
        assert!(p.contains("perfilador nunca enviou pilhas") && p.contains("contêiner profiler") && p.contains("nível 2"), "{p}");
        h.stacks(t0 + Duration::from_secs(310));
        assert_eq!(h.problem(t0 + Duration::from_secs(320)), None);
        // e depois parou por 7 minutos
        let p = h.problem(t0 + Duration::from_secs(310 + 7 * 60)).unwrap();
        assert!(p.contains("há 7 min"), "{p}");
        h.stacks(t0 + Duration::from_secs(800));
        h.beyla(Err("Beyla sem resposta em http://127.0.0.1:9400/metrics (connection refused)".into()), t0 + Duration::from_secs(801));
        // ao subir, o Beyla demora: um minuto sem resposta ainda não é problema
        assert_eq!(h.problem(t0 + Duration::from_secs(861)), None);
        h.beyla(Err("Beyla sem resposta em http://127.0.0.1:9400/metrics (connection refused)".into()), t0 + Duration::from_secs(861));
        let p = h.problem(t0 + Duration::from_secs(801) + BEYLA_QUIET).unwrap();
        // nunca respondeu: aguardando, sem falar de nível
        assert!(p.starts_with("APM: aguardando o Beyla (Beyla sem resposta") && !p.contains("nível"), "{p}");
        h.beyla(Ok(()), t0 + Duration::from_secs(900));
        h.beyla(Err("Beyla sem resposta em http://127.0.0.1:9400/metrics (connection refused)".into()), t0 + Duration::from_secs(901));
        let p = h.problem(t0 + Duration::from_secs(901) + BEYLA_QUIET).unwrap();
        assert!(p.starts_with("APM: Beyla sem resposta em http://127.0.0.1:9400/metrics") && p.contains("contêiner beyla") && !p.contains("perfilador"), "{p}");
        h.beyla(Ok(()), t0 + Duration::from_secs(1030));
        h.stacks(t0 + Duration::from_secs(1030));
        assert_eq!(h.problem(t0 + Duration::from_secs(1031)), None);
    }

    #[test]
    fn without_the_profiler_its_silence_is_nothing() {
        let t0 = Instant::now();
        let h = Health::new(false, t0);
        assert_eq!(h.problem(t0 + Duration::from_secs(3600)), None);
        assert_eq!(h.silent(t0 + Duration::from_secs(3600)), (None, false));
    }

    #[test]
    fn the_silence_that_tells_the_level_is_only_from_the_start() {
        let t0 = Instant::now();
        let refused = || Err("Beyla sem resposta em http://127.0.0.1:9400/metrics (connection refused)".to_string());
        let h = Health::new(true, t0);
        h.beyla(refused(), t0 + Duration::from_secs(10));
        // dois minutos depois de subir, sem resposta nunca: o Beyla não subiu
        assert_eq!(h.silent(t0 + Duration::from_secs(119)), (None, false));
        let (beyla, profiler) = h.silent(t0 + BEYLA_QUIET);
        assert!(beyla.unwrap().contains("connection refused") && !profiler);
        // o perfilador calado cinco minutos
        assert!(h.silent(t0 + PROFILER_QUIET).1);
        h.stacks(t0 + PROFILER_QUIET);
        assert!(!h.silent(t0 + PROFILER_QUIET + Duration::from_secs(1)).1);
        // um Beyla que respondeu e depois caiu não é falta de permissão
        let h = Health::new(false, t0);
        h.beyla(Ok(()), t0 + Duration::from_secs(60));
        h.beyla(refused(), t0 + Duration::from_secs(120));
        assert_eq!(h.silent(t0 + Duration::from_secs(900)), (None, false));
    }
}
