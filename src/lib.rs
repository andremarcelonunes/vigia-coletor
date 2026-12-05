//! O coletor do vigia: recebe syslog e traps SNMP na rede do cliente e os envia ao vigia.
//!
//! As camadas apontam para dentro, como no vigia: `syslog`, `snmp`, `json` e `event` não
//! conhecem rede nem disco; `sink` é a porta de saída e `spool` a fila; `run` junta tudo;
//! `manage` troca o que roda pelo que o vigia mandou; e só `main` sabe que o destino é HTTP.
pub mod config;
pub mod event;
pub mod json;
pub mod run;
pub mod sink;
pub mod snmp;
mod snmp_poll;
mod host_metrics;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod discovery;
pub mod spool;
pub mod syslog;
pub mod text;
pub mod email;
pub mod tail;
pub mod usm;
pub mod mib;
pub mod manage;
pub mod tls;
pub mod guard;
pub mod winlog;
