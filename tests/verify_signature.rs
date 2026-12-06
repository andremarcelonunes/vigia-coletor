//! `vigia-coletor --verify-signature`: o que o instalador chama para conferir um arquivo baixado.

use ed25519_dalek::{Signer, SigningKey};
use std::path::PathBuf;
use std::process::Command;

fn base64(bytes: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in bytes.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            out.push(if i <= c.len() { T[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    out
}

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("vigia-verify-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn run(args: &[&std::path::Path]) -> (i32, String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_vigia-coletor")).args(args).output().unwrap();
    (o.status.code().unwrap(), String::from_utf8_lossy(&o.stdout).into(), String::from_utf8_lossy(&o.stderr).into())
}

#[test]
fn checks_a_file_against_the_machine_key_raw_or_base64() {
    let d = dir("ok");
    let key = SigningKey::from_bytes(&[5; 32]);
    let body: Vec<u8> = (0..(2 << 20) + 3).map(|i| (i % 253) as u8).collect();
    let file = d.join("companheiro.bin");
    std::fs::write(&file, &body).unwrap();
    let raw = d.join("raw.sig");
    std::fs::write(&raw, key.sign(&body).to_bytes()).unwrap();
    let text = d.join("text.sig");
    std::fs::write(&text, format!("{}\n", base64(&key.sign(&body).to_bytes()))).unwrap();
    let pubkey = d.join("lancamento.pub");
    std::fs::write(&pubkey, format!("{}\n", base64(&key.verifying_key().to_bytes()))).unwrap();
    let conf = d.join("coletor.conf");
    std::fs::write(&conf, format!("vigia = http://127.0.0.1:1\ndir = {}\ncollector.update_key_file = {}\n", d.display(), pubkey.display())).unwrap();
    let flag = std::path::Path::new("--verify-signature");
    let cfg = std::path::Path::new("--config");

    for sig in [&raw, &text] {
        let (code, out, _) = run(&[flag, &file, sig, cfg, &conf]);
        assert_eq!((code, out.contains("assinatura confere")), (0, true), "{sig:?}");
    }
    // sem a configuração, só vale a chave compilada: a desta máquina de teste não é ela
    let (code, out, err) = run(&[flag, &file, &raw]);
    assert_eq!(code, 1);
    assert!(out.is_empty() && err.contains("not signed by the release key"), "{err}");

    // arquivo alterado
    let mut bad = body.clone();
    bad[1 << 20] ^= 1;
    let bad_file = d.join("alterado.bin");
    std::fs::write(&bad_file, &bad).unwrap();
    let (code, _, err) = run(&[flag, &bad_file, &raw, cfg, &conf]);
    assert_eq!(code, 1);
    assert!(err.contains("not signed by the release key"), "{err}");

    // chave errada na máquina
    let other = d.join("outra.pub");
    std::fs::write(&other, base64(&SigningKey::from_bytes(&[6; 32]).verifying_key().to_bytes())).unwrap();
    std::fs::write(&conf, format!("vigia = http://127.0.0.1:1\ndir = {}\ncollector.update_key_file = {}\n", d.display(), other.display())).unwrap();
    assert_eq!(run(&[flag, &file, &raw, cfg, &conf]).0, 1);

    // assinatura que não é assinatura, e arquivo que não existe
    let junk = d.join("lixo.sig");
    std::fs::write(&junk, "isto nao e uma assinatura").unwrap();
    let (code, _, err) = run(&[flag, &file, &junk]);
    assert_eq!(code, 1);
    assert!(err.contains("neither a raw"), "{err}");
    assert_eq!(run(&[flag, &d.join("nao-existe"), &raw]).0, 1);
    let _ = std::fs::remove_dir_all(&d);
}
