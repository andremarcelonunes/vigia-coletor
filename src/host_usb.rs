//! Os dispositivos USB da máquina (`host.usb`): o PinPad, o leitor de código de barras, a
//! balança, a impressora de cupom, no ritmo das medidas. Um fato por máquina, com a lista do
//! que está ligado agora (`state = on`), o que apareceu e sumiu desde a leitura anterior,
//! guardada em `<dir>/host-usb.json`, e o que estava e saiu (`off`, `state = off`), lembrado por
//! até 24 h. Os hubs ficam de fora: não são o que alguém procura no caixa.
//!
//! No Linux pelo /sys/bus/usb/devices; no macOS pelo `system_profiler SPUSBDataType -json`; no
//! Windows pelo `Get-PnpDevice`, numa chamada só do PowerShell, com prazo. Quem lê é separado
//! de quem pergunta, para ser testado em qualquer sistema com respostas capturadas.
// Os leitores de um sistema ficam sem uso nos outros, mas são testados em todos.
#![allow(dead_code)]

use crate::host_inventory::{array, quoted};
use crate::json::{Object, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Um dispositivo USB como o fato o diz.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Device {
    /// Estável entre leituras: `VID:PID:serial`, ou `VID:PID@porta` quando não há serial.
    pub id: String,
    pub vendor_id: String,
    pub product_id: String,
    pub vendor: Option<String>,
    pub product: Option<String>,
    /// `hid`, `printer`, `mass_storage`, `serial`, `audio`, `video`, `smart_card`, `hub` ou `other`.
    pub class: &'static str,
    pub serial: Option<String>,
    /// `ok`, `error` ou `disabled` (os dois últimos só o Windows diz).
    pub status: &'static str,
    /// O `UUID:` do IEEE 1284 Device ID de uma impressora, nu e em minúsculas, quando ela diz
    /// (só o macOS o lê). Não vai no fato: serve para achar a fila do CUPS que é dela.
    pub printer_uuid: Option<String>,
}

/// A classe USB (do dispositivo ou da interface), pelo código da USB-IF.
pub(crate) fn class_of(code: u8) -> &'static str {
    match code {
        0x01 => "audio",
        // CDC (comunicação e dados): a porta serial dos PinPads e das balanças.
        0x02 | 0x0a => "serial",
        0x03 => "hid",
        0x07 => "printer",
        0x08 => "mass_storage",
        0x09 => "hub",
        0x0b => "smart_card",
        0x0e | 0x10 => "video",
        _ => "other",
    }
}

/// Os conversores USB-serial (FTDI, Prolific, Silicon Labs, WCH): classe de fabricante (0xff),
/// mas o que está do outro lado é uma porta serial, como a da balança.
const SERIAL_BRIDGES: &[&str] = &["0403", "067b", "10c4", "1a86"];

/// A classe do dispositivo: impressora quando alguma interface é de impressora (0x07: a
/// multifuncional é composta, com o scanner e o cartão ao lado); senão a dele, quando diz uma;
/// senão a primeira interface que diz; senão, se é um conversor serial, `serial`.
pub(crate) fn pick_class(device: Option<u8>, interfaces: &[u8], vendor_id: &str) -> &'static str {
    if interfaces.contains(&0x07) {
        return "printer";
    }
    if let Some(code) = device.filter(|c| !matches!(c, 0x00 | 0xef | 0xff)) {
        return class_of(code);
    }
    if let Some(class) = interfaces.iter().map(|c| class_of(*c)).find(|c| *c != "other") {
        return class;
    }
    if SERIAL_BRIDGES.contains(&vendor_id) { "serial" } else { "other" }
}

/// Quatro dígitos hexadecimais em minúsculas: `0x04b8  (Seiko Epson Corp.)`, `04B8` ou `4b8`.
pub(crate) fn hex4(text: &str) -> Option<String> {
    let text = text.trim();
    let text = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")).unwrap_or(text);
    let digits: String = text.chars().take_while(char::is_ascii_hexdigit).collect();
    u16::from_str_radix(&digits, 16).ok().map(|n| format!("{n:04x}"))
}

/// Um texto que vale guardar: aparado, não vazio.
fn clean(text: Option<&str>) -> Option<String> {
    text.map(str::trim).filter(|t| !t.is_empty()).map(String::from)
}

/// Um serial que identifica: sem os vazios e os de zeros só (o de muito adaptador barato).
fn serial(text: Option<&str>) -> Option<String> {
    clean(text).filter(|s| s.chars().any(|c| c.is_ascii_alphanumeric() && c != '0'))
}

/// Monta o dispositivo, com o id estável.
fn device(vendor_id: String, product_id: String, vendor: Option<String>, product: Option<String>, class: &'static str,
          serial: Option<String>, port: &str, status: &'static str) -> Device {
    let id = match &serial {
        Some(serial) => format!("{vendor_id}:{product_id}:{serial}"),
        None => format!("{vendor_id}:{product_id}@{port}"),
    };
    Device { id, vendor_id, product_id, vendor, product, class, serial, status, printer_uuid: None }
}

/// Sem hubs, em ordem de id, e sem ids repetidos: dois aparelhos com o mesmo serial (os
/// baratos repetem) levam a porta também.
fn finish(found: Vec<(Device, String)>) -> Vec<Device> {
    let mut count: BTreeMap<String, usize> = BTreeMap::new();
    for (device, _) in &found {
        *count.entry(device.id.clone()).or_default() += 1;
    }
    let mut out: Vec<Device> = found.into_iter().filter(|(d, _)| d.class != "hub").map(|(mut device, port)| {
        if count[&device.id] > 1 && device.serial.is_some() {
            device.id = format!("{}@{port}", device.id);
        }
        device
    }).collect();
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out
}

/// O que o Linux diz, por diretório de /sys/bus/usb/devices: o nome (`1-1.2` é um
/// dispositivo, `1-1.2:1.0` uma interface dele, `usb1` um hub raiz) e os arquivos lidos.
pub(crate) type Sysfs = BTreeMap<String, BTreeMap<String, String>>;

/// Os arquivos que interessam em cada diretório.
const SYSFS_FILES: &[&str] = &["idVendor", "idProduct", "manufacturer", "product", "serial", "bDeviceClass", "bInterfaceClass"];

/// Lê o /sys/bus/usb/devices (ou outro diretório igual). `None` quando não há.
pub(crate) fn read_sysfs(root: &Path) -> Option<Sysfs> {
    let mut out = Sysfs::new();
    for entry in std::fs::read_dir(root).ok()?.flatten().take(512) {
        let name = entry.file_name().to_string_lossy().into_owned();
        let mut files = BTreeMap::new();
        for file in SYSFS_FILES {
            if let Ok(text) = std::fs::read_to_string(entry.path().join(file)) {
                files.insert((*file).to_string(), text.trim().to_string());
            }
        }
        out.insert(name, files);
    }
    Some(out)
}

/// Os dispositivos do /sys: os hubs raiz (`usbN`) e os hubs ficam de fora; a classe vem do
/// bDeviceClass ou das interfaces (bInterfaceClass).
pub(crate) fn linux(sysfs: &Sysfs) -> Vec<Device> {
    let code = |text: Option<&String>| text.and_then(|t| u8::from_str_radix(t.trim(), 16).ok());
    let mut found = Vec::new();
    for (name, files) in sysfs {
        if name.contains(':') || name.starts_with("usb") {
            continue;
        }
        let (Some(vendor_id), Some(product_id)) = (files.get("idVendor").and_then(|v| hex4(v)), files.get("idProduct").and_then(|p| hex4(p))) else { continue };
        let prefix = format!("{name}:");
        let interfaces: Vec<u8> = sysfs.iter().filter(|(n, _)| n.starts_with(&prefix)).filter_map(|(_, f)| code(f.get("bInterfaceClass"))).collect();
        let class = pick_class(code(files.get("bDeviceClass")), &interfaces, &vendor_id);
        found.push((device(vendor_id, product_id, clean(files.get("manufacturer").map(String::as_str)), clean(files.get("product").map(String::as_str)),
                           class, serial(files.get("serial").map(String::as_str)), name, "ok"), name.clone()));
    }
    finish(found)
}

/// A classe pelo nome, para quem não diz a classe (o `system_profiler` não diz).
fn guess_class(name: &str, vendor_id: &str) -> &'static str {
    let lower = name.to_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| lower.contains(w));
    if has(&["hub"]) {
        "hub"
    } else if SERIAL_BRIDGES.contains(&vendor_id) || has(&["uart", "serial", "com port"]) {
        "serial"
    } else if has(&["printer", "tm-t", "receipt"]) {
        "printer"
    } else if has(&["smart card", "smartcard", "ccid", "card reader"]) {
        "smart_card"
    } else if has(&["keyboard", "mouse", "receiver", "scanner", "barcode", "bar code", "trackpad"]) {
        "hid"
    } else if has(&["camera", "webcam", "video"]) {
        "video"
    } else if has(&["audio", "headset", "speaker", "microphone"]) {
        "audio"
    } else if has(&["flash", "disk", "storage", "ssd", "card"]) {
        "mass_storage"
    } else {
        "other"
    }
}

/// Um campo do IEEE 1284 Device ID (`MFG:HP;MDL:...;UUID:...;`), pela chave, sem espaços.
pub(crate) fn ieee1284_field<'a>(id: &'a str, key: &str) -> Option<&'a str> {
    id.split(';').find_map(|field| {
        let (k, v) = field.trim().split_once(':')?;
        k.trim().eq_ignore_ascii_case(key).then(|| v.trim()).filter(|v| !v.is_empty())
    })
}

/// Os dispositivos do `system_profiler SPUSBDataType -json`: a árvore dos barramentos, com os
/// dispositivos em `_items`; os hubs (pelo nome) ficam de fora, o que está atrás deles não.
pub(crate) fn mac(v: &Value) -> Vec<Device> {
    fn walk(node: &Value, found: &mut Vec<(Device, String)>) {
        for item in node.get("_items").items() {
            if let Some(vendor_id) = item.get("vendor_id").text().and_then(hex4) {
                let name = clean(item.get("_name").text());
                let product_id = item.get("product_id").text().and_then(hex4).unwrap_or_else(|| "0000".into());
                // location_id: `0x00130000 / 2`, o caminho da porta.
                let port = item.get("location_id").text().and_then(|l| l.split_whitespace().next()).unwrap_or("").to_string();
                // O IEEE 1284 Device ID só vem de uma interface de impressora (0x07): `CLS:PRINTER`
                // diz que é uma, mesmo com um nome que não diz (`Deskjet 3510 series`).
                let ieee1284 = item.get("1284DeviceID").text().unwrap_or("");
                let printer = ieee1284_field(ieee1284, "CLS").is_some_and(|v| v.eq_ignore_ascii_case("PRINTER"));
                let class = if printer { "printer" } else { guess_class(name.as_deref().unwrap_or(""), &vendor_id) };
                let mut found_device = device(vendor_id, product_id, clean(item.get("manufacturer").text()), name, class,
                                              serial(item.get("serial_num").text()), &port, "ok");
                found_device.printer_uuid = ieee1284_field(ieee1284, "UUID").map(|u| u.trim_start_matches("urn:uuid:").to_ascii_lowercase());
                found.push((found_device, port));
            }
            walk(item, found);
        }
    }
    let mut found = Vec::new();
    for bus in v.get("SPUSBDataType").items() {
        walk(bus, &mut found);
    }
    finish(found)
}

/// O script do Windows: os dispositivos USB presentes e, numa chamada só, o nome que cada um
/// diz de si pelo barramento (o iProduct: `TM-T20`, e não `USB Printing Support`).
pub(crate) const WINDOWS_SCRIPT: &str = r#"$ErrorActionPreference='SilentlyContinue'
$ProgressPreference='SilentlyContinue'
[Console]::OutputEncoding=New-Object System.Text.UTF8Encoding $false
$o=@{}
$d=@(Get-PnpDevice -PresentOnly | Where-Object { $_.InstanceId -like 'USB\*' })
$o.usb=@($d | ForEach-Object { @{id=$_.InstanceId; name=$_.FriendlyName; maker=$_.Manufacturer; class=$_.Class; status=[string]$_.Status; code=$_.ConfigManagerErrorCode; compat=@($_.CompatibleID)} })
if($d.Count -gt 0){ $o.desc=@(try { Get-PnpDeviceProperty -InstanceId @($d | ForEach-Object { $_.InstanceId }) -KeyName DEVPKEY_Device_BusReportedDeviceDesc -ErrorAction Stop | Where-Object { $_.Data } | ForEach-Object { @{id=$_.InstanceId; data=[string]$_.Data} } } catch { $null }) }
$o | ConvertTo-Json -Depth 4 -Compress
"#;

/// A classe pela classe de PnP, quando os IDs compatíveis não dizem.
fn pnp_class(class: &str) -> &'static str {
    match class.to_ascii_lowercase().as_str() {
        "ports" => "serial",
        "hidclass" | "keyboard" | "mouse" => "hid",
        "printer" => "printer",
        "smartcardreader" => "smart_card",
        "image" | "camera" => "video",
        "media" | "audioendpoint" => "audio",
        "diskdrive" | "wpd" => "mass_storage",
        _ => "other",
    }
}

/// O código de classe num ID compatível: `USB\Class_07&SubClass_01&Prot_02` (a interface) ou
/// `USB\DevClass_09` (o dispositivo).
fn compat_code(ids: &[&str], prefix: &str) -> Option<u8> {
    ids.iter().find_map(|id| {
        let rest = id.get(4..).filter(|_| id.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("USB\\")))?;
        let digits = rest.strip_prefix(prefix)?;
        u8::from_str_radix(digits.get(..2)?, 16).ok()
    })
}

/// O VID e o PID de `USB\VID_04B8&PID_0E15\...`, e se é uma interface de um composto (`&MI_00`).
fn vid_pid(instance: &str) -> Option<(String, String, bool)> {
    let upper = instance.to_ascii_uppercase();
    let hardware = upper.split('\\').nth(1)?;
    let field = |key: &str| hardware.split('&').find_map(|part| part.strip_prefix(key)).and_then(hex4);
    Some((field("VID_")?, field("PID_")?, hardware.contains("&MI_")))
}

/// O estado de PnP: 22 é desligado; outro código, ou `Error`/`Degraded`, é erro.
fn pnp_status(status: Option<&str>, code: Option<u64>) -> &'static str {
    match (status.unwrap_or(""), code.unwrap_or(0)) {
        (_, 22) => "disabled",
        (_, c) if c != 0 => "error",
        (s, _) if s.eq_ignore_ascii_case("error") || s.eq_ignore_ascii_case("degraded") => "error",
        _ => "ok",
    }
}

/// Os dispositivos que o script do Windows leu. As interfaces de um composto (`&MI_xx`) não
/// são dispositivos: dão a classe ao pai. Os hubs raiz (`USB\ROOT_HUB*`) não têm VID.
pub(crate) fn windows(v: &Value) -> Vec<Device> {
    let text = |value: &Value| clean(value.text());
    let descriptions: BTreeMap<String, String> = v.get("desc").items().into_iter()
        .filter_map(|d| Some((text(d.get("id"))?.to_ascii_uppercase(), text(d.get("data"))?))).collect();
    let entries: Vec<(&Value, String, String, String, bool)> = v.get("usb").items().into_iter().filter_map(|item| {
        let instance = text(item.get("id"))?;
        let (vendor_id, product_id, child) = vid_pid(&instance)?;
        Some((item, instance, vendor_id, product_id, child))
    }).collect();
    // A classe de cada interface dos compostos, por VID:PID.
    let mut children: BTreeMap<(String, String), Vec<&'static str>> = BTreeMap::new();
    for (item, _, vendor_id, product_id, child) in &entries {
        if *child {
            let compat: Vec<&str> = item.get("compat").items().into_iter().filter_map(Value::text).collect();
            let class = compat_code(&compat, "Class_").map(class_of).filter(|c| *c != "other")
                .unwrap_or_else(|| pnp_class(item.get("class").text().unwrap_or("")));
            children.entry((vendor_id.clone(), product_id.clone())).or_default().push(class);
        }
    }
    let mut found = Vec::new();
    for (item, instance, vendor_id, product_id, child) in entries {
        if child {
            continue;
        }
        let compat: Vec<&str> = item.get("compat").items().into_iter().filter_map(Value::text).collect();
        let name = text(item.get("name"));
        let device_code = compat_code(&compat, "DevClass_");
        let mut class = match compat_code(&compat, "Class_") {
            Some(code) => pick_class(device_code, &[code], &vendor_id),
            None => pick_class(device_code, &[], &vendor_id),
        };
        if class == "other" {
            // Uma interface de impressora faz do composto uma impressora; senão, a primeira que diz.
            let classes = children.get(&(vendor_id.clone(), product_id.clone()));
            class = classes.and_then(|c| c.iter().copied().find(|c| *c == "printer").or_else(|| c.iter().copied().find(|c| *c != "other")))
                .unwrap_or_else(|| pnp_class(item.get("class").text().unwrap_or("")));
        }
        if class == "other" && name.as_deref().is_some_and(|n| n.to_ascii_lowercase().contains("hub")) {
            class = "hub";
        }
        // O terceiro pedaço do id é o serial, quando o aparelho tem um; sem serial, o Windows
        // gera um pela porta (com `&`), que serve de caminho.
        let tail = instance.rsplit('\\').next().unwrap_or("").to_string();
        let serial = (!tail.contains('&')).then(|| tail.clone()).and_then(|s| serial(Some(&s)));
        // O fabricante que o driver genérico diz (`(Dispositivos padrão do sistema)`) não é o do aparelho.
        let vendor = text(item.get("maker")).filter(|m| !m.starts_with('(') && m != "Microsoft");
        let product = descriptions.get(&instance.to_ascii_uppercase()).cloned().or(name);
        let status = pnp_status(item.get("status").text(), item.get("code").number().filter(|n| *n >= 0.0).map(|n| n as u64));
        found.push((device(vendor_id, product_id, vendor, product, class, serial, &tail, status), tail));
    }
    finish(found)
}

/// Um id e a classe dele, como vão em `changes`.
pub(crate) type Change = (String, String);

/// Por quanto tempo um dispositivo que saiu fica no fato como desligado.
pub(crate) const OFF_KEEP_SECONDS: u64 = 24 * 3600;
/// Quantos se lembram desligados, no máximo: os que saíram por último.
pub(crate) const OFF_MAX: usize = 32;

/// Um dispositivo que estava e saiu do barramento: desligado (ou desconectado; daqui não se
/// distingue). `since`, em segundos desde 1970, é a primeira leitura sem ele.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Off {
    pub id: String,
    pub class: String,
    pub vendor_id: String,
    pub product_id: String,
    pub vendor: Option<String>,
    pub product: Option<String>,
    pub serial: Option<String>,
    pub since: u64,
}

/// As entradas da leitura guardada: as que estavam ligadas e as que já estavam desligadas (com
/// `off_since`). Uma lista JSON de `{id, class, ...}`; um id solto vale com classe `other`.
fn saved(previous: Option<&str>) -> Option<Vec<(Off, bool)>> {
    let before = previous.and_then(crate::json::parse)?;
    Some(before.items().into_iter().filter_map(|v| {
        let (id, class) = match v.text() {
            Some(id) => (id, "other"),
            None => (v.get("id").text()?, v.get("class").text().unwrap_or("other")),
        };
        let since = v.get("off_since").number().filter(|n| *n >= 0.0).map(|n| n as u64);
        // Sem os ids guardados (a leitura de uma versão anterior), eles saem do `VID:PID`.
        let mut parts = id.split([':', '@']);
        let field = |name: &str, fallback: Option<&str>| v.get(name).text().or(fallback).unwrap_or("").to_string();
        let (vendor_id, product_id) = (parts.next(), parts.next());
        let off = Off { id: id.to_string(), class: class.to_string(), vendor_id: field("vendor_id", vendor_id), product_id: field("product_id", product_id),
                        vendor: v.get("vendor").text().map(String::from), product: v.get("product").text().map(String::from),
                        serial: v.get("serial").text().map(String::from), since: since.unwrap_or(0) };
        Some((off, since.is_some()))
    }).collect())
}

/// O que apareceu e o que sumiu desde a leitura guardada, cada um com a classe, para quem lê
/// saber se foi um pendrive ou um teclado. Sem leitura guardada, na primeira vez, nada apareceu
/// nem sumiu. O que já estava desligado não some de novo.
pub(crate) fn changes(previous: Option<&str>, now: &[Device]) -> (Vec<Change>, Vec<Change>) {
    let Some(before) = saved(previous) else { return (Vec::new(), Vec::new()) };
    let before: BTreeMap<String, String> = before.into_iter().filter(|(_, was_off)| !was_off).map(|(d, _)| (d.id, d.class)).collect();
    let after: BTreeMap<String, String> = now.iter().map(|d| (d.id.clone(), d.class.to_string())).collect();
    let missing = |from: &BTreeMap<String, String>, other: &BTreeMap<String, String>| -> Vec<Change> {
        from.iter().filter(|(id, _)| !other.contains_key(*id)).map(|(id, class)| (id.clone(), class.clone())).collect()
    };
    (missing(&after, &before), missing(&before, &after))
}

/// Os desligados agora (`at`, em segundos desde 1970): os que estavam na leitura guardada e não
/// estão nesta, desde agora; os que já estavam desligados e não voltaram, desde quando saíram,
/// até `OFF_KEEP_SECONDS`. No máximo `OFF_MAX`, os que saíram por último.
pub(crate) fn off(previous: Option<&str>, now: &[Device], at: u64) -> Vec<Off> {
    let Some(before) = saved(previous) else { return Vec::new() };
    let present: BTreeSet<&str> = now.iter().map(|d| d.id.as_str()).collect();
    let mut out: Vec<Off> = Vec::new();
    for (mut device, was_off) in before {
        if present.contains(device.id.as_str()) || out.iter().any(|o| o.id == device.id) {
            continue;
        }
        if !was_off {
            device.since = at;
        }
        if at.saturating_sub(device.since) < OFF_KEEP_SECONDS {
            out.push(device);
        }
    }
    out.sort_by(|a, b| b.since.cmp(&a.since).then_with(|| a.id.cmp(&b.id)));
    out.truncate(OFF_MAX);
    out
}

/// O que se guarda para a próxima leitura: os ligados e os desligados (com `off_since`), com o
/// que diz quem são, para o fato poder dizer de um que saiu.
pub(crate) fn remembered(now: &[Device], off: &[Off]) -> String {
    let entry = |id: &str, class: &str, vendor_id: &str, product_id: &str, vendor: Option<&str>, product: Option<&str>, serial: Option<&str>, since: Option<u64>| {
        let mut o = Object::new();
        o.str("id", id).str("class", class).str("vendor_id", vendor_id).str("product_id", product_id)
            .opt("vendor", vendor).opt("product", product).opt("serial", serial);
        if let Some(since) = since { o.uint("off_since", since); }
        o.finish()
    };
    array(now.iter().map(|d| entry(&d.id, d.class, &d.vendor_id, &d.product_id, d.vendor.as_deref(), d.product.as_deref(), d.serial.as_deref(), None))
        .chain(off.iter().map(|d| entry(&d.id, &d.class, &d.vendor_id, &d.product_id, d.vendor.as_deref(), d.product.as_deref(), d.serial.as_deref(), Some(d.since)))))
}

/// O fato `host.usb`: os ligados em `devices` (`state = on`), os desligados em `off` (`state =
/// off`, com `off_since`); `count` só conta os ligados, como sempre.
pub(crate) fn fact(devices: &[Device], off: &[Off], appeared: &[Change], gone: &[Change], host: &str, observed_at: &str, ttl: u64) -> String {
    let mut event = Object::new();
    let status = if devices.iter().any(|d| d.status == "error") { "error" } else { "ok" };
    event.str("type", "host.usb").uint("schema_version", 1).str("resource_id", &format!("host:{host}"))
        .str("observed_at", observed_at).uint("ttl_seconds", ttl).str("method", "os").str("device", host).str("status", status)
        .uint("count", devices.len() as u64);
    event.raw("devices", &array(devices.iter().map(|d| {
        let mut device = Object::new();
        device.str("id", &d.id).str("vendor_id", &d.vendor_id).str("product_id", &d.product_id)
            .opt("vendor", d.vendor.as_deref()).opt("product", d.product.as_deref()).str("class", d.class)
            .opt("serial", d.serial.as_deref()).str("status", d.status).str("state", "on");
        device.finish()
    })));
    event.uint("off_count", off.len() as u64);
    event.raw("off", &array(off.iter().map(|d| {
        let mut device = Object::new();
        device.str("id", &d.id).str("vendor_id", &d.vendor_id).str("product_id", &d.product_id)
            .opt("vendor", d.vendor.as_deref()).opt("product", d.product.as_deref()).str("class", &d.class)
            .opt("serial", d.serial.as_deref()).str("state", "off")
            .str("off_since", &crate::event::rfc3339(std::time::UNIX_EPOCH + std::time::Duration::from_secs(d.since)));
        device.finish()
    })));
    let ids = |changes: &[Change]| array(changes.iter().map(|(id, _)| quoted(id)));
    let classes = |changes: &[Change]| array(changes.iter().map(|(_, class)| quoted(class)));
    event.raw("changes", &format!("{{\"appeared\":{},\"gone\":{},\"appeared_classes\":{},\"gone_classes\":{}}}",
                                  ids(appeared), ids(gone), classes(appeared), classes(gone)));
    event.finish()
}

/// Lê os dispositivos desta máquina. `None` quando não se conseguiu ler: aí não sai fato,
/// para não dizer que tudo sumiu.
#[cfg(target_os = "linux")]
pub(crate) fn read() -> Option<Vec<Device>> {
    read_sysfs(Path::new("/sys/bus/usb/devices")).map(|sysfs| linux(&sysfs))
}

#[cfg(target_os = "macos")]
pub(crate) fn read() -> Option<Vec<Device>> {
    let ran = crate::host_inventory::run_for("/usr/sbin/system_profiler", &["SPUSBDataType", "-json"], std::time::Duration::from_secs(15))?;
    crate::json::parse(&ran.out).map(|v| mac(&v))
}

#[cfg(windows)]
pub(crate) fn read() -> Option<Vec<Device>> {
    let command = crate::host_windows::encoded(WINDOWS_SCRIPT);
    let ran = crate::host_inventory::run(&crate::host_windows::powershell(), &["-NoProfile", "-NonInteractive", "-NoLogo", "-EncodedCommand", &command])?;
    crate::json::parse(&ran.out).map(|v| windows(&v))
}

/// Um ciclo: lê, compara com a leitura guardada em `saved`, guarda esta e manda o fato.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(crate) fn cycle(every: u64, saved: &Path, emit: &mut dyn FnMut(String)) {
    let at = std::time::SystemTime::now();
    let Some(devices) = read() else { return };
    let previous = std::fs::read_to_string(saved).ok();
    let (appeared, gone) = changes(previous.as_deref(), &devices);
    let seconds = at.duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let off = off(previous.as_deref(), &devices, seconds);
    let beside = saved.with_extension("json.new");
    if std::fs::write(&beside, remembered(&devices, &off)).is_ok() && std::fs::rename(&beside, saved).is_err() {
        let _ = std::fs::remove_file(&beside);
    }
    let host = crate::host_metrics::hostname();
    emit(fact(&devices, &off, &appeared, &gone, &host, &crate::event::rfc3339(at), every * 3));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// O /sys/bus/usb/devices de um caixa de farmácia com Linux: o hub raiz, um hub, o PinPad
    /// Gertec (CDC), o leitor Honeywell (HID), a Epson TM-T20 (classe de impressora) e a balança
    /// Toledo atrás de um conversor Prolific (sem serial).
    fn sysfs() -> Sysfs {
        let entries: &[(&str, &[(&str, &str)])] = &[
            ("usb1", &[("idVendor", "1d6b"), ("idProduct", "0002"), ("bDeviceClass", "09"), ("product", "EHCI Host Controller")]),
            ("1-0:1.0", &[("bInterfaceClass", "09")]),
            ("1-1", &[("idVendor", "05e3"), ("idProduct", "0608"), ("bDeviceClass", "09"), ("product", "USB2.0 Hub")]),
            ("1-1:1.0", &[("bInterfaceClass", "09")]),
            ("1-1.1", &[("idVendor", "1753"), ("idProduct", "c902"), ("bDeviceClass", "02"), ("manufacturer", "GERTEC"), ("product", "PPC930"), ("serial", "8D123456")]),
            ("1-1.1:1.0", &[("bInterfaceClass", "02")]),
            ("1-1.1:1.1", &[("bInterfaceClass", "0a")]),
            ("1-1.2", &[("idVendor", "0c2e"), ("idProduct", "0b61"), ("bDeviceClass", "00"), ("manufacturer", "Honeywell Imaging & Mobility"), ("product", "1250g"), ("serial", "17345B0123")]),
            ("1-1.2:1.0", &[("bInterfaceClass", "03")]),
            ("1-1.3", &[("idVendor", "04b8"), ("idProduct", "0e15"), ("bDeviceClass", "00"), ("manufacturer", "EPSON"), ("product", "TM-T20"), ("serial", "J6HF012345")]),
            ("1-1.3:1.0", &[("bInterfaceClass", "07")]),
            ("1-1.4", &[("idVendor", "067b"), ("idProduct", "2303"), ("bDeviceClass", "00"), ("manufacturer", "Prolific Technology Inc."), ("product", "USB-Serial Controller")]),
            ("1-1.4:1.0", &[("bInterfaceClass", "ff")]),
        ];
        entries.iter().map(|(name, files)| (name.to_string(), files.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect())).collect()
    }

    fn summary(devices: &[Device]) -> Vec<(&str, &str, &str)> {
        devices.iter().map(|d| (d.id.as_str(), d.class, d.status)).collect()
    }

    #[test]
    fn reads_the_usb_devices_of_linux() {
        let devices = linux(&sysfs());
        assert_eq!(summary(&devices), [
            ("04b8:0e15:J6HF012345", "printer", "ok"),
            ("067b:2303@1-1.4", "serial", "ok"),
            ("0c2e:0b61:17345B0123", "hid", "ok"),
            ("1753:c902:8D123456", "serial", "ok"),
        ]);
        assert_eq!(devices[0], Device { id: "04b8:0e15:J6HF012345".into(), vendor_id: "04b8".into(), product_id: "0e15".into(),
            vendor: Some("EPSON".into()), product: Some("TM-T20".into()), class: "printer", serial: Some("J6HF012345".into()), status: "ok", printer_uuid: None });
        assert_eq!(devices[1].serial, None);
    }

    /// Os nomes do sysfs levam ':' ("1-1:1.0"), que o Windows não aceita num arquivo; o /sys só existe no Linux.
    #[cfg(unix)]
    #[test]
    fn reads_a_directory_like_sysfs() {
        let root = std::env::temp_dir().join(format!("vigia-usb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for (name, files) in sysfs() {
            std::fs::create_dir_all(root.join(&name)).unwrap();
            for (file, text) in files {
                std::fs::write(root.join(&name).join(file), format!("{text}\n")).unwrap();
            }
        }
        let read = read_sysfs(&root).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
        assert_eq!(read, sysfs());
        assert!(read_sysfs(&root).is_none());
    }

    /// O `system_profiler SPUSBDataType -json` de um Mac com o leitor Zebra, a TM-T20 e a
    /// balança num conversor FTDI, atrás de um hub.
    const MAC: &str = r#"{"SPUSBDataType":[{"_name":"USB31Bus","host_controller":"AppleT8122USBXHCI"},
{"_items":[{"_items":[
 {"_name":"Symbol Bar Code Scanner","bcd_device":"1.00","location_id":"0x00110000 / 3","manufacturer":"Zebra Technologies","product_id":"0x1200","serial_num":"21178010502063","vendor_id":"0x05e0  (Symbol Technologies)"},
 {"_name":"TM-T20","location_id":"0x00120000 / 4","manufacturer":"EPSON","product_id":"0x0e15","serial_num":"J6HF012345","vendor_id":"0x04b8  (Seiko Epson Corp.)"},
 {"_name":"FT232R USB UART","location_id":"0x00130000 / 5","manufacturer":"FTDI","product_id":"0x6001","serial_num":"000000000000","vendor_id":"0x0403  (Future Technology Devices International Limited)"}],
 "_name":"USB2.0 Hub","location_id":"0x00100000 / 1","product_id":"0x0608","vendor_id":"0x05e3  (Genesys Logic, Inc.)"}],
 "_name":"USB31Bus","host_controller":"AppleT8122USBXHCI"}]}"#;

    #[test]
    fn the_1284_device_id_says_class_and_uuid() {
        let id = "MFG:HP;MDL:Deskjet 3500 series;CLS:PRINTER; UUID : urn:uuid:AAAA0000-0000-0000-0000-000000000001 ;";
        assert_eq!(ieee1284_field(id, "cls"), Some("PRINTER"));
        assert_eq!(ieee1284_field(id, "UUID"), Some("urn:uuid:AAAA0000-0000-0000-0000-000000000001"));
        assert_eq!(ieee1284_field(id, "SN"), None);
        assert_eq!(ieee1284_field("garbage", "CLS"), None);
        let mac_json = format!(r#"{{"SPUSBDataType":[{{"_items":[{{"_name":"Deskjet 3500 series","1284DeviceID":"{id}","location_id":"0x00120000 / 4","manufacturer":"HP","product_id":"0x0000","serial_num":"XX0000000000","vendor_id":"0x03f0"}}]}}]}}"#);
        let devices = mac(&crate::json::parse(&mac_json).unwrap());
        assert_eq!((devices[0].class, devices[0].printer_uuid.as_deref()), ("printer", Some("aaaa0000-0000-0000-0000-000000000001")));
    }

    #[test]
    fn reads_the_usb_devices_of_macos() {
        let devices = mac(&crate::json::parse(MAC).unwrap());
        assert_eq!(summary(&devices), [
            ("0403:6001@0x00130000", "serial", "ok"),
            ("04b8:0e15:J6HF012345", "printer", "ok"),
            ("05e0:1200:21178010502063", "hid", "ok"),
        ]);
        assert_eq!((devices[2].vendor.as_deref(), devices[2].product.as_deref()), (Some("Zebra Technologies"), Some("Symbol Bar Code Scanner")));
    }

    /// O script do Windows num caixa: o hub raiz e um hub (fora), o PinPad Ingenico (CDC, uma
    /// porta COM), o leitor Zebra (composto, com a interface HID), a TM-T20 (USB Printing
    /// Support), a balança Toledo num Prolific com erro de driver e um pendrive desligado.
    const WINDOWS: &str = r#"{"usb":[
{"id":"USB\\ROOT_HUB30\\4&1B2C3D4E&0&0","name":"Hub raiz USB (USB 3.0)","maker":"(Hub USB padrão)","class":"USB","status":"OK","code":0,"compat":[]},
{"id":"USB\\VID_05E3&PID_0608\\5&2E4B1C7F&0&1","name":"Generic USB Hub","maker":"(Hub USB padrão)","class":"USB","status":"OK","code":0,"compat":["USB\\DevClass_09&SubClass_00&Prot_00","USB\\DevClass_09","USB\\COMPOSITE"]},
{"id":"USB\\VID_0B00&PID_0084\\170CE1234567","name":"Ingenico Lane/3000 (COM5)","maker":"Ingenico","class":"Ports","status":"OK","code":0,"compat":["USB\\Class_02&SubClass_02&Prot_01","USB\\Class_02&SubClass_02","USB\\Class_02"]},
{"id":"USB\\VID_05E0&PID_1200\\21178010502063","name":"Dispositivo Composto USB","maker":"(Controlador USB padrão)","class":"USB","status":"OK","code":0,"compat":["USB\\DevClass_00&SubClass_00&Prot_00","USB\\DevClass_00&SubClass_00","USB\\DevClass_00","USB\\COMPOSITE"]},
{"id":"USB\\VID_05E0&PID_1200&MI_00\\7&1A2B3C4D&0&0000","name":"Dispositivo de Entrada USB","maker":"(Dispositivos padrão do sistema)","class":"HIDClass","status":"OK","code":0,"compat":["USB\\Class_03&SubClass_01&Prot_01","USB\\Class_03&SubClass_01","USB\\Class_03"]},
{"id":"USB\\VID_04B8&PID_0E15\\J6HF012345","name":"Suporte de Impressão USB","maker":"Microsoft","class":"USB","status":"OK","code":0,"compat":["USB\\Class_07&SubClass_01&Prot_02","USB\\Class_07&SubClass_01","USB\\Class_07"]},
{"id":"USB\\VID_067B&PID_2303\\5&2E4B1C7F&0&3","name":"Prolific USB-to-Serial Comm Port (COM3)","maker":"Prolific","class":"Ports","status":"Error","code":10,"compat":["USB\\Class_FF&SubClass_00&Prot_00","USB\\Class_FF"]},
{"id":"USB\\VID_0781&PID_5567\\4C530001230101115482","name":"Dispositivo de Armazenamento em Massa USB","maker":"Compatible USB storage device","class":"USB","status":"Error","code":22,"compat":["USB\\Class_08&SubClass_06&Prot_50","USB\\Class_08"]}],
"desc":[{"id":"USB\\VID_04B8&PID_0E15\\J6HF012345","data":"TM-T20"},{"id":"USB\\VID_05E0&PID_1200\\21178010502063","data":"Symbol Bar Code Scanner"},{"id":"USB\\VID_0B00&PID_0084\\170CE1234567","data":"Lane/3000"}]}"#;

    #[test]
    fn reads_the_usb_devices_of_windows() {
        let devices = windows(&crate::json::parse(WINDOWS).unwrap());
        assert_eq!(summary(&devices), [
            ("04b8:0e15:J6HF012345", "printer", "ok"),
            ("05e0:1200:21178010502063", "hid", "ok"),
            ("067b:2303@5&2E4B1C7F&0&3", "serial", "error"),
            ("0781:5567:4C530001230101115482", "mass_storage", "disabled"),
            ("0b00:0084:170CE1234567", "serial", "ok"),
        ]);
        // O nome que o aparelho diz pelo barramento; o fabricante, só quando é dele.
        assert_eq!((devices[0].vendor.as_deref(), devices[0].product.as_deref()), (None, Some("TM-T20")));
        assert_eq!((devices[4].vendor.as_deref(), devices[4].product.as_deref()), (Some("Ingenico"), Some("Lane/3000")));
        assert_eq!(devices[2].product.as_deref(), Some("Prolific USB-to-Serial Comm Port (COM3)"));
        // Um só aparelho, o PowerShell o escreve sem a lista; nada, nada.
        let one = r#"{"usb":{"id":"USB\\VID_0C2E&PID_0B61\\17345B0123","name":"Dispositivo de Entrada USB","class":"HIDClass","status":"OK","code":0,"compat":"USB\\Class_03"}}"#;
        assert_eq!(summary(&windows(&crate::json::parse(one).unwrap())), [("0c2e:0b61:17345B0123", "hid", "ok")]);
        assert!(windows(&crate::json::parse("{}").unwrap()).is_empty());
    }

    #[test]
    fn says_what_appeared_and_what_is_gone() {
        let now = linux(&sysfs());
        assert_eq!(changes(None, &now), (vec![], vec![]));
        let before = r#"[{"id":"04b8:0e15:J6HF012345","class":"printer"},"0c2e:0b61:17345B0123",{"id":"1753:c902:8D123456","class":"serial"},{"id":"0b00:0084:170CE1234567","class":"serial"}]"#;
        let change = |id: &str, class: &str| (id.to_string(), class.to_string());
        assert_eq!(changes(Some(before), &now), (vec![change("067b:2303@1-1.4", "serial")], vec![change("0b00:0084:170CE1234567", "serial")]));
        assert_eq!(remembered(&now[..1], &[]), r#"[{"id":"04b8:0e15:J6HF012345","class":"printer","vendor_id":"04b8","product_id":"0e15","vendor":"EPSON","product":"TM-T20","serial":"J6HF012345"}]"#);
        assert_eq!(changes(Some(&remembered(&now, &[])), &now), (vec![], vec![]));
        // Um arquivo estragado vale como nenhum.
        assert_eq!(changes(Some("{nada"), &now), (vec![], vec![]));
    }

    #[test]
    fn the_fact_lists_the_devices_and_the_changes() {
        let now = linux(&sysfs());
        let fact = fact(&now[..2], &[], &[("067b:2303@1-1.4".to_string(), "serial".to_string())], &[("0781:5567:4C53".to_string(), "mass_storage".to_string())], "CAIXA-1", "2026-12-05T10:00:00.000Z", 180);
        assert_eq!(fact, concat!(
            r#"{"type":"host.usb","schema_version":1,"resource_id":"host:CAIXA-1","observed_at":"2026-12-05T10:00:00.000Z","ttl_seconds":180,"#,
            r#""method":"os","device":"CAIXA-1","status":"ok","count":2,"devices":["#,
            r#"{"id":"04b8:0e15:J6HF012345","vendor_id":"04b8","product_id":"0e15","vendor":"EPSON","product":"TM-T20","class":"printer","serial":"J6HF012345","status":"ok","state":"on"},"#,
            r#"{"id":"067b:2303@1-1.4","vendor_id":"067b","product_id":"2303","vendor":"Prolific Technology Inc.","product":"USB-Serial Controller","class":"serial","status":"ok","state":"on"}],"off_count":0,"off":[],"#,
            r#""changes":{"appeared":["067b:2303@1-1.4"],"gone":["0781:5567:4C53"],"appeared_classes":["serial"],"gone_classes":["mass_storage"]}}"#));
        let windows = windows(&crate::json::parse(WINDOWS).unwrap());
        assert!(super::fact(&windows, &[], &[], &[], "CAIXA-1", "x", 180).contains(r#""status":"error","count":5"#));
    }

    #[test]
    fn a_device_that_left_is_off_for_a_day() {
        let now = linux(&sysfs());
        let day = OFF_KEEP_SECONDS;
        let t0 = 1_800_000_000;
        let saved = remembered(&now, &[]);
        // A Epson saiu: desligada desde esta leitura, com o que se sabia dela.
        let without: Vec<Device> = now.iter().filter(|d| d.class != "printer").cloned().collect();
        let gone = off(Some(&saved), &without, t0);
        assert_eq!(gone, [Off { id: "04b8:0e15:J6HF012345".into(), class: "printer".into(), vendor_id: "04b8".into(), product_id: "0e15".into(),
                                vendor: Some("EPSON".into()), product: Some("TM-T20".into()), serial: Some("J6HF012345".into()), since: t0 }]);
        let fact = fact(&without, &gone, &[], &[], "CAIXA-1", "x", 180);
        assert!(fact.contains(concat!(r#""off_count":1,"off":[{"id":"04b8:0e15:J6HF012345","vendor_id":"04b8","product_id":"0e15","vendor":"EPSON","#,
            r#""product":"TM-T20","class":"printer","serial":"J6HF012345","state":"off","off_since":"2027-01-15T08:00:00"#)), "{fact}");
        assert!(fact.contains(&format!(r#""count":{}"#, without.len())), "{fact}");
        // Na leitura seguinte continua desligada desde a mesma hora, e não "some" de novo.
        let saved = remembered(&without, &gone);
        assert_eq!(off(Some(&saved), &without, t0 + 3600)[0].since, t0);
        assert_eq!(changes(Some(&saved), &without), (vec![], vec![]));
        // Passado um dia, esquecida.
        assert!(off(Some(&saved), &without, t0 + day).is_empty());
        // Voltou: ligada, apareceu, e não está mais entre as desligadas.
        assert!(off(Some(&saved), &now, t0 + 60).is_empty());
        assert_eq!(changes(Some(&saved), &now).0, [("04b8:0e15:J6HF012345".to_string(), "printer".to_string())]);
        // A leitura de uma versão anterior (só ids e classes) também serve.
        let old = r#"[{"id":"0781:5567:4C530001","class":"mass_storage"},"0c2e:0b61@1-2"]"#;
        let gone = off(Some(old), &now, t0);
        assert_eq!(gone.iter().map(|o| (o.id.as_str(), o.vendor_id.as_str(), o.product_id.as_str(), o.class.as_str())).collect::<Vec<_>>(),
                   [("0781:5567:4C530001", "0781", "5567", "mass_storage"), ("0c2e:0b61@1-2", "0c2e", "0b61", "other")]);
        // No máximo OFF_MAX, os que saíram por último.
        let many: Vec<Off> = (0..OFF_MAX as u64 + 10).map(|n| Off { id: format!("1111:2222:{n}"), since: t0 - n, ..gone[0].clone() }).collect();
        let kept = off(Some(&remembered(&[], &many)), &[], t0);
        assert_eq!(kept.len(), OFF_MAX);
        assert_eq!(kept[0].id, "1111:2222:0");
        // Sem leitura guardada, nada.
        assert!(off(None, &now, t0).is_empty());
    }

    /// Uma multifuncional HP (impressora e scanner, com o cartão de memória) é composta: a
    /// interface de impressora (0x07) faz dela impressora, em qualquer ordem e nos três sistemas.
    #[test]
    fn a_composite_printer_scanner_is_a_printer() {
        assert_eq!(pick_class(Some(0x00), &[0xff, 0x07, 0xff], "03f0"), "printer");
        assert_eq!(pick_class(Some(0x00), &[0x08, 0xff, 0x07], "03f0"), "printer");
        assert_eq!(pick_class(Some(0xef), &[0x03, 0x07], "03f0"), "printer");
        assert_eq!(pick_class(Some(0x00), &[0x08, 0xff], "03f0"), "mass_storage");

        let mut sysfs = Sysfs::new();
        for (name, files) in [("1-2", &[("idVendor", "03f0"), ("idProduct", "0000"), ("bDeviceClass", "00"), ("product", "Officejet")][..]),
                              ("1-2:1.0", &[("bInterfaceClass", "08")][..]), ("1-2:1.1", &[("bInterfaceClass", "ff")][..]),
                              ("1-2:1.2", &[("bInterfaceClass", "07")][..])] {
            sysfs.insert(name.into(), files.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect());
        }
        assert_eq!(summary(&linux(&sysfs)), [("03f0:0000@1-2", "printer", "ok")]);

        // O system_profiler não diz a classe; o IEEE 1284 Device ID (CLS:PRINTER) diz.
        let mac_json = r#"{"SPUSBDataType":[{"_items":[
 {"_name":"Deskjet 3500 series","1284DeviceID":"MFG:HP;MDL:Deskjet 3500 series;CMD:PCL3GUI,PJL;CLS:PRINTER;DES:X;","location_id":"0x00120000 / 4","manufacturer":"HP","product_id":"0x0000","serial_num":"XX0000000000","vendor_id":"0x03f0  (Hewlett Packard)"},
 {"_name":"Deskjet 3500 series","location_id":"0x00140000 / 5","manufacturer":"HP","product_id":"0x0001","vendor_id":"0x03f0  (Hewlett Packard)"}],
 "_name":"USB31Bus"}]}"#;
        assert_eq!(summary(&mac(&crate::json::parse(mac_json).unwrap())),
                   [("03f0:0000:XX0000000000", "printer", "ok"), ("03f0:0001@0x00140000", "other", "ok")]);

        // No Windows, o pai composto com o scanner (Image) antes da interface de impressora.
        let windows_json = r#"{"usb":[
{"id":"USB\\VID_03F0&PID_0000\\XX0000000000","name":"Dispositivo Composto USB","maker":"(Controlador USB padrão)","class":"USB","status":"OK","code":0,"compat":["USB\\DevClass_00&SubClass_00&Prot_00","USB\\COMPOSITE"]},
{"id":"USB\\VID_03F0&PID_0000&MI_00\\7&1&0&0000","name":"HP Deskjet 3500 series (scanner)","maker":"HP","class":"Image","status":"OK","code":0,"compat":["USB\\Class_FF&SubClass_CC&Prot_00","USB\\Class_FF"]},
{"id":"USB\\VID_03F0&PID_0000&MI_01\\7&1&0&0001","name":"Suporte de Impressão USB","maker":"Microsoft","class":"USB","status":"OK","code":0,"compat":["USB\\Class_07&SubClass_01&Prot_02","USB\\Class_07"]}]}"#;
        assert_eq!(summary(&windows(&crate::json::parse(windows_json).unwrap())), [("03f0:0000:XX0000000000", "printer", "ok")]);
    }

    #[test]
    fn small_readers() {
        assert_eq!(hex4("0x046d  (Logitech Inc.)").as_deref(), Some("046d"));
        assert_eq!(hex4("04B8").as_deref(), Some("04b8"));
        assert_eq!(hex4("4b8").as_deref(), Some("04b8"));
        assert_eq!(hex4("zz"), None);
        assert_eq!([0x01, 0x02, 0x03, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0e, 0xff].map(class_of),
                   ["audio", "serial", "hid", "printer", "mass_storage", "hub", "serial", "smart_card", "video", "other"]);
        assert_eq!(pick_class(Some(0xef), &[0xff, 0x03], "1234"), "hid");
        assert_eq!(pick_class(Some(0x00), &[0xff], "10c4"), "serial");
        assert_eq!(pick_class(None, &[], "1234"), "other");
        assert_eq!(vid_pid("USB\\VID_05E0&PID_1200&MI_01\\7&1&0&0001"), Some(("05e0".into(), "1200".into(), true)));
        assert_eq!(vid_pid("USB\\ROOT_HUB30\\4&1"), None);
        assert_eq!(serial(Some("000000000000")), None);
        // Dois aparelhos com o mesmo serial levam a porta também.
        let mut twins = sysfs();
        let copy = twins["1-1.2"].clone();
        twins.insert("1-1.5".into(), copy);
        twins.insert("1-1.5:1.0".into(), [("bInterfaceClass".to_string(), "03".to_string())].into());
        let ids: Vec<String> = linux(&twins).into_iter().map(|d| d.id).collect();
        assert!(ids.contains(&"0c2e:0b61:17345B0123@1-1.2".to_string()) && ids.contains(&"0c2e:0b61:17345B0123@1-1.5".to_string()), "{ids:?}");
        // E pelo Windows o script é um só, que termina em JSON.
        assert!(WINDOWS_SCRIPT.contains("Get-PnpDevice -PresentOnly") && WINDOWS_SCRIPT.ends_with("ConvertTo-Json -Depth 4 -Compress\n"));
    }
}
