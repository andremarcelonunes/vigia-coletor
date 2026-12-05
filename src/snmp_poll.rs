pub(crate) mod printer;

use crate::config::SnmpPoll;
use crate::event::rfc3339;
use crate::json::Object;
use crate::snmp::{self, Value};
use std::collections::BTreeMap;
use std::net::UdpSocket;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_INTERFACES: usize = 256;
const REPLY_TIMEOUT: Duration = Duration::from_millis(750);
const DEVICE: &[(&str, &str)] = &[
    ("sys_uptime_ticks", "1.3.6.1.2.1.1.3.0"),
    ("sys_object_id", "1.3.6.1.2.1.1.2.0"),
    ("sys_name", "1.3.6.1.2.1.1.5.0"),
];
const COLUMNS: &[(&str, &str)] = &[
    ("description", "1.3.6.1.2.1.2.2.1.2"),
    ("admin_status", "1.3.6.1.2.1.2.2.1.7"),
    ("oper_status", "1.3.6.1.2.1.2.2.1.8"),
    ("name", "1.3.6.1.2.1.31.1.1.1.1"),
    ("in_octets", "1.3.6.1.2.1.31.1.1.1.6"),
    ("out_octets", "1.3.6.1.2.1.31.1.1.1.10"),
    ("speed_mbps", "1.3.6.1.2.1.31.1.1.1.15"),
    ("in_errors", "1.3.6.1.2.1.2.2.1.14"),
    ("out_errors", "1.3.6.1.2.1.2.2.1.20"),
    ("in_discards", "1.3.6.1.2.1.2.2.1.13"),
    ("out_discards", "1.3.6.1.2.1.2.2.1.19"),
    ("counter_discontinuity_ticks", "1.3.6.1.2.1.31.1.1.1.19"),
];

type Row = BTreeMap<&'static str, Value>;
type Rows = BTreeMap<u32, Row>;

fn oid_path(oid: &str) -> Vec<u32> {
    oid.split('.').map(|part| part.parse().expect("fixed OID")).collect()
}

struct Session {
    socket: UdpSocket,
    id: u32,
    community: String,
    deadline: Instant,
}

impl Session {
    fn connect(config: &SnmpPoll) -> Option<Self> {
        let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
        socket.connect(config.destination).ok()?;
        let seed = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.subsec_nanos();
        Some(Self { socket, id: seed, community: config.community.clone(), deadline: Instant::now() + Duration::from_secs(10) })
    }

    fn ask(&mut self, bulk: u8, oids: &[&[u32]], stop: &AtomicBool) -> Option<Vec<(String, Value)>> {
        if stop.load(Ordering::Relaxed) || Instant::now() >= self.deadline {
            return None;
        }
        self.id = self.id.wrapping_add(1) & 0x7fff_ffff;
        let request = snmp::poll_request(&self.community, self.id, bulk, oids);
        self.socket.send(&request).ok()?;
        let deadline = (Instant::now() + REPLY_TIMEOUT).min(self.deadline);
        let mut response = [0; 16 * 1024];
        loop {
            let left = deadline.checked_duration_since(Instant::now())?;
            if left.is_zero() || stop.load(Ordering::Relaxed) {
                return None;
            }
            self.socket.set_read_timeout(Some(left)).ok()?;
            let size = self.socket.recv(&mut response).ok()?;
            if let Ok(values) = snmp::poll_response(&response[..size], &self.community, self.id) {
                return Some(values);
            }
        }
    }
}

fn walk(session: &mut Session, base: &str, key: &'static str, rows: &mut Rows, stop: &AtomicBool) -> (bool, bool) {
    let mut next = oid_path(base);
    let base_len = next.len();
    let prefix = format!("{base}.");
    let mut last = 0;
    for _ in 0..=MAX_INTERFACES / 16 {
        let Some(values) = session.ask(16, &[&next], stop) else { return (false, false) };
        if values.is_empty() {
            return (last != 0, false);
        }
        for (oid, value) in values {
            let Some(index) = oid.strip_prefix(&prefix).and_then(|tail| tail.parse::<u32>().ok()) else {
                return (last != 0, false);
            };
            if value == Value::Null {
                return (last != 0, false);
            }
            if index <= last {
                return (false, false);
            }
            if rows.len() == MAX_INTERFACES && !rows.contains_key(&index) {
                return (true, true);
            }
            rows.entry(index).or_default().insert(key, value);
            last = index;
        }
        next.truncate(base_len);
        next.push(last);
    }
    (false, true)
}

#[derive(Default)]
pub(crate) struct Poller {
    previous: Option<(Instant, u64, Rows)>,
}

fn value_of(row: &Row, name: &str) -> Option<u64> {
    match row.get(name)? {
        Value::Uint(number) => Some(*number),
        Value::Int(number) => u64::try_from(*number).ok(),
        _ => None,
    }
}

fn fields(object: &mut Object, row: &Row) {
    for (key, value) in row {
        match value {
            Value::Uint(number) if matches!(*key, "in_octets" | "out_octets") => { object.str(key, &number.to_string()); }
            Value::Uint(number) => { object.uint(key, *number); }
            Value::Int(number) => { object.int(key, *number); }
            Value::Text(text) | Value::Oid(text) => { object.str(key, &text.chars().take(160).collect::<String>()); }
            _ => {}
        }
    }
}

fn rates(output: &mut Object, old: &Row, row: &Row, elapsed: f64) {
    if !matches!(row.get("name"), Some(Value::Text(_))) || old.get("name") != row.get("name")
        || value_of(row, "counter_discontinuity_ticks").is_none()
        || value_of(old, "counter_discontinuity_ticks") != value_of(row, "counter_discontinuity_ticks") {
        return;
    }
    for (counter, rate) in [("in_octets", "in_bits_per_second"), ("out_octets", "out_bits_per_second")] {
        if let (Some(old), Some(new)) = (value_of(old, counter), value_of(row, counter)) {
            if let Some(delta) = new.checked_sub(old) {
                output.raw(rate, &format!("{:.2}", delta as f64 * 8.0 / elapsed));
            }
        }
    }
}

impl Poller {
    pub(crate) fn cycle(&mut self, config: &SnmpPoll, stop: &AtomicBool, mut emit: impl FnMut(String)) {
        let observed = rfc3339(SystemTime::now());
        let target = if config.destination.port() == 161 { config.destination.ip().to_string() } else { config.destination.to_string() };
        let resource = format!("snmp:{target}");
        let fact = |kind: &str, resource: &str, status: &str| {
            let mut object = Object::new();
            object.str("type", kind).uint("schema_version", 1).str("observed_at", &observed)
                .uint("ttl_seconds", (config.every * 3).max(180)).str("resource_id", resource)
                .str("target", &target).str("method", "snmp").str("status", status);
            object
        };
        let paths: Vec<_> = DEVICE.iter().map(|(_, oid)| oid_path(oid)).collect();
        let oids: Vec<_> = paths.iter().map(Vec::as_slice).collect();
        let mut session = Session::connect(config);
        let response = session.as_mut().and_then(|session| {
            session.ask(0, &oids, stop).or_else(|| session.ask(0, &oids, stop))
        });
        let mut device = Row::new();
        for (oid, value) in response.into_iter().flatten() {
            if let Some((key, _)) = DEVICE.iter().find(|(_, expected)| *expected == oid) {
                if value != Value::Null {
                    device.insert(key, value);
                }
            }
        }
        let status = if device.is_empty() { "query_failed" } else if device.len() < DEVICE.len() { "partial" } else { "ok" };
        // O nome pelo qual uma pessoa conhece o equipamento: o que ele diz de si, ou o endereço.
        let name = match device.get("sys_name") { Some(Value::Text(name)) if !name.is_empty() => name.clone(), _ => target.clone() };
        let mut payload = Object::new();
        fields(&mut payload, &device);
        let mut event = fact("snmp.device.status", &resource, status);
        event.str("device", &name).str("ip", &target);
        if let Some(Value::Uint(ticks)) = device.get("sys_uptime_ticks") { event.uint("uptime_seconds", ticks / 100); }
        event.raw("data", &payload.finish());
        emit(event.finish());
        let Some(session) = session.as_mut().filter(|_| !device.is_empty()) else {
            self.previous = None;
            return;
        };
        let sample = Instant::now();
        let mut rows = Rows::new();
        let mut limited = false;
        let mut missing = Vec::new();
        for (key, oid) in COLUMNS {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            let (complete, limit) = walk(session, oid, key, &mut rows, stop);
            limited |= limit;
            if !complete {
                missing.push(format!("\"{key}\""));
            }
        }
        let missing = format!("[{}]", missing.join(","));
        let uptime = value_of(&device, "sys_uptime_ticks");
        let status = if missing == "[]" && !limited { "ok" } else { "partial" };
        let previous = self.previous.as_ref().filter(|(at, old_uptime, _)| uptime > Some(*old_uptime) && sample > *at);
        for (index, row) in &rows {
            let mut data = Object::new();
            fields(&mut data, row);
            if let Some((at, _, previous)) = previous {
                if let Some(old) = previous.get(index) {
                    rates(&mut data, old, row, sample.duration_since(*at).as_secs_f64());
                }
            }
            let mut event = fact("snmp.interface.observed", &format!("{resource}:if:{index}"), status);
            event.str("device", &name).str("ip", &target).uint("if_index", *index as u64);
            // O que se lê de relance: a interface, se está no ar, quanto passa, o que falha.
            let ifname = match row.get("name") { Some(Value::Text(text)) if !text.is_empty() => text.clone(), _ => format!("if{index}") };
            // Pelo nome que as pessoas usam, quando há um; e se é um link de internet.
            // O nome dado casa com o do equipamento inteiro, ou sem o prefixo que alguns põem ("default/inf.4094").
            let is = |given: &str| given == ifname || ifname.rsplit('/').next() == Some(given) || ifname.ends_with(&format!("/{given}"));
            let alias = config.names.iter().find(|(name, _)| is(name)).map(|(_, alias)| alias.as_str());
            event.str("interface", alias.unwrap_or(&ifname)).str("ifname", &ifname);
            if config.wan.iter().any(|w| is(w)) { event.str("role", "wan"); }
            if let Some(oper) = value_of(row, "oper_status") { event.raw("up", if oper == 1 { "true" } else { "false" }); }
            if let Some(speed) = value_of(row, "speed_mbps") { event.uint("speed_mbps", speed); }
            event.uint("errors", value_of(row, "in_errors").unwrap_or(0) + value_of(row, "out_errors").unwrap_or(0))
                .uint("discards", value_of(row, "in_discards").unwrap_or(0) + value_of(row, "out_discards").unwrap_or(0));
            if let Some((at, _, previous)) = previous {
                if let Some(old) = previous.get(index) {
                    let elapsed = sample.duration_since(*at).as_secs_f64();
                    for (counter, rate) in [("in_octets", "in_bps"), ("out_octets", "out_bps")] {
                        if let (Some(before), Some(now)) = (value_of(old, counter), value_of(row, counter)) {
                            if old.get("name") == row.get("name") && value_of(old, "counter_discontinuity_ticks") == value_of(row, "counter_discontinuity_ticks") {
                                if let Some(delta) = now.checked_sub(before) { event.raw(rate, &format!("{:.0}", delta as f64 * 8.0 / elapsed)); }
                            }
                        }
                    }
                }
            }
            event.raw("unavailable_columns", &missing).raw("data", &data.finish());
            emit(event.finish());
        }
        let mut event = fact("snmp.poll.status", &resource, status);
        event.str("device", &name).str("ip", &target).uint("interfaces_observed", rows.len() as u64).raw("interface_limit_reached", if limited { "true" } else { "false" })
            .raw("unavailable_columns", &missing);
        emit(event.finish());
        self.previous = uptime.map(|uptime| (sample, uptime, rows));
    }
}
