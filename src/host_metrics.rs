#[cfg(any(target_os = "linux", target_os = "macos"))]
mod platform {
    use crate::json::Object;
    use std::ffi::CStr;
    use std::mem::MaybeUninit;

    pub(super) fn disk(metrics: &mut Object, path: &CStr) {
        let mut result = MaybeUninit::<libc::statvfs>::uninit();
        if unsafe { libc::statvfs(path.as_ptr(), result.as_mut_ptr()) } == 0 {
            let result = unsafe { result.assume_init() };
            let bytes = |blocks: libc::fsblkcnt_t| (u128::from(blocks) * u128::from(result.f_frsize)).min(u64::MAX as u128) as u64;
            metrics.uint("root_disk_total_bytes", bytes(result.f_blocks))
                .uint("root_disk_free_bytes", bytes(result.f_bavail));
        }
    }

    pub(super) fn load(metrics: &mut Object) {
        let mut load = [0.0; 3];
        if unsafe { libc::getloadavg(load.as_mut_ptr(), 3) } == 3 && load.iter().all(|value| value.is_finite()) {
            for (name, value) in ["load_1m", "load_5m", "load_15m"].into_iter().zip(load) {
                metrics.raw(name, &format!("{value:.3}"));
            }
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn sample(metrics: &mut Object) -> Option<(u64, u64)> {
        fn kilobytes(contents: &str, key: &str) -> Option<u64> {
            let value = contents.lines().find_map(|line| line.strip_prefix(key))?.split_whitespace().next()?;
            value.parse::<u64>().ok()?.checked_mul(1024)
        }
        if let Ok(memory) = std::fs::read_to_string("/proc/meminfo") {
            for (key, field) in [("MemTotal:", "memory_total_bytes"), ("MemAvailable:", "memory_available_bytes")] {
                if let Some(value) = kilobytes(&memory, key) {
                    metrics.uint(field, value);
                }
            }
        }
        if let Some(uptime) = std::fs::read_to_string("/proc/uptime").ok()
            .and_then(|line| line.split('.').next()?.parse::<u64>().ok()) {
            metrics.uint("uptime_seconds", uptime);
        }
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            if let Some(rss) = kilobytes(&status, "VmRSS:") {
                metrics.uint("collector_rss_bytes", rss);
            }
        }
        disk(metrics, c"/");
        let stat = std::fs::read_to_string("/proc/stat").ok()?;
        let values: Vec<_> = stat.lines().next()?.split_whitespace().skip(1).take(8)
            .map(str::parse::<u64>).collect::<Result<_, _>>().ok()?;
        Some((values.iter().sum(), values.get(3)? + values.get(4).unwrap_or(&0)))
    }

    #[cfg(target_os = "macos")]
    pub(super) fn sample(metrics: &mut Object) -> Option<(u64, u64)> {
        use std::mem::size_of;
        use std::sync::OnceLock;
        use std::time::{SystemTime, UNIX_EPOCH};

        fn read_sysctl<Value>(name: &CStr) -> Option<Value> {
            let mut value = MaybeUninit::<Value>::uninit();
            let mut len = size_of::<Value>();
            let status = unsafe { libc::sysctlbyname(name.as_ptr(), value.as_mut_ptr().cast(), &mut len, std::ptr::null_mut(), 0) };
            (status == 0 && len == size_of::<Value>()).then(|| unsafe { value.assume_init() })
        }

        if let Some(total) = read_sysctl::<u64>(c"hw.memsize") {
            metrics.uint("memory_total_bytes", total);
        }
        if let Some(boot) = read_sysctl::<libc::timeval>(c"kern.boottime") {
            if let (Ok(now), Ok(boot)) = (SystemTime::now().duration_since(UNIX_EPOCH), u64::try_from(boot.tv_sec)) {
                metrics.uint("uptime_seconds", now.as_secs().saturating_sub(boot));
            }
        }
        let mut task = MaybeUninit::<libc::proc_taskinfo>::uninit();
        let size = size_of::<libc::proc_taskinfo>() as libc::c_int;
        let length = unsafe { libc::proc_pidinfo(libc::getpid(), libc::PROC_PIDTASKINFO, 0, task.as_mut_ptr().cast(), size) };
        if length == size {
            metrics.uint("collector_rss_bytes", unsafe { task.assume_init() }.pti_resident_size);
        }
        disk(metrics, c"/System/Volumes/Data");
        static HOST: OnceLock<libc::mach_port_t> = OnceLock::new();
        #[allow(deprecated)]
        let host = *HOST.get_or_init(|| unsafe { libc::mach_host_self() });
        let mut vm = MaybeUninit::<libc::vm_statistics64>::zeroed();
        let mut vm_count = libc::HOST_VM_INFO64_COUNT;
        if unsafe { libc::host_statistics64(host, libc::HOST_VM_INFO64, vm.as_mut_ptr().cast(), &mut vm_count) } == 0 {
            let vm = unsafe { vm.assume_init() };
            let page_size = unsafe { libc::vm_page_size } as u64;
            metrics.uint("memory_free_bytes", u64::from(vm.free_count) * page_size)
                .uint("memory_compressed_bytes", u64::from(vm.compressor_page_count) * page_size);
        }
        // A pressão de memória: o livre conta o cache de arquivos como usado, ela não.
        if let Some(level) = read_sysctl::<libc::c_int>(c"kern.memorystatus_level")
            .and_then(crate::host_inventory::memory_pressure_free_percent) {
            metrics.uint("memory_pressure_free_percent", level);
        }
        let mut ticks = [0u32; libc::CPU_STATE_MAX as usize];
        let mut count = libc::HOST_CPU_LOAD_INFO_COUNT;
        if unsafe { libc::host_statistics(host, libc::HOST_CPU_LOAD_INFO, ticks.as_mut_ptr().cast(), &mut count) } != 0
            || count != libc::HOST_CPU_LOAD_INFO_COUNT {
            return None;
        }
        Some((ticks.iter().copied().map(u64::from).sum(), u64::from(ticks[libc::CPU_STATE_IDLE as usize])))
    }
}

use std::time::SystemTime;

/// O nome da máquina, como ela se chama; vazio quando o sistema não diz.
pub(crate) fn hostname() -> String {
    #[cfg(unix)]
    {
        let mut buffer = [0u8; 256];
        if unsafe { libc::gethostname(buffer.as_mut_ptr().cast(), buffer.len()) } == 0 {
            let end = buffer.iter().position(|&b| b == 0).unwrap_or(buffer.len());
            return String::from_utf8_lossy(&buffer[..end]).trim_end_matches(".local").to_string();
        }
        String::new()
    }
    #[cfg(not(unix))]
    {
        std::env::var("COMPUTERNAME").unwrap_or_default()
    }
}

#[derive(Default)]
pub(crate) struct Monitor {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    ticks: Option<(u64, u64)>,
    /// No Windows: os tempos de processador da leitura anterior.
    #[cfg(windows)]
    windows: crate::host_windows::Sampler,
}

impl Monitor {
    pub(crate) fn cycle(&mut self, every: u64, at: SystemTime) -> String {
        let mut metrics = crate::json::Object::new();
        let mut readable = crate::json::Object::new();
        metrics.str("os", std::env::consts::OS);
        if let Ok(cpus) = std::thread::available_parallelism() {
            metrics.uint("logical_cpus", cpus.get() as u64);
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            use crate::host_inventory as inventory;
            platform::load(&mut metrics);
            let previous = self.ticks.take();
            self.ticks = platform::sample(&mut metrics);
            if let (Some((old_total, old_idle)), Some((total, idle))) = (previous, self.ticks) {
                if let (Some(total), Some(idle)) = (total.checked_sub(old_total), idle.checked_sub(old_idle)) {
                    if total > 0 && idle <= total {
                        let percent = format!("{:.1}", 100.0 * (total - idle) as f64 / total as f64);
                        metrics.raw("cpu_percent", &percent);
                        readable.raw("cpu_percent", &percent);
                    }
                }
            }
            // Em porcentagens, que é como se lê de relance.
            let text = metrics.clone().finish();
            let number = |key: &str| -> Option<f64> {
                let start = text.find(&format!("\"{key}\":"))? + key.len() + 3;
                text[start..].split(|c: char| c == ',' || c == '}').next()?.trim().parse().ok()
            };
            if let (Some(total), Some(free)) = (number("root_disk_total_bytes"), number("root_disk_free_bytes")) {
                if total > 0.0 { readable.raw("disk_used_percent", &format!("{:.1}", 100.0 * (total - free) / total)); }
            }
            if let (Some(total), Some(free)) = (number("memory_total_bytes"), number("memory_available_bytes").or_else(|| number("memory_free_bytes"))) {
                if total > 0.0 { readable.raw("memory_used_percent", &format!("{:.1}", 100.0 * (total - free) / total)); }
            }
            if let Some(up) = number("uptime_seconds") { readable.uint("uptime_seconds", up as u64); }
            // A carga de 1 e 5 minutos: de /proc/loadavg no Linux; no macOS, do getloadavg (o vm.loadavg).
            let load = std::fs::read_to_string("/proc/loadavg").ok().and_then(|text| inventory::loadavg(&text))
                .or_else(|| number("load_1m").zip(number("load_5m")));
            if let Some((one, five)) = load {
                readable.raw("load_1m", &format!("{one:.2}")).raw("load_5m", &format!("{five:.2}"));
            }
            if let Some(celsius) = inventory::temperature_c() { readable.raw("temperature_c", &celsius); }
            if let Some(top) = inventory::top() { readable.raw("top_processes", &top); }
            if let Some(free) = number("root_disk_free_bytes") { readable.raw("disk_free_gb", &inventory::gb(free as u64)); }
            if let Some(level) = number("memory_pressure_free_percent") { readable.uint("memory_pressure_free_percent", level as u64); }
            if let Some((total, used)) = inventory::swap() {
                if let Some(percent) = inventory::swap_percent(total, used) { readable.raw("swap_used_percent", &percent); }
                readable.uint("swap_total_bytes", total).uint("swap_used_bytes", used);
            }
            if let Some(failed) = inventory::failed_services() { readable.uint("failed_services_count", failed.len() as u64); }
        }
        // No Windows, tudo numa chamada só do PowerShell; a carga não existe lá.
        #[cfg(windows)]
        self.windows.sample(at, &mut metrics, &mut readable);
        let name = hostname();
        let mut event = crate::json::Object::new();
        event.str("type", "host.metrics").uint("schema_version", 1).str("resource_id", &format!("host:{name}"))
            .str("observed_at", &crate::event::rfc3339(at)).uint("ttl_seconds", every * 3)
            .str("method", "os").str("device", &name);
        let readable = readable.finish();
        if readable != "{}" {
            // Os campos de relance, no fato mesmo.
            let mut out = event.finish();
            out.pop();
            out.push(',');
            out.push_str(&readable[1..]);
            let mut rest = crate::json::Object::new();
            rest.raw("metrics", &metrics.finish());
            let rest = rest.finish();
            out.pop();
            out.push(',');
            out.push_str(&rest[1..]);
            return out;
        }
        event.raw("metrics", &metrics.finish());
        event.finish()
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    use super::*;

    #[test]
    fn the_fact_carries_swap_bytes_and_on_macos_the_memory_pressure() {
        let fact = Monitor::default().cycle(60, SystemTime::UNIX_EPOCH);
        assert!(fact.contains("\"swap_total_bytes\":"), "{fact}");
        assert!(fact.contains("\"swap_used_bytes\":"), "{fact}");
        let level = fact.matches("\"memory_pressure_free_percent\":").count();
        // No topo do fato e em `metrics`; só o macOS tem.
        assert_eq!(level, if cfg!(target_os = "macos") { 2 } else { 0 }, "{fact}");
    }
}
