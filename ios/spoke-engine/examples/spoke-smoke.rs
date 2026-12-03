//! Linux harness for the spoke engine, driven by the S5 rig (`spikes/s5-gotatun`): creates a TUN inside a
//! network namespace, optionally configures it the way `setTunnelNetworkSettings` would on iOS (addresses,
//! MTU, routes from the configuration), starts the engine and prints its status JSON on standard output.
//! For a full-tunnel text (an internet exit, DESIGN.md section 9.1) `--configure` first routes the endpoint
//! through its current path, as iOS's excluded routes do, and prints a `full-tunnel` event with that route
//! and the resolvers, which it does not apply.
//!
//! ```text
//! spoke-smoke --config PATH --endpoint ADDR:PORT --tun NAME [--configure] [--seconds N] [--debug]
//!             [--net-change swap|suspend] [--status-every SECONDS] [--pump] [--linger]
//! ```
//!
//! The configuration holds the spoke's keys, so it comes from a file or an inherited pipe
//! (`--config /proc/self/fd/3`), never from the arguments. Standard input takes one command per line:
//! `endpoint ADDR:PORT`, `net-changed`, `sleep`, `wake`, `status`, `mem`, `mem-reset`,
//! `stall MS [in|out|both]` (with `--pump`), `stop`, and after a stop with `--linger`, `quit`. The end of
//! standard input stops the engine too, unless `--seconds` was given. Each line on standard output is one
//! JSON object; log lines go to standard error.
//!
//! Measurement aids, for spike S5 only (the product uses the system allocator, DESIGN.md section 11.2):
//! - A counting global allocator: `mem` reports the live heap, its high-water mark and the allocation count,
//!   with `VmRSS`, `VmHWM` and `RssAnon` from `/proc/self/status`; `mem-reset` restarts both high-water marks.
//! - `--pump` puts a datagram socket pair between the TUN and the engine, with two pump threads, so that the
//!   rig can stall the system side of the tunnel (`stall`): a Linux TUN never pushes back on a write, an iOS
//!   utun socket does, and only a descriptor that pushes back makes the engine's drop-instead-of-wait path run.
//! - After `stop`, the harness reports whether the TUN interface still exists and which TUN descriptors and
//!   UDP sockets the process still holds; `--linger` keeps the process alive after that until `quit`.
#![expect(clippy::print_stdout, reason = "the harness's output is its status lines")]

use std::fs::File;
use std::io::{BufRead as _, Read as _, Write as _};
use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixDatagram;
use std::process::{Command, ExitCode};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use wgm_spoke::config::{self, SpokeConfig};
use wgm_spoke::logging::{self, Level};
use wgm_spoke::{Engine, Framing, NetChange};
use zeroize::Zeroizing;

/// The counting allocator: the system allocator plus three counters.
mod meter {
    #![expect(
        unsafe_code,
        reason = "a GlobalAlloc implementation is unsafe by definition; it only forwards to System"
    )]

    use std::alloc::{GlobalAlloc, Layout, System};
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    /// [`System`] with a count of live bytes, their high-water mark and the number of allocations.
    #[derive(Debug)]
    pub(crate) struct Counting;

    static LIVE: AtomicUsize = AtomicUsize::new(0);
    static PEAK: AtomicUsize = AtomicUsize::new(0);
    static ALLOCATIONS: AtomicU64 = AtomicU64::new(0);

    fn grew(bytes: usize) {
        let live = LIVE.fetch_add(bytes, Ordering::Relaxed).saturating_add(bytes);
        PEAK.fetch_max(live, Ordering::Relaxed);
    }

    fn shrank(bytes: usize) {
        LIVE.fetch_sub(bytes, Ordering::Relaxed);
    }

    // SAFETY: every method passes its arguments unchanged to `System`, which upholds `GlobalAlloc`'s
    // contract; the counters are plain atomics that neither allocate nor touch the memory handed out.
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            // SAFETY: the caller's guarantees for `alloc` (a non-zero size) hold for the same layout.
            let ptr = unsafe { System.alloc(layout) };
            if !ptr.is_null() {
                ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
                grew(layout.size());
            }
            ptr
        }

        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            // SAFETY: as for `alloc`.
            let ptr = unsafe { System.alloc_zeroed(layout) };
            if !ptr.is_null() {
                ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
                grew(layout.size());
            }
            ptr
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            // SAFETY: the caller passes a block this allocator, and so `System`, returned with `layout`.
            unsafe { System.dealloc(ptr, layout) };
            shrank(layout.size());
        }

        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            // SAFETY: the caller passes a block `System` returned with `layout` and a valid new size.
            let new = unsafe { System.realloc(ptr, layout, new_size) };
            if !new.is_null() {
                ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
                if new_size >= layout.size() {
                    grew(new_size - layout.size());
                } else {
                    shrank(layout.size() - new_size);
                }
            }
            new
        }
    }

    /// Live bytes, their high-water mark, and the number of allocations so far.
    pub(crate) fn snapshot() -> (usize, usize, u64) {
        (
            LIVE.load(Ordering::Relaxed),
            PEAK.load(Ordering::Relaxed),
            ALLOCATIONS.load(Ordering::Relaxed),
        )
    }

    /// Restarts the high-water mark at the current live bytes.
    pub(crate) fn reset_peak() {
        PEAK.store(LIVE.load(Ordering::Relaxed), Ordering::Relaxed);
    }
}

#[global_allocator]
static ALLOCATOR: meter::Counting = meter::Counting;

#[expect(clippy::struct_excessive_bools, reason = "one field per command-line switch")]
struct Args {
    config: String,
    endpoint: SocketAddr,
    tun: String,
    configure: bool,
    seconds: Option<u64>,
    debug: bool,
    net_change: NetChange,
    status_every: Option<Duration>,
    pump: bool,
    linger: bool,
}

fn usage() -> String {
    "usage: spoke-smoke --config PATH --endpoint ADDR:PORT --tun NAME [--configure] [--seconds N] [--debug] \
     [--net-change swap|suspend] [--status-every SECONDS] [--pump] [--linger]"
        .to_owned()
}

fn parse_args() -> Result<Args, String> {
    let mut config = None;
    let mut endpoint = None;
    let mut tun = None;
    let mut configure = false;
    let mut seconds = None;
    let mut debug = false;
    let mut net_change = NetChange::SwapSocket;
    let mut status_every = Some(Duration::from_secs(1));
    let mut pump = false;
    let mut linger = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = || {
            args.next()
                .ok_or_else(|| format!("{arg} needs a value\n{}", usage()))
        };
        match arg.as_str() {
            "--config" => config = Some(value()?),
            "--endpoint" => {
                endpoint = Some(
                    value()?
                        .parse::<SocketAddr>()
                        .map_err(|e| format!("--endpoint: {e}"))?,
                );
            }
            "--tun" => tun = Some(value()?),
            "--configure" => configure = true,
            "--seconds" => seconds = Some(value()?.parse::<u64>().map_err(|e| format!("--seconds: {e}"))?),
            "--debug" => debug = true,
            "--net-change" => {
                net_change = match value()?.as_str() {
                    "swap" => NetChange::SwapSocket,
                    "suspend" => NetChange::SuspendResume,
                    other => return Err(format!("--net-change: {other}: swap or suspend")),
                };
            }
            "--status-every" => {
                let secs = value()?
                    .parse::<u64>()
                    .map_err(|e| format!("--status-every: {e}"))?;
                status_every = (secs > 0).then(|| Duration::from_secs(secs));
            }
            "--pump" => pump = true,
            "--linger" => linger = true,
            _ => return Err(usage()),
        }
    }
    Ok(Args {
        config: config.ok_or_else(usage)?,
        endpoint: endpoint.ok_or_else(usage)?,
        tun: tun.ok_or_else(usage)?,
        configure,
        seconds,
        debug,
        net_change,
        status_every,
        pump,
        linger,
    })
}

fn read_config(path: &str) -> Result<Zeroizing<String>, String> {
    let mut file = File::open(path).map_err(|e| format!("{path}: {e}"))?;
    // Room for the longest accepted text up front: a reallocation while reading would free a buffer that
    // holds the keys without wiping it.
    let mut text = Zeroizing::new(String::with_capacity(config::MAX_CONFIG_LEN + 1));
    let limit = u64::try_from(config::MAX_CONFIG_LEN)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    std::io::Read::by_ref(&mut file)
        .take(limit)
        .read_to_string(&mut text)
        .map_err(|e| format!("{path}: {e}"))?;
    Ok(text)
}

fn ip(args: &[&str]) -> Result<(), String> {
    let out = Command::new("ip")
        .args(args)
        .output()
        .map_err(|e| format!("ip: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "ip {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// The endpoint's host route through the path it takes now, as iOS's `excludedRoutes` keep it out of a full
/// tunnel: without it the default routes would send the engine's own datagrams into its TUN. Returns the
/// route as given to `ip`.
fn exclude_endpoint(endpoint: SocketAddr) -> Result<String, String> {
    let addr = config::canonical_ip(endpoint.ip()).to_string();
    let out = Command::new("ip")
        .args(["route", "get", &addr])
        .output()
        .map_err(|e| format!("ip: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "ip route get {addr}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    // `<addr> [from <src>] [via <gateway>] dev <device> ...`: an endpoint on a connected network has no
    // `via`.
    let route = String::from_utf8_lossy(&out.stdout);
    let mut words = route.split_whitespace();
    let (mut via, mut dev) = (None, None);
    while let Some(word) = words.next() {
        match word {
            "via" => via = words.next(),
            "dev" => dev = words.next(),
            _ => {}
        }
    }
    let dev = dev.ok_or_else(|| format!("ip route get {addr}: no device in {route:?}"))?;
    let host = format!("{addr}/{}", if endpoint.is_ipv4() { 32 } else { 128 });
    let mut args = vec!["route", "replace", host.as_str()];
    if let Some(via) = via {
        args.extend(["via", via]);
    }
    args.extend(["dev", dev]);
    ip(&args)?;
    Ok(args.get(2..).unwrap_or_default().join(" "))
}

/// What `setTunnelNetworkSettings` does on iOS: addresses, MTU, link up, routes for the allowed prefixes,
/// and for a full tunnel first the endpoint's excluded route. The resolvers of a full tunnel are printed,
/// not applied: the harness leaves the namespace's resolver alone.
fn configure(name: &str, config: &SpokeConfig, endpoint: SocketAddr) -> Result<(), String> {
    let mtu = config.mtu().to_string();
    ip(&["link", "set", "dev", name, "mtu", &mtu, "up"])?;
    for address in config.addresses() {
        let cidr = address.to_string();
        if address.addr().is_ipv6() {
            ip(&["-6", "addr", "add", &cidr, "dev", name, "nodad"])?;
        } else {
            ip(&["addr", "add", &cidr, "dev", name])?;
        }
    }
    if config.full_tunnel() {
        // Read before the default routes exist, which would otherwise be the endpoint's path.
        let excluded = exclude_endpoint(endpoint)?;
        let dns: Vec<String> = config.dns().iter().map(ToString::to_string).collect();
        println!(
            "{}",
            serde_json::json!({"event": "full-tunnel", "excluded": excluded, "dns": dns})
        );
    }
    for prefix in config.allowed_ips() {
        ip(&["route", "replace", &prefix.to_string(), "dev", name])?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn open_tun(name: &str) -> std::io::Result<OwnedFd> {
    wgm_spoke::tun::open_linux_tun(name)
}

#[cfg(not(target_os = "linux"))]
fn open_tun(_name: &str) -> std::io::Result<OwnedFd> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "the harness creates Linux TUNs only",
    ))
}

/// The pump between the TUN and the engine's end of a datagram socket pair, and its two stall switches.
struct Pump {
    /// Stops moving packets from the engine to the TUN: the system no longer takes decrypted packets, the
    /// socket pair fills, and the engine's writes would block.
    stall_out: Arc<AtomicBool>,
    /// Stops moving packets from the TUN to the engine: the engine gets nothing to send.
    stall_in: Arc<AtomicBool>,
}

/// A pump buffer: the configuration caps the MTU at 1420, and GotaTun's own buffers are 4 KiB too.
const PUMP_BUFFER: usize = 4096;

/// How long a stalled pump thread sleeps between looks at its switch.
const STALL_POLL: Duration = Duration::from_millis(1);

fn wait_while(flag: &AtomicBool) {
    while flag.load(Ordering::Relaxed) {
        std::thread::sleep(STALL_POLL);
    }
}

/// Starts the pump threads over `tun` and returns the descriptor for the engine.
fn start_pump(tun: OwnedFd) -> std::io::Result<(OwnedFd, Pump)> {
    let (engine_end, pump_recv) = UnixDatagram::pair()?;
    let mut tun_read = File::from(tun);
    let mut tun_write = tun_read.try_clone()?;
    let pump_send = pump_recv.try_clone()?;
    let pump = Pump {
        stall_out: Arc::new(AtomicBool::new(false)),
        stall_in: Arc::new(AtomicBool::new(false)),
    };
    let stall_out = Arc::clone(&pump.stall_out);
    std::thread::Builder::new()
        .name("pump-out".to_owned())
        .spawn(move || {
            let mut buf = [0_u8; PUMP_BUFFER];
            loop {
                wait_while(&stall_out);
                let Ok(len) = pump_recv.recv(&mut buf) else { return };
                if len == 0 {
                    return;
                }
                // A full TUN queue drops, as the system would; the pump never stops for it.
                let _ = tun_write.write(buf.get(..len).unwrap_or_default());
            }
        })?;
    let stall_in = Arc::clone(&pump.stall_in);
    std::thread::Builder::new()
        .name("pump-in".to_owned())
        .spawn(move || {
            let mut buf = [0_u8; PUMP_BUFFER];
            loop {
                wait_while(&stall_in);
                let Ok(len) = tun_read.read(&mut buf) else { return };
                if pump_send.send(buf.get(..len).unwrap_or_default()).is_err() {
                    return;
                }
            }
        })?;
    Ok((OwnedFd::from(engine_end), pump))
}

/// `kB` fields of `/proc/self/status`, in bytes.
fn proc_status() -> serde_json::Value {
    let text = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let field = |name: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(name))
            .and_then(|rest| rest.trim().trim_end_matches("kB").trim().parse::<u64>().ok())
    };
    let bytes = |name: &str| field(name).map(|kib| kib.saturating_mul(1024));
    serde_json::json!({
        "vm_rss": bytes("VmRSS:"),
        "vm_hwm": bytes("VmHWM:"),
        "rss_anon": bytes("RssAnon:"),
        "threads": field("Threads:"),
    })
}

fn mem_json() -> serde_json::Value {
    let (live, peak, allocations) = meter::snapshot();
    serde_json::json!({
        "event": "mem",
        "heap_live": live,
        "heap_peak": peak,
        "allocations": allocations,
        "proc": proc_status(),
    })
}

/// Restarts the heap's and the kernel's high-water marks (writing 5 to `clear_refs` resets `VmHWM`).
fn mem_reset() -> Result<(), String> {
    meter::reset_peak();
    std::fs::write("/proc/self/clear_refs", "5").map_err(|e| format!("clear_refs: {e}"))
}

/// The UDP sockets' inodes in this network namespace, from `/proc/self/net/udp` and `udp6`.
fn udp_inodes() -> Vec<String> {
    ["/proc/self/net/udp", "/proc/self/net/udp6"]
        .iter()
        .flat_map(|path| {
            std::fs::read_to_string(path)
                .unwrap_or_default()
                .lines()
                .skip(1)
                .filter_map(|line| line.split_whitespace().nth(9).map(str::to_owned))
                .collect::<Vec<_>>()
        })
        .collect()
}

/// What the process still holds after `stop`: TUN descriptors, UDP sockets, and the interface itself.
fn released_json(tun: &str) -> serde_json::Value {
    let udp = udp_inodes();
    let mut tun_fds = 0_u32;
    let mut udp_sockets = 0_u32;
    if let Ok(entries) = std::fs::read_dir("/proc/self/fd") {
        for entry in entries.flatten() {
            let Ok(target) = std::fs::read_link(entry.path()) else {
                continue;
            };
            let target = target.to_string_lossy();
            if target == "/dev/net/tun" {
                tun_fds += 1;
            } else if let Some(inode) = target.strip_prefix("socket:[").and_then(|s| s.strip_suffix(']'))
                && udp.iter().any(|known| known == inode)
            {
                udp_sockets += 1;
            }
        }
    }
    serde_json::json!({
        "tun_interface_present": std::path::Path::new("/sys/class/net").join(tun).exists(),
        "tun_fds": tun_fds,
        "udp_sockets": udp_sockets,
    })
}

enum Input {
    Line(String),
    Closed,
}

/// The wall clock in seconds since the epoch, the clock the rig's sinks stamp arrivals with.
fn epoch_s() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0.0, |since| since.as_secs_f64())
}

/// Starts a stall of the pump; a timer thread ends it and reports how long it lasted, with the wall-clock
/// times at which the pump stopped and started again, so the rig can compare them with arrival times.
fn stall(pump: Option<&Pump>, ms: &str, which: Option<&str>) -> Result<(), String> {
    let pump = pump.ok_or("stall needs --pump")?;
    let ms = ms.parse::<u64>().map_err(|e| format!("stall: {e}"))?;
    let flags: Vec<Arc<AtomicBool>> = match which.unwrap_or("out") {
        "out" => vec![Arc::clone(&pump.stall_out)],
        "in" => vec![Arc::clone(&pump.stall_in)],
        "both" => vec![Arc::clone(&pump.stall_out), Arc::clone(&pump.stall_in)],
        other => return Err(format!("stall: {other}: in, out or both")),
    };
    for flag in &flags {
        flag.store(true, Ordering::Relaxed);
    }
    let started = Instant::now();
    let stalled_at = epoch_s();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(ms));
        for flag in &flags {
            flag.store(false, Ordering::Relaxed);
        }
        let unstalled_at = epoch_s();
        println!(
            "{}",
            serde_json::json!({"event": "unstalled", "ms": started.elapsed().as_millis(),
                               "stalled_at": stalled_at, "unstalled_at": unstalled_at})
        );
    });
    Ok(())
}

fn command(engine: &Engine, pump: Option<&Pump>, line: &str) -> Option<Result<(), String>> {
    let mut words = line.split_whitespace();
    let result = match (words.next(), words.next(), words.next()) {
        (Some("endpoint"), Some(addr), None) => match addr.parse::<SocketAddr>() {
            Ok(addr) => engine.set_endpoint(addr).map_err(|e| e.to_string()),
            Err(e) => Err(e.to_string()),
        },
        (Some("net-changed"), None, _) => engine.net_changed().map_err(|e| e.to_string()),
        (Some("sleep"), None, _) => engine.sleep().map_err(|e| e.to_string()),
        (Some("wake"), None, _) => engine.wake().map_err(|e| e.to_string()),
        (Some("status"), None, _) => {
            println!("{}", engine.status().to_json());
            Ok(())
        }
        (Some("mem"), None, _) => {
            println!("{}", mem_json());
            Ok(())
        }
        (Some("mem-reset"), None, _) => mem_reset(),
        (Some("stall"), Some(ms), which) => stall(pump, ms, which),
        (Some("stop"), None, _) | (None, _, _) => return None,
        _ => Err(format!("unknown command: {line}")),
    };
    Some(result)
}

fn run(args: &Args) -> Result<(), String> {
    let text = read_config(&args.config)?;
    let config = config::parse(&text).map_err(|e| format!("configuration: {e}"))?;
    drop(text);
    let tun = open_tun(&args.tun).map_err(|e| format!("TUN {}: {e}", args.tun))?;
    if args.configure {
        configure(&args.tun, &config, args.endpoint)?;
    }
    let (fd, pump) = if args.pump {
        let (fd, pump) = start_pump(tun).map_err(|e| format!("pump: {e}"))?;
        (fd, Some(pump))
    } else {
        (tun, None)
    };
    logging::set_max_level(if args.debug { Level::Debug } else { Level::Info });
    logging::set_sink(Some(Box::new(|level, line| eprintln!("{level:?}: {line}"))));
    let start = Instant::now();
    let engine = Engine::start_with(&config, Some(args.endpoint), fd, Framing::Plain, args.net_change)
        .map_err(|e| format!("start: {e}"))?;
    println!(
        "{}",
        serde_json::json!({"event": "started", "ms": start.elapsed().as_millis(), "tun": args.tun})
    );

    let (input_tx, input_rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines() {
            let Ok(line) = line else { break };
            if input_tx.send(Input::Line(line)).is_err() {
                return;
            }
        }
        let _ = input_tx.send(Input::Closed);
    });

    let deadline = args.seconds.map(|s| start + Duration::from_secs(s));
    let mut next_status = Instant::now();
    let mut stdin_open = true;
    loop {
        let now = Instant::now();
        if deadline.is_some_and(|deadline| now >= deadline) {
            break;
        }
        if let Some(every) = args.status_every
            && now >= next_status
        {
            println!("{}", engine.status().to_json());
            next_status = now + every;
        }
        let wait = match args.status_every {
            Some(_) => next_status.saturating_duration_since(Instant::now()),
            None => Duration::from_secs(1),
        };
        let input = if stdin_open {
            input_rx.recv_timeout(wait).ok()
        } else {
            std::thread::sleep(wait);
            None
        };
        match input {
            None => {}
            // Without `--seconds` the rig drives the harness; when its end of the pipe closes (the rig
            // died), stop rather than run on unattended.
            Some(Input::Closed) if args.seconds.is_none() => break,
            Some(Input::Closed) => stdin_open = false,
            Some(Input::Line(line)) if line.trim().is_empty() => {}
            Some(Input::Line(line)) => {
                let started = Instant::now();
                let Some(result) = command(&engine, pump.as_ref(), &line) else {
                    break;
                };
                let ms = started.elapsed().as_millis();
                let event = match result {
                    Ok(()) => serde_json::json!({"event": "done", "command": line, "ms": ms}),
                    Err(error) => serde_json::json!({"event": "error", "command": line, "error": error}),
                };
                println!("{event}");
            }
        }
    }
    let stopping = Instant::now();
    engine.stop();
    let ms = stopping.elapsed().as_millis();
    // Read at once, while the process lives on: closing the last descriptor removes a non-persistent TUN.
    println!(
        "{}",
        serde_json::json!({"event": "stopped", "ms": ms, "released": released_json(&args.tun)})
    );
    println!("{}", engine.status().to_json());
    logging::set_sink(None);
    if args.linger && stdin_open {
        while let Ok(Input::Line(line)) = input_rx.recv() {
            if line.trim() == "quit" {
                break;
            }
            println!(
                "{}",
                serde_json::json!({"event": "released", "released": released_json(&args.tun)})
            );
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(args) => args,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::from(2);
        }
    };
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("spoke-smoke: {message}");
            ExitCode::FAILURE
        }
    }
}
