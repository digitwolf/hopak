//! Offline DWARF + dynamic symbolizer producing Brendan-Gregg folded call stacks (`*.folded`).
//!
//! Uses `libc::dl_iterate_phdr` to obtain the exact ELF load bias (`dlpi_addr`) and executable
//! `PT_LOAD` address ranges for the main binary and every loaded shared library, batches per-object
//! ELF virtual addresses through `addr2line -a -C -f -i -e <object>`, falls back to `libc::dladdr`
//! for shared-library symbols without DWARF info, and normalizes Rust v0/legacy symbol hashes.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::CStr;
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};

#[derive(Debug, Clone)]
struct MappedRegion {
    start: usize,
    end: usize,
    load_bias: usize,
    path: String,
}

#[cfg(target_os = "linux")]
#[expect(
    unsafe_code,
    reason = "dl_iterate_phdr enumerates exact ELF load biases (dlpi_addr) and executable PT_LOAD ranges"
)]
fn collect_elf_regions() -> Vec<MappedRegion> {
    struct Ctx {
        exe_path: String,
        regions: Vec<MappedRegion>,
    }

    extern "C" fn cb(
        info_ptr: *mut libc::dl_phdr_info,
        _size: libc::size_t,
        data: *mut libc::c_void,
    ) -> libc::c_int {
        if info_ptr.is_null() || data.is_null() {
            return 0;
        }
        // SAFETY: `dl_iterate_phdr` passes a valid `dl_phdr_info` pointer and our `Ctx` pointer.
        let info = unsafe { &*info_ptr };
        // SAFETY: `data` was created from `&mut Ctx` in `collect_elf_regions` on this same stack.
        let ctx = unsafe { &mut *data.cast::<Ctx>() };

        let name = if info.dlpi_name.is_null() {
            String::new()
        } else {
            // SAFETY: `dlpi_name` is a valid NUL-terminated C string when non-null.
            unsafe { CStr::from_ptr(info.dlpi_name) }
                .to_string_lossy()
                .into_owned()
        };
        let obj_path = if name.is_empty() {
            ctx.exe_path.clone()
        } else {
            name
        };
        if obj_path.is_empty() || obj_path.starts_with("linux-vdso") {
            return 0;
        }

        let load_bias = usize::try_from(info.dlpi_addr).unwrap_or(0);
        let phnum = usize::from(info.dlpi_phnum);
        if info.dlpi_phdr.is_null() || phnum == 0 {
            return 0;
        }
        // SAFETY: `dlpi_phdr` points to `dlpi_phnum` contiguous `Elf64_Phdr` entries in memory.
        let phdrs = unsafe { std::slice::from_raw_parts(info.dlpi_phdr, phnum) };
        for ph in phdrs {
            if ph.p_type == libc::PT_LOAD && (ph.p_flags & libc::PF_X) != 0 {
                let vaddr = usize::try_from(ph.p_vaddr).unwrap_or(0);
                let memsz = usize::try_from(ph.p_memsz).unwrap_or(0);
                let start = load_bias.wrapping_add(vaddr);
                let end = start.saturating_add(memsz);
                if end > start {
                    ctx.regions.push(MappedRegion {
                        start,
                        end,
                        load_bias,
                        path: obj_path.clone(),
                    });
                }
            }
        }
        0
    }

    let exe_path =
        fs::read_link("/proc/self/exe").map_or_else(|_| String::new(), |p| p.display().to_string());
    let mut ctx = Ctx {
        exe_path,
        regions: Vec::with_capacity(32),
    };
    {
        let data = (&raw mut ctx).cast::<libc::c_void>();
        // SAFETY: `cb` is a valid C callback and `data` points to `ctx` for the duration of the call.
        unsafe { libc::dl_iterate_phdr(Some(cb), data) };
    }
    ctx.regions
}

#[cfg(not(target_os = "linux"))]
fn collect_elf_regions() -> Vec<MappedRegion> {
    Vec::new()
}

fn find_region(regions: &[MappedRegion], addr: usize) -> Option<&MappedRegion> {
    regions.iter().find(|r| addr >= r.start && addr < r.end)
}

/// Cleans a demangled Rust/C symbol name by removing crate hash disambiguators and semicolons.
fn clean_symbol(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "??" {
        return String::new();
    }
    let without_legacy = if let Some(idx) = trimmed.rfind("::h") {
        let suffix = trimmed.get(idx + 3..).unwrap_or("");
        if suffix.len() == 16 && suffix.bytes().all(|b| b.is_ascii_hexdigit()) {
            trimmed.get(..idx).unwrap_or(trimmed)
        } else {
            trimmed
        }
    } else {
        trimmed
    };

    let mut out = String::with_capacity(without_legacy.len());
    let bytes = without_legacy.as_bytes();
    let mut i = 0_usize;
    while i < bytes.len() {
        let b = bytes.get(i).copied().unwrap_or(0);
        if b == b'['
            && let Some(rel_end) = without_legacy.get(i + 1..).and_then(|s| s.find(']'))
        {
            let inner = without_legacy.get(i + 1..i + 1 + rel_end).unwrap_or("");
            let is_hex_hash = (4..=20).contains(&inner.len()) && inner.bytes().all(|c| c.is_ascii_hexdigit());
            if is_hex_hash {
                i = i.saturating_add(rel_end).saturating_add(2);
                continue;
            }
        }
        if let Some(ch) = without_legacy.get(i..).and_then(|s| s.chars().next()) {
            if ch == ';' {
                out.push(':');
            } else {
                out.push(ch);
            }
            i = i.saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }
    out
}

#[cfg(target_os = "linux")]
#[expect(
    unsafe_code,
    reason = "dladdr queries dynamic symbol names for runtime addresses inside shared libraries like libc"
)]
fn dladdr_symbol(addr: usize) -> Option<String> {
    let mut info: libc::Dl_info = {
        // SAFETY: `Dl_info` is a C POD struct filled by `dladdr`.
        unsafe { std::mem::zeroed() }
    };
    let rc = {
        // SAFETY: `addr` is a runtime code pointer queried read-only against loaded shared objects.
        unsafe { libc::dladdr(addr as *const libc::c_void, &raw mut info) }
    };
    if rc == 0 || info.dli_sname.is_null() {
        return None;
    }
    let name = {
        // SAFETY: `dli_sname` is a non-null NUL-terminated C string returned by `dladdr`.
        unsafe { CStr::from_ptr(info.dli_sname) }
    };
    let s = name.to_string_lossy();
    let cleaned = clean_symbol(&s);
    if cleaned.is_empty() { None } else { Some(cleaned) }
}

#[cfg(not(target_os = "linux"))]
fn dladdr_symbol(_addr: usize) -> Option<String> {
    None
}

fn symbolize_object(binary: &str, offsets: &[(usize, usize)]) -> HashMap<usize, Vec<String>> {
    let mut resolved: HashMap<usize, Vec<String>> = HashMap::with_capacity(offsets.len());
    if offsets.is_empty() || !Path::new(binary).exists() {
        return resolved;
    }

    let mut input = String::with_capacity(offsets.len().saturating_mul(20));
    for &(_runtime_addr, elf_off) in offsets {
        let _ = writeln!(input, "0x{elf_off:x}");
    }

    let Ok(mut child) = Command::new("addr2line")
        .args(["-a", "-C", "-f", "-i", "-e", binary])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return resolved;
    };

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(input.as_bytes());
    }
    let Ok(output) = child.wait_with_output() else {
        return resolved;
    };
    if !output.status.success() {
        return resolved;
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut off_to_runtime: HashMap<usize, Vec<usize>> = HashMap::with_capacity(offsets.len());
    for &(runtime_addr, elf_off) in offsets {
        off_to_runtime.entry(elf_off).or_default().push(runtime_addr);
    }

    let mut cur_off: Option<usize> = None;
    let mut cur_frames: Vec<String> = Vec::new();
    let mut expect_func = true;

    let flush = |off_opt: Option<usize>,
                 frames: &mut Vec<String>,
                 map: &HashMap<usize, Vec<usize>>,
                 out: &mut HashMap<usize, Vec<String>>| {
        if let Some(off) = off_opt
            && let Some(rt_addrs) = map.get(&off)
        {
            for &rt in rt_addrs {
                out.insert(rt, frames.clone());
            }
        }
        frames.clear();
    };

    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(hex) = trimmed.strip_prefix("0x")
            && let Ok(parsed_off) = usize::from_str_radix(hex, 16)
        {
            flush(cur_off, &mut cur_frames, &off_to_runtime, &mut resolved);
            cur_off = Some(parsed_off);
            expect_func = true;
            continue;
        }
        if expect_func {
            let cleaned = clean_symbol(trimmed);
            if !cleaned.is_empty() {
                cur_frames.push(cleaned);
            }
            expect_func = false;
        } else {
            expect_func = true;
        }
    }
    flush(cur_off, &mut cur_frames, &off_to_runtime, &mut resolved);
    resolved
}

/// Resolves a batch of weighted raw address stacks into Brendan-Gregg folded stack lines.
///
/// Each input stack is ordered leaf-first (`frames[0]` is the interrupted IP or innermost frame).
/// Output folded lines are ordered root-first (`root;caller;callee <weight>`).
pub(crate) fn fold_weighted_stacks(samples: &[(u64, Vec<usize>)]) -> (String, usize) {
    let regions = collect_elf_regions();
    let mut unique_addrs: HashSet<usize> = HashSet::new();
    for (_w, stack) in samples {
        for &addr in stack {
            if addr != 0 {
                unique_addrs.insert(addr);
            }
        }
    }

    let mut by_binary: HashMap<String, Vec<(usize, usize)>> = HashMap::new();
    for &addr in &unique_addrs {
        if let Some(reg) = find_region(&regions, addr) {
            let elf_vaddr = addr.wrapping_sub(reg.load_bias);
            by_binary
                .entry(reg.path.clone())
                .or_default()
                .push((addr, elf_vaddr));
        }
    }

    let mut addr_names: HashMap<usize, Vec<String>> = HashMap::with_capacity(unique_addrs.len());
    for (binary, offsets) in &by_binary {
        let resolved = symbolize_object(binary, offsets);
        for (addr, frames) in resolved {
            if !frames.is_empty() {
                addr_names.insert(addr, frames);
            }
        }
    }

    for &addr in &unique_addrs {
        if addr_names.contains_key(&addr) {
            continue;
        }
        if let Some(sym) = dladdr_symbol(addr) {
            let lib_prefix = find_region(&regions, addr)
                .and_then(|r| Path::new(&r.path).file_name())
                .and_then(|n| n.to_str())
                .map_or_else(String::new, |name| {
                    if name.starts_with("libc") {
                        "libc::".to_owned()
                    } else {
                        format!("{name}::")
                    }
                });
            addr_names.insert(addr, vec![format!("{lib_prefix}{sym}")]);
        } else if let Some(reg) = find_region(&regions, addr) {
            let base = Path::new(&reg.path)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("unknown");
            let off = addr.wrapping_sub(reg.load_bias);
            addr_names.insert(addr, vec![format!("{base}+0x{off:x}")]);
        }
    }

    let mut folded: BTreeMap<String, u64> = BTreeMap::new();
    for (weight, stack) in samples {
        let mut names_leaf_first: Vec<&str> = Vec::with_capacity(stack.len().saturating_mul(2));
        for &addr in stack {
            if let Some(inlines) = addr_names.get(&addr) {
                for name in inlines {
                    if name.contains("s9_perf_profile::mem_profiler::")
                        || name.contains("s9_perf_profile::stack_walk::")
                        || name.contains("s9_perf_profile::cpu_sampler::")
                    {
                        continue;
                    }
                    names_leaf_first.push(name.as_str());
                }
            }
        }
        if names_leaf_first.is_empty() {
            continue;
        }
        let mut key = String::with_capacity(256);
        for (idx, frame) in names_leaf_first.iter().rev().enumerate() {
            if idx > 0 {
                key.push(';');
            }
            key.push_str(frame);
        }
        *folded.entry(key).or_insert(0) = folded.get(&key).copied().unwrap_or(0).saturating_add(*weight);
    }

    let unique_stacks = folded.len();
    let mut out = String::with_capacity(unique_stacks.saturating_mul(96));
    for (stack, count) in &folded {
        let _ = writeln!(out, "{stack} {count}");
    }
    (out, unique_stacks)
}
