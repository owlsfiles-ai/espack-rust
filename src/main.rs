//! espack-rust — pack a directory into an ESP disk image.
//!
//! Clean-room reimplementation, written from the public format
//! specifications (UEFI/GPT and Microsoft FAT) and the documented
//! behaviour of ventoy/espack 1.2 (GPL-2.0). No upstream code was
//! copied. Improvements over upstream are listed in README.md:
//! strict argument handling, no silently skipped files, LFN support,
//! case-insensitive duplicate detection, reproducible images,
//! and built-in verify/list/extract modes.
//!
//! Licensed under GPL-3.0-or-later.

use std::collections::HashSet;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const VERSION: &str = "0.1.0";
const SECTOR: u64 = 512;
const PART_START_LBA: u64 = 2048; // 1 MiB alignment
const ESP_TYPE_GUID: [u8; 16] = [
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
];
const MAX_PART_MIB: u64 = 64 * 1024;
const FIXED_UNIX: u64 = 1_704_067_200; // 2024-01-01T00:00:00Z

type Res<T> = Result<T, String>;
fn err<T>(m: impl Into<String>) -> Res<T> {
    Err(m.into())
}

// ---------------------------------------------------------------- CRC32
const fn make_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}
const CRC_TABLE: [u32; 256] = make_table();
fn crc32(data: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        c = CRC_TABLE[((c ^ b as u32) & 0xFF) as usize] ^ (c >> 8);
    }
    c ^ 0xFFFF_FFFF
}

// ---------------------------------------------------------------- helpers
fn put16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}
fn get16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
fn get32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
fn get64(b: &[u8], off: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[off..off + 8]);
    u64::from_le_bytes(a)
}
/// DOS date/time (UTC) from unix seconds, clamped to 1980..=2107.
fn dos_datetime(unix: u64) -> (u16, u16) {
    let days = (unix / 86_400) as i64;
    let secs = unix % 86_400;
    // civil-from-days (Howard Hinnant's algorithm)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    let year = year.clamp(1980, 2107);
    let date = (((year - 1980) as u16) << 9) | ((m as u16) << 5) | d as u16;
    let time = (((secs / 3600) as u16) << 11)
        | ((((secs % 3600) / 60) as u16) << 5)
        | ((secs % 60 / 2) as u16);
    (date, time)
}

fn random_bytes(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    if let Ok(mut f) = File::open("/dev/urandom") {
        if f.read_exact(&mut v).is_ok() {
            return v;
        }
    }
    // Fallback: time + pid xorshift (only if urandom is unavailable).
    let mut s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9E37_79B9)
        ^ (std::process::id() as u64) << 32;
    for b in v.iter_mut() {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        *b = (s >> 32) as u8;
    }
    v
}

fn make_guid(deterministic: bool, salt: u8) -> [u8; 16] {
    let mut g = [0u8; 16];
    if deterministic {
        // Fixed, documented constants (reproducible images).
        g.copy_from_slice(&[
            0x45, 0x53, 0x50, 0x4B, 0x52, 0x53, 0x01, 0x40, 0x80, salt, 0x00, 0x00, 0x00, 0x00,
            0x00, salt,
        ]);
    } else {
        g.copy_from_slice(&random_bytes(16));
        g[7] = (g[7] & 0x0F) | 0x40; // version 4
        g[8] = (g[8] & 0x3F) | 0x80; // variant
    }
    g
}

// ---------------------------------------------------------------- tree
#[derive(Clone)]
struct Node {
    name: String,
    rel: String, // '/'-joined, "" for root
    path: PathBuf,
    is_dir: bool,
    size: u64,
    mtime: u64,
    children: Vec<Node>,
    sfn: [u8; 11],
    need_lfn: bool,
    first_cluster: u32,
    cluster_count: u32,
}

fn validate_name(name: &str) -> Res<()> {
    if name.is_empty() || name == "." || name == ".." {
        return err(format!("invalid name: {name:?}"));
    }
    if name.encode_utf16().count() > 255 {
        return err(format!("name longer than 255 UTF-16 units: {name}"));
    }
    if name.ends_with('.') || name.ends_with(' ') {
        return err(format!(
            "name ends with dot/space (not representable on FAT): {name:?}"
        ));
    }
    for c in name.chars() {
        if (c as u32) < 0x20 || matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') {
            return err(format!("character {c:?} not allowed on FAT: {name:?}"));
        }
    }
    let base = name.split('.').next().unwrap_or("").to_ascii_uppercase();
    if matches!(
        base.as_str(),
        "CON" | "PRN" | "AUX" | "NUL"
            | "COM1" | "COM2" | "COM3" | "COM4" | "COM5" | "COM6" | "COM7" | "COM8" | "COM9"
            | "LPT1" | "LPT2" | "LPT3" | "LPT4" | "LPT5" | "LPT6" | "LPT7" | "LPT8" | "LPT9"
    ) {
        return err(format!("reserved DOS device name: {name}"));
    }
    Ok(())
}

fn scan(dir: &Path, rel: &str, depth: usize) -> Res<Vec<Node>> {
    if depth > 64 {
        return err(format!("directory nesting deeper than 64 at {}", dir.display()));
    }
    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    let rd = std::fs::read_dir(dir)
        .map_err(|e| format!("cannot list {}: {e}", dir.display()))?;
    for e in rd {
        let e = e.map_err(|e| format!("cannot list {}: {e}", dir.display()))?;
        let name = e
            .file_name()
            .into_string()
            .map_err(|_| format!("non-UTF-8 file name under {}", dir.display()))?;
        entries.push((name, e.path()));
    }
    entries.sort_by(|a, b| {
        a.0.to_lowercase()
            .cmp(&b.0.to_lowercase())
            .then_with(|| a.0.cmp(&b.0))
    });
    // FAT is case-insensitive: EFI/ and efi/ would collide silently in
    // upstream; refuse instead of merging or dropping one of them.
    let mut seen: HashSet<String> = HashSet::new();
    for (name, _) in &entries {
        if !seen.insert(name.to_lowercase()) {
            return err(format!(
                "case-insensitive name collision in {}: {name} (FAT cannot hold both)",
                if rel.is_empty() { "<root>" } else { rel }
            ));
        }
    }
    let mut nodes = Vec::new();
    for (name, path) in entries {
        validate_name(&name)?;
        let md = std::fs::symlink_metadata(&path)
            .map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
        let ft = md.file_type();
        if ft.is_symlink() {
            return err(format!(
                "symlink not followed (copy its target instead): {}",
                path.display()
            ));
        }
        let child_rel = if rel.is_empty() {
            name.clone()
        } else {
            format!("{rel}/{name}")
        };
        let mtime = md
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(FIXED_UNIX);
        if ft.is_dir() {
            let children = scan(&path, &child_rel, depth + 1)?;
            nodes.push(Node {
                name,
                rel: child_rel,
                path,
                is_dir: true,
                size: 0,
                mtime,
                children,
                sfn: [b' '; 11],
                need_lfn: false,
                first_cluster: 0,
                cluster_count: 0,
            });
        } else if ft.is_file() {
            if md.len() > 0xFFFF_FFFF {
                return err(format!(
                    "file larger than 4 GiB-1 cannot fit on FAT (upstream silently skipped it): {} ({} bytes)",
                    path.display(),
                    md.len()
                ));
            }
            nodes.push(Node {
                name,
                rel: child_rel,
                path,
                is_dir: false,
                size: md.len(),
                mtime,
                children: Vec::new(),
                sfn: [b' '; 11],
                need_lfn: false,
                first_cluster: 0,
                cluster_count: 0,
            });
        } else {
            return err(format!("special file not supported: {}", path.display()));
        }
    }
    assign_sfns(&mut nodes);
    Ok(nodes)
}

// ---------------------------------------------------------------- 8.3 / LFN
fn sfn_char_ok(c: u8) -> bool {
    c.is_ascii_uppercase()
        || c.is_ascii_digit()
        || matches!(
            c,
            b'$' | b'%' | b'\'' | b'-' | b'_' | b'@' | b'~' | b'`' | b'!' | b'(' | b')' | b'{'
                | b'}' | b'^' | b'#' | b'&'
        )
}

/// If `name` is already an exact uppercase 8.3 name, return its SFN form.
fn exact_sfn(name: &str) -> Option<[u8; 11]> {
    if !name.is_ascii() {
        return None;
    }
    let (base, ext) = match name.rsplit_once('.') {
        Some((b, e)) => (b, e),
        None => (name, ""),
    };
    if base.is_empty() || base.len() > 8 || ext.len() > 3 {
        return None;
    }
    if !base.bytes().all(sfn_char_ok) || !ext.bytes().all(sfn_char_ok) {
        return None;
    }
    let mut sfn = [b' '; 11];
    sfn[..base.len()].copy_from_slice(base.as_bytes());
    sfn[8..8 + ext.len()].copy_from_slice(ext.as_bytes());
    Some(sfn)
}

fn sanitize_sfn_part(s: &str, max: usize) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if out.len() >= max {
            break;
        }
        let u = c.to_ascii_uppercase();
        if u.is_ascii() && sfn_char_ok(u as u8) {
            out.push(u);
        } else if c != '.' && c != ' ' {
            out.push('_');
        }
    }
    out
}

fn assign_sfns(nodes: &mut [Node]) {
    let mut used: HashSet<[u8; 11]> = HashSet::new();
    for n in nodes.iter_mut() {
        if let Some(sfn) = exact_sfn(&n.name) {
            if used.insert(sfn) {
                n.sfn = sfn;
                n.need_lfn = false;
                continue;
            }
        }
        n.need_lfn = true;
        let (base_raw, ext_raw) = match n.name.rsplit_once('.') {
            Some((b, e)) if !b.is_empty() => (b, e),
            _ => (n.name.as_str(), ""),
        };
        let ext = sanitize_sfn_part(ext_raw, 3);
        let mut attempt = 0u32;
        loop {
            let suffix = format!("~{attempt}");
            let keep = 8usize.saturating_sub(suffix.len());
            let mut base = sanitize_sfn_part(base_raw, keep);
            if base.is_empty() {
                base = "_".to_string();
            }
            // Prefer a plain uppercase alias (BOOTX64.EFI) before ~1 form.
            let candidate_base = if attempt == 0 {
                sanitize_sfn_part(base_raw, 8)
            } else {
                format!("{base}{suffix}")
            };
            let mut sfn = [b' '; 11];
            sfn[..candidate_base.len()].copy_from_slice(candidate_base.as_bytes());
            sfn[8..8 + ext.len()].copy_from_slice(ext.as_bytes());
            if used.insert(sfn) {
                n.sfn = sfn;
                break;
            }
            attempt += 1;
            if attempt > 999_999 {
                // Practically unreachable; keep a deterministic fallback.
                n.sfn = *b"OVERFLOW   ";
                break;
            }
        }
    }
}

fn sfn_checksum(sfn: &[u8; 11]) -> u8 {
    let mut sum: u8 = 0;
    for &b in sfn {
        sum = ((sum & 1) << 7) | (sum >> 1);
        sum = sum.wrapping_add(b);
    }
    sum
}

fn lfn_entry_count(name: &str) -> u64 {
    (name.encode_utf16().count() as u64).div_ceil(13)
}

fn dir_entry_bytes(children: &[Node], is_root: bool) -> u64 {
    let mut n: u64 = if is_root { 1 } else { 2 }; // label, or . and ..
    for c in children {
        n += 1 + if c.need_lfn { lfn_entry_count(&c.name) } else { 0 };
    }
    n * 32
}

fn needed_clusters(nodes: &[Node], cluster_bytes: u64, is_root: bool, fat32: bool) -> u64 {
    let mut total = 0u64;
    if is_root && fat32 {
        total += dir_entry_bytes(nodes, true).div_ceil(cluster_bytes).max(1);
    }
    for n in nodes {
        if n.is_dir {
            total += dir_entry_bytes(&n.children, false)
                .div_ceil(cluster_bytes)
                .max(1);
            total += needed_clusters(&n.children, cluster_bytes, false, fat32);
        } else if n.size > 0 {
            total += n.size.div_ceil(cluster_bytes);
        }
    }
    total
}

fn count_files(nodes: &[Node]) -> (u64, u64, u64) {
    let (mut f, mut d, mut bytes) = (0, 0, 0);
    for n in nodes {
        if n.is_dir {
            d += 1;
            let (a, b, c) = count_files(&n.children);
            f += a;
            d += b;
            bytes += c;
        } else {
            f += 1;
            bytes += n.size;
        }
    }
    (f, d, bytes)
}

fn has_boot_file(nodes: &[Node]) -> bool {
    for n in nodes {
        if n.is_dir && n.name.eq_ignore_ascii_case("efi") {
            for b in &n.children {
                if b.is_dir && b.name.eq_ignore_ascii_case("boot") {
                    for f in &b.children {
                        let u = f.name.to_ascii_uppercase();
                        if !f.is_dir && u.starts_with("BOOT") && u.ends_with(".EFI") {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

// ---------------------------------------------------------------- layout
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum FatType {
    Fat12,
    Fat16,
    Fat32,
}
impl FatType {
    fn name(self) -> &'static str {
        match self {
            FatType::Fat12 => "FAT12",
            FatType::Fat16 => "FAT16",
            FatType::Fat32 => "FAT32",
        }
    }
    fn entry_bytes(self) -> u64 {
        match self {
            FatType::Fat12 => 0, // handled as 3/2
            FatType::Fat16 => 2,
            FatType::Fat32 => 4,
        }
    }
    fn eoc(self) -> u32 {
        match self {
            FatType::Fat12 => 0x0FFF,
            FatType::Fat16 => 0xFFFF,
            FatType::Fat32 => 0x0FFF_FFFF,
        }
    }
}

#[derive(Clone, Copy)]
struct Layout {
    fat: FatType,
    part_sectors: u64,
    spc: u64,
    reserved: u64,
    root_sectors: u64,
    fat_sectors: u64,
    clusters: u64,
}
impl Layout {
    fn cluster_bytes(&self) -> u64 {
        self.spc * SECTOR
    }
    fn data_start_sector(&self) -> u64 {
        self.reserved + 2 * self.fat_sectors + self.root_sectors
    }
    fn cluster_offset(&self, cluster: u32) -> u64 {
        PART_START_LBA * SECTOR
            + (self.data_start_sector() + (cluster as u64 - 2) * self.spc) * SECTOR
    }
}

fn spc_for(fat: FatType, part_mib: u64) -> u64 {
    match fat {
        FatType::Fat12 => match part_mib {
            0..=2 => 1,
            3..=4 => 2,
            5..=8 => 4,
            9..=16 => 8,
            _ => 16,
        },
        FatType::Fat16 => match part_mib {
            0..=32 => 1,
            33..=64 => 2,
            65..=128 => 4,
            129..=256 => 8,
            257..=512 => 16,
            513..=1024 => 32,
            _ => 64,
        },
        FatType::Fat32 => match part_mib {
            0..=128 => 1,
            129..=256 => 2,
            257..=512 => 4,
            513..=8192 => 8,
            8193..=16384 => 16,
            16385..=32768 => 32,
            _ => 64,
        },
    }
}

fn layout_for(part_mib: u64, fat: FatType) -> Option<Layout> {
    let part_sectors = part_mib * 2048;
    let spc = spc_for(fat, part_mib);
    let reserved = if fat == FatType::Fat32 { 32 } else { 1 };
    let root_sectors = if fat == FatType::Fat32 { 0 } else { 32 }; // 512 entries
    let mut fat_sectors = 1u64;
    for _ in 0..32 {
        if part_sectors <= reserved + root_sectors + 2 * fat_sectors {
            return None;
        }
        let data = part_sectors - reserved - root_sectors - 2 * fat_sectors;
        let clusters = data / spc;
        let fat_bytes = match fat {
            FatType::Fat12 => (clusters + 2) * 3 / 2 + 2,
            _ => (clusters + 2) * fat.entry_bytes(),
        };
        let need = fat_bytes.div_ceil(SECTOR);
        // Accept a FAT at least as large as needed: exact equality can
        // oscillate by one sector (e.g. 64 MiB FAT32: 1008 <-> 1009).
        if need <= fat_sectors {
            let valid = match fat {
                FatType::Fat12 => clusters < 4085,
                FatType::Fat16 => (4085..65525).contains(&clusters),
                FatType::Fat32 => clusters >= 65525,
            };
            if !valid {
                return None;
            }
            return Some(Layout {
                fat,
                part_sectors,
                spc,
                reserved,
                root_sectors,
                fat_sectors,
                clusters,
            });
        }
        fat_sectors = need;
    }
    None
}

fn choose_layout(
    nodes: &[Node],
    fat_choice: Option<FatType>,
    size_mib: Option<u64>,
    extra_mib: u64,
) -> Res<Layout> {
    let (_f, _d, content) = count_files(nodes);
    let candidates: Vec<FatType> = match fat_choice {
        Some(f) => vec![f],
        None => vec![FatType::Fat16, FatType::Fat32],
    };
    if let Some(mib) = size_mib {
        if mib == 0 || mib > MAX_PART_MIB {
            return err(format!("--size-mib must be 1..={MAX_PART_MIB}"));
        }
        for fat in &candidates {
            if let Some(l) = layout_for(mib, *fat) {
                let need = needed_clusters(nodes, l.cluster_bytes(), true, *fat == FatType::Fat32);
                if need <= l.clusters {
                    check_root_entries(nodes, *fat)?;
                    return Ok(l);
                }
                return err(format!(
                    "content needs {need} clusters but a {mib} MiB {} partition holds {}",
                    fat.name(),
                    l.clusters
                ));
            }
        }
        return err(format!(
            "a {mib} MiB partition cannot hold a valid {} volume",
            candidates[0].name()
        ));
    }
    // Auto size: start near the content size and grow until it fits
    // with `extra_mib` of free space left over.
    let min_mib = if fat_choice == Some(FatType::Fat12) { 4 } else { 8 };
    let start = ((content / (1024 * 1024)) + extra_mib + 2).max(min_mib);
    let mut mib = start;
    while mib <= MAX_PART_MIB {
        for fat in &candidates {
            if let Some(l) = layout_for(mib, *fat) {
                let need = needed_clusters(nodes, l.cluster_bytes(), true, *fat == FatType::Fat32);
                let free_want = (extra_mib * 1024 * 1024).div_ceil(l.cluster_bytes());
                if need + free_want <= l.clusters {
                    check_root_entries(nodes, *fat)?;
                    return Ok(l);
                }
            }
        }
        mib += 1;
        // Skip hopeless ranges quickly for very large content.
        if mib > start + 4096 {
            mib += 255;
        }
    }
    err("content too large for a supported ESP image (64 GiB partition cap)")
}

fn check_root_entries(nodes: &[Node], fat: FatType) -> Res<()> {
    if fat != FatType::Fat32 {
        let entries = dir_entry_bytes(nodes, true) / 32;
        if entries > 512 {
            return err(format!(
                "root directory needs {entries} entries, more than the 512 a {} volume holds; use --fat 32 or subdirectories",
                fat.name()
            ));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- allocation
fn allocate(nodes: &mut [Node], layout: &Layout, next: &mut u32, fat: &mut [u32]) {
    for n in nodes.iter_mut() {
        let bytes = if n.is_dir {
            dir_entry_bytes(&n.children, false)
        } else {
            n.size
        };
        let count = if bytes == 0 {
            0
        } else {
            bytes.div_ceil(layout.cluster_bytes()).max(1) as u32
        };
        if count > 0 {
            n.first_cluster = *next;
            n.cluster_count = count;
            for i in 0..count {
                let c = *next + i;
                fat[c as usize] = if i + 1 == count {
                    layout.fat.eoc()
                } else {
                    c + 1
                };
            }
            *next += count;
        }
        if n.is_dir {
            allocate(&mut n.children, layout, next, fat);
        }
    }
}

fn fat_bytes(fat: &[u32], ty: FatType, fat_sectors: u64) -> Vec<u8> {
    let mut out = vec![0u8; (fat_sectors * SECTOR) as usize];
    match ty {
        FatType::Fat12 => {
            for (i, &v) in fat.iter().enumerate() {
                let off = i * 3 / 2;
                if off + 1 >= out.len() {
                    break;
                }
                if i % 2 == 0 {
                    out[off] = (v & 0xFF) as u8;
                    out[off + 1] = (out[off + 1] & 0xF0) | (((v >> 8) & 0x0F) as u8);
                } else {
                    out[off] = (out[off] & 0x0F) | (((v & 0x0F) << 4) as u8);
                    out[off + 1] = ((v >> 4) & 0xFF) as u8;
                }
            }
        }
        FatType::Fat16 => {
            for (i, &v) in fat.iter().enumerate() {
                if i * 2 + 2 <= out.len() {
                    put16(&mut out, i * 2, v as u16);
                }
            }
        }
        FatType::Fat32 => {
            for (i, &v) in fat.iter().enumerate() {
                if i * 4 + 4 <= out.len() {
                    put32(&mut out, i * 4, v);
                }
            }
        }
    }
    out
}

// ---------------------------------------------------------------- dir entries
fn write_sfn_entry(
    out: &mut Vec<u8>,
    sfn: &[u8; 11],
    attr: u8,
    cluster: u32,
    size: u32,
    mtime: u64,
) {
    let mut e = [0u8; 32];
    e[..11].copy_from_slice(sfn);
    e[11] = attr;
    let (date, time) = dos_datetime(mtime);
    put16(&mut e, 14, time); // creation time
    put16(&mut e, 16, date); // creation date
    put16(&mut e, 18, date); // access date
    put16(&mut e, 20, (cluster >> 16) as u16);
    put16(&mut e, 22, time); // write time
    put16(&mut e, 24, date); // write date
    put16(&mut e, 26, (cluster & 0xFFFF) as u16);
    put32(&mut e, 28, size);
    out.extend_from_slice(&e);
}

fn write_lfn_entries(out: &mut Vec<u8>, name: &str, sfn: &[u8; 11]) {
    let units: Vec<u16> = name.encode_utf16().collect();
    let count = units.len().div_ceil(13);
    let checksum = sfn_checksum(sfn);
    for idx in (0..count).rev() {
        let mut e = [0xFFu8; 32];
        e[0] = (idx + 1) as u8 | if idx + 1 == count { 0x40 } else { 0 };
        e[11] = 0x0F; // LFN attribute
        e[12] = 0;
        e[13] = checksum;
        put16(&mut e, 26, 0);
        let slots: [usize; 13] = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
        for (j, &off) in slots.iter().enumerate() {
            let pos = idx * 13 + j;
            let v = if pos < units.len() {
                units[pos]
            } else if pos == units.len() {
                0x0000
            } else {
                0xFFFF
            };
            put16(&mut e, off, v);
        }
        out.extend_from_slice(&e);
    }
}

fn dir_data(
    children: &[Node],
    is_root: bool,
    label11: &[u8; 11],
    self_cluster: u32,
    parent_cluster: u32,
    fixed_time: Option<u64>,
) -> Vec<u8> {
    let mut out = Vec::new();
    if is_root {
        write_sfn_entry(
            &mut out,
            label11,
            0x08,
            0,
            0,
            fixed_time.unwrap_or(FIXED_UNIX),
        );
    } else {
        let t = fixed_time.unwrap_or(FIXED_UNIX);
        write_sfn_entry(&mut out, b".          ", 0x10, self_cluster, 0, t);
        write_sfn_entry(&mut out, b"..         ", 0x10, parent_cluster, 0, t);
    }
    for c in children {
        if c.need_lfn {
            write_lfn_entries(&mut out, &c.name, &c.sfn);
        }
        write_sfn_entry(
            &mut out,
            &c.sfn,
            if c.is_dir { 0x10 } else { 0x20 },
            c.first_cluster,
            if c.is_dir { 0 } else { c.size as u32 },
            fixed_time.unwrap_or(c.mtime),
        );
    }
    out
}

// ---------------------------------------------------------------- boot sector
fn boot_sector(layout: &Layout, label11: &[u8; 11], vol_id: u32, root_cluster: u32) -> Vec<u8> {
    let mut b = vec![0u8; SECTOR as usize];
    b[0] = 0xEB;
    b[1] = if layout.fat == FatType::Fat32 { 0x58 } else { 0x3C };
    b[2] = 0x90;
    b[3..11].copy_from_slice(b"ESPACKRS");
    put16(&mut b, 11, SECTOR as u16);
    b[13] = layout.spc as u8;
    put16(&mut b, 14, layout.reserved as u16);
    b[16] = 2; // FATs
    put16(
        &mut b,
        17,
        if layout.fat == FatType::Fat32 { 0 } else { 512 },
    );
    if layout.part_sectors < 65536 {
        put16(&mut b, 19, layout.part_sectors as u16);
    } else {
        put32(&mut b, 32, layout.part_sectors as u32);
    }
    b[21] = 0xF8;
    if layout.fat != FatType::Fat32 {
        put16(&mut b, 22, layout.fat_sectors as u16);
    }
    put16(&mut b, 24, 63);
    put16(&mut b, 26, 255);
    put32(&mut b, 28, PART_START_LBA as u32);
    if layout.fat == FatType::Fat32 {
        put32(&mut b, 36, layout.fat_sectors as u32);
        put16(&mut b, 40, 0);
        put16(&mut b, 42, 0);
        put32(&mut b, 44, root_cluster);
        put16(&mut b, 48, 1); // FSInfo sector
        put16(&mut b, 50, 6); // backup boot sector
        b[64] = 0x80;
        b[66] = 0x29;
        put32(&mut b, 67, vol_id);
        b[71..82].copy_from_slice(label11);
        b[82..90].copy_from_slice(b"FAT32   ");
    } else {
        b[36] = 0x80;
        b[38] = 0x29;
        put32(&mut b, 39, vol_id);
        b[43..54].copy_from_slice(label11);
        let t: &[u8; 8] = if layout.fat == FatType::Fat12 {
            b"FAT12   "
        } else {
            b"FAT16   "
        };
        b[54..62].copy_from_slice(t);
    }
    b[510] = 0x55;
    b[511] = 0xAA;
    b
}

fn fsinfo_sector(free_clusters: u64, next_free: u32) -> Vec<u8> {
    let mut b = vec![0u8; SECTOR as usize];
    put32(&mut b, 0, 0x4161_5252);
    put32(&mut b, 484, 0x6141_7272);
    put32(&mut b, 488, free_clusters as u32);
    put32(&mut b, 492, next_free);
    put32(&mut b, 508, 0xAA55_0000);
    b
}

// ---------------------------------------------------------------- partition tables
fn gpt_entry(label: &str, part_guid: &[u8; 16], part_sectors: u64) -> Vec<u8> {
    let mut entries = vec![0u8; 128 * 128];
    entries[0..16].copy_from_slice(&ESP_TYPE_GUID);
    entries[16..32].copy_from_slice(part_guid);
    put64(&mut entries, 32, PART_START_LBA);
    put64(&mut entries, 40, PART_START_LBA + part_sectors - 1);
    put64(&mut entries, 48, 0);
    for (i, u) in label.encode_utf16().take(36).enumerate() {
        put16(&mut entries, 56 + i * 2, u);
    }
    entries
}

fn gpt_header(
    current_lba: u64,
    backup_lba: u64,
    total_sectors: u64,
    disk_guid: &[u8; 16],
    entries_lba: u64,
    entries_crc: u32,
) -> Vec<u8> {
    let mut h = vec![0u8; SECTOR as usize];
    h[0..8].copy_from_slice(b"EFI PART");
    put32(&mut h, 8, 0x0001_0000); // revision 1.0
    put32(&mut h, 12, 92);
    put64(&mut h, 24, current_lba);
    put64(&mut h, 32, backup_lba);
    put64(&mut h, 40, 34);
    put64(&mut h, 48, total_sectors - 34);
    h[56..72].copy_from_slice(disk_guid);
    put64(&mut h, 72, entries_lba);
    put32(&mut h, 80, 128);
    put32(&mut h, 84, 128);
    put32(&mut h, 88, entries_crc);
    let crc = crc32(&h[..92]);
    put32(&mut h, 16, crc);
    h
}

fn protective_mbr(total_sectors: u64, disk_sig: u32) -> Vec<u8> {
    let mut m = vec![0u8; SECTOR as usize];
    put32(&mut m, 440, disk_sig);
    let e = 446;
    m[e] = 0x00;
    m[e + 1] = 0x00;
    m[e + 2] = 0x02;
    m[e + 3] = 0x00;
    m[e + 4] = 0xEE;
    m[e + 5] = 0xFE;
    m[e + 6] = 0xFF;
    m[e + 7] = 0xFF;
    put32(&mut m, e + 8, 1);
    let count = (total_sectors - 1).min(0xFFFF_FFFF);
    put32(&mut m, e + 12, count as u32);
    m[510] = 0x55;
    m[511] = 0xAA;
    m
}

fn mbr_table(part_sectors: u64, disk_sig: u32) -> Vec<u8> {
    let mut m = vec![0u8; SECTOR as usize];
    put32(&mut m, 440, disk_sig);
    let e = 446;
    m[e] = 0x80; // bootable
    // CHS for LBA 2048 at 255 heads / 63 sectors: head 32, sector 33, cyl 0
    m[e + 1] = 32;
    m[e + 2] = 33;
    m[e + 3] = 0;
    m[e + 4] = 0xEF; // EFI system partition
    m[e + 5] = 0xFE;
    m[e + 6] = 0xFF;
    m[e + 7] = 0xFF;
    put32(&mut m, e + 8, PART_START_LBA as u32);
    put32(&mut m, e + 12, part_sectors as u32);
    m[510] = 0x55;
    m[511] = 0xAA;
    m
}

// ---------------------------------------------------------------- pack
struct PackOpts {
    root: PathBuf,
    output: PathBuf,
    label: String,
    extra_mib: u64,
    size_mib: Option<u64>,
    fat: Option<FatType>,
    gpt: bool,
    deterministic: bool,
    force: bool,
    require_boot: bool,
    verbose: bool,
}

fn label11(label: &str) -> Res<[u8; 11]> {
    if label.is_empty()
        || label.len() > 11
        || !label
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b' ' | b'-' | b'_'))
    {
        return err(format!(
            "label must be 1-11 ASCII letters/digits/space/-/_: {label:?}"
        ));
    }
    let mut out = [b' '; 11];
    let up = label.to_ascii_uppercase();
    out[..up.len()].copy_from_slice(up.as_bytes());
    Ok(out)
}

fn write_at(f: &mut File, offset: u64, data: &[u8]) -> Res<()> {
    f.seek(SeekFrom::Start(offset))
        .and_then(|_| f.write_all(data))
        .map_err(|e| format!("write failed at offset {offset}: {e}"))
}

fn write_node_data(
    f: &mut File,
    nodes: &[Node],
    layout: &Layout,
    label11: &[u8; 11],
    fixed_time: Option<u64>,
    verbose: bool,
) -> Res<()> {
    for n in nodes {
        if n.is_dir {
            // Parent of a root child is the root: '..' cluster 0.
            write_node_data_rec(f, n, 0, layout, label11, fixed_time, verbose)?;
        } else if n.size > 0 {
            if verbose {
                println!("  {} ({} bytes)", n.rel, n.size);
            }
            let mut src = File::open(&n.path)
                .map_err(|e| format!("cannot open {}: {e}", n.path.display()))?;
            f.seek(SeekFrom::Start(layout.cluster_offset(n.first_cluster)))
                .map_err(|e| format!("seek failed: {e}"))?;
            let copied = io::copy(&mut src, f)
                .map_err(|e| format!("copy {} failed: {e}", n.path.display()))?;
            if copied != n.size {
                return err(format!(
                    "file changed while packing: {} (was {} bytes, read {copied})",
                    n.path.display(),
                    n.size
                ));
            }
        } else if verbose {
            println!("  {} (0 bytes)", n.rel);
        }
    }
    Ok(())
}

fn write_node_data_rec(
    f: &mut File,
    dir: &Node,
    parent_cluster: u32,
    layout: &Layout,
    label11: &[u8; 11],
    fixed_time: Option<u64>,
    verbose: bool,
) -> Res<()> {
    let data = dir_data(
        &dir.children,
        false,
        label11,
        dir.first_cluster,
        parent_cluster,
        fixed_time,
    );
    write_at(f, layout.cluster_offset(dir.first_cluster), &data)?;
    for c in &dir.children {
        if c.is_dir {
            write_node_data_rec(f, c, dir.first_cluster, layout, label11, fixed_time, verbose)?;
        } else if c.size > 0 {
            if verbose {
                println!("  {} ({} bytes)", c.rel, c.size);
            }
            let mut src = File::open(&c.path)
                .map_err(|e| format!("cannot open {}: {e}", c.path.display()))?;
            f.seek(SeekFrom::Start(layout.cluster_offset(c.first_cluster)))
                .map_err(|e| format!("seek failed: {e}"))?;
            let copied = io::copy(&mut src, f)
                .map_err(|e| format!("copy {} failed: {e}", c.path.display()))?;
            if copied != c.size {
                return err(format!(
                    "file changed while packing: {} (was {} bytes, read {copied})",
                    c.path.display(),
                    c.size
                ));
            }
        } else if verbose {
            println!("  {} (0 bytes)", c.rel);
        }
    }
    Ok(())
}

fn pack(opts: &PackOpts) -> Res<()> {
    let root_md = std::fs::symlink_metadata(&opts.root)
        .map_err(|e| format!("cannot stat source {}: {e}", opts.root.display()))?;
    if !root_md.is_dir() {
        return err(format!("source is not a directory: {}", opts.root.display()));
    }
    if std::fs::symlink_metadata(&opts.output).is_ok() && !opts.force {
        return err(format!(
            "output already exists (use --force to overwrite): {}",
            opts.output.display()
        ));
    }
    // Refuse to pack the output into itself.
    let root_abs = opts
        .root
        .canonicalize()
        .map_err(|e| format!("cannot resolve {}: {e}", opts.root.display()))?;
    let out_abs = {
        let parent = opts
            .output
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let parent_abs = parent
            .canonicalize()
            .map_err(|e| format!("cannot resolve output directory {}: {e}", parent.display()))?;
        parent_abs.join(opts.output.file_name().unwrap_or_default())
    };
    if out_abs.starts_with(&root_abs) {
        return err("output image must not be inside the source directory");
    }

    let label11 = label11(&opts.label)?;
    let mut nodes = scan(&opts.root, "", 0)?;
    let (files, dirs, content) = count_files(&nodes);
    if !has_boot_file(&nodes) {
        if opts.require_boot {
            return err("no EFI/BOOT/BOOT*.EFI found (--require-boot)");
        }
        eprintln!("warning: no EFI/BOOT/BOOT*.EFI found; image may not boot by itself");
    }
    let layout = choose_layout(&nodes, opts.fat, opts.size_mib, opts.extra_mib)?;
    let fat32 = layout.fat == FatType::Fat32;

    // Allocate clusters: root dir first on FAT32, then preorder.
    let mut fat = vec![0u32; (layout.clusters + 2) as usize];
    fat[0] = match layout.fat {
        FatType::Fat12 => 0xF00 | 0xF8,
        FatType::Fat16 => 0xFF00 | 0xF8,
        FatType::Fat32 => 0x0FFF_FF00 | 0xF8,
    };
    fat[1] = layout.fat.eoc();
    let mut next: u32 = 2;
    let root_cluster = if fat32 {
        let count = dir_entry_bytes(&nodes, true)
            .div_ceil(layout.cluster_bytes())
            .max(1) as u32;
        for i in 0..count {
            fat[(2 + i) as usize] = if i + 1 == count {
                layout.fat.eoc()
            } else {
                2 + i + 1
            };
        }
        next = 2 + count;
        2
    } else {
        0
    };
    allocate(&mut nodes, &layout, &mut next, &mut fat);
    let used_clusters = (next - 2) as u64;
    if used_clusters > layout.clusters {
        return err("internal error: allocation exceeds volume");
    }
    let free_clusters = layout.clusters - used_clusters;

    let fixed_time = if opts.deterministic {
        Some(
            std::env::var("SOURCE_DATE_EPOCH")
                .ok()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(FIXED_UNIX),
        )
    } else {
        None
    };
    let vol_id = if opts.deterministic {
        0x4553_504B
    } else {
        get32(&random_bytes(4), 0)
    };
    let disk_guid = make_guid(opts.deterministic, 1);
    let part_guid = make_guid(opts.deterministic, 2);
    let disk_sig = if opts.deterministic {
        0x4553_504B
    } else {
        get32(&random_bytes(4), 0)
    };

    let tail_sectors: u64 = if opts.gpt { 33 } else { 0 };
    let total_sectors = PART_START_LBA + layout.part_sectors + tail_sectors;
    let total_bytes = total_sectors * SECTOR;

    // Write to a temp file in the same directory, then rename, so a
    // failed pack never leaves a half-written image behind.
    let tmp = opts.output.with_extension(format!(
        "tmp-{}-{:08x}",
        std::process::id(),
        get32(&random_bytes(4), 0)
    ));
    let result = (|| -> Res<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| format!("cannot create {}: {e}", tmp.display()))?;
        f.set_len(total_bytes)
            .map_err(|e| format!("cannot size image: {e}"))?;

        if opts.gpt {
            let entries = gpt_entry(&opts.label.to_ascii_uppercase(), &part_guid, layout.part_sectors);
            let entries_crc = crc32(&entries);
            write_at(&mut f, 0, &protective_mbr(total_sectors, disk_sig))?;
            write_at(
                &mut f,
                SECTOR,
                &gpt_header(1, total_sectors - 1, total_sectors, &disk_guid, 2, entries_crc),
            )?;
            write_at(&mut f, 2 * SECTOR, &entries)?;
            // Backup entries + header at the end.
            write_at(&mut f, (total_sectors - 33) * SECTOR, &entries)?;
            write_at(
                &mut f,
                (total_sectors - 1) * SECTOR,
                &gpt_header(
                    total_sectors - 1,
                    1,
                    total_sectors,
                    &disk_guid,
                    total_sectors - 33,
                    entries_crc,
                ),
            )?;
        } else {
            write_at(&mut f, 0, &mbr_table(layout.part_sectors, disk_sig))?;
        }

        let part_off = PART_START_LBA * SECTOR;
        let boot = boot_sector(&layout, &label11, vol_id, root_cluster);
        write_at(&mut f, part_off, &boot)?;
        if fat32 {
            write_at(
                &mut f,
                part_off + SECTOR,
                &fsinfo_sector(free_clusters, next),
            )?;
            write_at(&mut f, part_off + 6 * SECTOR, &boot)?;
            write_at(
                &mut f,
                part_off + 7 * SECTOR,
                &fsinfo_sector(free_clusters, next),
            )?;
        }
        let fat_data = fat_bytes(&fat, layout.fat, layout.fat_sectors);
        for i in 0..2u64 {
            write_at(
                &mut f,
                part_off + (layout.reserved + i * layout.fat_sectors) * SECTOR,
                &fat_data,
            )?;
        }
        // Root directory.
        let root_data = dir_data(&nodes, true, &label11, root_cluster, 0, fixed_time);
        if fat32 {
            write_at(&mut f, layout.cluster_offset(root_cluster), &root_data)?;
        } else {
            let off = part_off
                + (layout.reserved + 2 * layout.fat_sectors) * SECTOR;
            write_at(&mut f, off, &root_data)?;
        }
        write_node_data(&mut f, &nodes, &layout, &label11, fixed_time, opts.verbose)?;
        f.sync_all().map_err(|e| format!("sync failed: {e}"))?;
        Ok(())
    })();
    if let Err(e) = result {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    std::fs::rename(&tmp, &opts.output).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("cannot move image into place {}: {e}", opts.output.display())
    })?;

    println!(
        "packed {} files, {} directories, {} content bytes",
        files, dirs, content
    );
    println!(
        "image: {} ({} bytes, {} partition, {} {}, {} MiB partition, {} free clusters)",
        opts.output.display(),
        total_bytes,
        if opts.gpt { "GPT" } else { "MBR" },
        layout.fat.name(),
        layout.cluster_bytes(),
        layout.part_sectors / 2048,
        free_clusters
    );
    Ok(())
}

// ---------------------------------------------------------------- verify / list / extract
#[allow(dead_code)]
struct ImageInfo {
    gpt: bool,
    part_start: u64,
    part_sectors: u64,
    fat: FatType,
    spc: u64,
    reserved: u64,
    fat_sectors: u64,
    root_entries: u64,
    root_cluster: u32,
    clusters: u64,
    label: String,
    problems: Vec<String>,
    entries: Vec<ListedEntry>,
    free_clusters: u64,
}

#[derive(Clone)]
struct ListedEntry {
    path: String,
    is_dir: bool,
    size: u32,
    first_cluster: u32,
}

fn read_at(f: &mut File, offset: u64, len: usize) -> Res<Vec<u8>> {
    let mut buf = vec![0u8; len];
    f.seek(SeekFrom::Start(offset))
        .and_then(|_| f.read_exact(&mut buf))
        .map_err(|e| format!("read failed at offset {offset}: {e}"))?;
    Ok(buf)
}

fn fat_entry(fat: &[u8], ty: FatType, cluster: u32) -> u32 {
    match ty {
        FatType::Fat12 => {
            let off = cluster as usize * 3 / 2;
            if off + 1 >= fat.len() {
                return 0x0FFF;
            }
            if cluster % 2 == 0 {
                (fat[off] as u32) | (((fat[off + 1] & 0x0F) as u32) << 8)
            } else {
                ((fat[off] >> 4) as u32) | ((fat[off + 1] as u32) << 4)
            }
        }
        FatType::Fat16 => {
            let off = cluster as usize * 2;
            if off + 1 >= fat.len() {
                0xFFFF
            } else {
                get16(fat, off) as u32
            }
        }
        FatType::Fat32 => {
            let off = cluster as usize * 4;
            if off + 3 >= fat.len() {
                0x0FFF_FFFF
            } else {
                get32(fat, off) & 0x0FFF_FFFF
            }
        }
    }
}

fn is_eoc(ty: FatType, v: u32) -> bool {
    match ty {
        FatType::Fat12 => v >= 0x0FF8,
        FatType::Fat16 => v >= 0xFFF8,
        FatType::Fat32 => v >= 0x0FFF_FFF8,
    }
}

fn chain(
    fat: &[u8],
    ty: FatType,
    start: u32,
    clusters: u64,
    visited: &mut HashSet<u32>,
    problems: &mut Vec<String>,
    what: &str,
) -> Vec<u32> {
    let mut out = Vec::new();
    let mut c = start;
    loop {
        if c < 2 || c as u64 >= clusters + 2 {
            problems.push(format!("{what}: cluster {c} out of range"));
            break;
        }
        if !visited.insert(c) {
            problems.push(format!("{what}: cluster {c} shared or looped (cross-link)"));
            break;
        }
        out.push(c);
        let next = fat_entry(fat, ty, c);
        if is_eoc(ty, next) {
            break;
        }
        if next == 0 {
            problems.push(format!("{what}: chain ends in free cluster at {c}"));
            break;
        }
        c = next;
        if out.len() as u64 > clusters + 2 {
            problems.push(format!("{what}: chain longer than volume"));
            break;
        }
    }
    out
}

fn sfn_display(sfn: &[u8]) -> String {
    let base: String = sfn[..8]
        .iter()
        .map(|&b| b as char)
        .collect::<String>()
        .trim_end()
        .to_string();
    let ext: String = sfn[8..11]
        .iter()
        .map(|&b| b as char)
        .collect::<String>()
        .trim_end()
        .to_string();
    if ext.is_empty() {
        base
    } else {
        format!("{base}.{ext}")
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_dir(
    f: &mut File,
    info: &ImageInfo,
    fat: &[u8],
    data: &[u8],
    prefix: &str,
    visited: &mut HashSet<u32>,
    entries: &mut Vec<ListedEntry>,
    problems: &mut Vec<String>,
    depth: usize,
) -> Res<()> {
    if depth > 64 {
        problems.push(format!("{prefix}: directory nesting too deep"));
        return Ok(());
    }
    let mut lfn_parts: Vec<(u8, Vec<u16>, u8)> = Vec::new();
    let mut seen_names: HashSet<String> = HashSet::new();
    let mut i = 0usize;
    while i + 32 <= data.len() {
        let e = &data[i..i + 32];
        i += 32;
        if e[0] == 0x00 {
            break;
        }
        if e[0] == 0xE5 {
            lfn_parts.clear();
            continue;
        }
        let attr = e[11];
        if attr == 0x0F {
            let seq = e[0] & 0x1F;
            let mut units = Vec::new();
            for &off in &[1usize, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30] {
                units.push(get16(e, off));
            }
            lfn_parts.push((seq, units, e[13]));
            continue;
        }
        if attr & 0x08 != 0 {
            lfn_parts.clear();
            continue; // volume label
        }
        let name = if lfn_parts.is_empty() {
            sfn_display(&e[..11])
        } else {
            let expected = sfn_checksum(e[..11].try_into().unwrap());
            if lfn_parts.iter().any(|(_, _, c)| *c != expected) {
                problems.push(format!("{prefix}: LFN checksum mismatch for {}", sfn_display(&e[..11])));
            }
            lfn_parts.sort_by_key(|(seq, _, _)| *seq);
            let mut units: Vec<u16> = Vec::new();
            for (_, part, _) in lfn_parts.drain(..) {
                for u in part {
                    if u == 0 || u == 0xFFFF {
                        break;
                    }
                    units.push(u);
                }
            }
            String::from_utf16_lossy(&units)
        };
        if name == "." || name == ".." {
            continue;
        }
        let cluster = ((get16(e, 20) as u32) << 16) | get16(e, 26) as u32;
        let size = get32(e, 28);
        let is_dir = attr & 0x10 != 0;
        let path = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        if name.contains('/') || name.contains('\\') || name == ".." {
            problems.push(format!("unsafe name in image: {name:?}"));
            continue;
        }
        if !seen_names.insert(name.to_lowercase()) {
            problems.push(format!("{path}: duplicate name in directory (case-insensitive)"));
        }
        if is_dir && size != 0 {
            problems.push(format!("{path}: directory entry with non-zero size {size}"));
        }
        entries.push(ListedEntry {
            path: path.clone(),
            is_dir,
            size,
            first_cluster: cluster,
        });
        if is_dir {
            if cluster < 2 {
                problems.push(format!("{path}: directory with no cluster"));
                continue;
            }
            let ch = chain(fat, info.fat, cluster, info.clusters, visited, problems, &path);
            let mut sub = Vec::new();
            for c in ch {
                sub.extend_from_slice(&read_at(
                    f,
                    cluster_offset_of(info, c),
                    (info.spc * SECTOR) as usize,
                )?);
            }
            walk_dir(f, info, fat, &sub, &path, visited, entries, problems, depth + 1)?;
        } else if size > 0 {
            if cluster < 2 {
                problems.push(format!("{path}: non-empty file with no cluster"));
                continue;
            }
            let ch = chain(fat, info.fat, cluster, info.clusters, visited, problems, &path);
            let capacity = ch.len() as u64 * info.spc * SECTOR;
            if capacity < size as u64 {
                problems.push(format!(
                    "{path}: chain holds {capacity} bytes, file claims {size}"
                ));
            }
        } else if cluster != 0 {
            // Zero-length file with a chain: legal-ish, but flag chains
            // that point nowhere useful.
            let _ = chain(fat, info.fat, cluster, info.clusters, visited, problems, &path);
        }
    }
    Ok(())
}

fn cluster_offset_of(info: &ImageInfo, cluster: u32) -> u64 {
    let root_sectors = (info.root_entries * 32).div_ceil(SECTOR);
    let data_start = info.reserved + 2 * info.fat_sectors + root_sectors;
    info.part_start * SECTOR
        + (data_start + (cluster as u64 - 2) * info.spc) * SECTOR
}

fn inspect(path: &Path) -> Res<ImageInfo> {
    let mut f = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let file_len = f
        .metadata()
        .map_err(|e| format!("cannot stat {}: {e}", path.display()))?
        .len();
    if file_len < 2 * SECTOR || file_len % SECTOR != 0 {
        return err(format!(
            "image size {file_len} is not a whole number of 512-byte sectors"
        ));
    }
    let total_sectors = file_len / SECTOR;
    let mut problems: Vec<String> = Vec::new();
    let sector0 = read_at(&mut f, 0, SECTOR as usize)?;
    if sector0[510] != 0x55 || sector0[511] != 0xAA {
        problems.push("sector 0 missing 55AA signature".into());
    }
    let sector1 = read_at(&mut f, SECTOR, SECTOR as usize)?;
    let gpt = &sector1[0..8] == b"EFI PART";
    let (part_start, part_sectors);
    if gpt {
        if sector0[446 + 4] != 0xEE {
            problems.push("GPT image without protective MBR entry (0xEE)".into());
        }
        let header_len = get32(&sector1, 12) as usize;
        if !(92..=SECTOR as usize).contains(&header_len) {
            problems.push(format!("GPT header length {header_len} invalid"));
        } else {
            let mut h = sector1[..header_len].to_vec();
            let stored = get32(&h, 16);
            put32(&mut h, 16, 0);
            if crc32(&h) != stored {
                problems.push("GPT header CRC mismatch".into());
            }
        }
        let entries_lba = get64(&sector1, 72);
        let n_entries = get32(&sector1, 80) as u64;
        let entry_len = get32(&sector1, 84) as u64;
        if !(1..=1024).contains(&n_entries) || !(128..=512).contains(&entry_len) {
            return err(format!(
                "implausible GPT entry table: {n_entries} entries of {entry_len} bytes"
            ));
        }
        let entries_bytes = (n_entries * entry_len) as usize;
        if entries_lba
            .checked_mul(SECTOR)
            .and_then(|o| o.checked_add(entries_bytes as u64))
            .map(|end| end > file_len)
            .unwrap_or(true)
        {
            return err("GPT partition entries lie outside the image");
        }
        let entries = read_at(&mut f, entries_lba * SECTOR, entries_bytes)?;
        if crc32(&entries) != get32(&sector1, 88) {
            problems.push("GPT partition entries CRC mismatch".into());
        }
        // Backup header + entries.
        let backup_lba = get64(&sector1, 32);
        if backup_lba != total_sectors - 1 {
            problems.push(format!(
                "GPT backup LBA {backup_lba} != last sector {}",
                total_sectors - 1
            ));
        } else {
            let bh = read_at(&mut f, backup_lba * SECTOR, SECTOR as usize)?;
            if &bh[0..8] != b"EFI PART" {
                problems.push("backup GPT header signature missing".into());
            } else {
                let mut h = bh[..92].to_vec();
                let stored = get32(&h, 16);
                put32(&mut h, 16, 0);
                if crc32(&h) != stored {
                    problems.push("backup GPT header CRC mismatch".into());
                }
                let b_entries_lba = get64(&bh, 72);
                if b_entries_lba
                    .checked_mul(SECTOR)
                    .and_then(|o| o.checked_add(entries_bytes as u64))
                    .map(|end| end > file_len)
                    .unwrap_or(true)
                {
                    problems.push("backup GPT entries lie outside the image".into());
                } else {
                    let b_entries = read_at(&mut f, b_entries_lba * SECTOR, entries_bytes)?;
                    if b_entries != entries {
                        problems.push("backup GPT entries differ from primary".into());
                    }
                }
            }
        }
        // First ESP entry.
        let mut found = None;
        for i in 0..n_entries as usize {
            let e = &entries[i * entry_len as usize..(i + 1) * entry_len as usize];
            if e[0..16] == ESP_TYPE_GUID {
                found = Some((get64(e, 32), get64(e, 40)));
                break;
            }
        }
        match found {
            Some((start, last)) => {
                part_start = start;
                part_sectors = last - start + 1;
            }
            None => return err("no ESP partition entry found in GPT"),
        }
    } else {
        let mut found = None;
        for i in 0..4 {
            let e = &sector0[446 + i * 16..446 + (i + 1) * 16];
            if e[4] == 0xEF {
                found = Some((get32(e, 8) as u64, get32(e, 12) as u64));
                break;
            }
        }
        match found {
            Some(v) => {
                part_start = v.0;
                part_sectors = v.1;
            }
            None => return err("no GPT header and no MBR ESP partition (type 0xEF) found"),
        }
    }
    if part_sectors == 0
        || part_start
            .checked_add(part_sectors)
            .map(|end| end > total_sectors)
            .unwrap_or(true)
    {
        return err(format!(
            "partition (start LBA {part_start}, {part_sectors} sectors) lies outside the {total_sectors}-sector image"
        ));
    }

    let boot = read_at(&mut f, part_start * SECTOR, SECTOR as usize)?;
    if boot[510] != 0x55 || boot[511] != 0xAA {
        problems.push("FAT boot sector missing 55AA signature".into());
    }
    let bytes_per_sector = get16(&boot, 11) as u64;
    if bytes_per_sector != SECTOR {
        problems.push(format!("bytes/sector {bytes_per_sector} != 512"));
    }
    let spc = boot[13] as u64;
    if spc == 0 || !spc.is_power_of_two() {
        return err(format!("invalid sectors/cluster {spc}"));
    }
    let reserved = get16(&boot, 14) as u64;
    if reserved == 0 {
        problems.push("BPB reserved sector count is zero".into());
    }
    if boot[21] != 0xF8 && boot[21] != 0xF0 {
        problems.push(format!("BPB media byte {:#04x} is not 0xF8/0xF0", boot[21]));
    }
    let n_fats = boot[16] as u64;
    if n_fats != 2 {
        problems.push(format!("expected 2 FATs, BPB says {n_fats}"));
    }
    let root_entries = get16(&boot, 17) as u64;
    let total16 = get16(&boot, 19) as u64;
    let total32 = get32(&boot, 32) as u64;
    let vol_sectors = if total16 != 0 { total16 } else { total32 };
    if vol_sectors != part_sectors {
        problems.push(format!(
            "BPB volume sectors {vol_sectors} != partition sectors {part_sectors}"
        ));
    }
    let fat_sectors16 = get16(&boot, 22) as u64;
    let (fat_sectors, root_cluster, label) = if fat_sectors16 != 0 {
        (
            fat_sectors16,
            0,
            String::from_utf8_lossy(&boot[43..54]).trim_end().to_string(),
        )
    } else {
        (
            get32(&boot, 36) as u64,
            get32(&boot, 44),
            String::from_utf8_lossy(&boot[71..82]).trim_end().to_string(),
        )
    };
    if fat_sectors == 0 {
        return err("BPB FAT size is zero");
    }
    let root_sectors = (root_entries * 32).div_ceil(SECTOR);
    if part_sectors <= reserved + n_fats * fat_sectors + root_sectors {
        return err("partition too small for its BPB layout");
    }
    let data_sectors = part_sectors - reserved - n_fats * fat_sectors - root_sectors;
    let clusters = data_sectors / spc;
    let fat = if clusters < 4085 {
        FatType::Fat12
    } else if clusters < 65525 {
        FatType::Fat16
    } else {
        FatType::Fat32
    };
    if fat == FatType::Fat32 && root_cluster < 2 {
        problems.push("FAT32 root cluster invalid".into());
    }
    if fat == FatType::Fat32 && root_entries != 0 {
        problems.push("FAT32 BPB root entry count must be zero".into());
    }
    if fat != FatType::Fat32 && (root_entries == 0 || root_entries % 16 != 0) {
        problems.push(format!("FAT12/16 root entry count {root_entries} invalid"));
    }
    if fat == FatType::Fat32 {
        let fsinfo = read_at(&mut f, (part_start + 1) * SECTOR, SECTOR as usize)?;
        if get32(&fsinfo, 0) != 0x4161_5252 || get32(&fsinfo, 484) != 0x6141_7272 {
            problems.push("FAT32 FSInfo signatures invalid".into());
        }
    }

    let fat_off = (part_start + reserved) * SECTOR;
    let fat_data = read_at(&mut f, fat_off, (fat_sectors * SECTOR) as usize)?;
    let fat2 = read_at(
        &mut f,
        fat_off + fat_sectors * SECTOR,
        (fat_sectors * SECTOR) as usize,
    )?;
    if fat_data != fat2 {
        problems.push("the two FAT copies differ".into());
    }
    let mut free = 0u64;
    for c in 2..(clusters + 2) as u32 {
        if fat_entry(&fat_data, fat, c) == 0 {
            free += 1;
        }
    }

    let mut info = ImageInfo {
        gpt,
        part_start,
        part_sectors,
        fat,
        spc,
        reserved,
        fat_sectors,
        root_entries,
        root_cluster,
        clusters,
        label,
        problems,
        entries: Vec::new(),
        free_clusters: free,
    };
    let mut visited: HashSet<u32> = HashSet::new();
    let mut entries: Vec<ListedEntry> = Vec::new();
    let mut probs = std::mem::take(&mut info.problems);
    let root_data = if fat == FatType::Fat32 {
        let ch = chain(
            &fat_data,
            fat,
            root_cluster,
            clusters,
            &mut visited,
            &mut probs,
            "<root>",
        );
        let mut d = Vec::new();
        for c in ch {
            d.extend_from_slice(&read_at(
                &mut f,
                cluster_offset_of(&info, c),
                (spc * SECTOR) as usize,
            )?);
        }
        d
    } else {
        read_at(
            &mut f,
            (part_start + reserved + 2 * fat_sectors) * SECTOR,
            (root_sectors * SECTOR) as usize,
        )?
    };
    walk_dir(
        &mut f,
        &info,
        &fat_data,
        &root_data,
        "",
        &mut visited,
        &mut entries,
        &mut probs,
        0,
    )?;
    info.entries = entries;
    info.problems = probs;
    Ok(info)
}

fn print_info(path: &Path, info: &ImageInfo, list: bool) {
    println!("image: {}", path.display());
    println!(
        "table: {}  partition: start LBA {}, {} sectors ({} MiB)",
        if info.gpt { "GPT" } else { "MBR" },
        info.part_start,
        info.part_sectors,
        info.part_sectors / 2048
    );
    println!(
        "volume: {} label {:?} cluster {} bytes, {} clusters, {} free",
        info.fat.name(),
        info.label,
        info.spc * SECTOR,
        info.clusters,
        info.free_clusters
    );
    let boot = info.entries.iter().any(|e| {
        let u = e.path.to_ascii_uppercase();
        !e.is_dir
            && u.starts_with("EFI/BOOT/BOOT")
            && u.ends_with(".EFI")
    });
    println!(
        "entries: {}  fallback boot file: {}",
        info.entries.len(),
        if boot { "present" } else { "MISSING" }
    );
    if list {
        for e in &info.entries {
            if e.is_dir {
                println!("  {}/", e.path);
            } else {
                println!("  {} ({} bytes)", e.path, e.size);
            }
        }
    }
    if info.problems.is_empty() {
        println!("verify: OK");
    } else {
        for p in &info.problems {
            println!("problem: {p}");
        }
        println!("verify: FAILED ({} problems)", info.problems.len());
    }
}

fn extract(path: &Path, dest: &Path) -> Res<()> {
    let info = inspect(path)?;
    if !info.problems.is_empty() {
        print_info(path, &info, false);
        return err("refusing to extract an image that fails verification");
    }
    if dest.exists() {
        let mut it = std::fs::read_dir(dest)
            .map_err(|e| format!("cannot list {}: {e}", dest.display()))?;
        if it.next().is_some() {
            return err(format!(
                "destination exists and is not empty: {}",
                dest.display()
            ));
        }
    } else {
        std::fs::create_dir_all(dest)
            .map_err(|e| format!("cannot create {}: {e}", dest.display()))?;
    }
    let mut f = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let fat_off = (info.part_start + info.reserved) * SECTOR;
    let fat_data = read_at(&mut f, fat_off, (info.fat_sectors * SECTOR) as usize)?;
    for e in &info.entries {
        let target = dest.join(&e.path);
        if e.is_dir {
            std::fs::create_dir_all(&target)
                .map_err(|err| format!("cannot create {}: {err}", target.display()))?;
        } else {
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|err| format!("cannot create {}: {err}", parent.display()))?;
            }
            let mut out = File::create(&target)
                .map_err(|err| format!("cannot create {}: {err}", target.display()))?;
            let mut remaining = e.size as u64;
            let mut visited = HashSet::new();
            let mut probs = Vec::new();
            if e.size > 0 {
                let ch = chain(
                    &fat_data,
                    info.fat,
                    e.first_cluster,
                    info.clusters,
                    &mut visited,
                    &mut probs,
                    &e.path,
                );
                for c in ch {
                    if remaining == 0 {
                        break;
                    }
                    let data = read_at(
                        &mut f,
                        cluster_offset_of(&info, c),
                        (info.spc * SECTOR) as usize,
                    )?;
                    let take = remaining.min(data.len() as u64) as usize;
                    out.write_all(&data[..take])
                        .map_err(|err| format!("write {}: {err}", target.display()))?;
                    remaining -= take as u64;
                }
            }
            if remaining != 0 {
                return err(format!("short read extracting {}", e.path));
            }
        }
    }
    println!(
        "extracted {} entries to {}",
        info.entries.len(),
        dest.display()
    );
    Ok(())
}

// ---------------------------------------------------------------- CLI
const HELP: &str = "\
espack-rust — pack a directory into an ESP (EFI System Partition) disk image
Clean-room Rust rewrite of ventoy/espack 1.2. GPL-3.0-or-later.

USAGE:
  espack-rust pack -r <DIR> [options]     pack a directory (default command)
  espack-rust -r <DIR> [options]          upstream-compatible form
  espack-rust verify <IMAGE>              check GPT/MBR + FAT structure
  espack-rust list <IMAGE>                verify and list contents
  espack-rust extract <IMAGE> --to <DIR>  extract contents to a new/empty dir

PACK OPTIONS:
  -r, --root <DIR>       source directory (its contents become the ESP root)
  -o, --output <FILE>    output image (default: ./esp.img)
  -l, --label <LABEL>    volume/partition label (default: ESP, max 11 chars)
  -e, --extra-mib <N>    free space to leave in the image (default: 2)
      --size-mib <N>     exact partition size in MiB (instead of auto+extra)
      --fat <12|16|32>   force FAT type (default: auto, FAT16/FAT32)
  -m, --mbr              MBR partition table (default: GPT)
      --gpt              GPT partition table
      --deterministic    reproducible image (fixed GUIDs/IDs/timestamps;
                         honours SOURCE_DATE_EPOCH)
      --force            overwrite the output file if it exists
      --require-boot     fail unless EFI/BOOT/BOOT*.EFI is present
  -v, --verbose          list files as they are packed
  -h, --help             this help
      --version          print version

Unlike upstream, nothing is silently skipped: files over 4 GiB-1,
case-insensitive name collisions, symlinks and invalid FAT names are
hard errors, and a failed pack leaves no partial image behind.
";

fn usage_err(msg: &str) -> i32 {
    eprintln!("error: {msg}\n\n{HELP}");
    2
}

fn parse_pack(args: &[String]) -> Result<PackOpts, String> {
    let mut root: Option<PathBuf> = None;
    let mut output = PathBuf::from("./esp.img");
    let mut label = "ESP".to_string();
    let mut extra_mib: u64 = 2;
    let mut extra_explicit = false;
    let mut size_mib: Option<u64> = None;
    let mut fat: Option<FatType> = None;
    let mut gpt = true;
    let mut deterministic = false;
    let mut force = false;
    let mut require_boot = false;
    let mut verbose = false;
    let mut i = 0usize;
    let take = |i: &mut usize, flag: &str| -> Result<String, String> {
        *i += 1;
        args.get(*i)
            .cloned()
            .ok_or_else(|| format!("{flag} needs a value"))
    };
    while i < args.len() {
        let a = &args[i];
        // Support --flag=value.
        let (flag, inline_val) = match a.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f.to_string(), Some(v.to_string())),
            _ => (a.clone(), None),
        };
        let value = |i: &mut usize, flag: &str| -> Result<String, String> {
            if let Some(v) = &inline_val {
                Ok(v.clone())
            } else {
                take(i, flag)
            }
        };
        match flag.as_str() {
            "-r" | "--root" => root = Some(PathBuf::from(value(&mut i, "-r")?)),
            "-o" | "--output" => output = PathBuf::from(value(&mut i, "-o")?),
            "-l" | "--label" => label = value(&mut i, "-l")?,
            "-e" | "--extra-mib" => {
                let v = value(&mut i, "-e")?;
                extra_mib = v
                    .parse::<u64>()
                    .map_err(|_| format!("-e needs a non-negative integer, got {v:?}"))?;
                if extra_mib > MAX_PART_MIB {
                    return Err(format!("-e/--extra-mib must be at most {MAX_PART_MIB}"));
                }
                extra_explicit = true;
            }
            "--size-mib" => {
                let v = value(&mut i, "--size-mib")?;
                size_mib = Some(
                    v.parse::<u64>()
                        .map_err(|_| format!("--size-mib needs an integer, got {v:?}"))?,
                );
            }
            "--fat" => {
                let v = value(&mut i, "--fat")?;
                fat = Some(match v.as_str() {
                    "12" => FatType::Fat12,
                    "16" => FatType::Fat16,
                    "32" => FatType::Fat32,
                    _ => return Err(format!("--fat must be 12, 16 or 32, got {v:?}")),
                });
            }
            "-m" | "--mbr" => gpt = false,
            "--gpt" => gpt = true,
            "--deterministic" => deterministic = true,
            "--force" => force = true,
            "--require-boot" => require_boot = true,
            "-v" | "--verbose" => verbose = true,
            other => return Err(format!("unknown option {other:?}")),
        }
        i += 1;
    }
    if size_mib.is_some() && extra_explicit {
        return Err("--size-mib and -e/--extra-mib cannot be combined".into());
    }
    let root = root.ok_or("missing -r/--root <DIR>")?;
    Ok(PackOpts {
        root,
        output,
        label,
        extra_mib,
        size_mib,
        fat,
        gpt,
        deterministic,
        force,
        require_boot,
        verbose,
    })
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(run(&args));
}

fn run(args: &[String]) -> i32 {
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
        print!("{HELP}");
        return if args.is_empty() { 2 } else { 0 };
    }
    if args[0] == "--version" || args[0] == "-V" {
        println!("espack-rust {VERSION}");
        return 0;
    }
    match args[0].as_str() {
        "verify" | "list" => {
            if args.len() != 2 {
                return usage_err(&format!("{} needs exactly one image path", args[0]));
            }
            let path = Path::new(&args[1]);
            match inspect(path) {
                Ok(info) => {
                    let ok = info.problems.is_empty();
                    print_info(path, &info, args[0] == "list");
                    if ok {
                        0
                    } else {
                        1
                    }
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    1
                }
            }
        }
        "extract" => {
            let mut image: Option<PathBuf> = None;
            let mut dest: Option<PathBuf> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--to" => {
                        i += 1;
                        match args.get(i) {
                            Some(v) => dest = Some(PathBuf::from(v)),
                            None => return usage_err("--to needs a directory"),
                        }
                    }
                    other if !other.starts_with('-') && image.is_none() => {
                        image = Some(PathBuf::from(other));
                    }
                    other => return usage_err(&format!("unknown extract argument {other:?}")),
                }
                i += 1;
            }
            match (image, dest) {
                (Some(img), Some(d)) => match extract(&img, &d) {
                    Ok(()) => 0,
                    Err(e) => {
                        eprintln!("error: {e}");
                        1
                    }
                },
                _ => usage_err("extract needs <IMAGE> --to <DIR>"),
            }
        }
        "pack" => match parse_pack(&args[1..]) {
            Ok(opts) => match pack(&opts) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("error: {e}");
                    1
                }
            },
            Err(e) => usage_err(&e),
        },
        _ => match parse_pack(args) {
            Ok(opts) => match pack(&opts) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("error: {e}");
                    1
                }
            },
            Err(e) => usage_err(&e),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_known_vector() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn dos_time_epoch_and_fixed() {
        let (d, t) = dos_datetime(0);
        assert_eq!((d, t), ((0 << 9) | (1 << 5) | 1, 0)); // clamped to 1980-01-01
        let (d, _) = dos_datetime(FIXED_UNIX);
        assert_eq!(d, ((44) << 9) | (1 << 5) | 1); // 2024-01-01
    }

    #[test]
    fn exact_sfn_rules() {
        assert_eq!(&exact_sfn("BOOTX64.EFI").unwrap(), b"BOOTX64 EFI");
        assert!(exact_sfn("bootx64.efi").is_none());
        assert!(exact_sfn("longfilename.efi").is_none());
        assert_eq!(&exact_sfn("EFI").unwrap(), b"EFI        ");
    }

    #[test]
    fn layout_cluster_ranges() {
        let l = layout_for(16, FatType::Fat16).unwrap();
        assert!((4085..65525).contains(&l.clusters));
        assert!(layout_for(16, FatType::Fat32).is_none());
        let l32 = layout_for(64, FatType::Fat32).unwrap();
        assert!(l32.clusters >= 65525);
        assert!(layout_for(4096, FatType::Fat16).is_none());
    }

    #[test]
    fn name_validation() {
        assert!(validate_name("BOOTX64.EFI").is_ok());
        assert!(validate_name("a b-c_d.txt").is_ok());
        assert!(validate_name("CON").is_err());
        assert!(validate_name("bad?.txt").is_err());
        assert!(validate_name("trailing.").is_err());
    }

    #[test]
    fn lfn_counts() {
        assert_eq!(lfn_entry_count("BOOTX64.EFI"), 1);
        assert_eq!(lfn_entry_count("bootx64.efi"), 1);
        assert_eq!(lfn_entry_count("a-very-long-file-name-here.efi"), 3);
    }
}
