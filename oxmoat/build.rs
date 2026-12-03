//! Build metadata plus the embedded eBPF object.
//!
//! * Build metadata (git describe/commit, target triple, static linkage) is
//!   emitted for every target, so `version`/startup logging work even in a
//!   source tarball without `.git`. Git data is read from `.git` files
//!   directly: blaze runs build scripts in a sandbox that forbids spawning
//!   processes (including `git`), and CI tarballs have no `.git` at all -> the
//!   fallback is `"unknown"`.
//! * The eBPF object is built by `aya-build` on a Linux build host. That build
//!   script runs on the **host**, not the agent's target, so the decision below
//!   is deliberately about the host: cross-compiling the agent from macOS is
//!   not a supported release path (CI and the VM build on Linux). `aya-build`
//!   itself derives the BPF architecture from `CARGO_CFG_TARGET_ARCH`, i.e. the
//!   agent target, and passes an explicit `--target bpfel-unknown-none` to the
//!   inner build so musl/gnu linker flags never leak into the BPF object.
//!
//! On non-Linux hosts a placeholder file is written so that
//! `cargo check --target x86_64-unknown-linux-gnu` (type-checking the
//! Linux-only agent modules on a macOS host) can resolve the `include_bytes!`.

use std::fs;
use std::path::{Path, PathBuf};

fn main() {
    emit_build_info();
    #[cfg(target_os = "linux")]
    {
        build_ebpf();
        build_c_ebpf();
        merge_objects();
    }
    #[cfg(not(target_os = "linux"))]
    write_placeholder();
}

/// Git describe/commit and target facts consumed by `logging.rs`.
fn emit_build_info() {
    let manifest_dir = match std::env::var("CARGO_MANIFEST_DIR") {
        Ok(value) => value,
        Err(err) => {
            println!("cargo::error=CARGO_MANIFEST_DIR is not set: {err}");
            std::process::exit(1);
        }
    };
    let root = Path::new(&manifest_dir).join("..");
    let git_dir = root.join(".git");
    if git_dir.exists() {
        // A new commit updates HEAD or a ref; without these a stale describe
        // survives incremental builds.
        println!("cargo:rerun-if-changed={}", git_dir.join("HEAD").display());
        println!("cargo:rerun-if-changed={}", git_dir.join("refs").display());
    }
    let (describe, commit) = git_metadata(&root).unwrap_or_else(unknown);
    println!("cargo:rustc-env=OXMOAT_GIT_DESCRIBE={describe}");
    println!("cargo:rustc-env=OXMOAT_GIT_COMMIT={commit}");

    let target = std::env::var("TARGET").unwrap_or_else(|_| "unknown".to_owned());
    println!("cargo:rustc-env=OXMOAT_TARGET={target}");
    // musl targets default to `+crt-static`. `CARGO_CFG_TARGET_FEATURE` in a
    // build script describes the build host (observed: it lacks crt-static
    // when cross-compiling to musl), so the target triple is the reliable
    // signal; the feature list still catches explicit static gnu builds.
    let features = std::env::var("CARGO_CFG_TARGET_FEATURE").unwrap_or_default();
    let static_link =
        target.ends_with("-musl") || features.split(',').any(|feature| feature == "crt-static");
    println!("cargo:rustc-env=OXMOAT_STATIC={static_link}");
}

fn unknown() -> (String, String) {
    ("unknown".to_owned(), "unknown".to_owned())
}

/// Best-effort `git describe --always` + `rev-parse --short HEAD` without
/// spawning `git` (see the module comment).
fn git_metadata(root: &Path) -> Option<(String, String)> {
    let git_dir = resolve_git_dir(root)?;
    let head = fs::read_to_string(git_dir.join("HEAD")).ok()?;
    let head = head.trim();
    let commit = if let Some(reference) = head.strip_prefix("ref: ") {
        resolve_ref(&git_dir, reference)?
    } else if is_hex_sha(head) {
        head.to_owned()
    } else {
        return None;
    };
    let short = commit.get(..7).unwrap_or(&commit).to_owned();
    let mut describe = short.clone();
    for tag in tags(&git_dir) {
        if tag.1 == commit {
            describe = tag.0;
            break;
        }
    }
    Some((describe, short))
}

fn resolve_git_dir(root: &Path) -> Option<PathBuf> {
    let dot_git = root.join(".git");
    if dot_git.is_dir() {
        return Some(dot_git);
    }
    // Worktrees and submodules store the real git dir in a small `.git` file.
    let text = fs::read_to_string(&dot_git).ok()?;
    let path = text.trim().strip_prefix("gitdir: ")?;
    let path = root.join(path);
    path.is_dir().then_some(path)
}

fn resolve_ref(git_dir: &Path, reference: &str) -> Option<String> {
    let direct = git_dir.join(reference);
    if let Ok(text) = fs::read_to_string(&direct) {
        let value = text.trim();
        if is_hex_sha(value) {
            return Some(value.to_owned());
        }
        if let Some(next) = value.strip_prefix("ref: ") {
            return resolve_ref(git_dir, next);
        }
    }
    let packed = fs::read_to_string(git_dir.join("packed-refs")).ok()?;
    for line in packed.lines() {
        let line = line.trim();
        if line.starts_with('#') || line.starts_with('^') {
            continue;
        }
        let (sha, name) = line.split_once(' ')?;
        if name == reference && is_hex_sha(sha) {
            return Some(sha.to_owned());
        }
    }
    None
}

/// All tags as `(name, commit)`; annotated tags are skipped because the tag
/// object id differs from the commit id (describe falls back to the short sha).
fn tags(git_dir: &Path) -> Vec<(String, String)> {
    let mut result = Vec::new();
    let refs = git_dir.join("refs").join("tags");
    if let Ok(entries) = fs::read_dir(&refs) {
        for entry in entries.flatten() {
            if entry.path().is_file() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if let Ok(commit) = fs::read_to_string(entry.path()) {
                    let commit = commit.trim();
                    if is_hex_sha(commit) {
                        result.push((name, commit.to_owned()));
                    }
                }
            }
        }
    }
    if let Ok(packed) = fs::read_to_string(git_dir.join("packed-refs")) {
        for line in packed.lines() {
            let line = line.trim();
            if line.starts_with('#') || line.starts_with('^') {
                continue;
            }
            if let Some((sha, name)) = line.split_once(' ') {
                if let Some(tag) = name.strip_prefix("refs/tags/") {
                    if is_hex_sha(sha) {
                        result.push((tag.to_owned(), sha.to_owned()));
                    }
                }
            }
        }
    }
    result
}

fn is_hex_sha(value: &str) -> bool {
    value.len() >= 7 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(target_os = "linux")]
fn build_ebpf() {
    // aya-build mirrors every stderr line of the inner `cargo build` as a
    // `cargo::warning`. Suppress its progress output so a successful build has
    // no warning lines; rustc diagnostics still arrive via `--message-format=json`.
    std::env::set_var("CARGO_TERM_QUIET", "true");
    // The kernel object must never be instrumented. `cargo llvm-cov` injects
    // `-C instrument-coverage` through `RUSTC_WRAPPER`, which the nested eBPF
    // build would inherit (aya-build only unsets RUSTC and
    // RUSTC_WORKSPACE_WRAPPER); `bpfel-unknown-none` has no profiler runtime,
    // so the agent crate's coverage run failed to build at all.
    std::env::remove_var("RUSTC_WRAPPER");
    let coverage_vars: Vec<String> = std::env::vars_os()
        .filter_map(|(key, _)| key.into_string().ok())
        .filter(|key| key.starts_with("__CARGO_LLVM_COV") || key == "CARGO_LLVM_COV")
        .collect();
    for key in coverage_vars {
        std::env::remove_var(key);
    }
    std::env::set_var("CARGO_TERM_COLOR", "never");
    let manifest_dir = match std::env::var("CARGO_MANIFEST_DIR") {
        Ok(value) => value,
        Err(err) => {
            println!("cargo::error=CARGO_MANIFEST_DIR is not set: {err}");
            std::process::exit(1);
        }
    };
    let ebpf_dir = format!("{manifest_dir}/../oxmoat-ebpf");
    println!("cargo:rerun-if-changed={ebpf_dir}/src");
    println!("cargo:rerun-if-changed={ebpf_dir}/Cargo.toml");
    // Shared kernel/user structs and constants live in oxmoat-common; a change there must
    // rebuild the eBPF object or its layout silently diverges from user space.
    let common_dir = format!("{manifest_dir}/../oxmoat-common");
    println!("cargo:rerun-if-changed={common_dir}/src");
    println!("cargo:rerun-if-changed={common_dir}/Cargo.toml");
    let package = aya_build::Package {
        name: "oxmoat-ebpf",
        root_dir: &ebpf_dir,
        no_default_features: false,
        features: &[],
    };
    let fmod_dir = format!("{manifest_dir}/../oxmoat-ebpf-fmod");
    println!("cargo:rerun-if-changed={fmod_dir}/src");
    println!("cargo:rerun-if-changed={fmod_dir}/Cargo.toml");
    let fmod = aya_build::Package {
        name: "oxmoat-ebpf-fmod",
        root_dir: &fmod_dir,
        no_default_features: false,
        features: &[],
    };
    if let Err(err) = aya_build::build_ebpf([package, fmod], aya_build::Toolchain::default()) {
        println!("cargo::error=failed to build the eBPF objects: {err:#}");
        std::process::exit(1);
    }
    let out_dir = match std::env::var("OUT_DIR") {
        Ok(value) => value,
        Err(err) => {
            println!("cargo::error=OUT_DIR is not set: {err}");
            std::process::exit(1);
        }
    };
    let object = Path::new(&out_dir).join("oxmoat-ebpf");
    if let Err(err) = localize_memory_builtins(&object) {
        println!("cargo::error=localizing eBPF memory builtins: {err}");
        std::process::exit(1);
    }
}

/// Compile the CO-RE C object (`oxmoat-ebpf-c/src/*.bpf.c`) with clang.
///
/// `-g` is mandatory: the field/type relocations live in `.BTF.ext` and the
/// kernel receives only the relocated instruction stream. The target arch is
/// the agent target, matching `build_ebpf`; the BPF object is always
/// little-endian (`-target bpf`).
#[cfg(target_os = "linux")]
fn build_c_ebpf() {
    let manifest_dir = match std::env::var("CARGO_MANIFEST_DIR") {
        Ok(value) => value,
        Err(err) => {
            println!("cargo::error=CARGO_MANIFEST_DIR is not set: {err}");
            std::process::exit(1);
        }
    };
    let out_dir = match std::env::var("OUT_DIR") {
        Ok(value) => value,
        Err(err) => {
            println!("cargo::error=OUT_DIR is not set: {err}");
            std::process::exit(1);
        }
    };
    let root = Path::new(&manifest_dir).join("../oxmoat-ebpf-c");
    let include = root.join("include");
    println!("cargo:rerun-if-changed={}", root.join("src").display());
    println!("cargo:rerun-if-changed={}", include.display());

    let bpf_arch = match std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("x86_64") => "__TARGET_ARCH_x86",
        Ok("aarch64") => "__TARGET_ARCH_arm64",
        other => {
            println!(
                "cargo::error=oxmoat-ebpf-c: unsupported target architecture {other:?} (only x86_64 and aarch64)"
            );
            std::process::exit(1);
        }
    };
    let clang = std::env::var("CLANG").unwrap_or_else(|_| "clang".to_owned());
    let mut sources: Vec<PathBuf> = match std::fs::read_dir(root.join("src")) {
        Ok(entries) => entries
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| {
                path.extension().and_then(|ext| ext.to_str()) == Some("c")
                    && path
                        .file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| name.ends_with(".bpf.c"))
            })
            .collect(),
        Err(err) => {
            println!("cargo::error=oxmoat-ebpf-c: reading src: {err}");
            std::process::exit(1);
        }
    };
    sources.sort();
    for source in &sources {
        let stem = source
            .file_stem()
            .and_then(|stem| stem.to_str())
            .unwrap_or("program");
        let output = Path::new(&out_dir).join(format!("oxmoat-c-{stem}"));
        let status = std::process::Command::new(&clang)
            .arg("-target")
            .arg("bpf")
            .arg("-O2")
            .arg("-g")
            .arg("-Wall")
            .arg("-Wextra")
            .arg("-Wshadow")
            .arg("-Wpointer-arith")
            .arg("-Wundef")
            .arg("-Werror")
            .arg(format!("-D{bpf_arch}"))
            .arg("-I")
            .arg(&include)
            .arg("-c")
            .arg(source)
            .arg("-o")
            .arg(&output)
            .status();
        match status {
            Ok(status) if status.success() => {}
            Ok(status) => {
                println!(
                    "cargo::error=oxmoat-ebpf-c: clang failed for {} with {status}",
                    source.display()
                );
                std::process::exit(1);
            }
            Err(err) => {
                println!(
                    "cargo::error=oxmoat-ebpf-c: cannot run `{clang}` ({err}); install clang/llvm (BPF target) or set CLANG"
                );
                std::process::exit(1);
            }
        }
        strip_c_debug(&output);
    }
}

/// Statically link the Rust and C objects into one BPF ELF.
///
/// libbpf's static linker (`bpftool gen object`) resolves the C object's map
/// references to the Rust object's map definitions and merges the BTF, so the
/// loader builds **one** object and both halves program against the same maps
/// with no bpffs pin (DESIGN §25.3).
///
/// Two preparations are required:
/// * aya-ebpf's `mem*` helpers stay in the ELF symbol table as GLOBAL even
///   though their BTF linkage was rewritten to static; libbpf refuses a
///   global symbol without matching BTF, so localize the symbol too.
/// * the C map definitions are weak and deliberately use aya's mangled BTF
///   type names (`aya_shared_maps.h`); the linker merges them with the Rust
///   strong definitions.
#[cfg(target_os = "linux")]
fn merge_objects() {
    let out_dir = match std::env::var("OUT_DIR") {
        Ok(value) => value,
        Err(err) => {
            println!("cargo::error=OUT_DIR is not set: {err}");
            std::process::exit(1);
        }
    };
    let rust = Path::new(&out_dir).join("oxmoat-ebpf");
    let merged = Path::new(&out_dir).join("oxmoat-ebpf-merged");
    if let Err(err) = localize_elf_symbols(&rust) {
        println!("cargo::error=oxmoat: {err}");
        std::process::exit(1);
    }
    let mut c_objects: Vec<PathBuf> = match std::fs::read_dir(&out_dir) {
        Ok(entries) => entries
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with("oxmoat-c-"))
            })
            .collect(),
        Err(err) => {
            println!("cargo::error=oxmoat: reading OUT_DIR: {err}");
            std::process::exit(1);
        }
    };
    c_objects.sort();
    if c_objects.is_empty() {
        println!("cargo::error=oxmoat: no CO-RE C object was built");
        std::process::exit(1);
    }
    // `BPFTOOL` overrides the binary: Ubuntu ships no `bpftool` package, only
    // the per-kernel copy under /usr/lib/linux-tools/<version>/ behind a
    // wrapper that requires the running kernel's version to match.
    println!("cargo::rerun-if-env-changed=BPFTOOL");
    let bpftool = std::env::var("BPFTOOL").unwrap_or_else(|_| "bpftool".to_owned());
    let mut command = std::process::Command::new(&bpftool);
    command.arg("gen").arg("object").arg(&merged).arg(&rust);
    for object in &c_objects {
        command.arg(object);
    }
    let status = command.status();
    match status {
        Ok(status) if status.success() => {}
        Ok(status) => {
            println!("cargo::error=oxmoat: `bpftool gen object` failed with {status}");
            std::process::exit(1);
        }
        Err(err) => {
            println!(
                "cargo::error=oxmoat: cannot run {bpftool} ({err}); install bpftool or set BPFTOOL"
            );
            std::process::exit(1);
        }
    }
}

/// Mark aya-ebpf's `mem*` helpers LOCAL in the ELF symbol table, matching the
/// static linkage already written into `.BTF` by `localize_memory_builtins`.
#[cfg(target_os = "linux")]
fn localize_elf_symbols(object: &Path) -> Result<(), String> {
    const SYMBOLS: &[&str] = &["memcpy", "memmove", "memset", "memcmp", "bcmp"];
    for tool in ["llvm-objcopy", "objcopy"] {
        let mut command = std::process::Command::new(tool);
        for symbol in SYMBOLS {
            command.arg(format!("--localize-symbol={symbol}"));
        }
        match command.arg(object).status() {
            Ok(status) if status.success() => return Ok(()),
            Ok(_) => continue,
            Err(_) => continue,
        }
    }
    Err("cannot localize mem* symbols (llvm-objcopy/objcopy missing)".to_owned())
}

/// Drop DWARF from the C object but keep `.BTF`/`.BTF.ext` (the relocations
/// and line info the loader needs). The C object is 12× smaller; a missing
/// objcopy is not fatal, the unstripped object still loads.
#[cfg(target_os = "linux")]
fn strip_c_debug(output: &Path) {
    let temp = output.with_extension("unstripped");
    for tool in ["llvm-objcopy", "objcopy"] {
        let stripped = std::process::Command::new(tool)
            .arg("--strip-debug")
            .arg(output)
            .arg(&temp)
            .status()
            .map(|status| status.success())
            .unwrap_or(false);
        if stripped && std::fs::rename(&temp, output).is_ok() {
            return;
        }
        let _ = std::fs::remove_file(&temp);
    }
}

/// Mark aya-ebpf's `mem*` implementations as static in `.BTF`.
///
/// They are `#[no_mangle]` helpers in the aya-ebpf crate, so bpf-linker emits
/// them as GLOBAL FUNC records even when LLVM inlined every call. Kernels
/// before 6.8 reject a global subprogram whose arguments are pointers, and the
/// object test requires no global FUNC outside a program entry section.
/// aya-obj already sanitises these to `BTF_FUNC_STATIC` before loading the BTF;
/// doing it in the object makes the checked-in invariant match what the kernel
/// actually sees, without relying on that sanitisation.
#[cfg(target_os = "linux")]
fn localize_memory_builtins(object: &Path) -> Result<(), String> {
    use object::{Object, ObjectSection};
    use std::io::{Read, Seek, SeekFrom, Write};

    const BUILTINS: &[&str] = &["memset", "memcpy", "memmove", "memcmp", "bcmp"];
    const BTF_KIND_FUNC: u32 = 12;

    let bytes = fs::read(object).map_err(|err| format!("reading {}: {err}", object.display()))?;
    let file = object::File::parse(bytes.as_slice())
        .map_err(|err| format!("parsing {}: {err}", object.display()))?;
    let section = file
        .section_by_name(".BTF")
        .ok_or_else(|| "no .BTF section".to_owned())?;
    let (file_offset, size) = section
        .file_range()
        .ok_or_else(|| "no file range for .BTF".to_owned())?;
    let mut btf = bytes[file_offset as usize..(file_offset + size) as usize].to_vec();
    if btf.len() < 24 || u16::from_le_bytes([btf[0], btf[1]]) != 0xeb9f {
        return Err("bad BTF header".to_owned());
    }
    let hdr_len = u32::from_le_bytes(btf[4..8].try_into().unwrap()) as usize;
    let type_off = u32::from_le_bytes(btf[8..12].try_into().unwrap()) as usize;
    let type_len = u32::from_le_bytes(btf[12..16].try_into().unwrap()) as usize;
    let str_off = u32::from_le_bytes(btf[16..20].try_into().unwrap()) as usize;
    let str_len = u32::from_le_bytes(btf[20..24].try_into().unwrap()) as usize;
    let types_start = hdr_len + type_off;
    let types_end = types_start
        .checked_add(type_len)
        .ok_or_else(|| "BTF type range overflow".to_owned())?;
    let strings_start = hdr_len + str_off;
    let strings_end = strings_start
        .checked_add(str_len)
        .ok_or_else(|| "BTF string range overflow".to_owned())?;
    if types_end > btf.len() || strings_end > btf.len() {
        return Err("BTF section truncated".to_owned());
    }
    fn string_at(strings: &[u8], offset: usize) -> Option<String> {
        let rest = strings.get(offset..)?;
        let end = rest.iter().position(|byte| *byte == 0)?;
        std::str::from_utf8(&rest[..end]).ok().map(str::to_owned)
    }

    let mut offset = types_start;
    let mut changed = 0usize;
    while offset < types_end {
        if offset + 12 > types_end {
            return Err(format!("truncated BTF type at {offset}"));
        }
        let name_off = u32::from_le_bytes(btf[offset..offset + 4].try_into().unwrap()) as usize;
        let info = u32::from_le_bytes(btf[offset + 4..offset + 8].try_into().unwrap());
        let kind = (info >> 24) & 0x1f;
        let vlen = (info & 0xffff) as usize;
        let extra = match kind {
            1 => 4, // INT
            2 | 7 | 8 | 9 | 10 | 11 | 12 | 16 | 18 => 0,
            3 => 12,            // ARRAY
            4 | 5 => vlen * 12, // STRUCT/UNION
            6 => vlen * 8,      // ENUM
            13 => vlen * 8,     // FUNC_PROTO
            14 => 4,            // VAR
            15 => vlen * 12,    // DATASEC
            17 => 4,            // DECL_TAG
            19 => vlen * 12,    // ENUM64
            other => return Err(format!("unknown BTF kind {other} at {offset}")),
        };
        if kind == BTF_KIND_FUNC {
            let linkage = info & 0xffff;
            let name = string_at(&btf[strings_start..strings_end], name_off);
            if linkage != 0 && name.is_some_and(|name| BUILTINS.contains(&name.as_str())) {
                let patched = info & 0xffff_0000;
                btf[offset + 4..offset + 8].copy_from_slice(&patched.to_le_bytes());
                changed += 1;
            }
        }
        offset += 12 + extra;
    }
    if changed == 0 {
        return Ok(());
    }
    let mut file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(object)
        .map_err(|err| format!("opening {}: {err}", object.display()))?;
    file.seek(SeekFrom::Start(file_offset))
        .map_err(|err| format!("seeking .BTF: {err}"))?;
    let mut original = vec![0u8; size as usize];
    file.read_exact(&mut original)
        .map_err(|err| format!("reading .BTF: {err}"))?;
    file.seek(SeekFrom::Start(file_offset))
        .map_err(|err| format!("seeking .BTF: {err}"))?;
    file.write_all(&btf)
        .map_err(|err| format!("writing .BTF: {err}"))?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn write_placeholder() {
    let out_dir = match std::env::var("OUT_DIR") {
        Ok(value) => value,
        Err(err) => {
            println!("cargo::error=OUT_DIR is not set: {err}");
            std::process::exit(1);
        }
    };
    for name in ["oxmoat-ebpf", "oxmoat-ebpf-merged", "oxmoat-ebpf-fmod"] {
        let path = std::path::Path::new(&out_dir).join(name);
        if let Err(err) = std::fs::write(&path, []) {
            println!("cargo::error=writing {}: {err}", path.display());
            std::process::exit(1);
        }
    }
}
