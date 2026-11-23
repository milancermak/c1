#![deny(unsafe_op_in_unsafe_fn)]

//! Minimal audited leaf crate isolating unavoidable POSIX `pre_exec` + `setrlimit` /
//! `getrlimit` / `proc_listpids` FFI calls so all C1 product crates keep `unsafe_code = "forbid"`.

use std::io;
use std::os::unix::process::CommandExt;
use std::process::Command;

/// Default per-file write size cap (256 MiB).
pub const DEFAULT_RLIMIT_FSIZE_BYTES: u64 = 256 * 1024 * 1024;

/// Default per-UID process/task headroom above currently running tasks.
#[cfg(target_os = "macos")]
pub const DEFAULT_NPROC_HEADROOM: u64 = 512;

#[cfg(not(target_os = "macos"))]
pub const DEFAULT_NPROC_HEADROOM: u64 = 1024;

/// Pre-resolved `rlimit` values computed in the parent process BEFORE `fork()`
/// so the `pre_exec` hook performs zero allocations and calls only async-signal-safe `setrlimit`.
#[derive(Debug, Clone, Copy)]
pub struct ResolvedJobRlimits {
    pub fsize: libc::rlimit,
    pub nproc: Option<libc::rlimit>,
    pub core: libc::rlimit,
}

#[cfg(target_os = "macos")]
const PROC_UID_ONLY: u32 = 4;

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn proc_listpids(
        r#type: u32,
        typeinfo: u32,
        buffer: *mut libc::c_void,
        buffersize: libc::c_int,
    ) -> libc::c_int;
}

fn clamp_rlim_value(desired: u64, current: libc::rlim_t) -> libc::rlim_t {
    let desired_rlim = libc::rlim_t::try_from(desired)
        .map_or(libc::RLIM_INFINITY, |v| v.min(libc::RLIM_INFINITY));
    if current == libc::RLIM_INFINITY {
        desired_rlim
    } else if desired_rlim == libc::RLIM_INFINITY {
        current
    } else {
        desired_rlim.min(current)
    }
}

fn clamp_rlimit(desired: u64, current: libc::rlimit) -> libc::rlimit {
    let rlim_max = clamp_rlim_value(desired, current.rlim_max);
    let rlim_cur = clamp_rlim_value(desired, current.rlim_cur).min(rlim_max);
    libc::rlimit { rlim_cur, rlim_max }
}

fn get_rlimit(resource: libc::c_int) -> Result<libc::rlimit, String> {
    let mut cur = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `cur` is a valid aligned pointer to `libc::rlimit` for the duration of the syscall.
    let rc = unsafe { libc::getrlimit(resource, &mut cur) };
    if rc != 0 {
        return Err(format!(
            "getrlimit({resource}) failed: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(cur)
}

/// Parses a Linux `/proc/<pid>/status` file and returns `Some(threads)` when the real UID
/// matches `target_uid`.
pub fn parse_linux_proc_status_threads(status_text: &str, target_uid: u32) -> Option<u64> {
    let mut matched_uid = false;
    let mut threads: Option<u64> = None;
    for line in status_text.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            if let Some(real_uid_str) = rest.split_whitespace().next()
                && let Ok(real_uid) = real_uid_str.parse::<u32>()
                && real_uid == target_uid
            {
                matched_uid = true;
            }
        } else if let Some(rest) = line.strip_prefix("Threads:")
            && let Some(count_str) = rest.split_whitespace().next()
            && let Ok(count) = count_str.parse::<u64>()
        {
            threads = Some(count);
        }
    }
    if matched_uid { threads } else { None }
}

/// Counts live processes/tasks belonging to the current real UID so `RLIMIT_NPROC`
/// grants predictable headroom without starving an already-busy user session.
pub fn count_current_uid_tasks() -> Option<u64> {
    // SAFETY: `getuid` has no preconditions and always succeeds.
    let uid = unsafe { libc::getuid() };

    #[cfg(target_os = "macos")]
    {
        // SAFETY: Passing NULL buffer with buffersize 0 queries the byte length needed for
        // `pid_t` entries (4 bytes each) for `PROC_UID_ONLY`.
        let bytes = unsafe { proc_listpids(PROC_UID_ONLY, uid, std::ptr::null_mut(), 0) };
        if bytes <= 0 {
            return None;
        }
        let pid_size = std::mem::size_of::<libc::pid_t>() as u64;
        Some((bytes as u64) / pid_size.max(1))
    }

    #[cfg(target_os = "linux")]
    {
        let entries = std::fs::read_dir("/proc").ok()?;
        let mut total: u64 = 0;
        for entry in entries.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let status_path = entry.path().join("status");
            if let Ok(content) = std::fs::read_to_string(status_path)
                && let Some(threads) = parse_linux_proc_status_threads(&content, uid)
            {
                total = total.saturating_add(threads);
            }
        }
        if total > 0 { Some(total) } else { None }
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = uid;
        None
    }
}

/// Computes clamped `RLIMIT_FSIZE`, `RLIMIT_NPROC`, and `RLIMIT_CORE` limits in the parent process.
pub fn resolve_job_rlimits(
    fsize_bytes: u64,
    nproc_headroom: u64,
    core_bytes: u64,
) -> Result<ResolvedJobRlimits, String> {
    let cur_fsize = get_rlimit(libc::RLIMIT_FSIZE)?;
    let cur_nproc = get_rlimit(libc::RLIMIT_NPROC)?;
    let cur_core = get_rlimit(libc::RLIMIT_CORE)?;

    let fsize = clamp_rlimit(fsize_bytes, cur_fsize);
    let core = clamp_rlimit(core_bytes, cur_core);
    let nproc = count_current_uid_tasks().map(|uid_tasks| {
        let desired = uid_tasks.saturating_add(nproc_headroom);
        clamp_rlimit(desired, cur_nproc)
    });

    Ok(ResolvedJobRlimits { fsize, nproc, core })
}

pub fn resolve_default_job_rlimits() -> Result<ResolvedJobRlimits, String> {
    resolve_job_rlimits(DEFAULT_RLIMIT_FSIZE_BYTES, DEFAULT_NPROC_HEADROOM, 0)
}

/// Registers an async-signal-safe `pre_exec` hook on `cmd` applying pre-resolved resource limits.
pub fn apply_pre_exec_rlimits(cmd: &mut Command, limits: ResolvedJobRlimits) {
    // SAFETY: The closure runs post-fork/pre-exec and invokes ONLY `libc::setrlimit`
    // (async-signal-safe) on `Copy` values captured by value, with zero heap allocation or locking.
    unsafe {
        cmd.pre_exec(move || {
            if libc::setrlimit(libc::RLIMIT_FSIZE, &limits.fsize) != 0 {
                return Err(io::Error::last_os_error());
            }
            if let Some(ref nproc) = limits.nproc
                && libc::setrlimit(libc::RLIMIT_NPROC, nproc) != 0
            {
                return Err(io::Error::last_os_error());
            }
            if libc::setrlimit(libc::RLIMIT_CORE, &limits.core) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clamp_rlimit_never_exceeds_host_soft_or_hard_caps() {
        let inf = libc::rlimit {
            rlim_cur: libc::RLIM_INFINITY,
            rlim_max: libc::RLIM_INFINITY,
        };
        let c1 = clamp_rlimit(256 * 1024 * 1024, inf);
        assert_eq!(c1.rlim_cur, 256 * 1024 * 1024);
        assert_eq!(c1.rlim_max, 256 * 1024 * 1024);

        let tight = libc::rlimit {
            rlim_cur: 100,
            rlim_max: 200,
        };
        let c2 = clamp_rlimit(500, tight);
        assert_eq!(c2.rlim_cur, 100);
        assert_eq!(c2.rlim_max, 200);

        let c3 = clamp_rlimit(150, tight);
        assert_eq!(c3.rlim_cur, 100);
        assert_eq!(c3.rlim_max, 150);

        let c_zero = clamp_rlimit(0, inf);
        assert_eq!(c_zero.rlim_cur, 0);
        assert_eq!(c_zero.rlim_max, 0);

        let c_max = clamp_rlimit(u64::MAX, inf);
        assert_eq!(c_max.rlim_cur, libc::RLIM_INFINITY);
        assert_eq!(c_max.rlim_max, libc::RLIM_INFINITY);
    }

    #[test]
    fn linux_proc_status_parser_matches_real_uid_and_extracts_threads() {
        let sample = "Name:\tworker\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\nThreads:\t12\n";
        assert_eq!(parse_linux_proc_status_threads(sample, 1000), Some(12));
        assert_eq!(parse_linux_proc_status_threads(sample, 0), None);
    }

    #[test]
    fn pre_exec_applies_fsize_nproc_and_core_rlimits_to_child() {
        let uid_tasks = count_current_uid_tasks().expect("uid task count available on macOS/Linux");
        assert!(uid_tasks > 0, "at least current process must be counted");

        let limits = resolve_default_job_rlimits().unwrap();
        assert_eq!(limits.core.rlim_cur, 0);
        assert_eq!(limits.core.rlim_max, 0);
        assert!(limits.fsize.rlim_cur <= DEFAULT_RLIMIT_FSIZE_BYTES as libc::rlim_t);

        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c").arg("printf '%s|%s|%s' \"$(ulimit -c)\" \"$(ulimit -f)\" \"$(ulimit -u)\"");
        apply_pre_exec_rlimits(&mut cmd, limits);
        let out = cmd.output().unwrap();
        assert!(out.status.success());
        let text = String::from_utf8_lossy(&out.stdout);
        let parts: Vec<&str> = text.split('|').collect();
        assert_eq!(parts.len(), 3, "unexpected ulimit output: {text}");
        assert_eq!(parts[0], "0", "RLIMIT_CORE must be 0");
        let fsize_blocks: u64 = parts[1].parse().expect("numeric ulimit -f");
        assert!(fsize_blocks > 0 && fsize_blocks <= (DEFAULT_RLIMIT_FSIZE_BYTES / 512));
        let nproc_val: libc::rlim_t = parts[2].parse().expect("numeric ulimit -u");
        let expected_nproc = limits.nproc.expect("nproc resolved").rlim_cur;
        assert_eq!(nproc_val, expected_nproc);
    }

    #[test]
    fn rlimit_fsize_blocks_oversized_file_write_in_child() {
        let tmp = std::env::temp_dir().join(format!("c1-sys-fsize-{}", std::process::id()));
        let _ = std::fs::remove_file(&tmp);
        let limits = resolve_job_rlimits(64 * 1024, DEFAULT_NPROC_HEADROOM, 0).unwrap();
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c")
            .arg(format!("dd if=/dev/zero of='{}' bs=1024 count=256 2>/dev/null", tmp.display()));
        apply_pre_exec_rlimits(&mut cmd, limits);
        let status = cmd.status().unwrap();
        let written_len = std::fs::metadata(&tmp).map(|m| m.len()).unwrap_or(0);
        let _ = std::fs::remove_file(&tmp);
        assert!(!status.success(), "dd exceeding 64 KiB RLIMIT_FSIZE must fail");
        assert!(written_len <= 64 * 1024, "file must not exceed 64 KiB, got {written_len}");
    }
}
