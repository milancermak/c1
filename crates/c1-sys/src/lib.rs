#![deny(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]

//! Minimal audited leaf crate isolating unavoidable POSIX `pre_exec` + `setrlimit` /
//! `getrlimit` / `proc_listpids` / CDP fd-3/4 `dup2` FFI calls so all C1 product crates keep
//! `unsafe_code = "forbid"` and even this file denies `unsafe_code` everywhere outside the
//! explicitly annotated syscall wrappers.

use std::io::{self, PipeReader, PipeWriter};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};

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

/// Safe parent-side handles for a Chromium child launched with `--remote-debugging-pipe`
/// (child fd 3 = read from `cdp_writer`, child fd 4 = write to `cdp_reader`) plus a kernel-enforced
/// `SIGKILL`-proof PGID watchdog lifeline (`watchdog_lifeline`).
pub struct CdpPipeSpawn {
    pub child: Child,
    pub pid: u32,
    pub cdp_writer: PipeWriter,
    pub cdp_reader: PipeReader,
    pub watchdog_lifeline: PipeWriter,
}

/// Post-attach Chromium process handle after the CDP pipes have been transferred to `CdpClient`,
/// keeping the child handle, PID, and PGID watchdog lifeline alive without extra dummy FDs.
pub struct AttachedBrowserProcess {
    pub child: Child,
    pub pid: u32,
    pub watchdog_lifeline: PipeWriter,
}

impl CdpPipeSpawn {
    /// Consumes the raw spawn bundle and splits off the CDP reader/writer pipes, returning
    /// an [`AttachedBrowserProcess`] typestate that owns only the process and watchdog lifeline.
    pub fn split_pipes(self) -> (AttachedBrowserProcess, PipeReader, PipeWriter) {
        (
            AttachedBrowserProcess {
                child: self.child,
                pid: self.pid,
                watchdog_lifeline: self.watchdog_lifeline,
            },
            self.cdp_reader,
            self.cdp_writer,
        )
    }
}

#[cfg(target_os = "macos")]
const PROC_UID_ONLY: u32 = 4;

#[cfg(target_os = "macos")]
#[expect(
    unsafe_code,
    reason = "macOS libproc proc_listpids C declaration has no safe std wrapper"
)]
unsafe extern "C" {
    fn proc_listpids(
        r#type: u32,
        typeinfo: u32,
        buffer: *mut libc::c_void,
        buffersize: libc::c_int,
    ) -> libc::c_int;
}

// RLIM_INFINITY equals rlim_t::MAX on Linux but is smaller (i64::MAX) on macOS.
#[allow(clippy::unnecessary_min_or_max)]
fn clamp_rlim_value(desired: u64, current: libc::rlim_t) -> libc::rlim_t {
    let desired_rlim =
        libc::rlim_t::try_from(desired).map_or(libc::RLIM_INFINITY, |v| v.min(libc::RLIM_INFINITY));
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

#[cfg(all(target_os = "linux", target_env = "gnu"))]
type RlimitResource = libc::__rlimit_resource_t;

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
type RlimitResource = libc::c_int;

#[expect(
    unsafe_code,
    reason = "POSIX getrlimit requires an out-pointer to stack-allocated libc::rlimit"
)]
fn get_rlimit(resource: RlimitResource) -> Result<libc::rlimit, String> {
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
#[expect(
    unsafe_code,
    reason = "getuid and macOS proc_listpids(NULL, 0) require direct libc FFI"
)]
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
#[expect(
    unsafe_code,
    reason = "CommandExt::pre_exec + async-signal-safe setrlimit in post-fork child"
)]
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

/// Registers an async-signal-safe `pre_exec` hook placing the child into its own session/PGID
/// (`setsid`), mapping `fd3_src` -> fd 3 (CDP input) and `fd4_src` -> fd 4 (CDP output), clearing
/// `FD_CLOEXEC` on fds 3 and 4, and enforcing `RLIMIT_CORE = 0`.
#[expect(
    unsafe_code,
    reason = "CommandExt::pre_exec + async-signal-safe setsid/dup/dup2/fcntl/close/setrlimit for Chrome --remote-debugging-pipe"
)]
fn apply_pre_exec_cdp_pipes(cmd: &mut Command, fd3_src: libc::c_int, fd4_src: libc::c_int) {
    let zero_core = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: Runs post-fork/pre-exec using only async-signal-safe POSIX calls (`setsid`,
    // `setrlimit`, `dup`, `dup2`, `fcntl`, `close`) on `Copy` integer fds with zero allocations.
    unsafe {
        cmd.pre_exec(move || {
            if libc::setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            let _ = libc::setrlimit(libc::RLIMIT_CORE, &zero_core);

            let mut actual_fd4_src = fd4_src;
            if actual_fd4_src == 3 {
                let moved = libc::dup(actual_fd4_src);
                if moved < 0 {
                    return Err(io::Error::last_os_error());
                }
                actual_fd4_src = moved;
            }
            if fd3_src != 3 {
                if libc::dup2(fd3_src, 3) < 0 {
                    return Err(io::Error::last_os_error());
                }
                let _ = libc::close(fd3_src);
            }
            if actual_fd4_src != 4 {
                if libc::dup2(actual_fd4_src, 4) < 0 {
                    return Err(io::Error::last_os_error());
                }
                let _ = libc::close(actual_fd4_src);
            }
            if libc::fcntl(3, libc::F_SETFD, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::fcntl(4, libc::F_SETFD, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

/// Spawns a Chromium child configured for `--remote-debugging-pipe` (fds 3 & 4) inside a new
/// process group (`pgid == pid`), accompanied by an out-of-process lifeline watchdog that kills
/// the entire `-<pgid>` tree if the parent drops `watchdog_lifeline` or dies via `SIGKILL`.
pub fn spawn_with_cdp_pipes(mut cmd: Command) -> Result<CdpPipeSpawn, String> {
    let (to_chrome_read, to_chrome_write) =
        io::pipe().map_err(|e| format!("failed to create CDP input pipe: {e}"))?;
    let (from_chrome_read, from_chrome_write) =
        io::pipe().map_err(|e| format!("failed to create CDP output pipe: {e}"))?;
    let (wd_read, wd_write) =
        io::pipe().map_err(|e| format!("failed to create watchdog pipe: {e}"))?;

    let fd3 = to_chrome_read.as_raw_fd();
    let fd4 = from_chrome_write.as_raw_fd();
    apply_pre_exec_cdp_pipes(&mut cmd, fd3, fd4);

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn browser process: {e}"))?;

    // Close the child ends in the parent immediately so EOF propagates cleanly in both directions.
    drop(to_chrome_read);
    drop(from_chrome_write);

    let pid = child.id();
    let script = format!(
        "cat >/dev/null 2>&1; kill -TERM -{pid} 2>/dev/null || true; sleep 0.2 2>/dev/null || sleep 1; kill -KILL -{pid} 2>/dev/null || true"
    );
    match Command::new("/bin/sh")
        .arg("-c")
        .arg(&script)
        .stdin(Stdio::from(wd_read))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(mut wd_child) => {
            // Reap watchdog asynchronously when the browser session closes so no zombie remains.
            std::thread::spawn(move || {
                let _ = wd_child.wait();
            });
        }
        Err(err) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("failed to spawn browser PGID watchdog: {err}"));
        }
    }

    Ok(CdpPipeSpawn {
        child,
        pid,
        cdp_writer: to_chrome_write,
        cdp_reader: from_chrome_read,
        watchdog_lifeline: wd_write,
    })
}

/// Checks whether a process `pid` is currently alive (excluding zombies on Linux/macOS where possible).
#[expect(
    unsafe_code,
    reason = "POSIX kill(pid, 0) liveness probe has no safe std equivalent"
)]
pub fn is_pid_alive(pid: u32) -> bool {
    let Ok(raw_pid) = libc::pid_t::try_from(pid) else {
        return false;
    };
    if raw_pid <= 0 {
        return false;
    }
    // SAFETY: `kill(pid, 0)` sends no signal and only performs kernel existence/permission checks.
    let rc = unsafe { libc::kill(raw_pid, 0) };
    if rc != 0 {
        let err = io::Error::last_os_error();
        return err.raw_os_error() == Some(libc::EPERM);
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat"))
            && let Some(rparen) = stat.rfind(')')
            && let Some(state_ch) = stat[rparen + 1..].trim_start().chars().next()
            && state_ch == 'Z'
        {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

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
        let uid_tasks =
            count_current_uid_tasks().expect("uid task count available on macOS/Linux");
        assert!(uid_tasks > 0, "at least current process must be counted");

        let limits = resolve_default_job_rlimits().unwrap();
        assert_eq!(limits.core.rlim_cur, 0);
        assert_eq!(limits.core.rlim_max, 0);
        assert!(limits.fsize.rlim_cur <= DEFAULT_RLIMIT_FSIZE_BYTES as libc::rlim_t);

        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c")
            .arg("printf '%s|%s|%s' \"$(ulimit -c)\" \"$(ulimit -f)\" \"$(ulimit -u)\"");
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
        cmd.arg("-c").arg(format!(
            "dd if=/dev/zero of='{}' bs=1024 count=256 2>/dev/null",
            tmp.display()
        ));
        apply_pre_exec_rlimits(&mut cmd, limits);
        let status = cmd.status().unwrap();
        let written_len = std::fs::metadata(&tmp).map(|m| m.len()).unwrap_or(0);
        let _ = std::fs::remove_file(&tmp);
        assert!(
            !status.success(),
            "dd exceeding 64 KiB RLIMIT_FSIZE must fail"
        );
        assert!(
            written_len <= 64 * 1024,
            "file must not exceed 64 KiB, got {written_len}"
        );
    }

    #[test]
    fn cdp_pipes_exchange_messages_on_fd3_fd4_and_watchdog_reaps_process_group() {
        let mut cmd = Command::new("/bin/sh");
        // Spawn a grandchild sleep in the same process group, echo fd 3 -> fd 4, then wait.
        cmd.arg("-c")
            .arg("sleep 60 & sub=$!; IFS= read -r msg <&3; printf 'ack:%s\\n%s\\n' \"$msg\" \"$sub\" >&4; wait")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        let mut spawned = spawn_with_cdp_pipes(cmd).unwrap();
        spawned.cdp_writer.write_all(b"hello-cdp\n").unwrap();
        spawned.cdp_writer.flush().unwrap();
        drop(spawned.cdp_writer);

        let mut reply = String::new();
        // Read just two lines from fd 4 using a buffered reader.
        let mut buf = [0u8; 128];
        while !reply.contains('\n') || reply.lines().count() < 2 {
            let n = spawned.cdp_reader.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            reply.push_str(&String::from_utf8_lossy(&buf[..n]));
        }
        let mut lines = reply.lines();
        assert_eq!(lines.next(), Some("ack:hello-cdp"));
        let grandchild_pid: u32 = lines.next().unwrap().trim().parse().unwrap();
        assert!(is_pid_alive(spawned.pid));
        assert!(is_pid_alive(grandchild_pid));

        // Dropping watchdog_lifeline simulates parent crash / SIGKILL and must reap the whole PGID!
        drop(spawned.watchdog_lifeline);
        let _ = spawned.child.wait();

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while std::time::Instant::now() < deadline && is_pid_alive(grandchild_pid) {
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        assert!(
            !is_pid_alive(grandchild_pid),
            "watchdog must reap entire PGID including grandchild {grandchild_pid}"
        );
    }
}
