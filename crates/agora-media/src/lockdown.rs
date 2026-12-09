//! Process self-sandboxing used by `agora-media-worker` (Linux only).
//!
//! [`lockdown`] irreversibly restricts the *calling process* and must be called before any
//! untrusted byte is read. In order:
//!
//! 1. `prctl(PR_SET_NO_NEW_PRIVS)` – no privilege gain via setuid/file capabilities.
//! 2. Resource limits: `RLIMIT_AS` [`MAX_ADDRESS_SPACE`], `RLIMIT_CPU` [`MAX_CPU_SECONDS`],
//!    `RLIMIT_FSIZE` 0, `RLIMIT_NPROC` 0 (best effort; ignored by the kernel for root),
//!    `RLIMIT_CORE` 0.
//! 3. Landlock: a ruleset handling every filesystem access right, every network right and every
//!    scope known to the `landlock` crate, with **no** allowed path or port, in best-effort mode.
//!    The achieved enforcement is reported in [`LockdownReport`].
//! 4. `RLIMIT_NOFILE` 3 (stdin/stdout/stderr only). This is set after Landlock because creating a
//!    ruleset needs one extra file descriptor.
//! 5. A seccomp-bpf allowlist (see [`ALLOWED_SYSCALLS`]) installed on all threads with default
//!    action *kill process*. `read` is only allowed on fd 0, `write` only on fds 1 and 2, and
//!    `mmap` only without `PROT_EXEC`; `mprotect`, `open*`, `socket`, `connect`, `execve`,
//!    `clone*`/`fork`, `ptrace`, `ioctl`, `close` and everything else kill the process.
//!
//! The allowlist was minimised empirically: every entry was removed in turn and the sandbox test
//! suite (all formats, large images, bombs, malformed input, unlink, debug and release builds)
//! re-run; only syscalls whose removal broke a test were kept. A code path needing anything else
//! fails closed (SIGSYS), which [`crate::sandboxed`] reports as [`MediaError::Sandbox`].

use std::collections::BTreeMap;
use std::convert::TryInto;

use landlock::{Access, AccessFs, AccessNet, Ruleset, RulesetAttr, RulesetStatus, Scope, ABI};
use seccompiler::{BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter, SeccompRule, TargetArch};

use crate::MediaError;

/// Address-space limit of the worker (1 GiB).
pub const MAX_ADDRESS_SPACE: u64 = 1 << 30;
/// CPU-time limit of the worker in seconds (SIGXCPU at the soft limit, SIGKILL one second later).
pub const MAX_CPU_SECONDS: u64 = 20;

/// Syscalls allowed without argument restrictions after [`lockdown`] (in addition to `read` on
/// fd 0, `write` on fds 1/2 and non-executable `mmap`).
///
/// * `brk`, `munmap`, `mremap`: the allocator.
/// * `getrandom`: `OsRng` for unlinking and `HashMap` seeds inside the codecs.
/// * `rt_sigprocmask`: used by the C runtime around some library calls.
/// * `exit_group`: process exit.
pub const ALLOWED_SYSCALLS: &[(&str, i64)] = &[
    ("exit_group", libc::SYS_exit_group),
    ("brk", libc::SYS_brk),
    ("munmap", libc::SYS_munmap),
    ("mremap", libc::SYS_mremap),
    ("rt_sigprocmask", libc::SYS_rt_sigprocmask),
    ("getrandom", libc::SYS_getrandom),
];

/// What [`lockdown`] achieved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockdownReport {
    /// Landlock enforcement status (`FullyEnforced`, `PartiallyEnforced` or `NotEnforced`).
    pub landlock: String,
    /// Whether every requested Landlock restriction is enforced by the running kernel.
    pub landlock_fully_enforced: bool,
    /// Whether `RLIMIT_NPROC` 0 could be set.
    pub nproc_limited: bool,
}

impl std::fmt::Display for LockdownReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "no_new_privs=1 rlimits=1 landlock={} nproc_limited={} seccomp=1", self.landlock, self.nproc_limited)
    }
}

fn err(what: &str) -> MediaError {
    MediaError::Sandbox(format!("{what}: {}", std::io::Error::last_os_error()))
}

/// glibc types the resource as `__rlimit_resource_t`; musl and Android's bionic use `c_int`.
#[cfg(target_env = "gnu")]
type RlimitResource = libc::__rlimit_resource_t;
#[cfg(not(target_env = "gnu"))]
type RlimitResource = libc::c_int;

fn set_rlimit(resource: RlimitResource, soft: u64, hard: u64) -> Result<(), MediaError> {
    let lim = libc::rlimit { rlim_cur: soft as libc::rlim_t, rlim_max: hard as libc::rlim_t };
    // SAFETY: `lim` is a valid, initialised rlimit living for the duration of the call; setrlimit
    // only reads it.
    let rc = unsafe { libc::setrlimit(resource, &lim) };
    if rc == 0 {
        Ok(())
    } else {
        Err(err("setrlimit"))
    }
}

fn no_new_privs() -> Result<(), MediaError> {
    // SAFETY: PR_SET_NO_NEW_PRIVS takes integer arguments only; no memory is passed.
    let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong) };
    if rc == 0 {
        Ok(())
    } else {
        Err(err("prctl(PR_SET_NO_NEW_PRIVS)"))
    }
}

fn landlock() -> Result<RulesetStatus, MediaError> {
    let abi = ABI::V10;
    let e = |e: landlock::RulesetError| MediaError::Sandbox(format!("landlock: {e}"));
    let status = Ruleset::default()
        .handle_access(AccessFs::from_all(abi))
        .map_err(e)?
        .handle_access(AccessNet::from_all(abi))
        .map_err(e)?
        .scope(Scope::from_all(abi))
        .map_err(e)?
        .create()
        .map_err(e)?
        .restrict_self()
        .map_err(e)?;
    Ok(status.ruleset)
}

fn cond(arg: u8, op: SeccompCmpOp, val: u64) -> Result<SeccompCondition, MediaError> {
    SeccompCondition::new(arg, SeccompCmpArgLen::Qword, op, val).map_err(|e| MediaError::Sandbox(format!("seccomp: {e}")))
}

fn rule(conds: Vec<SeccompCondition>) -> Result<SeccompRule, MediaError> {
    SeccompRule::new(conds).map_err(|e| MediaError::Sandbox(format!("seccomp: {e}")))
}

/// Build the BPF program for the current architecture.
pub fn seccomp_program() -> Result<BpfProgram, MediaError> {
    let arch: TargetArch = std::env::consts::ARCH.try_into().map_err(|e| MediaError::Sandbox(format!("seccomp arch: {e}")))?;
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = ALLOWED_SYSCALLS.iter().map(|&(_, nr)| (nr, vec![])).collect();
    rules.insert(libc::SYS_read, vec![rule(vec![cond(0, SeccompCmpOp::Eq, 0)?])?]);
    rules.insert(
        libc::SYS_write,
        vec![rule(vec![cond(0, SeccompCmpOp::Eq, 1)?])?, rule(vec![cond(0, SeccompCmpOp::Eq, 2)?])?],
    );
    // mmap only without PROT_EXEC: no new executable memory.
    rules.insert(libc::SYS_mmap, vec![rule(vec![cond(2, SeccompCmpOp::MaskedEq(libc::PROT_EXEC as u64), 0)?])?]);
    let filter = SeccompFilter::new(rules, SeccompAction::KillProcess, SeccompAction::Allow, arch)
        .map_err(|e| MediaError::Sandbox(format!("seccomp: {e}")))?;
    filter.try_into().map_err(|e: seccompiler::BackendError| MediaError::Sandbox(format!("seccomp: {e}")))
}

/// Irreversibly sandbox the current process (see the module documentation).
///
/// Call this from a single-threaded process before reading untrusted input. On error the caller
/// must exit without processing input.
pub fn lockdown() -> Result<LockdownReport, MediaError> {
    // Compile the BPF program first: it allocates, and nothing after that point needs to.
    let program = seccomp_program()?;
    no_new_privs()?;
    set_rlimit(libc::RLIMIT_AS, MAX_ADDRESS_SPACE, MAX_ADDRESS_SPACE)?;
    set_rlimit(libc::RLIMIT_CPU, MAX_CPU_SECONDS, MAX_CPU_SECONDS + 1)?;
    set_rlimit(libc::RLIMIT_FSIZE, 0, 0)?;
    let nproc_limited = set_rlimit(libc::RLIMIT_NPROC, 0, 0).is_ok();
    set_rlimit(libc::RLIMIT_CORE, 0, 0)?;
    let status = landlock()?;
    set_rlimit(libc::RLIMIT_NOFILE, 3, 3)?;
    seccompiler::apply_filter_all_threads(&program).map_err(|e| MediaError::Sandbox(format!("seccomp: {e}")))?;
    Ok(LockdownReport {
        landlock_fully_enforced: status == RulesetStatus::FullyEnforced,
        landlock: format!("{status:?}"),
        nproc_limited,
    })
}
