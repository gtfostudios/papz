//! Unprivileged OS self-sandbox (`[security] sandbox = "auto"`) for `papz --browser builtin`.
//!
//! On Linux `5.13+` / `6.7+` (`x86_64` and `aarch64`), locks the process with:
//! 1. `prctl(PR_SET_NO_NEW_PRIVS, 1)` (prevents setuid escalation and enables unprivileged BPF/LSM).
//! 2. `Landlock` ABI v1-v5 filesystem confinement (blocks `~/.ssh`, `~/.aws`, `~/.gnupg`, `/etc/shadow`,
//!    and all `FS_EXECUTE` rights) + `LANDLOCK_ACCESS_NET_BIND_TCP` denial (plus optional outbound
//!    TCP port allowlisting when `[security] allow_tcp_ports` is non-empty).
//! 3. `W^X` `seccomp-bpf` filter (`SECCOMP_FILTER_FLAG_TSYNC`) blocking `RWX` / anonymous `PROT_EXEC`
//!    `mmap`, `mprotect(..., PROT_EXEC)`, `execve`, `execveat`, `ptrace`, `bpf`, and `userfaultfd`.
//!
//! Degrades gracefully without errors on older kernels, macOS, and Windows when `SandboxMode::Auto`.

use crate::config::{ResolvedConfig, SandboxMode};
use anyhow::{anyhow, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SandboxStatus {
    pub landlock_abi: u8,
    pub seccomp_wx: bool,
}

/// Applies the unprivileged kernel self-sandbox for `--browser builtin` according to `cfg.sandbox`.
///
/// # Errors
/// Returns an error only when `cfg.sandbox == SandboxMode::Strict` and the host OS/kernel
/// cannot enforce both Landlock and `W^X` `seccomp-bpf`.
pub fn apply_builtin_sandbox(cfg: &ResolvedConfig) -> Result<SandboxStatus> {
    if cfg.sandbox == SandboxMode::Off {
        return Ok(SandboxStatus {
            landlock_abi: 0,
            seccomp_wx: false,
        });
    }

    // Ensure configured writable output directories exist on disk before opening Landlock O_PATH fds.
    // Fonts (`/usr/share/fonts`) and DNS config (`/etc/resolv.conf`) stay demand-loaded under RO rules.
    let _ = std::fs::create_dir_all(&cfg.output_dir);
    if let Some(ref snap) = cfg.builtin.storage_snapshot_path {
        if let Some(parent) = snap.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        let status = linux_impl::enforce_linux_sandbox(cfg);
        if cfg.sandbox == SandboxMode::Strict && (status.landlock_abi == 0 || !status.seccomp_wx) {
            return Err(anyhow!(
                "strict OS sandbox requested, but kernel returned landlock_abi={}, seccomp_wx={}",
                status.landlock_abi,
                status.seccomp_wx
            ));
        }
        Ok(status)
    }

    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    {
        if cfg.sandbox == SandboxMode::Strict {
            return Err(anyhow!(
                "strict kernel sandbox requires Linux x86_64 or aarch64 (use sandbox = \"auto\")"
            ));
        }
        Ok(SandboxStatus {
            landlock_abi: 0,
            seccomp_wx: false,
        })
    }
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod linux_impl {
    use super::SandboxStatus;
    use crate::config::ResolvedConfig;
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Path, PathBuf};

    const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
    const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
    const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;

    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
    const LANDLOCK_RULE_NET_PORT: u32 = 2;

    const FS_EXECUTE: u64 = 1 << 0;
    const FS_WRITE_FILE: u64 = 1 << 1;
    const FS_READ_FILE: u64 = 1 << 2;
    const FS_READ_DIR: u64 = 1 << 3;
    const FS_REMOVE_DIR: u64 = 1 << 4;
    const FS_REMOVE_FILE: u64 = 1 << 5;
    const FS_MAKE_CHAR: u64 = 1 << 6;
    const FS_MAKE_DIR: u64 = 1 << 7;
    const FS_MAKE_REG: u64 = 1 << 8;
    const FS_MAKE_SOCK: u64 = 1 << 9;
    const FS_MAKE_FIFO: u64 = 1 << 10;
    const FS_MAKE_BLOCK: u64 = 1 << 11;
    const FS_MAKE_SYM: u64 = 1 << 12;
    const FS_REFER: u64 = 1 << 13;
    const FS_TRUNCATE: u64 = 1 << 14;
    const FS_IOCTL_DEV: u64 = 1 << 15;

    const NET_BIND_TCP: u64 = 1 << 0;
    const NET_CONNECT_TCP: u64 = 1 << 1;

    // Landlock ABI v6 (Linux 6.12+): IPC scoping blocks connecting to abstract Unix domain sockets
    // and signaling processes outside the sandboxed Landlock domain.
    const LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
    const LANDLOCK_SCOPE_SIGNAL: u64 = 1 << 1;

    #[repr(C)]
    struct LandlockRulesetAttr {
        handled_access_fs: u64,
        handled_access_net: u64,
        scoped: u64,
    }

    #[repr(C, packed)]
    struct LandlockPathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }

    const _: () = assert!(std::mem::size_of::<LandlockPathBeneathAttr>() == 12);

    #[repr(C)]
    struct LandlockNetPortAttr {
        allowed_access: u64,
        port: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SockFilter {
        code: u16,
        jt: u8,
        jf: u8,
        k: u32,
    }

    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    pub(super) fn enforce_linux_sandbox(cfg: &ResolvedConfig) -> SandboxStatus {
        // 1. Lock `PR_SET_NO_NEW_PRIVS` (required before unprivileged Landlock & seccomp-bpf).
        // SAFETY: `PR_SET_NO_NEW_PRIVS` takes scalar integer flags and has no pointer arguments.
        let nnp = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
        if nnp != 0 {
            return SandboxStatus {
                landlock_abi: 0,
                seccomp_wx: false,
            };
        }

        let landlock_abi = apply_landlock(cfg);
        let seccomp_wx = apply_seccomp_wx();
        SandboxStatus {
            landlock_abi,
            seccomp_wx,
        }
    }

    fn apply_landlock(cfg: &ResolvedConfig) -> u8 {
        // SAFETY: Querying `LANDLOCK_CREATE_RULESET_VERSION` passes `(NULL, 0, 1)` per Linux UAPI.
        let abi_raw = unsafe {
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                std::ptr::null::<libc::c_void>(),
                0usize,
                LANDLOCK_CREATE_RULESET_VERSION,
            )
        };
        if abi_raw <= 0 {
            return 0;
        }
        let abi = (abi_raw as u8).min(7);

        let mut handled_fs = FS_EXECUTE
            | FS_WRITE_FILE
            | FS_READ_FILE
            | FS_READ_DIR
            | FS_REMOVE_DIR
            | FS_REMOVE_FILE
            | FS_MAKE_CHAR
            | FS_MAKE_DIR
            | FS_MAKE_REG
            | FS_MAKE_SOCK
            | FS_MAKE_FIFO
            | FS_MAKE_BLOCK
            | FS_MAKE_SYM;
        if abi >= 2 {
            handled_fs |= FS_REFER;
        }
        if abi >= 3 {
            handled_fs |= FS_TRUNCATE;
        }
        if abi >= 5 {
            handled_fs |= FS_IOCTL_DEV;
        }

        let restrict_connect_ports = abi >= 4 && !cfg.allow_tcp_ports.is_empty();
        let handled_net = if abi >= 4 {
            if restrict_connect_ports {
                NET_BIND_TCP | NET_CONNECT_TCP
            } else {
                NET_BIND_TCP
            }
        } else {
            0
        };

        let scoped = if abi >= 6 {
            LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL
        } else {
            0
        };

        let attr = LandlockRulesetAttr {
            handled_access_fs: handled_fs,
            handled_access_net: handled_net,
            scoped,
        };
        let attr_size = if abi >= 6 {
            std::mem::size_of::<LandlockRulesetAttr>()
        } else if abi >= 4 {
            16
        } else {
            8
        };

        // SAFETY: `attr` is valid stack memory of `attr_size` bytes (`8`, `16`, or `24`).
        let ruleset_fd = unsafe {
            libc::syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                std::ptr::addr_of!(attr),
                attr_size,
                0u32,
            )
        } as i32;
        if ruleset_fd < 0 {
            return 0;
        }

        let file_only_mask = FS_EXECUTE | FS_WRITE_FILE | FS_READ_FILE | FS_TRUNCATE | FS_IOCTL_DEV;
        let ro_access = (FS_READ_FILE | FS_READ_DIR) & handled_fs;
        let rw_access = (FS_READ_FILE
            | FS_READ_DIR
            | FS_WRITE_FILE
            | FS_REMOVE_DIR
            | FS_REMOVE_FILE
            | FS_MAKE_DIR
            | FS_MAKE_REG
            | FS_MAKE_SYM
            | FS_REFER
            | FS_TRUNCATE
            | FS_IOCTL_DEV)
            & handled_fs;

        let ro_paths: &[&str] = &[
            "/usr",
            "/lib",
            "/lib64",
            "/etc/resolv.conf",
            "/etc/hosts",
            "/etc/nsswitch.conf",
            "/etc/gai.conf",
            "/etc/localtime",
            "/etc/ssl",
            "/etc/pki",
            "/etc/ca-certificates",
            "/proc/self",
            "/sys/devices/system/cpu",
            "/dev/urandom",
            "/dev/random",
        ];
        for p in ro_paths {
            add_path_rule(ruleset_fd, Path::new(p), ro_access, file_only_mask);
        }

        let mut rw_paths: Vec<PathBuf> = vec![
            PathBuf::from("/dev/null"),
            std::env::temp_dir(),
            cfg.output_dir.clone(),
        ];
        if let Some(ref snap) = cfg.builtin.storage_snapshot_path {
            if let Some(parent) = snap.parent() {
                rw_paths.push(parent.to_path_buf());
            }
        }
        if let Some(ref st_path) = cfg.storage_state {
            if let Some(parent) = st_path.parent() {
                rw_paths.push(parent.to_path_buf());
            }
        }
        let home_opt = std::env::var_os("HOME").map(PathBuf::from);
        if let Ok(cwd) = std::env::current_dir() {
            // Grant workspace `cwd` ONLY when `cwd` is not `$HOME` or `/`, keeping `~/.ssh`,
            // `~/.gnupg`, `~/.aws`, and `~/.kube` completely inaccessible to the kernel domain.
            if cwd != Path::new("/") && home_opt.as_deref() != Some(cwd.as_path()) {
                rw_paths.push(cwd);
            }
        }
        if cfg.allow_unrestricted_file_access {
            rw_paths.push(PathBuf::from("/"));
        }

        for p in &rw_paths {
            add_path_rule(ruleset_fd, p, rw_access, file_only_mask);
        }

        if restrict_connect_ports {
            for &port in &cfg.allow_tcp_ports {
                let net_attr = LandlockNetPortAttr {
                    allowed_access: NET_CONNECT_TCP,
                    port: u64::from(port),
                };
                // SAFETY: `ruleset_fd` is open and `net_attr` points to valid stack struct.
                let _ = unsafe {
                    libc::syscall(
                        SYS_LANDLOCK_ADD_RULE,
                        ruleset_fd,
                        LANDLOCK_RULE_NET_PORT,
                        std::ptr::addr_of!(net_attr),
                        0u32,
                    )
                };
            }
        }

        // SAFETY: `ruleset_fd` is a valid Landlock fd; `PR_SET_NO_NEW_PRIVS` is already set.
        let rc = unsafe { libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0u32) };
        // SAFETY: Closing our local `ruleset_fd`.
        let _ = unsafe { libc::close(ruleset_fd) };

        if rc == 0 {
            abi
        } else {
            0
        }
    }

    fn add_path_rule(ruleset_fd: i32, path: &Path, access: u64, file_only_mask: u64) {
        let Ok(meta) = std::fs::metadata(path) else {
            return;
        };
        let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
            return;
        };
        // SAFETY: `c_path` is a NUL-terminated string; `O_PATH | O_CLOEXEC` opens a path reference.
        let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if fd < 0 {
            return;
        }
        let eff_access = if meta.is_dir() {
            access
        } else {
            access & file_only_mask
        };
        if eff_access != 0 {
            let rule = LandlockPathBeneathAttr {
                allowed_access: eff_access,
                parent_fd: fd,
            };
            // SAFETY: `ruleset_fd` and `fd` are valid open descriptors; `rule` is 12B packed UAPI struct.
            let _ = unsafe {
                libc::syscall(
                    SYS_LANDLOCK_ADD_RULE,
                    ruleset_fd,
                    LANDLOCK_RULE_PATH_BENEATH,
                    std::ptr::addr_of!(rule),
                    0u32,
                )
            };
        }
        // SAFETY: `fd` was opened above and is no longer needed after `landlock_add_rule`.
        let _ = unsafe { libc::close(fd) };
    }

    fn apply_seccomp_wx() -> bool {
        #[cfg(target_arch = "x86_64")]
        const EXPECTED_ARCH: u32 = 0xC000_003E; // AUDIT_ARCH_X86_64
        #[cfg(target_arch = "x86_64")]
        const SYS_SECCOMP_NR: libc::c_long = 317;
        #[cfg(target_arch = "x86_64")]
        const NR_MMAP: u32 = 9;
        #[cfg(target_arch = "x86_64")]
        const NR_MPROTECT: u32 = 10;
        #[cfg(target_arch = "x86_64")]
        const NR_IOCTL: u32 = 16;
        #[cfg(target_arch = "x86_64")]
        const NR_EXECVE: u32 = 59;
        #[cfg(target_arch = "x86_64")]
        const NR_PTRACE: u32 = 101;
        #[cfg(target_arch = "x86_64")]
        const NR_PROCESS_VM_READV: u32 = 310;
        #[cfg(target_arch = "x86_64")]
        const NR_PROCESS_VM_WRITEV: u32 = 311;
        #[cfg(target_arch = "x86_64")]
        const NR_MEMFD_CREATE: u32 = 319;
        #[cfg(target_arch = "x86_64")]
        const NR_BPF: u32 = 321;
        #[cfg(target_arch = "x86_64")]
        const NR_EXECVEAT: u32 = 322;
        #[cfg(target_arch = "x86_64")]
        const NR_USERFAULTFD: u32 = 323;
        #[cfg(target_arch = "x86_64")]
        const NR_IO_URING_SETUP: u32 = 425;
        #[cfg(target_arch = "x86_64")]
        const NR_IO_URING_ENTER: u32 = 426;
        #[cfg(target_arch = "x86_64")]
        const NR_IO_URING_REGISTER: u32 = 427;

        #[cfg(target_arch = "aarch64")]
        const EXPECTED_ARCH: u32 = 0xC000_00B7; // AUDIT_ARCH_AARCH64
        #[cfg(target_arch = "aarch64")]
        const SYS_SECCOMP_NR: libc::c_long = 277;
        #[cfg(target_arch = "aarch64")]
        const NR_IOCTL: u32 = 29;
        #[cfg(target_arch = "aarch64")]
        const NR_PTRACE: u32 = 117;
        #[cfg(target_arch = "aarch64")]
        const NR_EXECVE: u32 = 221;
        #[cfg(target_arch = "aarch64")]
        const NR_MMAP: u32 = 222;
        #[cfg(target_arch = "aarch64")]
        const NR_MPROTECT: u32 = 226;
        #[cfg(target_arch = "aarch64")]
        const NR_PROCESS_VM_READV: u32 = 270;
        #[cfg(target_arch = "aarch64")]
        const NR_PROCESS_VM_WRITEV: u32 = 271;
        #[cfg(target_arch = "aarch64")]
        const NR_MEMFD_CREATE: u32 = 279;
        #[cfg(target_arch = "aarch64")]
        const NR_BPF: u32 = 280;
        #[cfg(target_arch = "aarch64")]
        const NR_EXECVEAT: u32 = 281;
        #[cfg(target_arch = "aarch64")]
        const NR_USERFAULTFD: u32 = 282;
        #[cfg(target_arch = "aarch64")]
        const NR_IO_URING_SETUP: u32 = 425;
        #[cfg(target_arch = "aarch64")]
        const NR_IO_URING_ENTER: u32 = 426;
        #[cfg(target_arch = "aarch64")]
        const NR_IO_URING_REGISTER: u32 = 427;

        const LD_ABS_W: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS
        const JEQ_K: u16 = 0x15; // BPF_JMP | BPF_JEQ | BPF_K
        const JSET_K: u16 = 0x45; // BPF_JMP | BPF_JSET | BPF_K
        const RET_K: u16 = 0x06; // BPF_RET | BPF_K

        const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;
        const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0000 | (libc::EPERM as u32);
        const PROT_WRITE_U32: u32 = libc::PROT_WRITE as u32;
        const PROT_EXEC_U32: u32 = libc::PROT_EXEC as u32;
        const MAP_ANON_U32: u32 = libc::MAP_ANONYMOUS as u32;
        const TIOCSTI_CMD: u32 = 0x5412;

        // Build classic BPF filter with exact jump offsets to `idx_allow` (28) and `idx_deny` (29):
        //   0..2:   verify native AUDIT_ARCH
        //   3..17:  inspect syscall nr (11 unconditional denies, mprotect, mmap, ioctl, default allow)
        //   18..19: mprotect -> deny PROT_EXEC
        //   20..24: mmap -> deny RWX or anonymous PROT_EXEC
        //   25..27: ioctl -> deny TIOCSTI terminal keystroke injection
        //   28:     RET ALLOW
        //   29:     RET EPERM
        let filter: [SockFilter; 30] = [
            // 0..2: Reject non-native syscall ABI (blocks 32-bit `int 0x80` compat bypass).
            SockFilter {
                code: LD_ABS_W,
                jt: 0,
                jf: 0,
                k: 4,
            },
            SockFilter {
                code: JEQ_K,
                jt: 1,
                jf: 0,
                k: EXPECTED_ARCH,
            },
            SockFilter {
                code: RET_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_ERRNO_EPERM,
            },
            // 3..17: Inspect syscall number (`seccomp_data.nr` at offset 0).
            SockFilter {
                code: LD_ABS_W,
                jt: 0,
                jf: 0,
                k: 0,
            },
            SockFilter {
                code: JEQ_K,
                jt: 24,
                jf: 0,
                k: NR_EXECVE,
            }, // 4 -> 29
            SockFilter {
                code: JEQ_K,
                jt: 23,
                jf: 0,
                k: NR_EXECVEAT,
            }, // 5 -> 29
            SockFilter {
                code: JEQ_K,
                jt: 22,
                jf: 0,
                k: NR_PTRACE,
            }, // 6 -> 29
            SockFilter {
                code: JEQ_K,
                jt: 21,
                jf: 0,
                k: NR_BPF,
            }, // 7 -> 29
            SockFilter {
                code: JEQ_K,
                jt: 20,
                jf: 0,
                k: NR_USERFAULTFD,
            }, // 8 -> 29
            SockFilter {
                code: JEQ_K,
                jt: 19,
                jf: 0,
                k: NR_IO_URING_SETUP,
            }, // 9 -> 29
            SockFilter {
                code: JEQ_K,
                jt: 18,
                jf: 0,
                k: NR_IO_URING_ENTER,
            }, // 10 -> 29
            SockFilter {
                code: JEQ_K,
                jt: 17,
                jf: 0,
                k: NR_IO_URING_REGISTER,
            }, // 11 -> 29
            SockFilter {
                code: JEQ_K,
                jt: 16,
                jf: 0,
                k: NR_PROCESS_VM_READV,
            }, // 12 -> 29
            SockFilter {
                code: JEQ_K,
                jt: 15,
                jf: 0,
                k: NR_PROCESS_VM_WRITEV,
            }, // 13 -> 29
            SockFilter {
                code: JEQ_K,
                jt: 14,
                jf: 0,
                k: NR_MEMFD_CREATE,
            }, // 14 -> 29
            SockFilter {
                code: JEQ_K,
                jt: 2,
                jf: 0,
                k: NR_MPROTECT,
            }, // 15 -> 18
            SockFilter {
                code: JEQ_K,
                jt: 3,
                jf: 0,
                k: NR_MMAP,
            }, // 16 -> 20
            SockFilter {
                code: JEQ_K,
                jt: 7,
                jf: 10,
                k: NR_IOCTL,
            }, // 17 -> 25 (t) / 28 (f)
            // 18..19 (`mprotect`): Deny any `PROT_EXEC` transition (`W -> X` shellcode/JIT block).
            SockFilter {
                code: LD_ABS_W,
                jt: 0,
                jf: 0,
                k: 32,
            }, // 18: arg2 (prot)
            SockFilter {
                code: JSET_K,
                jt: 9,
                jf: 8,
                k: PROT_EXEC_U32,
            }, // 19 -> 29 (t) / 28 (f)
            // 20..24 (`mmap`): Deny `PROT_WRITE | PROT_EXEC` (`RWX`) or anonymous `PROT_EXEC`.
            SockFilter {
                code: LD_ABS_W,
                jt: 0,
                jf: 0,
                k: 32,
            }, // 20: arg2 (prot)
            SockFilter {
                code: JSET_K,
                jt: 0,
                jf: 6,
                k: PROT_EXEC_U32,
            }, // 21 -> 22 (t) / 28 (f)
            SockFilter {
                code: JSET_K,
                jt: 6,
                jf: 0,
                k: PROT_WRITE_U32,
            }, // 22 -> 29 (t) / 23 (f)
            SockFilter {
                code: LD_ABS_W,
                jt: 0,
                jf: 0,
                k: 40,
            }, // 23: arg3 (flags)
            SockFilter {
                code: JSET_K,
                jt: 4,
                jf: 3,
                k: MAP_ANON_U32,
            }, // 24 -> 29 (t) / 28 (f)
            // 25..27 (`ioctl`): Deny `TIOCSTI` terminal keystroke injection (`arg1` at offset 24).
            SockFilter {
                code: LD_ABS_W,
                jt: 0,
                jf: 0,
                k: 24,
            }, // 25: arg1 (request)
            SockFilter {
                code: JEQ_K,
                jt: 2,
                jf: 1,
                k: TIOCSTI_CMD,
            }, // 26 -> 29 (t) / 28 (f)
            SockFilter {
                code: RET_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_ALLOW,
            }, // 27: fallback allow
            // 28..29: Allow / Deny terminals.
            SockFilter {
                code: RET_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_ALLOW,
            }, // 28
            SockFilter {
                code: RET_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_ERRNO_EPERM,
            }, // 29
        ];

        let prog = SockFprog {
            len: filter.len() as u16,
            filter: filter.as_ptr(),
        };

        // Prefer `seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &prog)` so all threads sync.
        // SAFETY: `prog` points to a valid 30-instruction classic BPF filter on the stack.
        let rc = unsafe { libc::syscall(SYS_SECCOMP_NR, 1usize, 1usize, std::ptr::addr_of!(prog)) };
        if rc == 0 {
            return true;
        }
        // Fallback to single-thread `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog)`.
        // SAFETY: `prog` points to valid stack BPF program and `NO_NEW_PRIVS` is active.
        let rc2 = unsafe {
            libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::SECCOMP_MODE_FILTER,
                std::ptr::addr_of!(prog),
                0,
                0,
            )
        };
        rc2 == 0
    }
}

#[cfg(all(
    test,
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod tests {
    use super::*;
    use crate::config::SandboxMode;
    use std::process::Command;

    #[test]
    fn linux_sandbox_enforces_wx_seccomp_and_landlock_in_isolated_child_process() {
        if std::env::var("PAPZ_SANDBOX_CHILD_PROBE").as_deref() == Ok("1") {
            let cfg = ResolvedConfig {
                sandbox: SandboxMode::Auto,
                ..ResolvedConfig::default()
            };
            let status = apply_builtin_sandbox(&cfg).expect("apply sandbox");
            assert!(status.seccomp_wx, "W^X seccomp-bpf must activate on Linux");

            // 1. `mmap` with `PROT_READ | PROT_WRITE | PROT_EXEC` (`RWX`) MUST fail with `EPERM`!
            // SAFETY: Probing anonymous `mmap` expecting kernel seccomp `MAP_FAILED` (`EPERM`).
            let rwx = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    4096,
                    libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            assert_eq!(rwx, libc::MAP_FAILED, "RWX mmap must be blocked by seccomp");

            // 2. Normal `RW` `mmap` MUST succeed, and `mprotect(..., PROT_EXEC)` MUST fail!
            // SAFETY: Mapping 1 page `PROT_READ | PROT_WRITE` to test `W -> X` `mprotect` block.
            let rw = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    4096,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            assert_ne!(rw, libc::MAP_FAILED, "RW heap mmap must succeed");
            // SAFETY: `rw` is a valid 4096-byte page; `mprotect` to `PROT_EXEC` must fail (`-1`).
            let wx_rc = unsafe { libc::mprotect(rw, 4096, libc::PROT_READ | libc::PROT_EXEC) };
            assert_eq!(wx_rc, -1, "W->X mprotect must be blocked by seccomp");
            // SAFETY: Unmapping test page.
            unsafe {
                let _ = libc::munmap(rw, 4096);
            }

            // 3. `execve` (`/bin/true`), `io_uring_setup`, and `memfd_create` MUST fail with `EPERM`!
            let spawn_res = Command::new("/bin/true").status();
            assert!(
                spawn_res.is_err(),
                "execve must be blocked inside builtin sandbox"
            );
            // SAFETY: Probing `io_uring_setup` (nr 425) expecting seccomp `EPERM`.
            let uring_rc =
                unsafe { libc::syscall(425, 1u32, std::ptr::null_mut::<libc::c_void>()) };
            assert_eq!(uring_rc, -1, "io_uring_setup must be blocked by seccomp");
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EPERM)
            );
            let memfd_name = std::ffi::CString::new("probe").expect("cstr");
            // SAFETY: Probing `memfd_create` expecting seccomp `EPERM`.
            #[cfg(target_arch = "x86_64")]
            let memfd_rc = unsafe { libc::syscall(319, memfd_name.as_ptr(), 0u32) };
            #[cfg(target_arch = "aarch64")]
            let memfd_rc = unsafe { libc::syscall(279, memfd_name.as_ptr(), 0u32) };
            assert_eq!(memfd_rc, -1, "memfd_create must be blocked by seccomp");
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EPERM)
            );

            // 4. If Landlock is enabled on this kernel and `~/.ssh` exists, reading `~/.ssh` MUST fail!
            if status.landlock_abi > 0 {
                if let Some(home) = std::env::var_os("HOME") {
                    let ssh_dir = std::path::PathBuf::from(home).join(".ssh");
                    if ssh_dir.exists() {
                        assert!(
                            std::fs::read_dir(&ssh_dir).is_err(),
                            "Landlock must deny reading ~/.ssh"
                        );
                    }
                }
            }
            return;
        }

        // Parent test runner spawns a disposable child copy of this test binary so irreversible
        // `Landlock` + `seccomp-bpf` never restrict sibling tests in the cargo test process.
        let exe = std::env::current_exe().expect("current_exe");
        let out = Command::new(exe)
            .arg("--exact")
            .arg("sandbox::tests::linux_sandbox_enforces_wx_seccomp_and_landlock_in_isolated_child_process")
            .arg("--nocapture")
            .env("PAPZ_SANDBOX_CHILD_PROBE", "1")
            .output()
            .expect("spawn sandbox probe child");
        assert!(
            out.status.success(),
            "sandbox child failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
