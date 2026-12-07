// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Part B: the seccomp filters the `shield-exec` helper installs right before `execve`.
//! Default allow; the calls below fail with EPERM (or ENOSYS for `clone3`, so libc falls back to
//! `clone`, whose flags a filter can read). Contract: spec §Sandbox.
//!
//! Beyond the contract list (each closes a way around Landlock's TCP rules or the process group):
//! - `socket(AF_UNIX)` is refused too: Landlock does not restrict `connect` on a pathname Unix
//!   socket, and the user's D-Bus or systemd socket would let the agent start processes outside
//!   the sandbox. `socketpair` stays allowed (anonymous, connected only to itself);
//! - INET sockets must use protocol 0 or TCP (no MPTCP/SCTP stream sockets);
//! - `listen` is refused (it auto-binds an unbound socket, which skips Landlock's bind rule);
//! - `sendto`/`sendmsg`/`sendmmsg` with `MSG_FASTOPEN` are refused (connect-by-send);
//! - on x86_64 every x32 call number is refused, and i386 calls kill the process (arch check).

use seccompiler::{
    sock_filter, BpfProgram, SeccompAction, SeccompCmpArgLen as Len, SeccompCmpOp as Op, SeccompCondition as Cond, SeccompFilter, SeccompRule, TargetArch,
};
use std::collections::BTreeMap;

/// Every `CLONE_NEW*` flag `clone` accepts (CLONE_NEWTIME only exists for `clone3`/`unshare`).
const CLONE_NEW_FLAGS: [u64; 7] = [
    libc::CLONE_NEWNS as u64,
    libc::CLONE_NEWCGROUP as u64,
    libc::CLONE_NEWUTS as u64,
    libc::CLONE_NEWIPC as u64,
    libc::CLONE_NEWUSER as u64,
    libc::CLONE_NEWPID as u64,
    libc::CLONE_NEWNET as u64,
];

/// The socket type without SOCK_NONBLOCK / SOCK_CLOEXEC.
const SOCK_TYPE_MASK: u64 = 0xf;
const MSG_FASTOPEN: u64 = 0x2000_0000;
/// x32 system calls carry this bit in their number (same AUDIT_ARCH as x86_64).
#[cfg(target_arch = "x86_64")]
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

/// System calls refused outright with EPERM.
fn denied_syscalls() -> Vec<i64> {
    let mut list = vec![
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_pivot_root,
        libc::SYS_chroot,
        libc::SYS_unshare,
        libc::SYS_setns,
        libc::SYS_setsid,
        libc::SYS_setpgid,
        libc::SYS_bpf,
        libc::SYS_perf_event_open,
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_request_key,
        libc::SYS_init_module,
        libc::SYS_finit_module,
        libc::SYS_delete_module,
        libc::SYS_kexec_load,
        libc::SYS_kexec_file_load,
        libc::SYS_reboot,
        libc::SYS_swapon,
        libc::SYS_swapoff,
        libc::SYS_userfaultfd,
        libc::SYS_open_by_handle_at,
        libc::SYS_name_to_handle_at,
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_listen,
    ];
    #[cfg(target_arch = "x86_64")]
    list.extend([libc::SYS_iopl, libc::SYS_ioperm]);
    list
}

fn cond(arg: u8, len: Len, op: Op, value: u64) -> Result<Cond, String> {
    Cond::new(arg, len, op, value).map_err(|e| format!("seccomp condition: {e}"))
}

fn rule(conditions: Vec<Cond>) -> Result<SeccompRule, String> {
    SeccompRule::new(conditions).map_err(|e| format!("seccomp rule: {e}"))
}

/// `socket(domain, type, protocol)` calls refused: every domain but UNIX/INET/INET6, UNIX too
/// (see the module comment), INET/INET6 with any type but SOCK_STREAM or any protocol but 0/TCP.
fn socket_rules() -> Result<Vec<SeccompRule>, String> {
    let (inet, inet6) = (libc::AF_INET as u64, libc::AF_INET6 as u64);
    let stream = libc::SOCK_STREAM as u64;
    // any domain but INET/INET6, AF_UNIX included
    let mut rules = vec![rule(vec![cond(0, Len::Dword, Op::Ne, inet)?, cond(0, Len::Dword, Op::Ne, inet6)?])?];
    for family in [inet, inet6] {
        for kind in (0..=SOCK_TYPE_MASK).filter(|k| *k != stream) {
            rules.push(rule(vec![cond(0, Len::Dword, Op::Eq, family)?, cond(1, Len::Dword, Op::MaskedEq(SOCK_TYPE_MASK), kind)?])?);
        }
        rules.push(rule(vec![
            cond(0, Len::Dword, Op::Eq, family)?,
            cond(2, Len::Dword, Op::Ne, 0)?,
            cond(2, Len::Dword, Op::Ne, libc::IPPROTO_TCP as u64)?,
        ])?);
    }
    Ok(rules)
}

fn target_arch() -> Result<TargetArch, String> {
    std::env::consts::ARCH.try_into().map_err(|_| format!("seccomp: unsupported architecture {}", std::env::consts::ARCH))
}

/// The EPERM filter: the plain list plus the argument checks.
fn eperm_filter(arch: TargetArch) -> Result<BpfProgram, String> {
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = denied_syscalls().into_iter().map(|nr| (nr, Vec::new())).collect();
    let clone_rules = CLONE_NEW_FLAGS
        .iter()
        .map(|flag| rule(vec![cond(0, Len::Qword, Op::MaskedEq(*flag), *flag)?]))
        .collect::<Result<Vec<_>, String>>()?;
    rules.insert(libc::SYS_clone, clone_rules);
    rules.insert(libc::SYS_socket, socket_rules()?);
    rules.insert(libc::SYS_sendto, vec![rule(vec![cond(3, Len::Dword, Op::MaskedEq(MSG_FASTOPEN), MSG_FASTOPEN)?])?]);
    rules.insert(libc::SYS_sendmsg, vec![rule(vec![cond(2, Len::Dword, Op::MaskedEq(MSG_FASTOPEN), MSG_FASTOPEN)?])?]);
    rules.insert(libc::SYS_sendmmsg, vec![rule(vec![cond(3, Len::Dword, Op::MaskedEq(MSG_FASTOPEN), MSG_FASTOPEN)?])?]);
    let filter = SeccompFilter::new(rules, SeccompAction::Allow, SeccompAction::Errno(libc::EPERM as u32), arch).map_err(|e| format!("seccomp filter: {e}"))?;
    filter.try_into().map_err(|e: seccompiler::BackendError| format!("seccomp compile: {e}"))
}

/// The ENOSYS filter: `clone3`, whose flags live in memory a filter cannot read.
fn enosys_filter(arch: TargetArch) -> Result<BpfProgram, String> {
    let rules = BTreeMap::from([(libc::SYS_clone3, Vec::new())]);
    let filter = SeccompFilter::new(rules, SeccompAction::Allow, SeccompAction::Errno(libc::ENOSYS as u32), arch).map_err(|e| format!("seccomp filter: {e}"))?;
    filter.try_into().map_err(|e: seccompiler::BackendError| format!("seccomp compile: {e}"))
}

/// x86_64 only: every call number with the x32 bit fails with ENOSYS.
#[cfg(target_arch = "x86_64")]
fn x32_filter() -> BpfProgram {
    const BPF_LD_W_ABS: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS
    const BPF_JEQ_K: u16 = 0x15; // BPF_JMP | BPF_JEQ | BPF_K
    const BPF_JGE_K: u16 = 0x35; // BPF_JMP | BPF_JGE | BPF_K
    const BPF_RET_K: u16 = 0x06; // BPF_RET | BPF_K
    const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
    let op = |code, jt, jf, k| sock_filter { code, jt, jf, k };
    vec![
        op(BPF_LD_W_ABS, 0, 0, 4), // seccomp_data.arch
        op(BPF_JEQ_K, 0, 3, AUDIT_ARCH_X86_64),
        op(BPF_LD_W_ABS, 0, 0, 0), // seccomp_data.nr
        op(BPF_JGE_K, 0, 1, X32_SYSCALL_BIT),
        op(BPF_RET_K, 0, 0, libc::SECCOMP_RET_ERRNO | libc::ENOSYS as u32),
        op(BPF_RET_K, 0, 0, libc::SECCOMP_RET_ALLOW),
    ]
}

/// Every filter, in install order.
pub fn programs() -> Result<Vec<BpfProgram>, String> {
    let arch = target_arch()?;
    #[allow(unused_mut)]
    let mut list = vec![eperm_filter(arch)?, enosys_filter(arch)?];
    #[cfg(target_arch = "x86_64")]
    list.push(x32_filter());
    Ok(list)
}

/// Installs the filters on the calling (single) thread. `no_new_privs` must already be set.
pub fn apply() -> Result<(), String> {
    for program in programs()? {
        seccompiler::apply_filter(&program).map_err(|e| format!("seccomp install: {e}"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_filter_compiles_for_this_architecture() {
        let programs = programs().expect("filters");
        assert!(programs.len() >= 2);
        assert!(programs.iter().all(|p| !p.is_empty() && p.len() < 4096), "a BPF program holds at most 4096 instructions");
    }

    #[test]
    fn the_contract_list_is_denied() {
        let denied = denied_syscalls();
        for nr in [libc::SYS_ptrace, libc::SYS_setsid, libc::SYS_setpgid, libc::SYS_unshare, libc::SYS_io_uring_setup, libc::SYS_bpf] {
            assert!(denied.contains(&nr), "{nr} must be denied");
        }
        assert!(!denied.contains(&libc::SYS_clone), "clone is checked by its flags, not refused");
    }
}
