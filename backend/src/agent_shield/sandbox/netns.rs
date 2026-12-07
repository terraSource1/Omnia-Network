// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Part B (Linux): network-namespace mode of the `shield-exec` helper. Landlock's TCP rule is per
//! port, not per address, so in port-only mode an agent could reach `any-host:<proxy port>`.
//! When the host allows unprivileged user namespaces the helper forks:
//! - the child (the future agent) enters a new user + network namespace (uid/gid mapped 1:1),
//!   brings `lo` up, listens on 127.0.0.1:<proxy port> *inside* it, hands that listening socket
//!   to the parent over a socketpair (SCM_RIGHTS) and then continues as before (Landlock,
//!   seccomp, exec). Its only network is the namespace's loopback;
//! - the parent stays in the host namespace as a small forwarder: it confines itself (no
//!   filesystem access, TCP connect only to the proxy port, the same seccomp filters, no exec),
//!   relays each accepted connection to the real proxy on 127.0.0.1:<proxy port> (at most 32 at
//!   once) and, when the agent exits, exits the same way (code or signal), so SIGSYS and
//!   out-of-memory detection still see the agent's end.
//!
//! Both stay in the helper's process group, so the watch and the kill switch see both.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Connections relayed at once (the proxy allows 16 tunnels per run; this only bounds threads).
pub const MAX_CONNECTIONS: usize = 32;
const RELAY_STACK: usize = 64 * 1024;

fn errno_text(what: &str) -> String {
    format!("{what}: {}", std::io::Error::last_os_error())
}

fn write_proc(path: &str, text: &str) -> Result<(), String> {
    let mut file = std::fs::OpenOptions::new().write(true).open(path).map_err(|e| format!("{path}: {e}"))?;
    file.write_all(text.as_bytes()).map_err(|e| format!("{path}: {e}"))
}

/// `struct ifreq` with the flags member of its union (40 bytes on Linux).
#[repr(C)]
struct IfReqFlags {
    name: [u8; libc::IFNAMSIZ],
    flags: libc::c_short,
    _pad: [u8; 22],
}

fn loopback_up() -> Result<(), String> {
    // SAFETY: a fresh datagram socket used only for the two ioctls below
    let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(errno_text("lo socket"));
    }
    // SAFETY: `raw` was just created and is owned here only
    let socket = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut request = IfReqFlags { name: [0; libc::IFNAMSIZ], flags: 0, _pad: [0; 22] };
    request.name[..2].copy_from_slice(b"lo");
    // SAFETY: SIOCGIFFLAGS/SIOCSIFFLAGS read and write a struct ifreq of the right size
    unsafe {
        if libc::ioctl(socket.as_raw_fd(), libc::SIOCGIFFLAGS, &mut request) != 0 {
            return Err(errno_text("lo flags"));
        }
        request.flags |= libc::IFF_UP as libc::c_short;
        if libc::ioctl(socket.as_raw_fd(), libc::SIOCSIFFLAGS, &request) != 0 {
            return Err(errno_text("lo up"));
        }
    }
    Ok(())
}

/// In the calling single-threaded process: a new user + network namespace (this uid/gid mapped
/// to itself), `lo` up, and a TCP listener on 127.0.0.1:`port` inside it (`port` 0: any).
pub fn enter(port: u16) -> Result<TcpListener, String> {
    // SAFETY: getuid/getgid take no arguments; unshare only changes this process's namespaces
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    if unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET) } != 0 {
        return Err(errno_text("unshare"));
    }
    write_proc("/proc/self/setgroups", "deny")?;
    write_proc("/proc/self/uid_map", &format!("{uid} {uid} 1"))?;
    write_proc("/proc/self/gid_map", &format!("{gid} {gid} 1"))?;
    loopback_up()?;
    TcpListener::bind((Ipv4Addr::LOCALHOST, port)).map_err(|e| format!("namespace listener: {e}"))
}

/// A close-on-exec Unix socketpair.
pub fn socketpair() -> Result<(OwnedFd, OwnedFd), String> {
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: socketpair writes two descriptors into the array on success
    if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0, fds.as_mut_ptr()) } != 0 {
        return Err(errno_text("socketpair"));
    }
    // SAFETY: both descriptors were just created and are owned here only
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

/// Control buffer for one descriptor, aligned for `cmsghdr`.
fn control_buffer() -> (Vec<u64>, usize) {
    // SAFETY: CMSG_SPACE is a pure size computation
    let space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::c_int>() as u32) } as usize;
    (vec![0u64; space.div_ceil(8)], space)
}

/// Sends `fd` over the Unix socket `channel` (SCM_RIGHTS).
pub fn send_fd(channel: RawFd, fd: RawFd) -> Result<(), String> {
    let mut byte = [0u8; 1];
    let mut iov = libc::iovec { iov_base: byte.as_mut_ptr().cast(), iov_len: 1 };
    let (mut buffer, space) = control_buffer();
    // SAFETY: msghdr points at live local buffers; the control message fits `space` bytes
    unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = buffer.as_mut_ptr().cast();
        msg.msg_controllen = space as _;
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) as _;
        std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<libc::c_int>(), fd);
        if libc::sendmsg(channel, &msg, 0) != 1 {
            return Err(errno_text("send listener"));
        }
    }
    Ok(())
}

/// Receives one descriptor sent with [`send_fd`] (close-on-exec).
pub fn recv_fd(channel: RawFd) -> Result<OwnedFd, String> {
    let mut byte = [0u8; 1];
    let mut iov = libc::iovec { iov_base: byte.as_mut_ptr().cast(), iov_len: 1 };
    let (mut buffer, space) = control_buffer();
    // SAFETY: msghdr points at live local buffers; the kernel fills at most `space` bytes
    unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = buffer.as_mut_ptr().cast();
        msg.msg_controllen = space as _;
        if libc::recvmsg(channel, &mut msg, libc::MSG_CMSG_CLOEXEC) != 1 {
            return Err("the agent process did not hand over its listener".into());
        }
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() || (*cmsg).cmsg_level != libc::SOL_SOCKET || (*cmsg).cmsg_type != libc::SCM_RIGHTS {
            return Err("no descriptor received".into());
        }
        let fd = std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<libc::c_int>());
        Ok(OwnedFd::from_raw_fd(fd))
    }
}

/// Copies one direction, then half-closes the other side.
fn pump(mut from: TcpStream, mut to: TcpStream) {
    let mut buffer = [0u8; 16 * 1024];
    loop {
        match from.read(&mut buffer) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if to.write_all(&buffer[..n]).is_err() {
                    break;
                }
            }
        }
    }
    let _ = to.shutdown(Shutdown::Write);
}

fn relay(inbound: TcpStream, proxy_port: u16) {
    let Ok(outbound) = TcpStream::connect((Ipv4Addr::LOCALHOST, proxy_port)) else {
        return;
    };
    let (Ok(inbound_reader), Ok(outbound_writer)) = (inbound.try_clone(), outbound.try_clone()) else {
        return;
    };
    let upstream = std::thread::Builder::new().stack_size(RELAY_STACK).spawn(move || pump(inbound_reader, outbound_writer));
    pump(outbound, inbound);
    if let Ok(thread) = upstream {
        let _ = thread.join();
    }
}

/// Accepts on the namespace listener and relays to the proxy in the host namespace.
pub fn spawn_forwarder(listener: TcpListener, proxy_port: u16) -> Result<(), String> {
    let active = Arc::new(AtomicUsize::new(0));
    std::thread::Builder::new()
        .stack_size(RELAY_STACK)
        .spawn(move || loop {
            match listener.accept() {
                Ok((inbound, _)) => {
                    if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
                        active.fetch_sub(1, Ordering::SeqCst);
                        continue;
                    }
                    let counter = Arc::clone(&active);
                    let started = std::thread::Builder::new().stack_size(RELAY_STACK).spawn(move || {
                        relay(inbound, proxy_port);
                        counter.fetch_sub(1, Ordering::SeqCst);
                    });
                    if started.is_err() {
                        active.fetch_sub(1, Ordering::SeqCst);
                    }
                }
                Err(_) => std::thread::sleep(Duration::from_millis(50)),
            }
        })
        .map(|_| ())
        .map_err(|e| format!("forwarder thread: {e}"))
}

/// Waits for the agent process and ends this process the same way: its exit code, or its
/// signal raised again here (SIGSYS, SIGKILL…), so the supervisor sees the agent's end.
pub fn wait_and_propagate(child: libc::pid_t) -> ! {
    let mut status: libc::c_int = 0;
    loop {
        // SAFETY: waitpid on our own child with a valid status pointer
        let result = unsafe { libc::waitpid(child, &mut status, 0) };
        if result == child || std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            break;
        }
    }
    // SAFETY: plain status decoding, signal reset and process exit
    unsafe {
        if libc::WIFSIGNALED(status) {
            let signal = libc::WTERMSIG(status);
            libc::signal(signal, libc::SIG_DFL);
            let mut all: libc::sigset_t = std::mem::zeroed();
            libc::sigfillset(&mut all);
            libc::pthread_sigmask(libc::SIG_UNBLOCK, &all, std::ptr::null_mut());
            libc::raise(signal);
            libc::_exit(128 + signal);
        }
        libc::_exit(if libc::WIFEXITED(status) { libc::WEXITSTATUS(status) } else { 1 });
    }
}
