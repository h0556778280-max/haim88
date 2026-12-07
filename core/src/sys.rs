//! קישורי libc מינימליים (Linux/Android), בלי תלות ב-crate חיצוני.
#![allow(dead_code)]

use std::net::IpAddr;
use std::os::raw::{c_int, c_void};

pub const AF_UNIX: c_int = 1;
pub const AF_INET: c_int = 2;
pub const AF_INET6: c_int = 10;
pub const SOCK_STREAM: c_int = 1;
pub const SOCK_DGRAM: c_int = 2;
pub const SOCK_NONBLOCK: c_int = 0o4000;
pub const SOCK_CLOEXEC: c_int = 0o2000000;
pub const EPOLL_CLOEXEC: c_int = 0o2000000;
pub const EPOLL_CTL_ADD: c_int = 1;
pub const EPOLL_CTL_DEL: c_int = 2;
pub const EPOLL_CTL_MOD: c_int = 3;
pub const EPOLLIN: u32 = 0x001;
pub const EPOLLOUT: u32 = 0x004;
pub const EPOLLERR: u32 = 0x008;
pub const EPOLLHUP: u32 = 0x010;
pub const EPOLLRDHUP: u32 = 0x2000;
pub const SOL_SOCKET: c_int = 1;
pub const SO_ERROR: c_int = 4;
pub const SHUT_WR: c_int = 1;
pub const F_GETFL: c_int = 3;
pub const F_SETFL: c_int = 4;
pub const O_NONBLOCK: c_int = 0o4000;
pub const EFD_NONBLOCK: c_int = 0o4000;
pub const EFD_CLOEXEC: c_int = 0o2000000;
pub const MSG_NOSIGNAL: c_int = 0x4000;
pub const EINTR: i32 = 4;
pub const EAGAIN: i32 = 11;
pub const EINPROGRESS: i32 = 115;

/// ב-x86_64 המבנה packed; בשאר הארכיטקטורות (arm/arm64) לא.
#[repr(C)]
#[cfg_attr(target_arch = "x86_64", repr(packed))]
#[derive(Clone, Copy)]
pub struct EpollEvent {
    pub events: u32,
    pub data: u64,
}

extern "C" {
    pub fn epoll_create1(flags: c_int) -> c_int;
    pub fn epoll_ctl(epfd: c_int, op: c_int, fd: c_int, ev: *mut EpollEvent) -> c_int;
    pub fn epoll_wait(epfd: c_int, events: *mut EpollEvent, maxevents: c_int, timeout: c_int) -> c_int;
    pub fn read(fd: c_int, buf: *mut c_void, n: usize) -> isize;
    pub fn write(fd: c_int, buf: *const c_void, n: usize) -> isize;
    pub fn close(fd: c_int) -> c_int;
    pub fn socket(domain: c_int, ty: c_int, proto: c_int) -> c_int;
    pub fn connect(fd: c_int, addr: *const c_void, len: u32) -> c_int;
    pub fn send(fd: c_int, buf: *const c_void, n: usize, flags: c_int) -> isize;
    pub fn recv(fd: c_int, buf: *mut c_void, n: usize, flags: c_int) -> isize;
    pub fn getsockopt(fd: c_int, level: c_int, name: c_int, val: *mut c_void, len: *mut u32) -> c_int;
    pub fn shutdown(fd: c_int, how: c_int) -> c_int;
    pub fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    pub fn eventfd(init: u32, flags: c_int) -> c_int;
}

pub fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

pub fn set_nonblock(fd: c_int) {
    unsafe {
        let fl = fcntl(fd, F_GETFL, 0 as c_int);
        if fl >= 0 {
            fcntl(fd, F_SETFL, (fl | O_NONBLOCK) as c_int);
        }
    }
}

pub fn ep_ctl(ep: c_int, op: c_int, fd: c_int, events: u32) -> c_int {
    let mut ev = EpollEvent { events, data: fd as u64 };
    unsafe { epoll_ctl(ep, op, fd, &mut ev) }
}

pub fn so_error(fd: c_int) -> i32 {
    let mut v: c_int = 0;
    let mut len: u32 = 4;
    let r = unsafe {
        getsockopt(fd, SOL_SOCKET, SO_ERROR, &mut v as *mut c_int as *mut c_void, &mut len)
    };
    if r < 0 {
        errno()
    } else {
        v
    }
}

/// connect() לא חוסם. מחזיר את תוצאת הקריאה (0 או -1 עם errno).
pub fn connect_to(fd: c_int, ip: IpAddr, port: u16) -> c_int {
    match ip {
        IpAddr::V4(a) => {
            let mut sa = [0u8; 16];
            sa[0..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
            sa[2..4].copy_from_slice(&port.to_be_bytes());
            sa[4..8].copy_from_slice(&a.octets());
            unsafe { connect(fd, sa.as_ptr() as *const c_void, 16) }
        }
        IpAddr::V6(a) => {
            let mut sa = [0u8; 28];
            sa[0..2].copy_from_slice(&(AF_INET6 as u16).to_ne_bytes());
            sa[2..4].copy_from_slice(&port.to_be_bytes());
            sa[8..24].copy_from_slice(&a.octets());
            unsafe { connect(fd, sa.as_ptr() as *const c_void, 28) }
        }
    }
}
