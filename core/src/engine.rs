//! מנוע חומת האש: לולאת epoll אחת על TUN + כל ה-sockets.
//!
//! עיקרון: מול האפליקציה אנחנו "שרת TCP" (מסיימים את החיבור בתוך ה-TUN),
//! ומול היעד האמיתי אנחנו "לקוח" דרך socket מוגן (protect). אין מחסנית TCP מלאה:
//! אין חלון גודש ואין חיווט מחדש; ה-kernel בצד השרת עושה את כל העבודה הכבדה,
//! ו-TUN מקומי אינו מאבד חבילות, ולכן אין צורך ב-buffer לשליחה חוזרת.
//!
//! מדיניות: לכל זרם חדש שואלים את Kotlin רק "של איזו אפליקציה (uid) הזרם הזה" (פעם אחת),
//! וההחלטה עצמה מתבצעת כאן בלי JNI. שינוי מדיניות או רשת מעיר את הלולאה ומעריך מחדש זרמים פתוחים.

use crate::dns;
use crate::packet::*;
use crate::policy::{Gate, ListMode, Net, Policy, Shared};
use crate::sys::*;
use std::collections::HashMap;
use std::net::IpAddr;
use std::os::raw::{c_int, c_void};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// מידע על זרם חדש.
pub struct Flow {
    pub proto: u8,
    pub src: IpAddr,
    pub sport: u16,
    pub dst: IpAddr,
    pub dport: u16,
}

/// הגשר לעולם החיצוני (באנדרואיד: קריאות חזרה ל-Kotlin דרך JNI).
pub trait Host {
    /// מוציא את ה-socket מהטונל (VpnService.protect). false = כשל.
    fn protect(&mut self, fd: i32) -> bool;
    /// ה-uid של האפליקציה שפתחה את הזרם, או -1 אם לא ידוע. נקרא פעם אחת לכל זרם.
    fn uid_of(&mut self, f: &Flow) -> i32;
}

const MAX_SESSIONS: usize = 2048;
const MAX_DYN: usize = 8192;
const WIN_CAP: usize = 65535;
const BATCH: usize = 64;

#[derive(PartialEq, Eq, Clone, Copy)]
enum St {
    Connecting,
    Open,
}

struct Tcp {
    fd: i32,
    st: St,
    our_seq: u32,  // ה-seq הבא שנשלח לאפליקציה
    app_seq: u32,  // ה-seq הבא שאנחנו מצפים לקבל מהאפליקציה
    app_ack: u32,  // מה שהאפליקציה אישרה מאיתנו
    app_win: u32,  // החלון שהאפליקציה מפרסמת (ללא scaling: לא מציעים wscale ב-SYN-ACK)
    to_srv: Vec<u8>, // נתונים שה-socket לא הספיק לקבל
    app_fin: bool,
    srv_fin: bool,
    shut: bool,
    paused: bool,
    want_out: bool,
    mss: usize,
}

enum Kind {
    Tcp(Tcp),
    Udp(i32), // -1 = זרם חסום (נשמר כדי לא לשאול שוב)
}

struct Sess {
    kind: Kind,
    last: Instant,
    uid: i32,
}

pub struct Engine<H: Host> {
    host: H,
    shared: Arc<Shared>,
    policy: Arc<Policy>,
    net: Net,
    ep: c_int,
    tun: c_int,
    stop: c_int,
    wake: c_int,
    mtu: usize,
    dns_port: u16,
    sessions: HashMap<Key, Sess>,
    by_fd: HashMap<i32, Key>,
    /// כתובות שנפתרו משמות מותרים ברשימה לבנה של דומיינים: (uid, כתובת) -> תוקף
    dyn_ok: HashMap<(i32, IpAddr), Instant>,
    rx: Vec<u8>,
    tx: Vec<u8>,
    scratch: Vec<u8>,
    graveyard: Vec<i32>, // fd-ים שנסגרים רק בסוף האצווה, נגד שימוש חוזר במספר
    rng: u64,
    last_expire: Instant,
}

fn emit(tun: c_int, pkt: &[u8], mtu: usize) {
    if pkt.is_empty() || pkt.len() > mtu {
        return;
    }
    unsafe {
        write(tun, pkt.as_ptr() as *const c_void, pkt.len());
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_tcp(
    tun: c_int,
    tx: &mut Vec<u8>,
    mtu: usize,
    k: &Key,
    seq: u32,
    ack: u32,
    flags: u8,
    win: u16,
    mss: Option<u16>,
    payload: &[u8],
) {
    build_tcp(tx, k.dst, k.dport, k.src, k.sport, seq, ack, flags, win, mss, payload);
    emit(tun, tx, mtu);
}

fn win_of(t: &Tcp) -> u16 {
    (WIN_CAP - t.to_srv.len().min(WIN_CAP)) as u16
}

fn allow(t: &Tcp) -> usize {
    let inflight = t.our_seq.wrapping_sub(t.app_ack) as usize;
    (t.app_win as usize).saturating_sub(inflight).min(t.mss)
}

fn rearm(ep: c_int, t: &Tcp) {
    let mut m = 0;
    if !t.paused && !t.srv_fin {
        m |= EPOLLIN;
    }
    if t.want_out {
        m |= EPOLLOUT;
    }
    ep_ctl(ep, EPOLL_CTL_MOD, t.fd, m);
}

/// האם לחסום שאילתת DNS של האפליקציה הזו (לפי רשימת הדומיינים שלה).
fn dns_denied(policy: &Policy, uid: i32, query: &[u8]) -> bool {
    let r = match policy.rules(uid) {
        Some(r) if r.has_domains() => r,
        _ => return false,
    };
    match dns::parse_query(query) {
        Some((name, _)) => !r.dns_allowed(&name),
        None => false,
    }
}

/// ברשימה לבנה של דומיינים: זוכרים את הכתובות שהתקבלו עבור שמות מותרים.
fn snoop_answer(
    policy: &Policy,
    dyn_ok: &mut HashMap<(i32, IpAddr), Instant>,
    uid: i32,
    data: &[u8],
    now: Instant,
) {
    let r = match policy.rules(uid) {
        Some(r) if r.mode == ListMode::White && r.has_domains() => r,
        _ => return,
    };
    let _ = r;
    for (ip, ttl) in dns::parse_answers(data) {
        if dyn_ok.len() < MAX_DYN {
            dyn_ok.insert((uid, ip), now + Duration::from_secs(ttl.clamp(30, 3600) as u64));
        }
    }
}

impl<H: Host> Engine<H> {
    pub fn new(host: H, tun: c_int, mtu: usize, shared: Arc<Shared>) -> Option<Self> {
        let ep = unsafe { epoll_create1(EPOLL_CLOEXEC) };
        if ep < 0 {
            return None;
        }
        let stop = unsafe { eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC) };
        let wake = unsafe { eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC) };
        if stop < 0 || wake < 0 {
            unsafe {
                close(ep);
                if stop >= 0 {
                    close(stop);
                }
                if wake >= 0 {
                    close(wake);
                }
            }
            return None;
        }
        shared.wake_fd.store(wake, std::sync::atomic::Ordering::SeqCst);
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9E3779B97F4A7C15)
            | 1;
        let policy = shared.policy();
        let net = shared.net();
        Some(Engine {
            host,
            shared,
            policy,
            net,
            ep,
            tun,
            stop,
            wake,
            mtu: mtu.clamp(576, 9000),
            dns_port: 53,
            sessions: HashMap::with_capacity(256),
            by_fd: HashMap::with_capacity(256),
            dyn_ok: HashMap::new(),
            rx: vec![0u8; 65536],
            tx: Vec::with_capacity(2048),
            scratch: vec![0u8; 65536],
            graveyard: Vec::new(),
            rng: seed,
            last_expire: Instant::now(),
        })
    }

    /// כתיבת 8 בתים (uint64 = 1) ל-fd הזה מעירה את הלולאה ועוצרת אותה.
    pub fn stop_fd(&self) -> c_int {
        self.stop
    }

    /// לבדיקות: פורט ה-DNS שמסוננים (ברירת מחדל 53).
    pub fn set_dns_port(&mut self, p: u16) {
        self.dns_port = p;
    }

    pub fn run(&mut self) {
        set_nonblock(self.tun);
        ep_ctl(self.ep, EPOLL_CTL_ADD, self.tun, EPOLLIN);
        ep_ctl(self.ep, EPOLL_CTL_ADD, self.stop, EPOLLIN);
        ep_ctl(self.ep, EPOLL_CTL_ADD, self.wake, EPOLLIN);
        self.refresh();
        let mut evs = [EpollEvent { events: 0, data: 0 }; 64];
        loop {
            // כשאין זרמים: ישנים עד אירוע. אחרת מתעוררים לכל היותר פעם ב-30 שניות לניקוי.
            let timeout = if self.sessions.is_empty() { -1 } else { 30_000 };
            let n = unsafe { epoll_wait(self.ep, evs.as_mut_ptr(), 64, timeout) };
            if n < 0 {
                if errno() == EINTR {
                    continue;
                }
                break;
            }
            let mut stop = false;
            for i in 0..n as usize {
                let ev = evs[i];
                let fd = { ev.data } as i32;
                let e = { ev.events };
                if fd == self.stop {
                    stop = true;
                    break;
                } else if fd == self.wake {
                    let mut v: u64 = 0;
                    unsafe { read(self.wake, &mut v as *mut u64 as *mut c_void, 8) };
                    self.refresh();
                } else if fd == self.tun {
                    if e & (EPOLLERR | EPOLLHUP) != 0 {
                        stop = true;
                        break;
                    }
                    self.drain_tun();
                } else {
                    self.on_sock(fd, e);
                }
            }
            self.flush_graveyard();
            if stop {
                break;
            }
            let now = Instant::now();
            if now.duration_since(self.last_expire) >= Duration::from_secs(30) {
                self.last_expire = now;
                self.expire(now);
                self.flush_graveyard();
            }
        }
    }

    // ---------------------------------------------------------------- מדיניות

    /// האם מותר הזרם הזה לאפליקציה הזו, לפי המדיניות והרשת הנוכחיות.
    fn verdict(&self, uid: i32, k: &Key) -> bool {
        match self.policy.gate(uid, self.net) {
            Gate::Deny => false,
            Gate::Allow => true,
            Gate::Filter(r) => {
                // כשיש רשימת דומיינים, DNS מוצפן/דרך TCP עוקף את הסינון, לכן נחסם.
                if r.has_domains()
                    && (k.dport == 853 || (k.proto == TCP && k.dport == self.dns_port))
                {
                    return false;
                }
                // שאילתות DNS רגילות מותרות תמיד (הסינון שלהן הוא ברמת השם).
                if k.proto == UDP && k.dport == self.dns_port {
                    return true;
                }
                match r.mode {
                    ListMode::None => true,
                    ListMode::Black => !r.ip_listed(k.dst),
                    ListMode::White => {
                        r.ip_listed(k.dst)
                            || self.dyn_ok.get(&(uid, k.dst)).map_or(false, |e| *e > Instant::now())
                    }
                }
            }
        }
    }

    /// נקרא כשהמדיניות או הרשת השתנו: טוען מחדש וחותך זרמים שאינם מותרים יותר.
    fn refresh(&mut self) {
        self.policy = self.shared.policy();
        self.net = self.shared.net();
        let mut kill: Vec<Key> = Vec::new();
        for (k, s) in &self.sessions {
            let blocked_marker = matches!(s.kind, Kind::Udp(-1));
            if blocked_marker || !self.verdict(s.uid, k) {
                kill.push(*k);
            }
        }
        for k in kill {
            self.reset_to_app(&k);
            self.remove(&k);
        }
        self.flush_graveyard();
    }

    fn reset_to_app(&mut self, k: &Key) {
        if let Some(Sess { kind: Kind::Tcp(t), .. }) = self.sessions.get(k) {
            let seq = if t.st == St::Open { t.our_seq } else { 0 };
            emit_tcp(self.tun, &mut self.tx, self.mtu, k, seq, t.app_seq, RST | ACK, 0, None, &[]);
        }
    }

    fn next_isn(&mut self) -> u32 {
        let mut x = self.rng;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.rng = x;
        (x >> 16) as u32
    }

    fn flush_graveyard(&mut self) {
        for fd in self.graveyard.drain(..) {
            unsafe { close(fd) };
        }
    }

    fn remove(&mut self, k: &Key) {
        if let Some(s) = self.sessions.remove(k) {
            let fd = match s.kind {
                Kind::Tcp(t) => t.fd,
                Kind::Udp(f) => f,
            };
            if fd >= 0 {
                self.by_fd.remove(&fd);
                ep_ctl(self.ep, EPOLL_CTL_DEL, fd, 0);
                self.graveyard.push(fd);
            }
        }
    }

    fn drain_tun(&mut self) {
        let mut buf = std::mem::take(&mut self.rx);
        for _ in 0..BATCH {
            let n = unsafe { read(self.tun, buf.as_mut_ptr() as *mut c_void, buf.len()) };
            if n <= 0 {
                break;
            }
            self.handle(&buf[..n as usize]);
        }
        self.rx = buf;
    }

    fn handle(&mut self, pkt: &[u8]) {
        let p = match parse(pkt) {
            Some(p) => p,
            None => return,
        };
        match p.key.proto {
            TCP => self.tcp_in(pkt, &p),
            UDP => self.udp_in(pkt, &p),
            _ => {}
        }
    }

    fn open_sock(&mut self, ip: IpAddr, ty: c_int) -> c_int {
        let af = if ip.is_ipv4() { AF_INET } else { AF_INET6 };
        let fd = unsafe { socket(af, ty | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return -1;
        }
        if !self.host.protect(fd) {
            unsafe { close(fd) };
            return -1;
        }
        fd
    }

    fn lookup_uid(&mut self, k: &Key) -> i32 {
        if self.policy.is_trivial() {
            -1
        } else {
            self.host.uid_of(&Self::flow_of(k))
        }
    }

    fn flow_of(k: &Key) -> Flow {
        Flow { proto: k.proto, src: k.src, sport: k.sport, dst: k.dst, dport: k.dport }
    }

    // ---------------------------------------------------------------- UDP

    fn udp_in(&mut self, pkt: &[u8], p: &Parsed) {
        let k = p.key;
        let payload = &pkt[p.payload_off..p.payload_off + p.payload_len];
        let now = Instant::now();
        let mut existing: Option<(i32, i32)> = None;
        if let Some(s) = self.sessions.get_mut(&k) {
            s.last = now;
            if let Kind::Udp(fd) = s.kind {
                existing = Some((fd, s.uid));
            }
        }
        if let Some((fd, uid)) = existing {
            if fd >= 0 {
                self.udp_send(&k, uid, fd, payload);
            }
            return;
        }
        if self.sessions.len() >= MAX_SESSIONS {
            return;
        }
        let uid = self.lookup_uid(&k);
        if !self.verdict(uid, &k) {
            self.sessions.insert(k, Sess { kind: Kind::Udp(-1), last: now, uid });
            return;
        }
        let fd = self.open_sock(k.dst, SOCK_DGRAM);
        if fd < 0 {
            return;
        }
        if connect_to(fd, k.dst, k.dport) != 0 {
            unsafe { close(fd) };
            return;
        }
        ep_ctl(self.ep, EPOLL_CTL_ADD, fd, EPOLLIN);
        self.by_fd.insert(fd, k);
        self.sessions.insert(k, Sess { kind: Kind::Udp(fd), last: now, uid });
        self.udp_send(&k, uid, fd, payload);
    }

    fn udp_send(&mut self, k: &Key, uid: i32, fd: i32, payload: &[u8]) {
        if k.dport == self.dns_port && dns_denied(&self.policy, uid, payload) {
            if let Some(r) = dns::nxdomain(payload) {
                build_udp(&mut self.tx, k.dst, k.dport, k.src, k.sport, &r);
                emit(self.tun, &self.tx, self.mtu);
            }
            return;
        }
        unsafe { send(fd, payload.as_ptr() as *const c_void, payload.len(), MSG_NOSIGNAL) };
    }

    // ---------------------------------------------------------------- TCP: מהאפליקציה

    fn tcp_in(&mut self, pkt: &[u8], p: &Parsed) {
        let k = p.key;
        if p.flags & RST != 0 {
            self.remove(&k);
            return;
        }
        if !self.sessions.contains_key(&k) {
            if p.flags & SYN != 0 && p.flags & ACK == 0 {
                self.tcp_new(p);
            } else {
                self.rst_for(p);
            }
            return;
        }
        let (tun, mtu, ep) = (self.tun, self.mtu, self.ep);
        let remove = {
            let s = self.sessions.get_mut(&k).unwrap();
            s.last = Instant::now();
            match &mut s.kind {
                Kind::Tcp(t) => tcp_data(tun, mtu, ep, &mut self.tx, &k, t, pkt, p),
                Kind::Udp(_) => false,
            }
        };
        if remove {
            self.remove(&k);
        }
    }

    fn rst_for(&mut self, p: &Parsed) {
        let k = p.key;
        if p.flags & ACK != 0 {
            emit_tcp(self.tun, &mut self.tx, self.mtu, &k, p.ack, 0, RST, 0, None, &[]);
        } else {
            let mut a = p.seq.wrapping_add(p.payload_len as u32);
            if p.flags & SYN != 0 {
                a = a.wrapping_add(1);
            }
            if p.flags & FIN != 0 {
                a = a.wrapping_add(1);
            }
            emit_tcp(self.tun, &mut self.tx, self.mtu, &k, 0, a, RST | ACK, 0, None, &[]);
        }
    }

    fn tcp_new(&mut self, p: &Parsed) {
        let k = p.key;
        let ack = p.seq.wrapping_add(1);
        if self.sessions.len() >= MAX_SESSIONS {
            emit_tcp(self.tun, &mut self.tx, self.mtu, &k, 0, ack, RST | ACK, 0, None, &[]);
            return;
        }
        let uid = self.lookup_uid(&k);
        if !self.verdict(uid, &k) {
            emit_tcp(self.tun, &mut self.tx, self.mtu, &k, 0, ack, RST | ACK, 0, None, &[]);
            return;
        }
        let fd = self.open_sock(k.dst, SOCK_STREAM);
        if fd < 0 {
            emit_tcp(self.tun, &mut self.tx, self.mtu, &k, 0, ack, RST | ACK, 0, None, &[]);
            return;
        }
        if connect_to(fd, k.dst, k.dport) != 0 && errno() != EINPROGRESS {
            unsafe { close(fd) };
            emit_tcp(self.tun, &mut self.tx, self.mtu, &k, 0, ack, RST | ACK, 0, None, &[]);
            return;
        }
        ep_ctl(self.ep, EPOLL_CTL_ADD, fd, EPOLLOUT);
        let isn = self.next_isn();
        let t = Tcp {
            fd,
            st: St::Connecting,
            our_seq: isn,
            app_seq: ack,
            app_ack: isn,
            app_win: p.window as u32,
            to_srv: Vec::new(),
            app_fin: false,
            srv_fin: false,
            shut: false,
            paused: false,
            want_out: true,
            mss: self.mtu.saturating_sub(60).max(536),
        };
        self.by_fd.insert(fd, k);
        self.sessions.insert(k, Sess { kind: Kind::Tcp(t), last: Instant::now(), uid });
    }

    // ---------------------------------------------------------------- אירועי sockets

    fn on_sock(&mut self, fd: i32, e: u32) {
        let k = match self.by_fd.get(&fd) {
            Some(k) => *k,
            None => return,
        };
        let (tun, mtu, ep) = (self.tun, self.mtu, self.ep);
        let dns_port = self.dns_port;
        let remove = {
            let s = match self.sessions.get_mut(&k) {
                Some(s) => s,
                None => return,
            };
            let now = Instant::now();
            s.last = now;
            let uid = s.uid;
            match &mut s.kind {
                Kind::Udp(ufd) => {
                    let ufd = *ufd;
                    for _ in 0..16 {
                        let r = unsafe {
                            recv(ufd, self.scratch.as_mut_ptr() as *mut c_void, self.scratch.len(), 0)
                        };
                        if r < 0 {
                            break;
                        }
                        let data = &self.scratch[..r as usize];
                        if k.dport == dns_port {
                            snoop_answer(&self.policy, &mut self.dyn_ok, uid, data, now);
                        }
                        build_udp(&mut self.tx, k.dst, k.dport, k.src, k.sport, data);
                        emit(tun, &self.tx, mtu);
                    }
                    false
                }
                Kind::Tcp(t) => tcp_sock(tun, mtu, ep, &mut self.tx, &mut self.scratch, &k, t, e),
            }
        };
        if remove {
            self.remove(&k);
        }
    }

    fn expire(&mut self, now: Instant) {
        self.dyn_ok.retain(|_, exp| *exp > now);
        let mut dead: Vec<Key> = Vec::new();
        for (k, s) in &self.sessions {
            let lim = match &s.kind {
                Kind::Udp(_) => 30,
                Kind::Tcp(t) => {
                    if t.st == St::Connecting {
                        20
                    } else if t.app_fin || t.srv_fin {
                        60
                    } else {
                        300
                    }
                }
            };
            if now.duration_since(s.last) >= Duration::from_secs(lim) {
                dead.push(*k);
            }
        }
        for k in dead {
            self.reset_to_app(&k);
            self.remove(&k);
        }
    }
}

impl<H: Host> Drop for Engine<H> {
    fn drop(&mut self) {
        self.shared.wake_fd.store(-1, std::sync::atomic::Ordering::SeqCst);
        for (_, s) in self.sessions.drain() {
            let fd = match s.kind {
                Kind::Tcp(t) => t.fd,
                Kind::Udp(f) => f,
            };
            if fd >= 0 {
                unsafe { close(fd) };
            }
        }
        for fd in self.graveyard.drain(..) {
            unsafe { close(fd) };
        }
        unsafe {
            close(self.ep);
            close(self.stop);
            close(self.wake);
        }
    }
}

// -------------------------------------------------------------------- TCP: טיפול בחבילה מהאפליקציה
// true = להסיר את הסשן.

#[allow(clippy::too_many_arguments)]
fn tcp_data(
    tun: c_int,
    mtu: usize,
    ep: c_int,
    tx: &mut Vec<u8>,
    k: &Key,
    t: &mut Tcp,
    pkt: &[u8],
    p: &Parsed,
) -> bool {
    if t.st == St::Connecting {
        return false; // SYN חוזר או ACK מוקדם: מתעלמים עד שה-connect יסתיים
    }
    if p.flags & ACK != 0 {
        t.app_ack = p.ack;
        t.app_win = p.window as u32;
        if t.paused && allow(t) > 0 {
            t.paused = false;
            rearm(ep, t);
        }
    }
    let mut need_ack = false;
    if p.payload_len > 0 {
        need_ack = true;
        if p.seq == t.app_seq && !t.app_fin {
            let take = p.payload_len.min(WIN_CAP - t.to_srv.len().min(WIN_CAP));
            if take > 0 {
                let data = &pkt[p.payload_off..p.payload_off + take];
                let mut sent = 0usize;
                if t.to_srv.is_empty() {
                    let r = unsafe { send(t.fd, data.as_ptr() as *const c_void, take, MSG_NOSIGNAL) };
                    if r >= 0 {
                        sent = r as usize;
                    } else if errno() != EAGAIN {
                        emit_tcp(tun, tx, mtu, k, t.our_seq, t.app_seq, RST | ACK, 0, None, &[]);
                        return true;
                    }
                }
                if sent < take {
                    t.to_srv.extend_from_slice(&data[sent..]);
                    if !t.want_out {
                        t.want_out = true;
                        rearm(ep, t);
                    }
                }
                t.app_seq = t.app_seq.wrapping_add(take as u32);
            }
        }
        // אחרת: חבילה מחוץ לסדר או כפולה. ה-ACK (dup) שנשלח למטה מבקש שליחה חוזרת.
    }
    if p.flags & FIN != 0 && !t.app_fin && p.seq.wrapping_add(p.payload_len as u32) == t.app_seq {
        t.app_fin = true;
        t.app_seq = t.app_seq.wrapping_add(1);
        need_ack = true;
        if t.to_srv.is_empty() && !t.shut {
            unsafe { shutdown(t.fd, SHUT_WR) };
            t.shut = true;
        }
    }
    if need_ack {
        emit_tcp(tun, tx, mtu, k, t.our_seq, t.app_seq, ACK, win_of(t), None, &[]);
    }
    t.app_fin && t.srv_fin && t.app_ack == t.our_seq
}

// -------------------------------------------------------------------- TCP: אירוע ב-socket של השרת
// true = להסיר את הסשן.

#[allow(clippy::too_many_arguments)]
fn tcp_sock(
    tun: c_int,
    mtu: usize,
    ep: c_int,
    tx: &mut Vec<u8>,
    scratch: &mut [u8],
    k: &Key,
    t: &mut Tcp,
    e: u32,
) -> bool {
    if t.st == St::Connecting {
        if e & (EPOLLOUT | EPOLLERR | EPOLLHUP) == 0 {
            return false;
        }
        if so_error(t.fd) != 0 {
            emit_tcp(tun, tx, mtu, k, 0, t.app_seq, RST | ACK, 0, None, &[]);
            return true;
        }
        let mss = t.mss as u16;
        emit_tcp(tun, tx, mtu, k, t.our_seq, t.app_seq, SYN | ACK, win_of(t), Some(mss), &[]);
        t.our_seq = t.our_seq.wrapping_add(1);
        t.app_ack = t.our_seq;
        t.st = St::Open;
        t.want_out = false;
        rearm(ep, t);
        return false;
    }

    if e & EPOLLOUT != 0 && t.want_out {
        while !t.to_srv.is_empty() {
            let r = unsafe { send(t.fd, t.to_srv.as_ptr() as *const c_void, t.to_srv.len(), MSG_NOSIGNAL) };
            if r > 0 {
                t.to_srv.drain(..r as usize);
            } else if r < 0 && errno() == EAGAIN {
                break;
            } else {
                emit_tcp(tun, tx, mtu, k, t.our_seq, t.app_seq, RST | ACK, 0, None, &[]);
                return true;
            }
        }
        if t.to_srv.is_empty() {
            t.want_out = false;
            if t.app_fin && !t.shut {
                unsafe { shutdown(t.fd, SHUT_WR) };
                t.shut = true;
            }
            rearm(ep, t);
        }
        emit_tcp(tun, tx, mtu, k, t.our_seq, t.app_seq, ACK, win_of(t), None, &[]); // עדכון חלון
    }

    if e & (EPOLLIN | EPOLLHUP | EPOLLERR | EPOLLRDHUP) != 0 && !t.paused && !t.srv_fin {
        for _ in 0..16 {
            let a = allow(t);
            if a == 0 {
                t.paused = true; // ממשיכים כשה-ACK הבא של האפליקציה יפתח חלון
                rearm(ep, t);
                break;
            }
            let r = unsafe { recv(t.fd, scratch.as_mut_ptr() as *mut c_void, a, 0) };
            if r > 0 {
                let n = r as usize;
                emit_tcp(tun, tx, mtu, k, t.our_seq, t.app_seq, ACK | PSH, win_of(t), None, &scratch[..n]);
                t.our_seq = t.our_seq.wrapping_add(n as u32);
            } else if r == 0 {
                emit_tcp(tun, tx, mtu, k, t.our_seq, t.app_seq, FIN | ACK, win_of(t), None, &[]);
                t.our_seq = t.our_seq.wrapping_add(1);
                t.srv_fin = true;
                rearm(ep, t);
                break;
            } else if errno() == EAGAIN {
                break;
            } else {
                emit_tcp(tun, tx, mtu, k, t.our_seq, t.app_seq, RST | ACK, 0, None, &[]);
                return true;
            }
        }
    }
    false
}
