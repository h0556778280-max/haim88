//! בדיקות אינטגרציה: TUN מדומה (socketpair של datagrams) מול שרתים אמיתיים על 127.0.0.1.

use fwcore::dns;
use fwcore::engine::{Engine, Flow, Host};
use fwcore::packet::*;
use fwcore::policy::{Policy, Shared};
use fwcore::sys;
use std::sync::Arc;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, UdpSocket};
use std::os::raw::c_void;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixDatagram;
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// ה-uid שמוחזר לכל זרם: 10 אלא אם הפורט הוא block_port, אז 11.
/// המדיניות בבדיקות קובעת: 10 מותר, 11 אסור.
struct TestHost {
    block_port: Option<u16>,
    uid: i32,
}

impl Host for TestHost {
    fn protect(&mut self, _fd: i32) -> bool {
        true
    }
    fn uid_of(&mut self, f: &Flow) -> i32 {
        if Some(f.dport) == self.block_port {
            11
        } else {
            self.uid
        }
    }
}

fn host(block_port: Option<u16>) -> TestHost {
    TestHost { block_port, uid: 10 }
}

struct Rig {
    tun: UnixDatagram,
    stop_fd: i32,
    shared: Arc<Shared>,
    handle: Option<JoinHandle<()>>,
}

const BASE_POLICY: &str = "DEFAULT A\nAPP 10 A\nAPP 11 B\n";

impl Rig {
    fn new(host: TestHost) -> Rig {
        Rig::with(host, BASE_POLICY, 1, None)
    }

    /// policy: טקסט מדיניות; net: 0 אין, 1 ווייפי, 2 סים; dns_port: פורט DNS שמסוננים.
    fn with(host: TestHost, policy: &str, net: u8, dns_port: Option<u16>) -> Rig {
        let (a, b) = UnixDatagram::pair().unwrap();
        b.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let fd = a.as_raw_fd();
        let shared = Shared::new();
        shared.set_policy(Policy::parse(policy));
        shared.set_net(net, false);
        let mut engine = Engine::new(host, fd, 1500, shared.clone()).unwrap();
        if let Some(p) = dns_port {
            engine.set_dns_port(p);
        }
        let stop_fd = engine.stop_fd();
        let handle = thread::spawn(move || {
            let _keep = a;
            engine.run();
        });
        Rig { tun: b, stop_fd, shared, handle: Some(handle) }
    }

    fn set_policy(&self, text: &str) {
        self.shared.set_policy(Policy::parse(text));
    }

    fn set_net(&self, kind: u8, trusted: bool) {
        self.shared.set_net(kind, trusted);
    }

    /// true אם לא הגיעה שום חבילה מהמנוע בתוך זמן קצר.
    fn silent(&self) -> bool {
        self.tun.set_read_timeout(Some(Duration::from_millis(400))).unwrap();
        let mut b = [0u8; 64];
        let r = self.tun.recv(&mut b).is_err();
        self.tun.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        r
    }

    fn send(&self, pkt: &[u8]) {
        self.tun.send(pkt).unwrap();
    }

    fn recv(&self) -> (Vec<u8>, Parsed) {
        let mut buf = vec![0u8; 65536];
        let n = self.tun.recv(&mut buf).expect("timeout waiting for packet from engine");
        buf.truncate(n);
        assert!(verify(&buf), "bad checksum in packet from engine");
        let p = parse(&buf).expect("unparseable packet from engine");
        (buf, p)
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let one: u64 = 1;
        unsafe {
            sys::write(self.stop_fd, &one as *const u64 as *const c_void, 8);
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

const CLIENT: &str = "10.0.0.2";
const LOCAL: &str = "127.0.0.1";

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

#[test]
fn udp_echo_roundtrip() {
    let echo = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = echo.local_addr().unwrap().port();
    thread::spawn(move || {
        let mut b = [0u8; 2048];
        if let Ok((n, from)) = echo.recv_from(&mut b) {
            let _ = echo.send_to(&b[..n], from);
        }
    });

    let rig = Rig::new(host(None));
    let mut v = Vec::new();
    build_udp(&mut v, ip(CLIENT), 40000, ip(LOCAL), port, b"ping");
    rig.send(&v);

    let (buf, p) = rig.recv();
    assert_eq!(p.key.proto, UDP);
    assert_eq!(p.key.sport, port);
    assert_eq!(p.key.dport, 40000);
    assert_eq!(&buf[p.payload_off..p.payload_off + p.payload_len], b"ping");
}

#[test]
fn udp_blocked_gets_no_reply() {
    let echo = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = echo.local_addr().unwrap().port();
    echo.set_read_timeout(Some(Duration::from_millis(500))).unwrap();

    let rig = Rig::new(host(Some(port)));
    rig.tun.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
    let mut v = Vec::new();
    build_udp(&mut v, ip(CLIENT), 40001, ip(LOCAL), port, b"nope");
    rig.send(&v);

    let mut b = [0u8; 64];
    assert!(echo.recv_from(&mut b).is_err(), "blocked UDP reached the server");
    let mut r = [0u8; 64];
    assert!(rig.tun.recv(&mut r).is_err(), "blocked UDP produced a reply");
}

#[test]
fn tcp_handshake_data_and_close() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        if let Some(Ok(mut s)) = listener.incoming().next() {
            let mut buf = [0u8; 1024];
            loop {
                match s.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if s.write_all(&buf[..n]).is_err() {
                            break;
                        }
                    }
                }
            }
        }
    });

    let rig = Rig::new(host(None));
    let (c, s) = (ip(CLIENT), ip(LOCAL));
    let mut v = Vec::new();

    // SYN
    build_tcp(&mut v, c, 50000, s, port, 1000, 0, SYN, 65535, Some(1460), &[]);
    rig.send(&v);
    let (_, synack) = rig.recv();
    assert_eq!(synack.flags & (SYN | ACK), SYN | ACK);
    assert_eq!(synack.ack, 1001);
    let isn = synack.seq;

    // ACK
    build_tcp(&mut v, c, 50000, s, port, 1001, isn.wrapping_add(1), ACK, 65535, None, &[]);
    rig.send(&v);

    // נתונים
    build_tcp(&mut v, c, 50000, s, port, 1001, isn.wrapping_add(1), ACK | PSH, 65535, None, b"hello");
    rig.send(&v);

    let mut got_ack = false;
    let mut echoed = Vec::new();
    for _ in 0..4 {
        let (buf, p) = rig.recv();
        if p.payload_len > 0 {
            echoed.extend_from_slice(&buf[p.payload_off..p.payload_off + p.payload_len]);
        } else if p.ack == 1006 {
            got_ack = true;
        }
        if got_ack && echoed == b"hello" {
            break;
        }
    }
    assert!(got_ack, "engine did not ACK the data");
    assert_eq!(echoed, b"hello");

    // FIN מהאפליקציה
    let next = isn.wrapping_add(1).wrapping_add(5);
    build_tcp(&mut v, c, 50000, s, port, 1006, next, ACK | FIN, 65535, None, &[]);
    rig.send(&v);

    let mut saw_fin = false;
    for _ in 0..4 {
        let (_, p) = rig.recv();
        if p.flags & FIN != 0 {
            saw_fin = true;
            break;
        }
    }
    assert!(saw_fin, "engine did not propagate server close as FIN");
}

#[test]
fn tcp_blocked_gets_rst() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();

    let rig = Rig::new(host(Some(port)));
    let mut v = Vec::new();
    build_tcp(&mut v, ip(CLIENT), 50001, ip(LOCAL), port, 7000, 0, SYN, 65535, None, &[]);
    rig.send(&v);

    let (_, p) = rig.recv();
    assert_ne!(p.flags & RST, 0);
    assert_eq!(p.ack, 7001);
    thread::sleep(Duration::from_millis(200));
    assert!(listener.accept().is_err(), "blocked TCP reached the server");
}

#[test]
fn tcp_refused_gets_rst() {
    // פורט סגור: נפתח ונסגור listener כדי לקבל פורט שאף אחד לא מאזין עליו
    let port = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let rig = Rig::new(host(None));
    let mut v = Vec::new();
    build_tcp(&mut v, ip(CLIENT), 50002, ip(LOCAL), port, 9000, 0, SYN, 65535, None, &[]);
    rig.send(&v);
    let (_, p) = rig.recv();
    assert_ne!(p.flags & RST, 0);
}

#[test]
fn stray_ack_gets_rst() {
    let rig = Rig::new(host(None));
    let mut v = Vec::new();
    build_tcp(&mut v, ip(CLIENT), 50003, ip(LOCAL), 9, 1, 12345, ACK, 100, None, b"x");
    rig.send(&v);
    let (_, p) = rig.recv();
    assert_ne!(p.flags & RST, 0);
    assert_eq!(p.seq, 12345);
}

// ------------------------------------------------------------------ כללים: רשת, רשימות, DNS

/// שרת הד UDP שעונה לכל חבילה. מחזיר את הפורט.
fn spawn_udp_echo() -> u16 {
    let echo = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = echo.local_addr().unwrap().port();
    thread::spawn(move || {
        let mut b = [0u8; 2048];
        while let Ok((n, from)) = echo.recv_from(&mut b) {
            let _ = echo.send_to(&b[..n], from);
        }
    });
    port
}

fn udp_ping(rig: &Rig, sport: u16, port: u16) -> bool {
    let mut v = Vec::new();
    build_udp(&mut v, ip(CLIENT), sport, ip(LOCAL), port, b"ping");
    rig.send(&v);
    if rig.silent() {
        return false;
    }
    true
}

#[test]
fn wifi_only_rule_follows_network() {
    let port = spawn_udp_echo();
    let rig = Rig::with(host(None), "APP 10 R 1 N\n", 2, None); // סים
    assert!(!udp_ping(&rig, 41000, port), "wifi-only app got through on cellular");
    rig.set_net(1, false); // עוברים לווייפי
    thread::sleep(Duration::from_millis(100));
    // השתיקה נבדקת ב-silent() שצורכת חבילה אם יש; כאן נשלח שוב ונקרא ישירות
    let mut v = Vec::new();
    build_udp(&mut v, ip(CLIENT), 41001, ip(LOCAL), port, b"ping");
    rig.send(&v);
    let (buf, p) = rig.recv();
    assert_eq!(&buf[p.payload_off..p.payload_off + p.payload_len], b"ping");
}

#[test]
fn cell_only_rule_blocks_wifi() {
    let port = spawn_udp_echo();
    let rig = Rig::with(host(None), "APP 10 R 2 N\n", 1, None); // ווייפי
    assert!(!udp_ping(&rig, 41002, port));
    rig.set_net(2, false);
    thread::sleep(Duration::from_millis(100));
    let mut v = Vec::new();
    build_udp(&mut v, ip(CLIENT), 41003, ip(LOCAL), port, b"ping");
    rig.send(&v);
    let (_, p) = rig.recv();
    assert_eq!(p.key.proto, UDP);
}

#[test]
fn trusted_only_rule() {
    let port = spawn_udp_echo();
    let rig = Rig::with(host(None), "APP 10 R 7 N\n", 1, None); // ווייפי לא מהימן
    assert!(!udp_ping(&rig, 41004, port), "untrusted network let through");
    rig.set_net(1, true); // הרשת סומנה כמהימנה
    thread::sleep(Duration::from_millis(100));
    let mut v = Vec::new();
    build_udp(&mut v, ip(CLIENT), 41005, ip(LOCAL), port, b"ping");
    rig.send(&v);
    let (_, p) = rig.recv();
    assert_eq!(p.key.proto, UDP);
}

#[test]
fn ip_blacklist_blocks_listed_only() {
    let port = spawn_udp_echo();
    // היעד 127.0.0.1 ברשימה השחורה (בתוך CIDR)
    let rig = Rig::with(host(None), "APP 10 R 3 B\nENT 10 127.0.0.0/8\n", 1, None);
    assert!(!udp_ping(&rig, 41006, port));
    // רשימה שחורה אחרת: היעד לא ברשימה ולכן מותר
    let rig2 = Rig::with(host(None), "APP 10 R 3 B\nENT 10 10.9.9.9\n", 1, None);
    let mut v = Vec::new();
    build_udp(&mut v, ip(CLIENT), 41007, ip(LOCAL), port, b"ping");
    rig2.send(&v);
    let (_, p) = rig2.recv();
    assert_eq!(p.key.proto, UDP);
}

#[test]
fn ip_whitelist_allows_listed_only() {
    let port = spawn_udp_echo();
    let rig = Rig::with(host(None), "APP 10 R 3 W\nENT 10 127.0.0.1\n", 1, None);
    let mut v = Vec::new();
    build_udp(&mut v, ip(CLIENT), 41008, ip(LOCAL), port, b"ping");
    rig.send(&v);
    let (_, p) = rig.recv();
    assert_eq!(p.key.proto, UDP);
    let rig2 = Rig::with(host(None), "APP 10 R 3 W\nENT 10 8.8.8.8\n", 1, None);
    assert!(!udp_ping(&rig2, 41009, port), "non-whitelisted destination reached");
}

/// שרת DNS מדומה: עונה לכל שאילתה בכתובת 127.0.0.1, ומדווח על השמות שהגיעו אליו.
fn spawn_dns() -> (u16, std::sync::mpsc::Receiver<String>) {
    let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = srv.local_addr().unwrap().port();
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let mut b = [0u8; 512];
        while let Ok((n, from)) = srv.recv_from(&mut b) {
            if let Some((name, _)) = dns::parse_query(&b[..n]) {
                let _ = tx.send(name);
            }
            let r = dns::build_a_response(&b[..n], "127.0.0.1".parse().unwrap(), 60);
            let _ = srv.send_to(&r, from);
        }
    });
    (port, rx)
}

fn dns_ask(rig: &Rig, sport: u16, dns_port: u16, name: &str) -> Parsed {
    let q = dns::build_query(name, 1);
    let mut v = Vec::new();
    build_udp(&mut v, ip(CLIENT), sport, ip(LOCAL), dns_port, &q);
    rig.send(&v);
    rig.recv().1
}

#[test]
fn dns_domain_blacklist_returns_nxdomain() {
    let (dport, seen) = spawn_dns();
    let rig = Rig::with(
        host(None),
        "APP 10 R 3 B\nENT 10 ads.example.com\n",
        1,
        Some(dport),
    );
    // שם חסום (גם תת-דומיין): מקבלים NXDOMAIN מקומי והשרת לא רואה כלום
    let q = dns::build_query("x.ads.example.com", 1);
    let mut v = Vec::new();
    build_udp(&mut v, ip(CLIENT), 42000, ip(LOCAL), dport, &q);
    rig.send(&v);
    let (buf, p) = rig.recv();
    assert_eq!(buf[p.payload_off + 3] & 0x0F, 3, "expected NXDOMAIN");
    assert!(seen.recv_timeout(Duration::from_millis(300)).is_err(), "blocked name reached the DNS server");

    // שם מותר: עובר לשרת וחוזרת תשובה אמיתית
    let q = dns::build_query("good.test", 1);
    build_udp(&mut v, ip(CLIENT), 42001, ip(LOCAL), dport, &q);
    rig.send(&v);
    let (buf, p) = rig.recv();
    assert_eq!(buf[p.payload_off + 3] & 0x0F, 0);
    assert_eq!(seen.recv_timeout(Duration::from_secs(2)).unwrap(), "good.test");
}

#[test]
fn domain_whitelist_learns_resolved_address() {
    let (dport, _seen) = spawn_dns();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let tport = listener.local_addr().unwrap().port();
    let rig = Rig::with(host(None), "APP 10 R 3 W\nENT 10 good.test\n", 1, Some(dport));
    let mut v = Vec::new();

    // לפני פתרון השם: היעד 127.0.0.1 עוד לא מותר
    build_tcp(&mut v, ip(CLIENT), 52000, ip(LOCAL), tport, 100, 0, SYN, 65535, None, &[]);
    rig.send(&v);
    let (_, p) = rig.recv();
    assert_ne!(p.flags & RST, 0, "unresolved destination was allowed");

    // שם לא ברשימה: NXDOMAIN
    let p = dns_ask(&rig, 42002, dport, "evil.test");
    assert!(p.payload_len > 0);

    // שם מותר: התשובה (127.0.0.1) נלמדת, ואז היעד מותר
    let p = dns_ask(&rig, 42003, dport, "good.test");
    assert!(p.payload_len > 0);
    build_tcp(&mut v, ip(CLIENT), 52001, ip(LOCAL), tport, 200, 0, SYN, 65535, None, &[]);
    rig.send(&v);
    let (_, p) = rig.recv();
    assert_eq!(p.flags & (SYN | ACK), SYN | ACK, "resolved destination was not allowed");
}

#[test]
fn tcp_dns_blocked_when_domain_filtering() {
    let (dport, _seen) = spawn_dns();
    let rig = Rig::with(host(None), "APP 10 R 3 B\nENT 10 ads.example.com\n", 1, Some(dport));
    let mut v = Vec::new();
    build_tcp(&mut v, ip(CLIENT), 52002, ip(LOCAL), dport, 1, 0, SYN, 65535, None, &[]);
    rig.send(&v);
    let (_, p) = rig.recv();
    assert_ne!(p.flags & RST, 0, "DNS-over-TCP bypass was allowed");
}

#[test]
fn live_policy_change_resets_open_tcp() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        if let Some(Ok(s)) = listener.incoming().next() {
            thread::sleep(Duration::from_secs(5));
            drop(s);
        }
    });
    let rig = Rig::new(host(None));
    let mut v = Vec::new();
    build_tcp(&mut v, ip(CLIENT), 52003, ip(LOCAL), port, 1000, 0, SYN, 65535, Some(1460), &[]);
    rig.send(&v);
    let (_, sa) = rig.recv();
    assert_eq!(sa.flags & (SYN | ACK), SYN | ACK);

    // המשתמש חוסם את האפליקציה בזמן שהחיבור פתוח
    rig.set_policy("DEFAULT A\nAPP 10 B\n");
    let (_, p) = rig.recv();
    assert_ne!(p.flags & RST, 0, "open connection survived a block");
}

#[test]
fn unknown_uid_follows_default() {
    let port = spawn_udp_echo();
    let h = TestHost { block_port: None, uid: -1 };
    let rig = Rig::with(h, "DEFAULT B\n", 1, None);
    assert!(!udp_ping(&rig, 41010, port));
}
