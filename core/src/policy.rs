//! מדיניות לכל אפליקציה: מותר / אסור / כללים (ווייפי, סים, רשת מהימנה, רשימה לבנה או שחורה).
//!
//! פורמט הטקסט שנשלח מ-Kotlin (שורה לכל פריט):
//!   DEFAULT A|B                         ברירת מחדל לאפליקציות שלא הוגדרו
//!   APP <uid> A | B                     מותרת / אסורה
//!   APP <uid> R <flags> <N|W|B>         כללים. flags: 1=ווייפי 2=סים 4=רק ברשת מהימנה. N/W/B = ללא/לבנה/שחורה
//!   ENT <uid> <ערך>                     ערך ברשימה: IP, CIDR או דומיין (כולל תתי-דומיינים)

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU8, Ordering};
use std::sync::{Arc, RwLock};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NetKind {
    None,
    Wifi,
    Cell,
    Other,
}

impl NetKind {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => NetKind::Wifi,
            2 => NetKind::Cell,
            3 => NetKind::Other,
            _ => NetKind::None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Net {
    pub kind: NetKind,
    pub trusted: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum ListMode {
    #[default]
    None,
    White,
    Black,
}

#[derive(Default, Debug)]
pub struct Rules {
    pub wifi: bool,
    pub cell: bool,
    pub trusted_only: bool,
    pub mode: ListMode,
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
    domains: HashSet<String>,
}

pub enum AppPol {
    Allow,
    Block,
    Rules(Box<Rules>),
}

pub enum Gate<'a> {
    Deny,
    Allow,
    Filter(&'a Rules),
}

enum Entry {
    R4(u32, u32),
    R6(u128, u128),
    Domain(String),
}

fn parse_entry(s: &str) -> Option<Entry> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let (addr, bits) = match s.split_once('/') {
        Some((a, b)) => (a, b.parse::<u32>().ok()),
        None => (s, None),
    };
    if let Ok(ip) = addr.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(a) => {
                let bits = bits.unwrap_or(32);
                if bits > 32 {
                    return None;
                }
                let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
                let lo = u32::from(a) & mask;
                Some(Entry::R4(lo, lo | !mask))
            }
            IpAddr::V6(a) => {
                let bits = bits.unwrap_or(128);
                if bits > 128 {
                    return None;
                }
                let mask = if bits == 0 { 0 } else { u128::MAX << (128 - bits) };
                let lo = u128::from(a) & mask;
                Some(Entry::R6(lo, lo | !mask))
            }
        }
    } else {
        if s.contains('/') {
            return None;
        }
        let d = s.trim_start_matches("*.").trim_start_matches('.').to_ascii_lowercase();
        if d.is_empty() || !d.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_') {
            None
        } else {
            Some(Entry::Domain(d))
        }
    }
}

fn merge<T: Ord + Copy>(v: &mut Vec<(T, T)>) {
    v.sort_unstable();
    let mut out: Vec<(T, T)> = Vec::with_capacity(v.len());
    for &(a, b) in v.iter() {
        match out.last_mut() {
            Some(last) if a <= last.1 => {
                if b > last.1 {
                    last.1 = b;
                }
            }
            _ => out.push((a, b)),
        }
    }
    *v = out;
}

fn in_ranges<T: Ord + Copy>(v: &[(T, T)], x: T) -> bool {
    let i = v.partition_point(|r| r.0 <= x);
    i > 0 && v[i - 1].1 >= x
}

impl Rules {
    fn add(&mut self, e: Entry) {
        match e {
            Entry::R4(a, b) => self.v4.push((a, b)),
            Entry::R6(a, b) => self.v6.push((a, b)),
            Entry::Domain(d) => {
                self.domains.insert(d);
            }
        }
    }

    fn finish(&mut self) {
        merge(&mut self.v4);
        merge(&mut self.v6);
    }

    pub fn has_domains(&self) -> bool {
        !self.domains.is_empty()
    }

    /// חיפוש בינארי בטווחים ממוזגים: O(log n) לכתובת.
    pub fn ip_listed(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(a) => in_ranges(&self.v4, u32::from(a)),
            IpAddr::V6(a) => in_ranges(&self.v6, u128::from(a)),
        }
    }

    /// התאמת דומיין כולל תתי-דומיינים: בודק את השם ואת כל הסיומות שלו (מספר תוויות, לא גודל הרשימה).
    pub fn domain_match(&self, name: &str) -> bool {
        if self.domains.is_empty() {
            return false;
        }
        if self.domains.contains(name) {
            return true;
        }
        for (i, c) in name.char_indices() {
            if c == '.' && self.domains.contains(&name[i + 1..]) {
                return true;
            }
        }
        false
    }

    /// האם מותר לפתור את השם. רשימה לבנה בלי דומיינים לא מגבילה שמות (רק כתובות).
    pub fn dns_allowed(&self, name: &str) -> bool {
        match self.mode {
            ListMode::None => true,
            ListMode::Black => !self.domain_match(name),
            ListMode::White => self.domains.is_empty() || self.domain_match(name),
        }
    }
}

pub struct Policy {
    pub default_allow: bool,
    apps: HashMap<u32, AppPol>,
}

impl Policy {
    pub fn allow_all() -> Self {
        Policy { default_allow: true, apps: HashMap::new() }
    }

    pub fn parse(text: &str) -> Self {
        let mut default_allow = true;
        let mut apps: HashMap<u32, AppPol> = HashMap::new();
        for line in text.lines() {
            let mut it = line.split_whitespace();
            match it.next() {
                Some("DEFAULT") => default_allow = it.next() != Some("B"),
                Some("APP") => {
                    let uid = match it.next().and_then(|s| s.parse::<u32>().ok()) {
                        Some(u) => u,
                        None => continue,
                    };
                    match it.next() {
                        Some("A") => {
                            apps.insert(uid, AppPol::Allow);
                        }
                        Some("B") => {
                            apps.insert(uid, AppPol::Block);
                        }
                        Some("R") => {
                            let flags = it.next().and_then(|s| s.parse::<u32>().ok()).unwrap_or(3);
                            let mode = match it.next() {
                                Some("W") => ListMode::White,
                                Some("B") => ListMode::Black,
                                _ => ListMode::None,
                            };
                            apps.insert(
                                uid,
                                AppPol::Rules(Box::new(Rules {
                                    wifi: flags & 1 != 0,
                                    cell: flags & 2 != 0,
                                    trusted_only: flags & 4 != 0,
                                    mode,
                                    ..Default::default()
                                })),
                            );
                        }
                        _ => {}
                    }
                }
                Some("ENT") => {
                    let uid = it.next().and_then(|s| s.parse::<u32>().ok());
                    let entry = it.next().and_then(parse_entry);
                    if let (Some(uid), Some(e)) = (uid, entry) {
                        if let Some(AppPol::Rules(r)) = apps.get_mut(&uid) {
                            r.add(e);
                        }
                    }
                }
                _ => {}
            }
        }
        for p in apps.values_mut() {
            if let AppPol::Rules(r) = p {
                r.finish();
            }
        }
        Policy { default_allow, apps }
    }

    /// שער ראשון, לפי אפליקציה ורשת בלבד (בלי יעד): מתיר, חוסם, או דורש סינון לפי יעד.
    pub fn gate(&self, uid: i32, net: Net) -> Gate<'_> {
        let ap = if uid >= 0 { self.apps.get(&(uid as u32)) } else { None };
        match ap {
            None => {
                if self.default_allow {
                    Gate::Allow
                } else {
                    Gate::Deny
                }
            }
            Some(AppPol::Allow) => Gate::Allow,
            Some(AppPol::Block) => Gate::Deny,
            Some(AppPol::Rules(r)) => {
                let type_ok = match net.kind {
                    NetKind::Wifi | NetKind::Other => r.wifi,
                    NetKind::Cell => r.cell,
                    NetKind::None => false,
                };
                if !type_ok || (r.trusted_only && !net.trusted) {
                    Gate::Deny
                } else {
                    Gate::Filter(r)
                }
            }
        }
    }

    /// אין כללים לאף אפליקציה: אפשר לדלג על שאילתת ה-uid (חיסכון בקריאת JNI + binder לכל זרם).
    pub fn is_trivial(&self) -> bool {
        self.apps.is_empty()
    }

    pub fn rules(&self, uid: i32) -> Option<&Rules> {
        if uid < 0 {
            return None;
        }
        match self.apps.get(&(uid as u32)) {
            Some(AppPol::Rules(r)) => Some(r),
            _ => None,
        }
    }
}

/// מצב משותף בין Kotlin (שמעדכן מ-threads אחרים) לבין לולאת המנוע.
pub struct Shared {
    policy: RwLock<Arc<Policy>>,
    net_kind: AtomicU8,
    net_trusted: AtomicBool,
    pub(crate) wake_fd: AtomicI32,
}

impl Shared {
    pub fn new() -> Arc<Shared> {
        Arc::new(Shared {
            policy: RwLock::new(Arc::new(Policy::allow_all())),
            net_kind: AtomicU8::new(0),
            net_trusted: AtomicBool::new(false),
            wake_fd: AtomicI32::new(-1),
        })
    }

    pub fn set_policy(&self, p: Policy) {
        *self.policy.write().unwrap() = Arc::new(p);
        self.notify();
    }

    pub fn set_net(&self, kind: u8, trusted: bool) {
        self.net_kind.store(kind, Ordering::SeqCst);
        self.net_trusted.store(trusted, Ordering::SeqCst);
        self.notify();
    }

    pub(crate) fn policy(&self) -> Arc<Policy> {
        self.policy.read().unwrap().clone()
    }

    pub(crate) fn net(&self) -> Net {
        Net {
            kind: NetKind::from_u8(self.net_kind.load(Ordering::SeqCst)),
            trusted: self.net_trusted.load(Ordering::SeqCst),
        }
    }

    /// מעיר את הלולאה (אם רצה) כדי שתעריך מחדש את הזרמים הפתוחים.
    pub fn notify(&self) {
        let fd = self.wake_fd.load(Ordering::SeqCst);
        if fd >= 0 {
            let one: u64 = 1;
            unsafe {
                crate::sys::write(fd, &one as *const u64 as *const std::os::raw::c_void, 8);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(kind: NetKind, trusted: bool) -> Net {
        Net { kind, trusted }
    }

    #[test]
    fn app_levels_and_default() {
        let p = Policy::parse("DEFAULT B\nAPP 10 A\nAPP 11 B\n");
        assert!(matches!(p.gate(10, net(NetKind::Cell, false)), Gate::Allow));
        assert!(matches!(p.gate(11, net(NetKind::Wifi, false)), Gate::Deny));
        assert!(matches!(p.gate(12, net(NetKind::Wifi, false)), Gate::Deny)); // ברירת מחדל: חסום
        assert!(matches!(p.gate(-1, net(NetKind::Wifi, false)), Gate::Deny));
        let q = Policy::parse("DEFAULT A\n");
        assert!(matches!(q.gate(99, net(NetKind::None, false)), Gate::Allow));
    }

    #[test]
    fn network_rules() {
        // ווייפי בלבד
        let p = Policy::parse("APP 5 R 1 N\n");
        assert!(matches!(p.gate(5, net(NetKind::Wifi, false)), Gate::Filter(_)));
        assert!(matches!(p.gate(5, net(NetKind::Cell, false)), Gate::Deny));
        assert!(matches!(p.gate(5, net(NetKind::None, false)), Gate::Deny));
        // סים בלבד
        let p = Policy::parse("APP 5 R 2 N\n");
        assert!(matches!(p.gate(5, net(NetKind::Cell, false)), Gate::Filter(_)));
        assert!(matches!(p.gate(5, net(NetKind::Wifi, false)), Gate::Deny));
        // רק ברשת מהימנה (בשני סוגי החיבור)
        let p = Policy::parse("APP 5 R 7 N\n");
        assert!(matches!(p.gate(5, net(NetKind::Wifi, false)), Gate::Deny));
        assert!(matches!(p.gate(5, net(NetKind::Cell, false)), Gate::Deny));
        assert!(matches!(p.gate(5, net(NetKind::Wifi, true)), Gate::Filter(_)));
        assert!(matches!(p.gate(5, net(NetKind::Cell, true)), Gate::Filter(_)));
    }

    #[test]
    fn ip_lists_ranges_merge() {
        let p = Policy::parse(
            "APP 1 R 3 B\nENT 1 10.0.0.0/8\nENT 1 10.1.0.0/16\nENT 1 192.168.1.5\nENT 1 2001:db8::/32\nENT 1 bad/entry\nENT 1 1.2.3.4/33\n",
        );
        let r = p.rules(1).unwrap();
        assert!(r.ip_listed("10.200.1.1".parse().unwrap()));
        assert!(r.ip_listed("192.168.1.5".parse().unwrap()));
        assert!(!r.ip_listed("192.168.1.6".parse().unwrap()));
        assert!(!r.ip_listed("11.0.0.1".parse().unwrap()));
        assert!(r.ip_listed("2001:db8::1".parse().unwrap()));
        assert!(!r.ip_listed("2001:db9::1".parse().unwrap()));
        assert!(!r.ip_listed("1.2.3.4".parse().unwrap()));
        assert_eq!(r.v4.len(), 2); // 10/8 בלע את 10.1/16
    }

    #[test]
    fn domain_suffix_matching() {
        let p = Policy::parse("APP 1 R 3 B\nENT 1 Ads.Example.com\nENT 1 *.tracker.net\nENT 1 .bad.org\n");
        let r = p.rules(1).unwrap();
        assert!(r.has_domains());
        assert!(r.domain_match("ads.example.com"));
        assert!(r.domain_match("x.y.ads.example.com"));
        assert!(!r.domain_match("example.com"));
        assert!(!r.domain_match("notads.example.com"));
        assert!(r.domain_match("a.tracker.net"));
        assert!(r.domain_match("bad.org"));
        assert!(!r.dns_allowed("sub.bad.org"));
        assert!(r.dns_allowed("good.org"));
    }

    #[test]
    fn whitelist_dns_semantics() {
        let p = Policy::parse("APP 1 R 3 W\nENT 1 good.test\nAPP 2 R 3 W\nENT 2 1.1.1.1\n");
        let r = p.rules(1).unwrap();
        assert!(r.dns_allowed("a.good.test"));
        assert!(!r.dns_allowed("evil.test"));
        // רשימה לבנה של כתובות בלבד: שמות לא מוגבלים
        assert!(p.rules(2).unwrap().dns_allowed("anything.test"));
    }

    #[test]
    fn ent_for_non_rules_app_is_ignored() {
        let p = Policy::parse("APP 3 B\nENT 3 1.1.1.1\nENT 99 1.1.1.1\n");
        assert!(p.rules(3).is_none());
    }
}
