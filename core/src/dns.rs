//! ניתוח מינימלי של DNS מעל UDP: שאילתה (שם), תשובה (כתובות), ובניית NXDOMAIN.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

/// מדלג על שם (תוויות או מצביע דחיסה) ומחזיר את ההיסט שאחריו.
fn skip_name(p: &[u8], mut off: usize) -> Option<usize> {
    loop {
        let l = *p.get(off)? as usize;
        if l == 0 {
            return Some(off + 1);
        }
        if l & 0xC0 == 0xC0 {
            return if off + 2 <= p.len() { Some(off + 2) } else { None };
        }
        if l & 0xC0 != 0 {
            return None;
        }
        off += 1 + l;
    }
}

/// קורא שם משאלה (ללא דחיסה), באותיות קטנות.
fn read_qname(p: &[u8], mut off: usize) -> Option<(String, usize)> {
    let mut s = String::new();
    loop {
        let l = *p.get(off)? as usize;
        if l == 0 {
            return Some((s, off + 1));
        }
        if l & 0xC0 != 0 {
            return None;
        }
        let label = p.get(off + 1..off + 1 + l)?;
        if !s.is_empty() {
            s.push('.');
        }
        for &b in label {
            s.push((b as char).to_ascii_lowercase());
        }
        if s.len() > 253 {
            return None;
        }
        off += 1 + l;
    }
}

/// שאילתה רגילה: מחזיר (שם, סוג). None לכל מה שאינו שאילתה תקינה.
pub fn parse_query(p: &[u8]) -> Option<(String, u16)> {
    if p.len() < 12 || be16(&p[2..4]) & 0x8000 != 0 || be16(&p[4..6]) == 0 {
        return None;
    }
    let (name, off) = read_qname(p, 12)?;
    let qtype = be16(p.get(off..off + 2)?);
    Some((name, qtype))
}

/// תשובת NXDOMAIN לשאילתה הזו (כותרת + השאלה בלבד).
pub fn nxdomain(q: &[u8]) -> Option<Vec<u8>> {
    if q.len() < 12 {
        return None;
    }
    let end = skip_name(q, 12)? + 4;
    if end > q.len() {
        return None;
    }
    let mut r = q[..end].to_vec();
    r[2] = 0x80 | (q[2] & 0x01); // QR=1, RD כמו בשאילתה
    r[3] = 0x80 | 3; // RA=1, RCODE=NXDOMAIN
    r[4..6].copy_from_slice(&[0, 1]);
    r[6..12].copy_from_slice(&[0; 6]);
    Some(r)
}

/// כתובות A/AAAA מתשובה, עם TTL בשניות.
pub fn parse_answers(p: &[u8]) -> Vec<(IpAddr, u32)> {
    fn inner(p: &[u8]) -> Option<Vec<(IpAddr, u32)>> {
        if p.len() < 12 || be16(&p[2..4]) & 0x8000 == 0 || p[3] & 0x0F != 0 {
            return None;
        }
        let qd = be16(&p[4..6]);
        let an = be16(&p[6..8]).min(64);
        let mut off = 12;
        for _ in 0..qd {
            off = skip_name(p, off)? + 4;
        }
        let mut out = Vec::new();
        for _ in 0..an {
            off = skip_name(p, off)?;
            let h = p.get(off..off + 10)?;
            let ty = be16(&h[0..2]);
            let ttl = u32::from_be_bytes([h[4], h[5], h[6], h[7]]);
            let rdlen = be16(&h[8..10]) as usize;
            off += 10;
            let rd = p.get(off..off + rdlen)?;
            match (ty, rdlen) {
                (1, 4) => out.push((IpAddr::V4(Ipv4Addr::new(rd[0], rd[1], rd[2], rd[3])), ttl)),
                (28, 16) => {
                    let mut b = [0u8; 16];
                    b.copy_from_slice(rd);
                    out.push((IpAddr::V6(Ipv6Addr::from(b)), ttl));
                }
                _ => {}
            }
            off += rdlen;
        }
        Some(out)
    }
    inner(p).unwrap_or_default()
}

/// בונה שאילתת DNS (לבדיקות וכלי עזר).
pub fn build_query(name: &str, qtype: u16) -> Vec<u8> {
    let mut v = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        v.push(label.len() as u8);
        v.extend_from_slice(label.as_bytes());
    }
    v.push(0);
    v.extend_from_slice(&qtype.to_be_bytes());
    v.extend_from_slice(&[0, 1]);
    v
}

/// תשובת A בודדת לשאילתה (לשימוש בבדיקות; הכתובת מכוסה במצביע דחיסה לשם).
pub fn build_a_response(query: &[u8], ip: Ipv4Addr, ttl: u32) -> Vec<u8> {
    let end = skip_name(query, 12).unwrap() + 4;
    let mut r = query[..end].to_vec();
    r[2] = 0x81;
    r[3] = 0x80;
    r[6..8].copy_from_slice(&[0, 1]);
    r.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1]);
    r.extend_from_slice(&ttl.to_be_bytes());
    r.extend_from_slice(&[0, 4]);
    r.extend_from_slice(&ip.octets());
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_roundtrip() {
        let q = build_query("Ads.Example.COM", 1);
        assert_eq!(parse_query(&q), Some(("ads.example.com".to_string(), 1)));
        let nx = nxdomain(&q).unwrap();
        assert_eq!(nx[3] & 0x0F, 3);
        assert_eq!(be16(&nx[6..8]), 0);
        assert!(parse_query(&nx).is_none()); // זו תשובה, לא שאילתה
    }

    #[test]
    fn answers_parse() {
        let q = build_query("good.test", 1);
        let r = build_a_response(&q, Ipv4Addr::new(1, 2, 3, 4), 120);
        let a = parse_answers(&r);
        assert_eq!(a, vec![(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 120)]);
    }

    #[test]
    fn garbage_is_safe() {
        assert!(parse_query(&[]).is_none());
        assert!(parse_query(&[0u8; 12]).is_none());
        assert!(nxdomain(&[0u8; 5]).is_none());
        assert!(parse_answers(&[0xFF; 40]).is_empty());
        let mut q = build_query("a.b", 1);
        q.truncate(14);
        assert!(parse_query(&q).is_none());
    }
}
