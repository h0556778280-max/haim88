//! ניתוח ובניית חבילות IPv4/IPv6 + TCP/UDP (כולל checksum).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const TCP: u8 = 6;
pub const UDP: u8 = 17;
pub const FIN: u8 = 0x01;
pub const SYN: u8 = 0x02;
pub const RST: u8 = 0x04;
pub const PSH: u8 = 0x08;
pub const ACK: u8 = 0x10;

/// מזהה זרם, מנקודת המבט של האפליקציה (src = האפליקציה במכשיר).
#[derive(Hash, PartialEq, Eq, Clone, Copy, Debug)]
pub struct Key {
    pub proto: u8,
    pub src: IpAddr,
    pub sport: u16,
    pub dst: IpAddr,
    pub dport: u16,
}

#[derive(Debug)]
pub struct Parsed {
    pub key: Key,
    pub payload_off: usize,
    pub payload_len: usize,
    pub flags: u8,
    pub seq: u32,
    pub ack: u32,
    pub window: u16,
}

fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}
fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

/// מנתח חבילת IP. מחזיר None לכל מה שלא נתמך (ICMP, קטעים מפוצלים, extension headers).
pub fn parse(p: &[u8]) -> Option<Parsed> {
    if p.is_empty() {
        return None;
    }
    let (proto, src, dst, l4_off, l4_end) = match p[0] >> 4 {
        4 => {
            if p.len() < 20 {
                return None;
            }
            let ihl = ((p[0] & 0x0F) as usize) * 4;
            if ihl < 20 {
                return None;
            }
            let total = be16(&p[2..4]) as usize;
            if total < ihl || total > p.len() {
                return None;
            }
            if be16(&p[6..8]) & 0x3FFF != 0 {
                return None; // קטע מפוצל
            }
            let s = Ipv4Addr::new(p[12], p[13], p[14], p[15]);
            let d = Ipv4Addr::new(p[16], p[17], p[18], p[19]);
            (p[9], IpAddr::V4(s), IpAddr::V4(d), ihl, total)
        }
        6 => {
            if p.len() < 40 {
                return None;
            }
            let total = 40 + be16(&p[4..6]) as usize;
            if total > p.len() {
                return None;
            }
            let mut s = [0u8; 16];
            let mut d = [0u8; 16];
            s.copy_from_slice(&p[8..24]);
            d.copy_from_slice(&p[24..40]);
            (p[6], IpAddr::V6(Ipv6Addr::from(s)), IpAddr::V6(Ipv6Addr::from(d)), 40, total)
        }
        _ => return None,
    };
    let l4 = &p[l4_off..l4_end];
    match proto {
        TCP => {
            if l4.len() < 20 {
                return None;
            }
            let doff = ((l4[12] >> 4) as usize) * 4;
            if doff < 20 || doff > l4.len() {
                return None;
            }
            Some(Parsed {
                key: Key { proto, src, sport: be16(&l4[0..2]), dst, dport: be16(&l4[2..4]) },
                payload_off: l4_off + doff,
                payload_len: l4.len() - doff,
                flags: l4[13],
                seq: be32(&l4[4..8]),
                ack: be32(&l4[8..12]),
                window: be16(&l4[14..16]),
            })
        }
        UDP => {
            if l4.len() < 8 {
                return None;
            }
            let ulen = be16(&l4[4..6]) as usize;
            if ulen < 8 || ulen > l4.len() {
                return None;
            }
            Some(Parsed {
                key: Key { proto, src, sport: be16(&l4[0..2]), dst, dport: be16(&l4[2..4]) },
                payload_off: l4_off + 8,
                payload_len: ulen - 8,
                flags: 0,
                seq: 0,
                ack: 0,
                window: 0,
            })
        }
        _ => None,
    }
}

fn sum16(mut s: u32, d: &[u8]) -> u32 {
    let mut i = 0;
    while i + 1 < d.len() {
        s += ((d[i] as u32) << 8) | d[i + 1] as u32;
        i += 2;
    }
    if i < d.len() {
        s += (d[i] as u32) << 8;
    }
    s
}

fn fold(mut s: u32) -> u16 {
    while s >> 16 != 0 {
        s = (s & 0xFFFF) + (s >> 16);
    }
    s as u16
}

fn pseudo(src: IpAddr, dst: IpAddr, proto: u8, len: usize) -> u32 {
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let mut x = sum16(0, &s.octets());
            x = sum16(x, &d.octets());
            x + proto as u32 + len as u32
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            let mut x = sum16(0, &s.octets());
            x = sum16(x, &d.octets());
            x + proto as u32 + len as u32
        }
        _ => 0,
    }
}

/// 0 כשהחבילה (כולל שדה ה-checksum) תקינה.
pub fn l4_checksum(src: IpAddr, dst: IpAddr, proto: u8, l4: &[u8]) -> u16 {
    !fold(sum16(pseudo(src, dst, proto, l4.len()), l4))
}

/// בדיקת שלמות מלאה של חבילה (כותרת IPv4 + שכבה 4). לשימוש בבדיקות.
pub fn verify(p: &[u8]) -> bool {
    let parsed = match parse(p) {
        Some(x) => x,
        None => return false,
    };
    let (l4_off, total) = if p[0] >> 4 == 4 {
        let ihl = ((p[0] & 0x0F) as usize) * 4;
        if fold(sum16(0, &p[..ihl])) != 0xFFFF {
            return false;
        }
        (ihl, be16(&p[2..4]) as usize)
    } else {
        (40, 40 + be16(&p[4..6]) as usize)
    };
    l4_checksum(parsed.key.src, parsed.key.dst, parsed.key.proto, &p[l4_off..total]) == 0
}

fn ip_header(out: &mut Vec<u8>, src: IpAddr, dst: IpAddr, proto: u8, l4_len: usize) {
    out.clear();
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            out.extend_from_slice(&[0x45, 0]);
            out.extend_from_slice(&((20 + l4_len) as u16).to_be_bytes());
            out.extend_from_slice(&[0, 0, 0x40, 0, 64, proto, 0, 0]);
            out.extend_from_slice(&s.octets());
            out.extend_from_slice(&d.octets());
            let c = !fold(sum16(0, &out[0..20]));
            out[10..12].copy_from_slice(&c.to_be_bytes());
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            out.extend_from_slice(&[0x60, 0, 0, 0]);
            out.extend_from_slice(&(l4_len as u16).to_be_bytes());
            out.push(proto);
            out.push(64);
            out.extend_from_slice(&s.octets());
            out.extend_from_slice(&d.octets());
        }
        _ => {} // משפחות כתובת שונות: out נשאר ריק, והמתקשר מדלג
    }
}

#[allow(clippy::too_many_arguments)]
pub fn build_tcp(
    out: &mut Vec<u8>,
    src: IpAddr,
    sport: u16,
    dst: IpAddr,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    win: u16,
    mss: Option<u16>,
    payload: &[u8],
) {
    let hl = 20 + if mss.is_some() { 4 } else { 0 };
    ip_header(out, src, dst, TCP, hl + payload.len());
    if out.is_empty() {
        return;
    }
    let base = out.len();
    out.extend_from_slice(&sport.to_be_bytes());
    out.extend_from_slice(&dport.to_be_bytes());
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&ack.to_be_bytes());
    out.push(((hl / 4) as u8) << 4);
    out.push(flags);
    out.extend_from_slice(&win.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]); // checksum + urgent
    if let Some(m) = mss {
        out.extend_from_slice(&[2, 4]);
        out.extend_from_slice(&m.to_be_bytes());
    }
    out.extend_from_slice(payload);
    let c = l4_checksum(src, dst, TCP, &out[base..]);
    out[base + 16..base + 18].copy_from_slice(&c.to_be_bytes());
}

pub fn build_udp(out: &mut Vec<u8>, src: IpAddr, sport: u16, dst: IpAddr, dport: u16, payload: &[u8]) {
    let l4_len = 8 + payload.len();
    ip_header(out, src, dst, UDP, l4_len);
    if out.is_empty() {
        return;
    }
    let base = out.len();
    out.extend_from_slice(&sport.to_be_bytes());
    out.extend_from_slice(&dport.to_be_bytes());
    out.extend_from_slice(&(l4_len as u16).to_be_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(payload);
    let mut c = l4_checksum(src, dst, UDP, &out[base..]);
    if c == 0 {
        c = 0xFFFF;
    }
    out[base + 6..base + 8].copy_from_slice(&c.to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_v4_roundtrip() {
        let a: IpAddr = "10.0.0.2".parse().unwrap();
        let b: IpAddr = "93.184.216.34".parse().unwrap();
        let mut v = Vec::new();
        build_tcp(&mut v, a, 40000, b, 443, 1000, 2000, SYN | ACK, 65535, Some(1360), b"abc");
        assert!(verify(&v));
        let p = parse(&v).unwrap();
        assert_eq!(p.key.sport, 40000);
        assert_eq!(p.key.dport, 443);
        assert_eq!(p.seq, 1000);
        assert_eq!(p.ack, 2000);
        assert_eq!(p.flags, SYN | ACK);
        assert_eq!(&v[p.payload_off..p.payload_off + p.payload_len], b"abc");
    }

    #[test]
    fn udp_v6_roundtrip() {
        let a: IpAddr = "fd00::2".parse().unwrap();
        let b: IpAddr = "2606:4700::1111".parse().unwrap();
        let mut v = Vec::new();
        build_udp(&mut v, a, 5353, b, 53, b"hello world");
        assert!(verify(&v));
        let p = parse(&v).unwrap();
        assert_eq!(p.key.proto, UDP);
        assert_eq!(&v[p.payload_off..p.payload_off + p.payload_len], b"hello world");
    }

    #[test]
    fn rejects_fragments_and_garbage() {
        let a: IpAddr = "10.0.0.2".parse().unwrap();
        let b: IpAddr = "1.1.1.1".parse().unwrap();
        let mut v = Vec::new();
        build_udp(&mut v, a, 1, b, 2, b"x");
        v[6] = 0x20; // MF
        assert!(parse(&v).is_none());
        assert!(parse(&[]).is_none());
        assert!(parse(&[0x45, 0, 0]).is_none());
        let mut w = Vec::new();
        build_udp(&mut w, a, 1, b, 2, b"x");
        w[9] = 1; // ICMP
        assert!(parse(&w).is_none());
    }
}
