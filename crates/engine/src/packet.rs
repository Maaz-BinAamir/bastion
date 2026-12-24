use bastion_core::{Direction, Protocol};
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

#[derive(Serialize, Deserialize, Debug, Copy, Clone, PartialEq, Eq, Hash, Ord, PartialOrd)]
pub(crate) struct Flow {
    pub dir: Direction,
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub proto: Protocol,
    pub sport: u16,
    pub dport: u16,
}
impl Flow {
    pub fn reverse(self) -> Self {
        let (sport, dport) = if self.proto == Protocol::Icmp {
            (self.sport, self.dport)
        } else {
            (self.dport, self.sport)
        };
        Self {
            dir: self.dir.reverse(),
            src: self.dst,
            dst: self.src,
            sport,
            dport,
            ..self
        }
    }
}
#[derive(Serialize, Deserialize, Debug)]
pub(crate) struct Packet {
    pub flow: Flow,
    pub flags: u8,
    pub kind: u8,
    pub code: u8,
    pub quoted: Option<Flow>,
}
#[derive(Serialize, Deserialize, Debug, PartialEq)]
pub(crate) enum Error {
    Malformed,
    Unsupported,
}
use Error::{Malformed, Unsupported};
fn word(p: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([p[i], p[i + 1]])
}

// A quoted IP datagram in an ICMP error may end after eight transport bytes.
fn headers(p: &[u8], dir: Direction, quoted: bool) -> Result<(Flow, &[u8]), Error> {
    if p.len() < 20 || p[0] >> 4 != 4 {
        return Err(Malformed);
    }
    let h = usize::from(p[0] & 15) * 4;
    let len = usize::from(word(p, 2));
    if h < 20 || len < h || (!quoted && len != p.len()) || p.len() < h || word(p, 6) & 0xbfff != 0 {
        return Err(Malformed);
    }
    let proto = match p[9] {
        6 => Protocol::Tcp,
        17 => Protocol::Udp,
        1 => Protocol::Icmp,
        _ => return Err(Unsupported),
    };
    let data = &p[h..len.min(p.len())];
    if data.len() < 8 {
        return Err(Malformed);
    }
    let (sport, dport) = if proto == Protocol::Icmp {
        (word(data, 4), word(data, 6))
    } else {
        (word(data, 0), word(data, 2))
    };
    let addr = |i: usize| Ipv4Addr::new(p[i], p[i + 1], p[i + 2], p[i + 3]);
    Ok((
        Flow {
            dir,
            src: addr(12),
            dst: addr(16),
            proto,
            sport,
            dport,
        },
        data,
    ))
}
pub(crate) fn parse(p: &[u8], dir: Direction) -> Result<Packet, Error> {
    let (flow, t) = headers(p, dir, false)?;
    let mut out = Packet {
        flow,
        flags: 0,
        kind: 0,
        code: 0,
        quoted: None,
    };
    match flow.proto {
        Protocol::Tcp => {
            if t.len() < 20 || t[12] >> 4 < 5 || usize::from(t[12] >> 4) * 4 > t.len() {
                return Err(Malformed);
            }
            out.flags = t[13];
        }
        Protocol::Udp => {
            if usize::from(word(t, 4)) != t.len() {
                return Err(Malformed);
            }
        }
        Protocol::Icmp => {
            out.kind = t[0];
            out.code = t[1];
            match t[0] {
                0 | 8 if t[1] != 0 => return Err(Malformed),
                3 | 11 | 12 => {
                    let (inner, body) =
                        headers(&t[8..], dir.reverse(), true).map_err(|_| Malformed)?;
                    if inner.src != flow.dst || (inner.proto == Protocol::Icmp && body[0] != 8) {
                        return Err(Malformed);
                    }
                    out.quoted = Some(inner);
                }
                _ => {}
            }
        }
    }
    Ok(out)
}
