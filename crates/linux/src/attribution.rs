//! Dedicated processes registered by the operator, never by policy.
use super::*;
use bastion_core::{Application, Identity};
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader};
type Stamp = (u64, u64, i64, i64, u32, String, PathBuf);
pub struct Registration {
    identity: Identity,
    stamp: Stamp,
}
fn stamp(pid: u32) -> Option<Stamp> {
    let root = format!("/proc/{pid}");
    if fs::read_link(format!("{root}/ns/net")).ok()? != fs::read_link("/proc/self/ns/net").ok()? {
        return None;
    }
    let exe = format!("{root}/exe");
    let m = fs::metadata(&exe).ok()?;
    let stat = fs::read_to_string(format!("{root}/stat")).ok()?;
    Some((
        m.dev(),
        m.ino(),
        m.ctime(),
        m.ctime_nsec(),
        fs::metadata(root).ok()?.uid(),
        stat.rsplit_once(')')?.1.split_whitespace().nth(19)?.into(),
        fs::read_link(exe).ok()?,
    ))
}
pub fn registered() -> Vec<Registration> {
    std::env::var("BASTION_APP_PIDS")
        .unwrap_or_default()
        .split(',')
        .take(32)
        .filter_map(|s| {
            let pid = s.parse().ok()?;
            let before = stamp(pid)?;
            let path = before.6.to_str()?.to_owned();
            let mut file = fs::File::open(format!("/proc/{pid}/exe")).ok()?;
            if file.metadata().ok()?.len() > 128 * 1024 * 1024 {
                return None;
            }
            let mut hash = Sha256::new();
            io::copy(&mut file, &mut hash).ok()?;
            let application = Application {
                path,
                uid: before.4,
                sha256: format!("{:x}", hash.finalize()),
            };
            (before == stamp(pid)? && application.valid()).then_some(Registration {
                identity: Identity { pid, application },
                stamp: before,
            })
        })
        .collect()
}
fn socket_inode(table: &str, local: &str, remote: &str) -> Option<(String, u32)> {
    let mut hit = None;
    for (n, line) in BufReader::new(fs::File::open(table).ok()?)
        .lines()
        .skip(1)
        .enumerate()
    {
        if n >= 4096 {
            return None;
        }
        let line = line.ok()?;
        let v: Vec<_> = line.split_whitespace().collect();
        if *v.get(1)? == local && *v.get(2)? == remote {
            if hit.is_some() || *v.get(9)? == "0" {
                return None;
            }
            hit = Some((format!("socket:[{}]", v[9]), v[7].parse().ok()?));
        }
    }
    hit
}
pub fn lookup(reg: &[Registration], b: &[u8], dir: Direction) -> Option<Identity> {
    if reg.is_empty() || dir != Direction::Outbound || b.len() < 20 {
        return None;
    }
    let table = match b[9] {
        6 => "/proc/self/net/tcp",
        17 => "/proc/self/net/udp",
        _ => return None,
    };
    let off = usize::from(b[0] & 15) * 4;
    let endpoint = |i, j| {
        Some(format!(
            "{:08X}:{:04X}",
            u32::from_le_bytes(b.get(i..i + 4)?.try_into().ok()?),
            u16::from_be_bytes(b.get(j..j + 2)?.try_into().ok()?)
        ))
    };
    let local = endpoint(12, off)?;
    let remote = endpoint(16, off + 2)?;
    let key = socket_inode(table, &local, &remote)?;
    let mut hit = None;
    for r in reg {
        let pid = r.identity.pid;
        if r.identity.application.uid != key.1 || stamp(pid).as_ref() != Some(&r.stamp) {
            continue;
        }
        for (i, fd) in fs::read_dir(format!("/proc/{pid}/fd")).ok()?.enumerate() {
            if i >= 512 {
                return None;
            }
            if fs::read_link(fd.ok()?.path()).ok()?.to_str()? == key.0 {
                if hit.is_some() || stamp(pid)? != r.stamp {
                    return None;
                }
                hit = Some(r.identity.clone());
            }
        }
    }
    hit.filter(|_| socket_inode(table, &local, &remote).as_ref() == Some(&key))
}
