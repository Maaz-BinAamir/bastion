use super::*;
use anyhow::anyhow;
use bastion_core::{Action, Facts, analysis, unix_time as now};
use nix::unistd::geteuid;
use rand::{RngCore, rngs::OsRng};
use rusqlite::{Connection, params};
use serde_json::Value as V;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    os::unix::{
        fs::{FileTypeExt, MetadataExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};
mod daemon;
mod investigation;
mod protections;
mod service;
mod web;
pub use daemon::guard;
pub use web::manage;

fn token() -> String {
    let mut b = [0; 32];
    OsRng.fill_bytes(&mut b);
    format!("{:x}", Sha256::digest(b))
}
fn hash(v: &V) -> String {
    format!("{:x}", Sha256::digest(v.to_string()))
}
fn field<'a>(v: &'a V, key: &str) -> Result<&'a str> {
    v[key].as_str().context(format!("invalid {key}"))
}
fn parse(v: &V) -> Result<Policy> {
    Policy::parse(&v.to_string())
}
fn private(dir: &Path) -> Result<fs::File> {
    nix::sys::stat::umask(nix::sys::stat::Mode::from_bits_truncate(0o077));
    fs::create_dir_all(dir)?;
    let m = dir.symlink_metadata()?;
    ensure!(
        m.is_dir() && m.uid() == geteuid().as_raw() && m.mode() & 0o077 == 0,
        "private directory required"
    );
    let f = fs::File::create(dir.join("lock"))?;
    f.try_lock()?;
    Ok(f)
}
fn listen(path: &Path, uid: u32) -> Result<UnixListener> {
    if let Ok(m) = path.symlink_metadata() {
        ensure!(
            m.file_type().is_socket() && UnixStream::connect(path).is_err(),
            "socket busy"
        );
        fs::remove_file(path)?;
    }
    let s = UnixListener::bind(path)?;
    if uid != geteuid().as_raw() {
        nix::unistd::chown(path, Some(uid.into()), None)?;
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(s)
}
fn read(mut s: impl Read, max: u64) -> Result<V> {
    let mut buf = vec![];
    s.by_ref().take(max + 1).read_to_end(&mut buf)?;
    ensure!(buf.len() as u64 <= max, "request too large");
    Ok(serde_json::from_slice(&buf)?)
}
fn timeouts(s: &UnixStream) -> Result<()> {
    s.set_read_timeout(Some(Duration::from_secs(15)))?;
    s.set_write_timeout(Some(Duration::from_secs(5)))?;
    Ok(())
}
fn rpc(path: &Path, v: V) -> Result<V> {
    let mut s = UnixStream::connect(path)?;
    timeouts(&s)?;
    s.write_all(v.to_string().as_bytes())?;
    s.shutdown(std::net::Shutdown::Write)?;
    read(s, 64 << 20)
}
fn incoming(mut s: UnixStream, uid: u32, f: impl FnOnce(V) -> Result<V>) -> Result<()> {
    timeouts(&s)?;
    let peer = nix::sys::socket::getsockopt(&s, nix::sys::socket::sockopt::PeerCredentials)?;
    ensure!(peer.uid() == uid, "unauthorized");
    let v = read(&s, 2 << 20)
        .and_then(f)
        .unwrap_or_else(|e| json!({"error":format!("{e:#}")}));
    s.write_all(v.to_string().as_bytes())?;
    Ok(())
}
pub fn client(dir: PathBuf, compact: bool) -> Result<()> {
    let m = dir.symlink_metadata()?;
    ensure!(
        m.is_dir() && m.uid() == geteuid().as_raw() && m.mode() & 0o077 == 0,
        "unauthorized directory"
    );
    let v = rpc(&dir.join("admin.sock"), read(std::io::stdin(), 2 << 20)?)?;
    if compact {
        println!("{v}")
    } else {
        println!("{v:#}")
    }
    ensure!(v["error"].is_null(), "administration failed");
    Ok(())
}
