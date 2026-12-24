//! Linux local input/output NFQUEUE adapter. Queue routing is owned by the lab or operator.
#![cfg(target_os = "linux")]
mod attribution;
use anyhow::{Context, Result, ensure};
use bastion_core::{Action, Direction, Mode, Policy, Settings};
use bastion_engine::{Engine, Observation};
use nfq::{Queue, Verdict};
use nix::{
    errno::Errno,
    net::if_::if_indextoname,
    poll::{PollFd, PollFlags, poll},
};
use serde_json::json;
use std::{
    fs,
    io::{self, Write},
    os::{
        fd::AsFd,
        unix::{
            fs::{DirBuilderExt, MetadataExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

fn socket(queue: u16) -> PathBuf {
    PathBuf::from(format!("/run/bastion-m1-{queue}/status.sock"))
}
pub fn status(queue: u16) -> Result<String> {
    use std::io::Read;
    let client =
        UnixStream::connect(socket(queue)).context("no accessible daemon for this queue")?;
    client.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut output = String::new();
    client.take(65536).read_to_string(&mut output)?;
    ensure!(!output.is_empty(), "empty status");
    Ok(output)
}
struct Control {
    listener: UnixListener,
    path: PathBuf,
}
impl Control {
    fn new(queue: u16) -> Result<Self> {
        let path = socket(queue);
        let dir = path.parent().context("missing runtime directory")?;
        if !dir.exists() {
            fs::DirBuilder::new().mode(0o700).create(dir)?
        }
        let meta = dir.symlink_metadata()?;
        ensure!(
            meta.is_dir()
                && meta.uid() == nix::unistd::geteuid().as_raw()
                && meta.mode() & 0o077 == 0,
            "runtime directory must be private"
        );
        // Queue binding succeeded already. Recover only a stale socket, never a file.
        if let Ok(st) = path.symlink_metadata() {
            use std::os::unix::fs::FileTypeExt;
            ensure!(
                st.file_type().is_socket()
                    && matches!(UnixStream::connect(&path),Err(e) if e.kind()==io::ErrorKind::ConnectionRefused),
                "status path already occupied"
            );
            fs::remove_file(&path)?;
        }
        let listener = UnixListener::bind(&path)?;
        listener.set_nonblocking(true)?;
        Ok(Self { listener, path })
    }
}
impl Drop for Control {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
        if let Some(d) = self.path.parent() {
            let _ = fs::remove_dir(d);
        }
    }
}

pub trait Supervisor {
    fn ready(&mut self) -> Result<()>;
    fn tick(&mut self, engine: &mut Engine, lost: u64, overruns: u64);
    fn record(&mut self, event: serde_json::Value);
}
pub fn run(
    policy: Policy,
    settings: Settings,
    mode: Mode,
    queue: u16,
    verbose: bool,
    shadow: Option<Policy>,
    indexed: bool,
) -> Result<()> {
    run_managed(
        policy, settings, mode, queue, verbose, shadow, None, indexed,
    )
}
#[allow(clippy::too_many_arguments)]
pub fn run_managed(
    policy: Policy,
    settings: Settings,
    mode: Mode,
    queue: u16,
    verbose: bool,
    shadow: Option<Policy>,
    mut supervisor: Option<Box<dyn Supervisor>>,
    indexed: bool,
) -> Result<()> {
    let registered = attribution::registered();
    let mut q = Queue::open()?;
    q.bind(queue)
        .context("bind NFQUEUE (check CAP_NET_ADMIN, kernel modules and queue ownership)")?;
    q.set_fail_open(queue, mode == Mode::Monitor || settings.fail_open)?;
    q.set_queue_max_len(queue, 1024)?;
    q.set_nonblocking(true);
    let control = Control::new(queue)?;
    if let Some(s) = supervisor.as_mut() {
        s.ready()?;
    }
    let stop = Arc::new(AtomicBool::new(false));
    for sig in [signal_hook::consts::SIGTERM, signal_hook::consts::SIGINT] {
        signal_hook::flag::register(sig, stop.clone())?;
    }
    let name = policy.name.clone();
    let version = policy.version.clone();
    let limits = settings.connection_tracking.clone();
    let shadow_version = shadow.as_ref().map(|p| p.version.clone());
    let mut candidate = shadow.map(|p| Engine::new(p, limits.clone(), Mode::Enforce));
    let header = json!({"version":version,"shadow_version":shadow_version,"limits":limits,"mode":mode,"complete_start":verbose});
    let mut engine = Engine::new(policy, settings.connection_tracking, mode);
    if indexed {
        engine.enable_index();
    }
    let start = Instant::now();
    let (send, events) = mpsc::sync_channel::<Box<dyn FnOnce() -> serde_json::Value + Send>>(1024);
    let writer = std::thread::spawn(move || {
        let stdout = io::stdout();
        if verbose && writeln!(stdout.lock(), "{header}").is_err() {
            return;
        }
        for event in events {
            if writeln!(stdout.lock(), "{}", event()).is_err() {
                break;
            }
        }
    });
    let mut lost = 0u64;
    let mut overflow = 0u64;
    let mut next_alert = 0;
    eprintln!(
        "{}",
        json!({"ready":true,"mode":mode,"policy":name,"queue":queue})
    );
    while !stop.load(Ordering::Relaxed) {
        let now = start.elapsed().as_secs();
        if let Some(s) = supervisor.as_mut() {
            s.tick(&mut engine, lost, overflow);
        }
        engine.expire(now);
        if let Some(e) = candidate.as_mut() {
            e.expire(now);
        }
        if let Ok((mut stream, _)) = control.listener.accept() {
            stream.set_nonblocking(true)?;
            let _ = writeln!(
                stream,
                "{}",
                json!({"queue":queue,"mode":mode,"policy":engine.policy_name(),"version":engine.version(),"scope":"Linux IPv4 only, excludes IPv6 and Windows","shadow_version":shadow_version,"shadow_tracked":candidate.as_ref().map(Engine::tracked),"tracked":engine.tracked(),"counters":engine.counters,"lost_events":lost,"receive_overruns":overflow})
            );
        }
        // Drain any messages decoded in a previous netlink batch before polling.
        let mut msg = match q.recv() {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                let mut descriptors = [
                    PollFd::new(q.as_fd(), PollFlags::POLLIN),
                    PollFd::new(control.listener.as_fd(), PollFlags::POLLIN),
                ];
                match poll(
                    &mut descriptors,
                    if supervisor.is_some() { 25u16 } else { 500u16 },
                ) {
                    Ok(_) | Err(Errno::EINTR) => continue,
                    Err(e) => return Err(e.into()),
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.raw_os_error() == Some(Errno::ENOBUFS as i32) => {
                overflow += 1;
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        let (dir, index) = match msg.get_hook() {
            1 => (Direction::Inbound, msg.get_indev()),
            3 => (Direction::Outbound, msg.get_outdev()),
            _ => {
                msg.set_verdict(if mode == Mode::Monitor {
                    Verdict::Accept
                } else {
                    Verdict::Drop
                });
                q.verdict(msg)?;
                continue;
            }
        };
        let interface = if_indextoname(index).ok();
        let label = interface
            .as_ref()
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let mut evidence = None;
        let identity = attribution::lookup(&registered, msg.get_payload(), dir);
        let decision = engine.attributed(
            Observation::capture(msg.get_payload(), dir),
            identity.clone(),
            label,
            now,
            |_, facts, reply| {
                if supervisor.is_some() {
                    evidence = Some(json!({"input":facts,"reply":reply}));
                }
            },
        );
        let observation =
            (verbose || supervisor.is_some()).then(|| Observation::capture(msg.get_payload(), dir));
        let shadow = candidate.as_mut().map(|e| {
            e.attributed(
                Observation::capture(msg.get_payload(), dir),
                identity.clone(),
                label,
                now,
                |_, _, _| {},
            )
        });
        let interface = label.to_owned();
        msg.set_verdict(if decision.applied == Action::Allow {
            Verdict::Accept
        } else {
            Verdict::Drop
        });
        q.verdict(msg)?;
        let alert = decision.reason == "capacity" && now >= next_alert;
        if alert {
            next_alert = now + 10
        }
        let seq = engine.counters.packets;
        if let Some(s) = supervisor.as_mut() {
            s.record(json!({"evidence":evidence,"seq":seq,"at":bastion_core::unix_time(),"elapsed":now,"version":engine.version(),"direction":dir,"interface":interface,"identity":identity,"observation":observation,"decision":decision}));
            continue;
        }
        if (verbose || shadow.is_some()
            || decision.log
            || alert
            || matches!(decision.reason, "invalid_state" | "malformed"))
            && send.try_send(Box::new(move||json!({"seq":seq,"elapsed":now,"direction":dir,"interface":interface,"identity":identity,"observation":observation,"decision":decision,"shadow":shadow,"changed":shadow.as_ref().map(|s|s.action!=decision.action)}))).is_err()
        {
            lost += 1
        }
    }
    drop(q);
    drop(send);
    if verbose && writer.join().is_ok() {
        println!(
            "{}",
            json!({"end":engine.counters.packets,"lost":lost,"overruns":overflow})
        );
    }
    // Closing the netlink fd releases the binding. No nftables rules are modified.
    Ok(())
}
