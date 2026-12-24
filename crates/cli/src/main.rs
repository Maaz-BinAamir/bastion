mod admin;
mod intelligence;
mod suite;
use anyhow::{Context, Result, bail, ensure};
use bastion_core::{Direction, Mode, Policy, Settings};
use bastion_engine::Engine;
use clap::{Parser, Subcommand, ValueEnum};
use serde_json::json;
use std::{
    io::Read,
    path::{Path, PathBuf},
};

#[derive(Parser)]
#[command(version, about = "Bastion IPv4 firewall · M5")]
struct Cli {
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}
#[derive(ValueEnum, Clone, Debug)]
enum LabAction {
    Create,
    Start,
    Test,
    Report,
    Destroy,
    Run,
}
#[derive(Subcommand)]
enum Cmd {
    /// Compare detectors on chronologically labeled packet counts
    Compare { dataset: PathBuf },
    /// Run a managed listener (omit --queue for offline rehearsal)
    Guard {
        state: PathBuf,
        #[arg(long)]
        init: Option<PathBuf>,
        #[arg(long)]
        uid: u32,
        #[arg(long)]
        queue: Option<u16>,
    },
    /// Serve local administration. Supply initial password on stdin with --setup
    Manage {
        dir: PathBuf,
        socket: PathBuf,
        #[arg(long)]
        setup: bool,
    },
    /// Send an administrative JSON request on stdin
    Admin {
        dir: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Replay a complete verbose event stream and flag missing evidence
    History { policy: PathBuf, events: PathBuf },
    /// Generate proposed tests and save them pending review
    Suggest {
        policy: PathBuf,
        #[arg(long)]
        previous: Option<PathBuf>,
        #[arg(long)]
        history: Option<PathBuf>,
        #[arg(long)]
        db: PathBuf,
    },
    /// Approve a reviewed suggestion with an explicit expected verdict
    Approve {
        id: String,
        expected: String,
        #[arg(long)]
        db: PathBuf,
    },
    /// Run approved tests and assertions, and persist versioned coverage
    Test {
        policy: PathBuf,
        #[arg(long)]
        previous: Option<PathBuf>,
        #[arg(long)]
        history: Option<PathBuf>,
        #[arg(long)]
        db: PathBuf,
    },
    /// Read the most recent saved report for this exact policy
    Coverage {
        policy: PathBuf,
        #[arg(long)]
        db: PathBuf,
    },
    /// Validate one policy and the selected application settings
    Validate {
        policy: PathBuf,
        #[arg(long)]
        override_reason: Option<String>,
    },
    /// Inspect a candidate without activating it
    Analyze {
        policy: PathBuf,
        #[arg(long)]
        previous: Option<PathBuf>,
        #[arg(long)]
        evidence: Option<PathBuf>,
    },
    /// Explain ordered JSON Lines packets with optional previous-policy simulation
    Explain {
        policy: PathBuf,
        #[arg(long)]
        previous: Option<PathBuf>,
    },
    /// Evaluate hex-encoded IPv4 datagrams from JSON Lines on stdin
    Replay { policy: PathBuf },
    /// Consume an existing Linux input/output queue. Monitor unless explicitly armed.
    Run {
        policy: PathBuf,
        #[arg(long, default_value_t = 4242)]
        queue: u16,
        #[arg(long)]
        enforce: bool,
        #[arg(long)]
        verbose: bool,
        #[arg(long)]
        indexed: bool,
        #[arg(long)]
        shadow: Option<PathBuf>,
    },
    /// Query the local read-only daemon socket
    Status {
        #[arg(long, default_value_t = 4242)]
        queue: u16,
    },
    /// Operate an isolated Linux lab. Run creates, tests, reports and tears down.
    Lab {
        action: LabAction,
        #[arg(long)]
        monitor: bool,
    },
    /// Measure evaluation of a synthetic IPv4 UDP flow
    Bench {
        #[arg(long, default_value_t = 100000)]
        iterations: u32,
        #[arg(long, default_value_t = 100)]
        rules: usize,
        #[arg(long)]
        indexed: bool,
    },
}
fn load(path: &Path) -> Result<String> {
    let mut s = String::new();
    std::fs::File::open(path)
        .with_context(|| format!("open {}", path.display()))?
        .take(4_194_305)
        .read_to_string(&mut s)?;
    ensure!(s.len() <= 4_194_304, "file exceeds 4 MiB");
    Ok(s)
}
fn policy(p: &Path) -> Result<Policy> {
    Policy::parse(&load(p)?).with_context(|| format!("policy {}", p.display()))
}
fn eligible(path: &Path, reason: Option<String>) -> Result<(Policy, serde_json::Value)> {
    let p = policy(path)?;
    let checks = if p.requirements.is_empty() {
        json!({"status":"none"})
    } else {
        bastion_core::analysis::inspect(&p, None, &Default::default())["assertions"].take()
    };
    ensure!(
        checks["status"] != "inconclusive",
        "assertion analysis incomplete, simplify policy"
    );
    if let Some(reason) = reason {
        ensure!(
            checks["status"] == "failed" && !reason.trim().is_empty(),
            "override preview requires failed assertions and reason"
        );
    } else {
        ensure!(checks["status"] != "failed", "assertion failure: {checks}")
    }
    Ok((p, checks))
}
fn replay(mut engine: Engine, explain: bool, mut previous: Option<Engine>) -> Result<()> {
    use std::io::BufRead;
    let mut input = std::io::stdin().lock();
    let mut last = 0;
    loop {
        let mut line = String::new();
        if input.by_ref().take(140001).read_line(&mut line)? == 0 {
            break;
        }
        ensure!(line.len() <= 140000, "fixture line too long");
        let v: serde_json::Value = serde_json::from_str(&line)?;
        let now = v["at"].as_u64().context("at must be monotonic seconds")?;
        ensure!(now >= last, "time moved backwards");
        last = now;
        let dir: Direction = serde_json::from_value(v["direction"].clone())?;
        let hex = v["hex"].as_str().context("missing hex")?;
        ensure!(hex.is_ascii() && hex.len() % 2 == 0, "invalid hex");
        let raw = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16))
            .collect::<Result<Vec<_>, _>>()?;
        let identity: Option<bastion_core::Identity> =
            serde_json::from_value(v["identity"].clone())?;
        let event = || bastion_engine::Observation::capture(&raw, dir);
        let interface = v["interface"].as_str().unwrap_or("");
        if !explain {
            println!(
                "{}",
                serde_json::to_string(&engine.attributed(
                    event(),
                    identity,
                    interface,
                    now,
                    |_, _, _| {}
                ))?
            );
            continue;
        }
        let mut steps = vec![];
        let mut counter = json!(null);
        let mut traffic = json!(null);
        let mut subject = format!("{dir:?} packet");
        let decision =
            engine.attributed(event(), identity.clone(), interface, now, |p, f, reply| {
                subject = format!(
                    "{dir:?} {:?} from {} to {} ({:?})",
                    f.protocol, f.src, f.dst, f.state
                );
                traffic = json!({"facts":f,"tracked_reply":reply,"policy":p.name});
                let result = p.resolve(f, reply, None);
                counter = bastion_core::analysis::correction(
                    p,
                    f,
                    if result.action == bastion_core::Action::Allow {
                        bastion_core::Action::Drop
                    } else {
                        bastion_core::Action::Allow
                    },
                );
                steps = bastion_core::analysis::trace(p, f, reply);
            });
        let why = match decision.reason {
            "rule" => format!(
                "rule {} matched first",
                decision.rule.as_deref().unwrap_or("")
            ),
            "unknown_identity" | "changed_identity" => {
                format!("{} triggered the identity fallback", decision.reason)
            }
            "tracked_reply" => "this is a valid response to a permitted exchange".into(),
            "default" => {
                "no rule or automatic response applied, so the directional default decided".into()
            }
            "capacity" => "connection tracking is full".into(),
            "invalid_state" => "the packet is inconsistent with connection history".into(),
            "unsupported" => "the unsupported protocol fallback applied".into(),
            _ => "the packet failed structural validation".into(),
        };
        if decision.state.is_none() {
            steps.push(json!({"stage":decision.reason}));
            counter = json!({"inconclusive":"No ordinary policy decision for this packet"})
        }
        let before = previous
            .as_mut()
            .map(|e| e.attributed(event(), identity, interface, now, |_, _, _| {}));
        let summary = format!(
            "{subject} at {now}: {:?} because {why}. Applied {:?} in this simulation.",
            decision.action, decision.applied
        );
        println!(
            "{}",
            json!({"at":now,"summary":summary,"traffic":traffic,"decision":decision,"trace":steps,"counterfactual":counter,"comparison":match before{Some(d)=>json!({"source":"previous policy replay from empty state","changed":d.action!=decision.action,"previous":d}),None=>json!({"inconclusive":"No previous policy supplied"})}})
        );
    }
    Ok(())
}
fn bench(iterations: u32, rules: usize, indexed: bool) -> Result<()> {
    ensure!(
        iterations > 0 && rules <= 10000,
        "positive iterations and 0..10000 rules required"
    );
    let list=(0..rules).map(|id|json!({"id":id.to_string(),"protocol":"udp","direction":"outbound","destination":{"ports":[id+100]},"action":"drop"})).collect::<Vec<_>>();
    let p=Policy::parse(&json!({"name":"linear","schema_version":1,"rules":list,"defaults":{"inbound":"drop","outbound":"allow"}}).to_string())?;
    let mut e = Engine::new(p, Default::default(), Mode::Enforce);
    if indexed {
        e.enable_index();
    }
    let data = [
        69, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2, 128, 0, 0, 53, 0, 8, 0, 0,
    ];
    let mut samples = Vec::new();
    let start = std::time::Instant::now();
    for i in 0..iterations {
        let t = std::time::Instant::now();
        std::hint::black_box(e.inspect(&data, Direction::Outbound, "eth0", 0));
        if i < 10000 {
            samples.push(t.elapsed().as_nanos());
        }
    }
    let elapsed = start.elapsed();
    samples.sort_unstable();
    ensure!(
        e.counters.allowed == iterations as u64,
        "unexpected verdict"
    );
    println!(
        "{}",
        json!({"indexed":indexed,"p95_ns":samples[(samples.len()*95).div_ceil(100)-1],"rules":rules,"iterations":iterations,"mean_ns":elapsed.as_nanos()/u128::from(iterations),"profile":if cfg!(debug_assertions){"debug"}else{"release"}})
    );
    Ok(())
}
fn main() -> Result<()> {
    let cli = Cli::parse();
    let settings = Settings::parse(
        &cli.config
            .as_deref()
            .map(load)
            .transpose()?
            .unwrap_or_else(|| r#"{"schema_version":1}"#.into()),
    )?;
    match cli.cmd {
        Cmd::Compare { dataset } => println!(
            "{}",
            intelligence::compare(&serde_json::from_str(&load(&dataset)?)?)?
        ),
        Cmd::Guard {
            state,
            init,
            uid,
            queue,
        } => admin::guard(state, init, uid, queue, settings)?,
        Cmd::Manage { dir, socket, setup } => admin::manage(dir, socket, setup, settings)?,
        Cmd::Admin { dir, json } => admin::client(dir, json)?,
        Cmd::History { policy: p, events } => {
            println!("{}", suite::history(&p, &events, &settings)?.report)
        }
        Cmd::Approve { id, expected, db } => suite::approve(&db, &id, &expected)?,
        Cmd::Coverage { policy: p, db } => suite::coverage(&db, &policy(&p)?.version)?,
        Cmd::Suggest {
            policy: p,
            previous,
            history,
            db,
        } => suite::run(
            &p,
            previous.as_deref(),
            history.as_deref(),
            &db,
            &settings,
            false,
        )?,
        Cmd::Test {
            policy: p,
            previous,
            history,
            db,
        } => suite::run(
            &p,
            previous.as_deref(),
            history.as_deref(),
            &db,
            &settings,
            true,
        )?,
        Cmd::Analyze {
            policy: path,
            previous,
            evidence,
        } => {
            let raw = load(&path)?;
            let p = Policy::parse(&raw)?;
            let e = evidence
                .map(|f| bastion_core::analysis::Evidence::parse(&load(&f)?, &raw, &p))
                .transpose()?
                .unwrap_or_default();
            let old = previous.as_deref().map(policy).transpose()?;
            println!("{}", bastion_core::analysis::inspect(&p, old.as_ref(), &e));
        }
        Cmd::Explain {
            policy: path,
            previous,
        } => {
            let build = |path: &Path| -> Result<Engine> {
                Ok(Engine::new(
                    policy(path)?,
                    settings.connection_tracking.clone(),
                    settings.mode,
                ))
            };
            replay(
                build(&path)?,
                true,
                previous.as_deref().map(build).transpose()?,
            )?
        }
        Cmd::Validate {
            policy: p,
            override_reason,
        } => {
            let (p, checks) = eligible(&p, override_reason.clone())?;
            println!(
                "{}",
                json!({"assertions":checks,"override_preview_only":override_reason,"valid":true,"policy":p.name,"rules":p.rules.len(),"mode":settings.mode})
            );
        }
        Cmd::Replay { policy: p } => replay(
            Engine::new(policy(&p)?, settings.connection_tracking, settings.mode),
            false,
            None,
        )?,
        Cmd::Bench {
            iterations,
            rules,
            indexed,
        } => bench(iterations, rules, indexed)?,
        #[cfg(target_os = "linux")]
        Cmd::Status { queue } => print!("{}", bastion_linux::status(queue)?),
        #[cfg(target_os = "linux")]
        Cmd::Run {
            policy: p,
            queue,
            enforce,
            verbose,
            indexed,
            shadow,
        } => {
            ensure!(
                settings.mode != Mode::Enforce || enforce,
                "configured enforcement requires --enforce"
            );
            bastion_linux::run(
                eligible(&p, None)?.0,
                settings,
                if enforce {
                    Mode::Enforce
                } else {
                    Mode::Monitor
                },
                queue,
                verbose,
                shadow.as_deref().map(policy).transpose()?,
                indexed,
            )?;
        }
        #[cfg(target_os = "linux")]
        Cmd::Lab { action, monitor } => {
            let result = std::process::Command::new("/usr/bin/python3")
                .env_clear()
                .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
                .args(["-I", "-c", include_str!("../../../lab/lab.py")])
                .arg(std::env::current_exe()?)
                .arg(action.to_possible_value().context("lab action")?.get_name())
                .arg(if monitor { "monitor" } else { "enforce" })
                .arg(include_str!("../../../examples/policies/m1.json"))
                .status()?;
            if !result.success() {
                bail!("lab failed: {result}")
            }
        }
        #[cfg(not(target_os = "linux"))]
        _ => bail!("live adapter, status and lab require Linux"),
    }
    Ok(())
}
