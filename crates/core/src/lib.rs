//! Policy input and normalized matchers. This crate has no OS dependencies.
use anyhow::{Context, Result, ensure};
use ipnet::Ipv4Net;
pub mod protection;
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    net::Ipv4Addr,
};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    Inbound,
    Outbound,
}
impl Direction {
    pub fn reverse(self) -> Self {
        match self {
            Self::Inbound => Self::Outbound,
            Self::Outbound => Self::Inbound,
        }
    }
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum State {
    New,
    Established,
    Related,
    Closing,
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Allow,
    #[default]
    Drop,
}
#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Monitor,
    Enforce,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    pub max_connections: usize,
    pub handshake_seconds: u64,
    pub established_seconds: u64,
    pub closing_seconds: u64,
    pub udp_seconds: u64,
    pub icmp_seconds: u64,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            max_connections: 65536,
            handshake_seconds: 60,
            established_seconds: 1800,
            closing_seconds: 30,
            udp_seconds: 60,
            icmp_seconds: 30,
        }
    }
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub schema_version: u8,
    #[serde(default)]
    pub mode: Mode,
    #[serde(default)]
    pub connection_tracking: Limits,
    #[serde(default)]
    pub fail_open: bool,
    #[serde(default)]
    pub dashboard: Option<Dashboard>,
    #[serde(default)]
    pub storage: Option<Storage>,
    #[serde(default)]
    pub activation: Option<Activation>,
    #[serde(default)]
    pub updates: Option<Updates>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dashboard {
    pub enabled: bool,
    pub host: Ipv4Addr,
    pub port: u16,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Storage {
    pub retention_days: u32,
    pub max_traffic_storage_mb: u32,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Activation {
    pub confirmation_timeout_seconds: u32,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Updates {
    pub check_enabled: bool,
}

fn decode<T: serde::de::DeserializeOwned>(input: &str) -> Result<T> {
    ensure!(input.len() <= 4_194_304, "JSON exceeds 4 MiB");
    let mut de = serde_json::Deserializer::from_str(input);
    let data = serde_path_to_error::deserialize(&mut de)?;
    de.end()?;
    Ok(data)
}
impl Settings {
    pub fn parse(s: &str) -> Result<Self> {
        let v: Self = decode(s)?;
        ensure!(v.schema_version == 1, "settings.schema_version must be 1");
        let t = &v.connection_tracking;
        ensure!(
            (1..=1_000_000).contains(&t.max_connections),
            "connection_tracking.max_connections must be 1..1000000"
        );
        ensure!(
            [
                t.handshake_seconds,
                t.established_seconds,
                t.closing_seconds,
                t.udp_seconds,
                t.icmp_seconds
            ]
            .into_iter()
            .all(|s| (1..=604800).contains(&s)),
            "tracking timeouts must be 1..604800 seconds"
        );
        if let Some(d) = &v.dashboard {
            ensure!(
                d.host.is_loopback() && d.port > 0,
                "dashboard requires loopback and a nonzero port"
            )
        }
        if let Some(d) = &v.storage {
            ensure!(
                d.retention_days > 0 && d.max_traffic_storage_mb > 0,
                "storage limits must be positive"
            )
        }
        if let Some(d) = &v.activation {
            ensure!(
                d.confirmation_timeout_seconds > 0,
                "confirmation timeout must be positive"
            )
        }
        Ok(v)
    }
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Defaults {
    pub inbound: Action,
    pub outbound: Action,
    #[serde(default)]
    pub unsupported: Action,
    #[serde(default)]
    pub unknown_identity: Action,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
enum Port {
    Single(u16),
    Range([u16; 2]),
}
impl Port {
    fn valid(&self) -> bool {
        match self {
            Self::Single(_) => true,
            Self::Range([a, b]) => a <= b,
        }
    }
    fn has(&self, p: u16) -> bool {
        match self {
            Self::Single(n) => p == *n,
            Self::Range([a, b]) => (*a..=*b).contains(&p),
        }
    }
}
#[derive(Default, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Endpoint {
    #[serde(deserialize_with = "nonempty")]
    addresses: Vec<String>,
    #[serde(deserialize_with = "nonempty")]
    ports: Vec<Port>,
    address_group: Option<String>,
    port_group: Option<String>,
    #[serde(skip)]
    nets: Vec<Ipv4Net>,
}
// An omitted list means wildcard. An explicitly empty one is usually an
// operator error and must never widen the matching set.
fn nonempty<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Vec<T>, D::Error> {
    let list = Vec::<T>::deserialize(d)?;
    if list.is_empty() {
        return Err(serde::de::Error::custom(
            "empty list: omit field for wildcard",
        ));
    }
    Ok(list)
}
fn net(s: &str) -> Result<Ipv4Net> {
    let n = if s.contains('/') {
        s.parse::<Ipv4Net>()?
    } else {
        Ipv4Net::from(s.parse::<Ipv4Addr>()?)
    };
    ensure!(n.addr() == n.network(), "CIDR {s} has host bits set");
    Ok(n)
}
fn group<'a, T>(map: &'a HashMap<String, Vec<T>>, name: &str) -> Result<&'a [T]> {
    let items = map
        .get(name)
        .with_context(|| format!("unknown group {name}"))?;
    ensure!(!items.is_empty(), "empty group {name}");
    Ok(items)
}
impl Endpoint {
    fn compile(
        &mut self,
        a: &HashMap<String, Vec<String>>,
        p: &HashMap<String, Vec<Port>>,
        proto: Protocol,
    ) -> Result<()> {
        if let Some(k) = &self.address_group {
            self.addresses.extend_from_slice(group(a, k)?)
        }
        if let Some(k) = &self.port_group {
            self.ports.extend_from_slice(group(p, k)?)
        }
        for s in &self.addresses {
            self.nets
                .push(net(s).with_context(|| format!("invalid address {s}"))?)
        }
        ensure!(
            proto != Protocol::Icmp || self.ports.is_empty(),
            "ICMP cannot match ports"
        );
        ensure!(
            self.ports.iter().all(Port::valid),
            "port range must be ascending"
        );
        Ok(())
    }
    fn matches(&self, ip: Ipv4Addr, port: u16) -> bool {
        (self.nets.is_empty() || self.nets.iter().any(|n| n.contains(&ip)))
            && (self.ports.is_empty() || self.ports.iter().any(|p| p.has(port)))
    }
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Assertion {
    #[serde(default, deserialize_with = "nonempty")]
    applications: Vec<Application>,
    application_group: Option<String>,
    pub id: String,
    direction: Direction,
    protocol: Protocol,
    #[serde(default)]
    pub state: Option<State>,
    #[serde(default)]
    source: Endpoint,
    #[serde(default)]
    destination: Endpoint,
    #[serde(default, deserialize_with = "nonempty")]
    interfaces: Vec<String>,
    interface_group: Option<String>,
    icmp_type: Option<u8>,
    icmp_code: Option<u8>,
    pub expected: Action,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    #[serde(default, deserialize_with = "nonempty")]
    applications: Vec<Application>,
    application_group: Option<String>,
    #[serde(default)]
    pub expires_at: Option<u64>,
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default = "yes")]
    pub enabled: bool,
    direction: Direction,
    protocol: Protocol,
    #[serde(default)]
    pub state: Option<State>,
    #[serde(default)]
    source: Endpoint,
    #[serde(default)]
    destination: Endpoint,
    #[serde(default, deserialize_with = "nonempty")]
    interfaces: Vec<String>,
    interface_group: Option<String>,
    icmp_type: Option<u8>,
    icmp_code: Option<u8>,
    pub action: Action,
    #[serde(default)]
    pub log: bool,
}
fn yes() -> bool {
    true
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(skip)]
    pub version: String,
    pub schema_version: u8,
    pub name: String,
    pub defaults: Defaults,
    pub rules: Vec<Rule>,
    #[serde(default)]
    application_groups: HashMap<String, Vec<Application>>,
    #[serde(default)]
    address_groups: HashMap<String, Vec<String>>,
    #[serde(default)]
    port_groups: HashMap<String, Vec<Port>>,
    #[serde(default)]
    interface_groups: HashMap<String, Vec<String>>,
    #[serde(default)]
    assertions: Vec<Assertion>,
    #[serde(skip)]
    pub requirements: Vec<Rule>,
}
fn iface(s: &str) -> bool {
    !s.is_empty() && s.len() < 16 && !s.contains(['/', ' ', '\0'])
}
impl Policy {
    pub fn expire_rules(&mut self, now: u64) -> Vec<String> {
        self.rules
            .iter_mut()
            .filter(|r| r.enabled && r.expires_at.is_some_and(|t| t <= now))
            .map(|r| {
                r.enabled = false;
                r.id.clone()
            })
            .collect()
    }
    pub fn next_expiry(&self) -> Option<u64> {
        self.rules
            .iter()
            .filter(|r| r.enabled)
            .filter_map(|r| r.expires_at)
            .min()
    }
    pub fn parse(s: &str) -> Result<Self> {
        Self::checked(s).map_err(|e| anyhow::anyhow!("{e:#}. Fix the indicated field using schema 1, remove unknown keys and use existing groups of the correct type"))
    }
    fn checked(s: &str) -> Result<Self> {
        let mut policy: Self = decode(s)?;
        use sha2::{Digest, Sha256};
        policy.version = format!(
            "{:x}",
            Sha256::digest(decode::<serde_json::Value>(s)?.to_string())
        );
        // Optional match conditions must be omitted for wildcard, never null.
        fn reject_null(value: &serde_json::Value, path: &str) -> Result<()> {
            match value {
                serde_json::Value::Null => {
                    anyhow::bail!("{path}: omit optional fields instead of using null")
                }
                serde_json::Value::Object(o) => {
                    for (k, v) in o {
                        reject_null(v, &format!("{path}.{k}"))?
                    }
                }
                serde_json::Value::Array(a) => {
                    for (i, v) in a.iter().enumerate() {
                        reject_null(v, &format!("{path}[{i}]"))?
                    }
                }
                _ => (),
            }
            Ok(())
        }
        if s.contains("null") {
            reject_null(&decode(s)?, "policy")?;
        }
        for a in policy.assertions.drain(..) {
            policy.requirements.push(Rule {
                expires_at: None,
                id: a.id,
                applications: a.applications,
                application_group: a.application_group,
                name: None,
                enabled: true,
                direction: a.direction,
                protocol: a.protocol,
                state: a.state,
                source: a.source,
                destination: a.destination,
                interfaces: a.interfaces,
                interface_group: a.interface_group,
                icmp_type: a.icmp_type,
                icmp_code: a.icmp_code,
                action: a.expected,
                log: false,
            });
        }
        ensure!(
            policy.schema_version == 1,
            "policy.schema_version must be 1"
        );
        ensure!(
            !policy.name.trim().is_empty() && policy.name.len() <= 128,
            "policy.name must be 1..128 bytes"
        );
        for (k, g) in &policy.address_groups {
            ensure!(
                !k.trim().is_empty() && !g.is_empty(),
                "address_groups.{k}: use a named nonempty list"
            );
            for x in g {
                net(x).with_context(|| format!("address_groups.{k}: use IPv4 or aligned CIDR"))?;
            }
        }
        for (k, g) in &policy.port_groups {
            ensure!(
                !k.trim().is_empty() && !g.is_empty() && g.iter().all(Port::valid),
                "port_groups.{k}: use a named nonempty list with ascending ranges"
            )
        }
        for (k, g) in &policy.application_groups {
            ensure!(
                !k.trim().is_empty() && !g.is_empty() && g.iter().all(Application::valid),
                "invalid application group {k}"
            );
        }
        for (k, g) in &policy.interface_groups {
            ensure!(
                !k.trim().is_empty() && !g.is_empty() && g.iter().all(|v| iface(v)),
                "interface_groups.{k}: use a named nonempty list of valid interfaces"
            )
        }
        // Limit amplification when many rules reference the same large groups.
        let mut remaining = 250_000usize;
        let mut ids = HashSet::new();
        for (section, list) in [
            ("rules", &mut policy.rules),
            ("assertions", &mut policy.requirements),
        ] {
            ids.clear();
            for (i, r) in list.iter_mut().enumerate() {
                ensure!(
                    !matches!(
                        (r.protocol, r.state),
                        (Protocol::Udp | Protocol::Tcp, Some(State::Related))
                            | (Protocol::Udp | Protocol::Icmp, Some(State::Closing))
                    ),
                    "{section}[{i}].state incompatible with protocol"
                );
                if r.protocol == Protocol::Icmp {
                    ensure!(
                        (0..=255).any(|t| r.icmp_type.is_none_or(|x| x == t)
                            && r.state.is_none_or(|x| x == analysis::icmp_state(t))
                            && (!matches!(t, 0 | 8) || r.icmp_code.unwrap_or(0) == 0)),
                        "{section}[{i}].icmp_type incompatible with state or code"
                    );
                }
                ensure!(
                    !r.id.trim().is_empty() && r.id.len() <= 128 && ids.insert(r.id.clone()),
                    "{section}[{i}].id empty, over 128 bytes or duplicate"
                );
                if let Some(k) = &r.application_group {
                    let apps = group(&policy.application_groups, k)?;
                    remaining = remaining
                        .checked_sub(apps.len())
                        .context("application expansion limit")?;
                    r.applications.extend_from_slice(apps);
                }
                ensure!(
                    r.applications.iter().all(Application::valid),
                    "invalid application in {}",
                    r.id
                );
                if let Some(k) = &r.interface_group {
                    let values = group(&policy.interface_groups, k)
                        .with_context(|| format!("{section}[{i}].interface_group"))?;
                    remaining = remaining
                        .checked_sub(values.len())
                        .context("group expansion limit exceeded")?;
                    r.interfaces.extend_from_slice(values)
                }
                ensure!(
                    r.interfaces.iter().all(|v| iface(v)),
                    "{section}[{i}].interfaces invalid"
                );
                ensure!(
                    r.protocol == Protocol::Icmp
                        || (r.icmp_type.is_none() && r.icmp_code.is_none()),
                    "{section}[{i}] ICMP fields require icmp"
                );
                for (field, ep) in [
                    ("source", &mut r.source),
                    ("destination", &mut r.destination),
                ] {
                    let n = ep
                        .address_group
                        .as_ref()
                        .and_then(|k| policy.address_groups.get(k))
                        .map_or(0, Vec::len)
                        + ep.port_group
                            .as_ref()
                            .and_then(|k| policy.port_groups.get(k))
                            .map_or(0, Vec::len);
                    remaining = remaining
                        .checked_sub(n)
                        .context("group expansion limit exceeded")?;
                    ep.compile(&policy.address_groups, &policy.port_groups, r.protocol)
                        .with_context(|| format!("{section}[{i}].{field}"))?;
                }
            }
        }
        policy.expire_rules(unix_time());
        Ok(policy)
    }
    pub fn find(&self, f: &Facts<'_>, explicit: bool) -> Option<&Rule> {
        self.rules
            .iter()
            .find(|r| r.state.is_some() == explicit && r.matches(f))
    }
    pub fn resolve(&self, f: &Facts, reply: bool, skip: Option<&str>) -> Outcome<'_> {
        self.resolve_candidates(f, reply, skip, self.rules.iter())
    }
    pub fn resolve_candidates<'a>(
        &'a self,
        f: &Facts,
        reply: bool,
        skip: Option<&str>,
        candidates: impl Iterator<Item = &'a Rule> + Clone,
    ) -> Outcome<'a> {
        let find = |explicit| {
            candidates.clone().find(|r| {
                Some(r.id.as_str()) != skip
                    && r.state.is_some() == explicit
                    && matches!(
                        r.mismatch(f),
                        None | Some("unknown_identity" | "changed_identity")
                    )
            })
        };
        let selected = find(true).or_else(|| if reply { None } else { find(false) });
        self.outcome(f, reply, selected.map(|r| (r, r.mismatch(f))))
    }

    fn outcome<'a>(
        &'a self,
        f: &Facts,
        reply: bool,
        selected: Option<(&'a Rule, Option<&'static str>)>,
    ) -> Outcome<'a> {
        if let Some((r, mismatch)) = selected {
            if let Some(reason) = mismatch {
                return Outcome {
                    action: self.defaults.unknown_identity,
                    reason,
                    rule: None,
                    log: true,
                };
            }
            Outcome {
                action: r.action,
                reason: "rule",
                rule: Some(&r.id),
                log: r.log,
            }
        } else if reply {
            Outcome {
                action: Action::Allow,
                reason: "tracked_reply",
                rule: None,
                log: false,
            }
        } else {
            Outcome {
                action: match f.direction {
                    Direction::Inbound => self.defaults.inbound,
                    Direction::Outbound => self.defaults.outbound,
                },
                reason: "default",
                rule: None,
                log: false,
            }
        }
    }
}
#[derive(Serialize, Copy, Clone, Debug, PartialEq, Eq)]
pub struct Outcome<'a> {
    pub action: Action,
    pub reason: &'static str,
    pub rule: Option<&'a str>,
    pub log: bool,
}
impl Rule {
    pub fn scope(&self) -> (Direction, Protocol) {
        (self.direction, self.protocol)
    }
    pub fn same_scope(&self, f: &Facts) -> bool {
        self.direction == f.direction && self.protocol == f.protocol
    }
    pub fn matches(&self, f: &Facts) -> bool {
        self.mismatch(f).is_none()
    }
    pub fn mismatch(&self, f: &Facts) -> Option<&'static str> {
        if !self.enabled {
            Some("disabled")
        } else if self.state.is_some_and(|s| s != f.state) {
            Some("state")
        } else if self.direction != f.direction {
            Some("direction")
        } else if self.protocol != f.protocol {
            Some("protocol")
        } else if !self.interfaces.is_empty() && !self.interfaces.iter().any(|v| v == f.interface) {
            Some("interface")
        } else if !self.source.matches(f.src, f.sport) {
            Some("source")
        } else if !self.destination.matches(f.dst, f.dport) {
            Some("destination")
        } else if self.icmp_type.is_some_and(|t| t != f.icmp_type) {
            Some("icmp_type")
        } else if self.icmp_code.is_some_and(|c| c != f.icmp_code) {
            Some("icmp_code")
        } else if !self.applications.is_empty() {
            match &f.identity {
                Some(i) if i.pid > 0 && i.application.valid() => {
                    if self.applications.contains(&i.application) {
                        None
                    } else if self
                        .applications
                        .iter()
                        .any(|a| a.path == i.application.path)
                    {
                        Some("changed_identity")
                    } else {
                        Some("application")
                    }
                }
                _ => Some("unknown_identity"),
            }
        } else {
            None
        }
    }
}
pub mod analysis;
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Ord, PartialOrd)]
#[serde(deny_unknown_fields)]
pub struct Application {
    pub path: String,
    pub sha256: String,
    pub uid: u32,
}
impl Application {
    pub fn valid(&self) -> bool {
        self.path.starts_with('/')
            && self.path.len() <= 512
            && !self.path.contains('\0')
            && self.sha256.len() == 64
            && self
                .sha256
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    }
}
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub application: Application,
    pub pid: u32,
}
#[derive(Serialize, Deserialize, Clone)]
pub struct Facts<'a> {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub sport: u16,
    pub dport: u16,
    pub direction: Direction,
    pub protocol: Protocol,
    pub interface: &'a str,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<Identity>,
    pub state: State,
    pub icmp_type: u8,
    pub icmp_code: u8,
}

pub fn unix_time() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
