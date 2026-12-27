//! Offline checks on valid post-transition facts. No packet state is inferred.
use super::*;
use serde_json::{Value, json};
use std::collections::BTreeMap;

mod index;
pub use index::{PolicyIndex, Work};

pub(crate) fn icmp_state(t: u8) -> State {
    match t {
        0 => State::Established,
        3 | 11 | 12 => State::Related,
        _ => State::New,
    }
}

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Evidence {
    pub approved: Vec<Example>,
    pub history: Option<History>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct History {
    pub policy: Value,
    pub start: u64,
    pub end: u64,
    pub complete: bool,
    pub hits: HashMap<String, u64>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Example {
    pub id: String,
    pub expected: Action,
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub sport: u16,
    pub dport: u16,
    pub direction: Direction,
    pub protocol: Protocol,
    pub interface: String,
    pub identity: Option<Identity>,
    pub state: State,
    pub reply: bool,
    #[serde(default)]
    pub icmp_type: u8,
    #[serde(default)]
    pub icmp_code: u8,
}
impl Evidence {
    pub fn parse(input: &str, policy_json: &str, policy: &Policy) -> Result<Self> {
        let e: Self = decode(input)?;
        if let Some(h) = &e.history {
            ensure!(
                h.start < h.end && h.policy == serde_json::from_str::<Value>(policy_json)?,
                "history requires a positive period and identical policy snapshot"
            );
            ensure!(
                h.hits
                    .keys()
                    .all(|id| policy.rules.iter().any(|r| r.enabled && &r.id == id)),
                "history.hits requires enabled rule IDs"
            );
        }
        let mut seen = HashSet::new();
        for x in &e.approved {
            ensure!(
                !x.id.trim().is_empty()
                    && seen.insert(&x.id)
                    && iface(&x.interface)
                    && valid(&x.facts(), x.reply),
                "approved example {} has duplicate/empty id or incompatible facts",
                x.id
            );
        }
        Ok(e)
    }
}
impl Example {
    pub fn facts(&self) -> Facts<'_> {
        Facts {
            src: self.src,
            dst: self.dst,
            sport: self.sport,
            dport: self.dport,
            direction: self.direction,
            protocol: self.protocol,
            interface: &self.interface,
            identity: self.identity.clone(),
            state: self.state,
            icmp_type: self.icmp_type,
            icmp_code: self.icmp_code,
        }
    }
}
pub fn valid(f: &Facts, reply: bool) -> bool {
    use State::*;
    match f.protocol {
        Protocol::Icmp => {
            f.state == icmp_state(f.icmp_type)
                && reply == (f.state != New)
                && (!matches!(f.icmp_type, 0 | 8) || f.icmp_code == 0)
        }
        _ => {
            f.icmp_type == 0
                && f.icmp_code == 0
                && match f.state {
                    New => !reply,
                    Established => true,
                    Closing => f.protocol == Protocol::Tcp,
                    Related => false,
                }
        }
    }
}

// Every inclusive interval changes membership at its start and just beyond its end.
fn cuts(values: impl Iterator<Item = (u32, u32)>, max: u32) -> Vec<u32> {
    let mut v = vec![0];
    for (a, b) in values {
        v.push(a);
        if b < max {
            v.push(b + 1)
        }
    }
    v.sort_unstable();
    v.dedup();
    v
}
fn endpoints(rules: &[&Rule], source: bool, edges: bool) -> (Vec<u32>, Vec<u32>) {
    let ep = rules
        .iter()
        .map(|r| if source { &r.source } else { &r.destination });
    let (mut addresses, mut ports) = (
        cuts(
            ep.clone().flat_map(|e| {
                e.nets
                    .iter()
                    .map(|n| (n.network().into(), n.broadcast().into()))
            }),
            u32::MAX,
        ),
        cuts(
            ep.flat_map(|e| {
                e.ports.iter().map(|p| match *p {
                    Port::Single(n) => (n.into(), n.into()),
                    Port::Range([a, b]) => (a.into(), b.into()),
                })
            }),
            65535,
        ),
    );
    if edges {
        for e in rules
            .iter()
            .map(|r| if source { &r.source } else { &r.destination })
        {
            for n in &e.nets {
                addresses.extend([
                    u32::from(n.network()).saturating_sub(1),
                    n.broadcast().into(),
                ]);
            }
            for p in &e.ports {
                let (a, b) = match *p {
                    Port::Single(x) => (x, x),
                    Port::Range([a, b]) => (a, b),
                };
                ports.extend([u32::from(a.saturating_sub(1)), u32::from(b)]);
            }
        }
        addresses.sort_unstable();
        addresses.dedup();
        ports.sort_unstable();
        ports.dedup();
    }
    (addresses, ports)
}

pub fn visit(
    p: &Policy,
    old: Option<&Policy>,
    edges: bool,
    mut check: impl FnMut(&Facts, bool, bool) -> bool,
) -> bool {
    for direction in [Direction::Inbound, Direction::Outbound] {
        for protocol in [Protocol::Tcp, Protocol::Udp, Protocol::Icmp] {
            let rules: Vec<_> = p
                .rules
                .iter()
                .chain(&p.requirements)
                .chain(old.into_iter().flat_map(|o| &o.rules))
                .filter(|r| r.enabled && r.direction == direction && r.protocol == protocol)
                .collect();
            if rules.is_empty() && old.is_none() {
                continue;
            }
            let (src, sp) = endpoints(&rules, true, edges);
            let (dst, dp) = endpoints(&rules, false, edges);
            let mut interfaces = vec![""];
            interfaces.extend(
                rules
                    .iter()
                    .flat_map(|r| r.interfaces.iter().map(String::as_str)),
            );
            interfaces.sort_unstable();
            interfaces.dedup();
            let mut apps: std::collections::BTreeSet<_> = rules
                .iter()
                .flat_map(|r| r.applications.iter().cloned())
                .collect();
            if !apps.is_empty() {
                let mut paths = std::collections::BTreeSet::new();
                for app in apps.clone() {
                    if !paths.insert(app.path.clone()) {
                        continue;
                    }
                    let mut changed = app;
                    while apps.contains(&changed) {
                        changed.uid = changed.uid.wrapping_add(1);
                    }
                    apps.insert(changed);
                }
                let mut id = 0;
                while paths.contains(&format!("/other{id}")) {
                    id += 1;
                }
                let path = format!("/other{id}");
                apps.insert(Application {
                    path,
                    uid: 0,
                    sha256: "0".repeat(64),
                });
            }
            let types = cuts(
                rules
                    .iter()
                    .filter_map(|r| r.icmp_type)
                    .chain([0, 3, 8, 11, 12])
                    .map(|x| (x.into(), x.into())),
                255,
            );
            let codes = cuts(
                rules
                    .iter()
                    .filter_map(|r| r.icmp_code)
                    .map(|x| (x.into(), x.into())),
                255,
            );
            let mut modes = vec![];
            if protocol == Protocol::Icmp {
                for t in types {
                    for &c in &codes {
                        let state = icmp_state(t as u8);
                        modes.push((state, state != State::New, t as u8, c as u8))
                    }
                }
            } else {
                for state in [State::New, State::Established, State::Closing] {
                    for reply in [false, true] {
                        modes.push((state, reply, 0, 0))
                    }
                }
            }
            for &(state, reply, icmp_type, icmp_code) in &modes {
                if (state == State::New && reply)
                    || (state == State::Closing && protocol != Protocol::Tcp)
                    || (protocol == Protocol::Icmp && matches!(icmp_type, 0 | 8) && icmp_code != 0)
                {
                    continue;
                }
                for identity in std::iter::once(None).chain(apps.iter().map(|a| {
                    Some(Identity {
                        pid: 1,
                        application: a.clone(),
                    })
                })) {
                    for &interface in &interfaces {
                        for &a in &src {
                            for &b in &dst {
                                for &s in &sp {
                                    for &d in &dp {
                                        let f = Facts {
                                            src: a.into(),
                                            dst: b.into(),
                                            sport: s as u16,
                                            dport: d as u16,
                                            direction,
                                            protocol,
                                            interface,
                                            identity: identity.clone(),
                                            state,
                                            icmp_type,
                                            icmp_code,
                                        };
                                        if valid(&f, reply) && !check(&f, reply, !rules.is_empty())
                                        {
                                            return false;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    true
}

#[derive(Default)]
struct Stats {
    matched: usize,
    won: usize,
    changes: usize,
    preview: Option<Value>,
    blocked: Option<Value>,
}
pub fn inspect(p: &Policy, old: Option<&Policy>, e: &Evidence) -> Value {
    let mut index = PolicyIndex::new(p);
    let mut previous = old.map(PolicyIndex::new);
    let mut stats: Vec<_> = p.rules.iter().map(|_| Stats::default()).collect();
    let mut pairs = BTreeMap::new();
    let mut findings = vec![];
    let mut failures = BTreeMap::new();
    let mut differences = vec![];
    let mut changed = 0;
    let mut samples = 0;
    let mut work = Work::new(10_000_000);
    let complete = visit(p, old, false, |f, reply, _| {
        if samples >= 100000 || !work.spend(1) {
            return false;
        }
        let Some((result, after, winner)) = index.evaluate(f, reply, &mut work) else {
            return false;
        };
        let before = if let Some(o) = &mut previous {
            let Some((before, _, _)) = o.evaluate(f, reply, &mut work) else {
                return false;
            };
            Some(before)
        } else {
            None
        };
        let witness = || json!({"facts":f,"reply":reply,"decision":result});
        let Some(assertions) = index.requirements(f, &mut work) else {
            return false;
        };
        for a in assertions {
            if a.action != result.action && !failures.contains_key(&a.id) {
                if !work.spend(p.rules.len() + 1) {
                    return false;
                }
                failures.insert(&a.id,json!({"assertion":a.id,"expected":a.action,"example":witness(),"preview":correction(p,f,a.action)}));
            }
        }
        let matched = index.matches();
        if !work.spend(
            matched
                .len()
                .saturating_mul(matched.len().saturating_sub(1))
                / 2,
        ) {
            return false;
        }
        samples += 1;
        // Identity fallback has no rule ID in the outcome, but disabling
        // the rule that triggered it can still change enforcement.
        if result.rule.is_none()
            && let Some(i) = winner
            && (after.action != result.action || after.log != result.log)
        {
            stats[i].changes += 1;
            stats[i].preview = Some(
                json!({"before":{"facts":f,"reply":reply,"decision":result},"after_disable":after}),
            );
        }
        if let Some(before) = before
            && before != result
        {
            changed += 1;
            if differences.len() < 64 {
                differences.push(json!({"before":before,"after":witness(),"verdict_changed":before.action!=result.action}))
            }
        }
        for (pos, &i) in matched.iter().enumerate() {
            let r = &p.rules[i];
            let st = &mut stats[i];
            st.matched += 1;
            if result.rule == Some(&r.id) {
                st.won += 1;
                let changes = after.action != result.action || after.log != result.log;
                if changes {
                    st.changes += 1
                }
                if st.preview.is_none() || changes && st.changes == 1 {
                    st.preview = Some(json!({"before":witness(),"after_disable":after}));
                }
            } else {
                st.blocked.get_or_insert_with(witness);
            }
            for &j in &matched[..pos] {
                if pairs.len() >= 4096 && !pairs.contains_key(&(j, i)) {
                    return false;
                }
                let pair = pairs.entry((j, i)).or_insert_with(|| (0, witness()));
                pair.0 += 1;
            }
        }
        true
    });
    let mut previews = vec![];
    for (r, s) in p.rules.iter().zip(&stats).filter(|(r, _)| r.enabled) {
        previews.push(json!({"disable":r.id,"wins":s.won,"changed_verdict_or_log":s.changes,"example":s.preview}));
        if complete && s.matched > 0 && s.won == 0 && s.changes == 0 {
            findings.push(json!({"class":"shadowing","rule":r.id,"reason":"Earlier decisions cover every sampled match","example":s.blocked,"proposal":"disable"}));
        }
        if complete && s.won > 0 && s.changes == 0 {
            findings.push(json!({"class":"redundancy","rule":r.id,"reason":"Disabling preserves verdict and logging on all sampled wins","proposal":"disable"}));
        }
        if let Some(h) = &e.history
            && h.complete
            && h.hits.get(&r.id) == Some(&0)
        {
            findings.push(json!({"class":"unused","rule":r.id,"period":[h.start,h.end],"reason":"Zero observed wins in supplied interval","proposal":"review disable preview","sampled_wins":s.won}));
        }
    }
    for ((i, j), (count, example)) in pairs {
        let (a, b) = (&p.rules[i], &p.rules[j]);
        if count < stats[i].matched && count < stats[j].matched {
            findings.push(json!({"class":"partial_overlap","rules":[a.id,b.id],"reason":"Both predicates also match outside their intersection","example":example,"proposal":"review disabling either rule"}));
        }
        if a.action != b.action {
            findings.push(json!({"class":"opposing_actions","rules":[a.id,b.id],"reason":"Intersecting predicates specify different actions","example":example,"proposal":"review disabling either rule"}));
        }
    }
    for failure in failures.values() {
        if failure["expected"] == "drop" {
            findings.push(json!({"class":"excessive_access","reason":"An allow contradicts a declared drop requirement","failure":failure}));
        }
    }
    for x in &e.approved {
        let f = x.facts();
        let actual = p.resolve(&f, x.reply, None);
        if actual.action != x.expected {
            findings.push(json!({"class":"regression","test":x.id,"facts":f,"reply":x.reply,"expected":x.expected,"actual":actual,"preview":correction(p,&f,x.expected),"reason":"Approved expectation failed"}));
        }
    }
    let status = if !failures.is_empty() {
        "failed"
    } else if p.requirements.is_empty() {
        "none"
    } else if complete {
        "passed_examples"
    } else {
        "inconclusive"
    };
    let history_complete = e.history.as_ref().is_some_and(|h| {
        h.complete
            && p.rules
                .iter()
                .filter(|r| r.enabled)
                .all(|r| h.hits.contains_key(&r.id))
    });
    let comparison = old.map(|o| {
        json!({
            "previous":o.name,
            "changed_samples":changed,
            "examples":differences,
            "unsupported_changed":o.defaults.unsupported!=p.defaults.unsupported
        })
    });
    json!({
        "policy":p.name,
        "basis":"Generated post-transition examples assume valid state and available tracking capacity",
        "samples":samples,
        "complete_grid":complete,
        "limits": if complete{None}else{Some("Work limit reached. Counts are partial and absence of findings is inconclusive.")},
        "findings":findings,
        "disable_previews":previews,
        "assertions":{"total":p.requirements.len(),"failures":failures,"status":status},
        "excessive_access":if !p.requirements.iter().any(|a|a.action==Action::Drop){"inconclusive: no declared drop requirements"}else if complete{"checked examples"}else{"partial"},
        "unused":if history_complete{"reported"}else{"inconclusive"},
        "regressions":if e.approved.is_empty(){"inconclusive"}else{"checked approved examples"},
        "comparison":comparison
    })
}

pub fn correction(p: &Policy, f: &Facts, action: Action) -> Value {
    let mut id = "review-exception".to_string();
    if p.rules.iter().any(|r| r.id == id) {
        let ids: HashSet<_> = p.rules.iter().map(|r| r.id.as_str()).collect();
        for n in 1..=ids.len() {
            id = format!("review-exception-{n}");
            if !ids.contains(id.as_str()) {
                break;
            }
        }
    }
    let mut rule = json!({"id":id,"direction":f.direction,"protocol":f.protocol,"state":f.state,"source":{"addresses":[f.src]},"destination":{"addresses":[f.dst]},"action":action});
    if f.protocol == Protocol::Icmp {
        rule["icmp_type"] = json!(f.icmp_type);
        rule["icmp_code"] = json!(f.icmp_code)
    } else {
        rule["source"]["ports"] = json!([f.sport]);
        rule["destination"]["ports"] = json!([f.dport])
    }
    if !f.interface.is_empty() {
        rule["interfaces"] = json!([f.interface])
    }
    json!({"prepend_state_rule":rule,"result_for_example":action,"scope":"All matching packets, including tracked replies. Empty interface means any interface. Review other examples before applying."})
}

pub fn trace(p: &Policy, f: &Facts, reply: bool) -> Vec<Value> {
    let mut steps = vec![];
    for explicit in [true, false] {
        for r in p.rules.iter().filter(|r| r.state.is_some() == explicit) {
            let miss = r.mismatch(f);
            steps.push(json!({"stage":if explicit{"state"}else{"general"},"rule":r.id,"mismatch":miss,"matches":miss.is_none()}));
            if matches!(miss, Some("unknown_identity" | "changed_identity")) {
                steps.push(
                    json!({"stage":"identity fallback","action":p.defaults.unknown_identity}),
                );
                return steps;
            }
            if miss.is_none() {
                return steps;
            }
        }
        if explicit {
            steps.push(json!({"stage":"automatic response","matches":reply}));
            if reply {
                return steps;
            }
        }
    }
    steps.push(json!({"stage":"directional default","action":p.resolve(f,reply,None).action}));
    steps
}
