//! Deterministic evaluator. Time is supplied by the caller in monotonic seconds.
mod packet;
use bastion_core::{Action, Direction, Facts, Limits, Mode, Policy, Protocol, State};
use packet::{Flow, Packet};
use serde::Serialize;
use std::collections::{BTreeSet, HashMap};
#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
pub struct Decision {
    pub action: Action,
    pub applied: Action,
    pub reason: &'static str,
    pub rule: Option<String>,
    pub state: Option<State>,
    pub log: bool,
}
impl Decision {
    fn new(action: Action, reason: &'static str) -> Self {
        Self {
            action,
            applied: action,
            reason,
            rule: None,
            state: None,
            log: false,
        }
    }
    fn drop(reason: &'static str) -> Self {
        Self::new(Action::Drop, reason)
    }
}
#[derive(Default, Debug, Serialize)]
pub struct Counters {
    pub packets: u64,
    pub allowed: u64,
    pub dropped: u64,
    pub malformed: u64,
    pub unsupported: u64,
    pub invalid_state: u64,
    pub capacity: u64,
    pub expired: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Syn,
    SynAck,
    Open,
    Closing,
    Udp,
    Echo,
}
#[derive(Clone, Copy)]
struct Entry {
    phase: Phase,
    until: u64,
}
#[derive(serde::Deserialize, Serialize)]
pub struct Observation(Result<Packet, packet::Error>);
impl Observation {
    pub fn capture(bytes: &[u8], dir: Direction) -> Self {
        Self(packet::parse(bytes, dir))
    }
}
type Index = HashMap<(Direction, Protocol), Vec<usize>>;
pub struct Engine {
    index: Option<Index>,
    policy: Policy,
    expiry: Option<u64>,
    limits: Limits,
    mode: Mode,
    flows: HashMap<Flow, Entry>,
    deadlines: BTreeSet<(u64, Flow)>,
    pub counters: Counters,
}
impl Engine {
    pub fn new(policy: Policy, limits: Limits, mode: Mode) -> Self {
        Self {
            index: None,
            expiry: policy.next_expiry(),
            policy,
            limits,
            mode,
            flows: HashMap::new(),
            deadlines: BTreeSet::new(),
            counters: Counters::default(),
        }
    }
    pub fn enable_index(&mut self) {
        let mut index = Index::new();
        for (i, r) in self.policy.rules.iter().enumerate() {
            index.entry(r.scope()).or_default().push(i);
        }
        self.index = Some(index);
    }
    pub fn policy_name(&self) -> &str {
        &self.policy.name
    }
    pub fn version(&self) -> &str {
        &self.policy.version
    }
    pub fn publish(&mut self, p: Policy, preserve: bool) {
        if !preserve || self.expiry.is_some() || p.next_expiry().is_some() {
            self.flows.clear();
            self.deadlines.clear();
        }
        self.expiry = p.next_expiry();
        self.policy = p;
        if self.index.is_some() {
            self.enable_index();
        }
    }
    pub fn tracked(&self) -> usize {
        self.flows.len()
    }
    pub fn expire(&mut self, now: u64) {
        if self.expiry.is_some_and(|t| t <= bastion_core::unix_time()) {
            self.policy.expire_rules(bastion_core::unix_time());
            self.expiry = self.policy.next_expiry();
            self.flows.clear();
            self.deadlines.clear();
        }
        while let Some(&(ts, key)) = self.deadlines.first() {
            if ts > now {
                break;
            }
            self.deadlines.pop_first();
            self.flows.remove(&key);
            self.counters.expired += 1;
        }
    }
    pub fn inspect(&mut self, bytes: &[u8], dir: Direction, interface: &str, now: u64) -> Decision {
        self.evaluate(bytes, dir, interface, now, |_, _, _| {})
    }
    pub fn evaluate(
        &mut self,
        bytes: &[u8],
        dir: Direction,
        interface: &str,
        now: u64,
        trace: impl FnOnce(&Policy, &Facts, bool),
    ) -> Decision {
        self.reconstruct(Observation::capture(bytes, dir), interface, now, trace)
    }
    pub fn reconstruct(
        &mut self,
        event: Observation,
        interface: &str,
        now: u64,
        trace: impl FnOnce(&Policy, &Facts, bool),
    ) -> Decision {
        self.attributed(event, None, interface, now, trace)
    }
    pub fn attributed(
        &mut self,
        event: Observation,
        identity: Option<bastion_core::Identity>,
        interface: &str,
        now: u64,
        trace: impl FnOnce(&Policy, &Facts, bool),
    ) -> Decision {
        self.expire(now);
        let mut d = match event.0 {
            Ok(pkt) => self.decide(pkt, identity, interface, now, trace),
            Err(packet::Error::Malformed) => {
                self.counters.malformed += 1;
                Decision::drop("malformed")
            }
            Err(packet::Error::Unsupported) => {
                self.counters.unsupported += 1;
                Decision::new(self.policy.defaults.unsupported, "unsupported")
            }
        };
        self.counters.packets += 1;
        if d.action == Action::Allow {
            self.counters.allowed += 1
        } else {
            self.counters.dropped += 1
        }
        if self.mode == Mode::Monitor {
            d.applied = Action::Allow
        }
        d
    }
    fn decide(
        &mut self,
        p: Packet,
        identity: Option<bastion_core::Identity>,
        interface: &str,
        now: u64,
        trace: impl FnOnce(&Policy, &Facts, bool),
    ) -> Decision {
        let flow = p.flow;
        let lookup = p.quoted.unwrap_or(flow);
        let reverse = self.flows.contains_key(&lookup.reverse());
        let key = if reverse { lookup.reverse() } else { lookup };
        let prev = self.flows.get(&key).copied();
        let Some((state, reply, next)) = transition(&p, prev.map(|e| e.phase), reverse) else {
            self.counters.invalid_state += 1;
            return Decision::drop("invalid_state");
        };
        let f = Facts {
            src: flow.src,
            identity,
            dst: flow.dst,
            sport: flow.sport,
            dport: flow.dport,
            direction: flow.dir,
            protocol: flow.proto,
            interface,
            state,
            icmp_type: p.kind,
            icmp_code: p.code,
        };
        trace(&self.policy, &f, reply);
        let result = if let Some(index) = &self.index {
            let candidates = index
                .get(&(f.direction, f.protocol))
                .into_iter()
                .flatten()
                .map(|&i| &self.policy.rules[i]);
            self.policy.resolve_candidates(&f, reply, None, candidates)
        } else {
            self.policy.resolve(&f, reply, None)
        };
        let mut d = Decision::new(result.action, result.reason);
        d.rule = result.rule.map(str::to_owned);
        d.log = result.log;
        d.state = Some(state);
        // Neither a denied packet nor an ICMP error extends the original timeout.
        if d.action == Action::Drop
            || p.quoted.is_some()
            || (flow.proto == Protocol::Icmp && !matches!(p.kind, 0 | 8))
        {
            return d;
        }
        if let Some(e) = prev {
            self.deadlines.remove(&(e.until, key));
            self.flows.remove(&key);
        }
        if let Some(phase) = next {
            if self.flows.len() >= self.limits.max_connections {
                self.counters.capacity += 1;
                return Decision::drop("capacity");
            }
            let t = &self.limits;
            let until = now.saturating_add(match phase {
                Phase::Syn | Phase::SynAck => t.handshake_seconds,
                Phase::Open => t.established_seconds,
                Phase::Closing => t.closing_seconds,
                Phase::Udp => t.udp_seconds,
                Phase::Echo => t.icmp_seconds,
            });
            self.flows.insert(key, Entry { phase, until });
            self.deadlines.insert((until, key));
        }
        d
    }
}
// Return the state visible to rules, automatic reply eligibility and next entry.
fn transition(
    p: &Packet,
    old: Option<Phase>,
    reverse: bool,
) -> Option<(State, bool, Option<Phase>)> {
    use Phase::*;
    use State::{Established, New};
    if p.quoted.is_some() {
        return old.map(|_| (State::Related, true, None));
    }
    match p.flow.proto {
        Protocol::Udp => Some((
            if old.is_some() { Established } else { New },
            reverse,
            Some(Udp),
        )),
        Protocol::Icmp => match p.kind {
            8 if !reverse => Some((New, false, Some(Echo))),
            0 if reverse && old == Some(Echo) => Some((Established, true, None)),
            0 | 8 => None,
            _ => Some((New, false, None)),
        },
        Protocol::Tcp => {
            let syn = p.flags & 2 != 0;
            let ack = p.flags & 16 != 0;
            let fin = p.flags & 1 != 0;
            let rst = p.flags & 4 != 0;
            if (syn && (fin || rst)) || (fin && rst) {
                return None;
            }
            if rst {
                return old.map(|_| (State::Closing, reverse, None));
            }
            match old {
                None | Some(Syn | SynAck) if syn && !ack && !reverse => {
                    // A delayed duplicate must not undo the observed SYN-ACK.
                    Some((New, false, Some(old.unwrap_or(Syn))))
                }
                Some(Syn | SynAck) if syn && ack && reverse => {
                    Some((Established, true, Some(SynAck)))
                }
                Some(SynAck) if ack && !syn && !reverse => {
                    Some((Established, false, Some(if fin { Closing } else { Open })))
                }
                Some(Open | Closing) if !syn && ack => {
                    if fin || old == Some(Closing) {
                        Some((State::Closing, reverse, Some(Closing)))
                    } else {
                        Some((Established, reverse, Some(Open)))
                    }
                }
                _ => None,
            }
        }
    }
}
