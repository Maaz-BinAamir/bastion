//! An analysis-only interval index. Each rule is indexed on its narrowest
//! endpoint dimension, then checked with the ordinary rule matcher.
use super::*;
use std::cmp::Reverse;

pub struct Work(usize);

impl Work {
    pub fn new(limit: usize) -> Self {
        Self(limit)
    }

    pub fn spend(&mut self, cost: usize) -> bool {
        match self.0.checked_sub(cost) {
            Some(left) => {
                self.0 = left;
                true
            }
            None => false,
        }
    }
}

struct Interval {
    start: u32,
    end: u32,
    max_end: u32,
    rule: usize,
}

fn prepare(nodes: &mut [Interval]) -> Option<u32> {
    let (left, rest) = nodes.split_at_mut(nodes.len() / 2);
    let (root, right) = rest.split_first_mut()?;
    root.max_end = prepare(left)
        .into_iter()
        .chain(prepare(right))
        .fold(root.end, u32::max);
    Some(root.max_end)
}

fn query(nodes: &[Interval], key: u32, found: &mut Vec<usize>, work: &mut Work) -> bool {
    let (left, rest) = nodes.split_at(nodes.len() / 2);
    let Some((root, right)) = rest.split_first() else {
        return true;
    };
    if !work.spend(1) {
        return false;
    }
    if key > root.max_end {
        return true;
    }
    if !query(left, key, found, work) {
        return false;
    }
    if root.start > key {
        return true;
    }
    if root.end >= key {
        found.push(root.rule);
    }
    query(right, key, found, work)
}

#[derive(Default)]
struct Scope {
    axes: [Vec<Interval>; 4],
    wildcards: Vec<usize>,
}

struct Index {
    scopes: HashMap<(Direction, Protocol), Scope>,
    scratch: Vec<usize>,
}

fn ranges(r: &Rule) -> [Vec<(u32, u32)>; 4] {
    let addresses = |ep: &Endpoint| {
        ep.nets
            .iter()
            .map(|n| (n.network().into(), n.broadcast().into()))
            .collect()
    };
    let ports = |ep: &Endpoint| {
        ep.ports
            .iter()
            .map(|p| match *p {
                Port::Single(n) => (n.into(), n.into()),
                Port::Range([a, b]) => (a.into(), b.into()),
            })
            .collect()
    };
    [
        addresses(&r.source),
        addresses(&r.destination),
        ports(&r.source),
        ports(&r.destination),
    ]
}

impl Index {
    fn new(rules: &[Rule]) -> Self {
        let mut scopes = HashMap::<_, Scope>::new();
        for (i, r) in rules.iter().enumerate().filter(|(_, r)| r.enabled) {
            let scope = scopes.entry(r.scope()).or_default();
            let ranges = ranges(r);
            let axis = ranges
                .iter()
                .enumerate()
                .filter(|(_, ranges)| !ranges.is_empty())
                .min_by_key(|(axis, ranges)| {
                    let width: u64 = ranges
                        .iter()
                        .map(|&(a, b)| u64::from(b) - u64::from(a) + 1)
                        .sum();
                    width * if *axis < 2 { 1 } else { 65_536 }
                })
                .map(|(axis, _)| axis);
            if let Some(axis) = axis {
                scope.axes[axis].extend(ranges[axis].iter().map(|&(start, end)| Interval {
                    start,
                    end,
                    max_end: end,
                    rule: i,
                }));
            } else {
                scope.wildcards.push(i);
            }
        }
        for scope in scopes.values_mut() {
            for axis in &mut scope.axes {
                axis.sort_unstable_by_key(|node| node.start);
                prepare(axis);
            }
        }
        Self {
            scopes,
            scratch: Vec::new(),
        }
    }

    fn candidates(&mut self, f: &Facts, work: &mut Work) -> Option<&[usize]> {
        self.scratch.clear();
        if !work.spend(1) {
            return None;
        }
        if let Some(scope) = self.scopes.get(&(f.direction, f.protocol)) {
            if !work.spend(scope.wildcards.len()) {
                return None;
            }
            self.scratch.extend(&scope.wildcards);
            for (axis, key) in
                scope
                    .axes
                    .iter()
                    .zip([f.src.into(), f.dst.into(), f.sport.into(), f.dport.into()])
            {
                if !query(axis, key, &mut self.scratch, work) {
                    return None;
                }
            }
            // Bounds sorting and deduplication even with heavily overlapping lists.
            let n = self.scratch.len();
            if !work.spend(n.saturating_mul(n.max(1).ilog2() as usize + 1)) {
                return None;
            }
            self.scratch.sort_unstable();
            self.scratch.dedup();
        }
        Some(&self.scratch)
    }
}

fn predicate_cost(r: &Rule) -> usize {
    1 + r.source.nets.len()
        + r.destination.nets.len()
        + r.source.ports.len()
        + r.destination.ports.len()
        + r.interfaces.len()
        + 2 * r.applications.len()
}

pub struct PolicyIndex<'a> {
    p: &'a Policy,
    rules: Index,
    assertions: Index,
    matches: Vec<usize>,
    required: Vec<&'a Rule>,
}

type Selection<'a> = (usize, &'a Rule, Option<&'static str>);

impl<'a> PolicyIndex<'a> {
    pub fn new(p: &'a Policy) -> Self {
        Self {
            p,
            rules: Index::new(&p.rules),
            assertions: Index::new(&p.requirements),
            matches: Vec::new(),
            required: Vec::new(),
        }
    }

    /// Return the decision, the decision with its selected rule removed, and
    /// the selected rule index (including selections that triggered fallback).
    pub fn evaluate(
        &mut self,
        f: &Facts,
        reply: bool,
        work: &mut Work,
    ) -> Option<(Outcome<'a>, Outcome<'a>, Option<usize>)> {
        let mut first: Option<Selection> = None;
        let mut second: Option<Selection> = None;
        let priority = |(i, r, _): Selection| (r.state.is_some(), Reverse(i));
        self.matches.clear();
        for &i in self.rules.candidates(f, work)? {
            let r = &self.p.rules[i];
            if !work.spend(predicate_cost(r)) {
                return None;
            }
            let miss = r.mismatch(f);
            if miss.is_none() {
                self.matches.push(i);
            }
            if (!reply || r.state.is_some())
                && matches!(miss, None | Some("unknown_identity" | "changed_identity"))
            {
                let next = (i, r, miss);
                if first.is_none_or(|old| priority(next) > priority(old)) {
                    second = first;
                    first = Some(next);
                } else if second.is_none_or(|old| priority(next) > priority(old)) {
                    second = Some(next);
                }
            }
        }
        let outcome = |selected: Option<Selection<'a>>| {
            self.p
                .outcome(f, reply, selected.map(|(_, r, miss)| (r, miss)))
        };
        Some((outcome(first), outcome(second), first.map(|(i, _, _)| i)))
    }

    pub fn matches(&self) -> &[usize] {
        &self.matches
    }

    pub fn requirements(&mut self, f: &Facts, work: &mut Work) -> Option<&[&'a Rule]> {
        self.required.clear();
        for &i in self.assertions.candidates(f, work)? {
            let r = &self.p.requirements[i];
            if !work.spend(predicate_cost(r)) {
                return None;
            }
            if r.matches(f) {
                self.required.push(r);
            }
        }
        Some(&self.required)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agrees_with_reference_for_overlaps_and_identity_fallback() -> Result<()> {
        let app = json!({"path":"/usr/bin/bastion-demo","uid":42,"sha256":"a".repeat(64)});
        let mut rules = vec![
            json!({"id":"app","direction":"outbound","protocol":"tcp","state":"established","action":"allow",
                "source":{"ports":[[80,90],85]},"applications":[app]}),
            json!({"id":"general","direction":"outbound","protocol":"tcp","action":"drop",
                "source":{"addresses":["10.1.0.0/16","10.1.1.0/24"]},"interfaces":["eth0"]}),
            json!({"id":"specific","direction":"outbound","protocol":"tcp","state":"established","action":"drop","log":true,
                "destination":{"ports":[80,65535]}}),
            json!({"id":"expired","direction":"inbound","protocol":"udp","action":"drop","expires_at":1}),
            json!({"id":"icmp","direction":"inbound","protocol":"icmp","icmp_type":3,"icmp_code":1,"action":"allow"}),
        ];
        for i in 0..24 {
            rules.push(
                json!({"id":format!("overlap-{i}"),"direction":"outbound","protocol":"tcp",
                "action":if i % 2 == 0 {"allow"} else {"drop"},
                "source":{"ports":[[70+i,100+i],[85,115]]},"log":i%3==0}),
            );
        }
        let input = json!({"schema_version":1,"name":"mixed","defaults":{"inbound":"allow","outbound":"allow"},
            "rules":rules,"assertions":[{"id":"check","direction":"outbound","protocol":"tcp",
                "state":"new","destination":{"ports":[[70,100],80]},"expected":"allow"}]});
        let p = Policy::parse(&input.to_string())?;
        let old = Policy::parse(&json!({"schema_version":1,"name":"previous","defaults":{"inbound":"drop","outbound":"allow"},
            "rules":[{"id":"old","direction":"outbound","protocol":"tcp","action":"drop",
                "destination":{"addresses":["192.0.2.0/24"]}}]}).to_string())?;
        let mut work = Work::new(usize::MAX);
        for policy in [&p, &old] {
            let mut index = PolicyIndex::new(policy);
            assert!(visit(&p, Some(&old), true, |f, reply, _| {
                let Some((actual, without, selected)) = index.evaluate(f, reply, &mut work) else {
                    return false;
                };
                let reference = policy.resolve(f, reply, None);
                assert_eq!(actual, reference);
                let reference_selected = [true, false]
                    .into_iter()
                    .filter(|explicit| *explicit || !reply)
                    .find_map(|explicit| {
                        policy.rules.iter().position(|r| {
                            r.state.is_some() == explicit
                                && matches!(
                                    r.mismatch(f),
                                    None | Some("unknown_identity" | "changed_identity")
                                )
                        })
                    });
                assert_eq!(selected, reference_selected);
                assert_eq!(
                    without,
                    policy.resolve(f, reply, selected.map(|i| policy.rules[i].id.as_str()))
                );
                assert_eq!(
                    index.matches(),
                    policy
                        .rules
                        .iter()
                        .enumerate()
                        .filter_map(|(i, r)| r.matches(f).then_some(i))
                        .collect::<Vec<_>>()
                );
                assert_eq!(
                    index
                        .requirements(f, &mut work)
                        .map(|v| v.iter().map(|a| &a.id).collect::<Vec<_>>()),
                    Some(
                        policy
                            .requirements
                            .iter()
                            .filter(|a| a.matches(f))
                            .map(|a| &a.id)
                            .collect()
                    )
                );
                true
            }));
        }
        let mut dense = input;
        dense["rules"] = json!(
            (0..100)
                .map(|i| json!({"id":format!("wildcard-{i}"),
            "direction":"outbound","protocol":"tcp","action":"allow"}))
                .collect::<Vec<_>>()
        );
        let dense = Policy::parse(&dense.to_string())?;
        let result = inspect(&dense, None, &Evidence::default());
        assert_eq!(result["complete_grid"], false);
        assert_eq!(result["assertions"]["status"], "inconclusive");
        Ok(())
    }
}
