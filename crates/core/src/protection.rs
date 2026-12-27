//! Management-only requirements for new connections. Never insert enforcement rules.
use super::*;
use serde_json::{Value, json};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Protection {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub direction: Direction,
    pub protocol: Protocol,
    pub port: u16,
    pub remote: String,
    pub expected: Action,
    #[serde(default)]
    pub exclusive: bool,
}

impl Protection {
    fn network(&self) -> Result<Ipv4Net> {
        net(if self.remote == "any" {
            "0.0.0.0/0"
        } else {
            &self.remote
        })
        .context("Use an IPv4 address, aligned subnet or any")
    }
    // The siblings along the path to a prefix partition its complement.
    fn parts(&self) -> Result<Vec<(Action, Vec<Ipv4Net>)>> {
        let n = self.network()?;
        ensure!(
            !self.name.trim().is_empty() && self.name.len() <= 100 && self.description.len() <= 512,
            "Name must be 1–100 bytes and description at most 512"
        );
        ensure!(
            !self.id.is_empty()
                && self.id.len() <= 64
                && self
                    .id
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-'),
            "Invalid protection ID"
        );
        ensure!(
            self.port > 0 && self.protocol != Protocol::Icmp,
            "Use TCP or UDP and port 1–65535"
        );
        let mut out = vec![(self.expected, vec![n])];
        if self.exclusive {
            ensure!(
                self.direction == Direction::Inbound
                    && self.expected == Action::Allow
                    && n.prefix_len() > 0,
                "Exclusive access needs an inbound allow with a specific source"
            );
            let mut rest = vec![];
            for prefix in 1..=n.prefix_len() {
                let sibling = u32::from(n.network()) ^ (1u32 << (32 - prefix));
                rest.push(Ipv4Net::new(Ipv4Addr::from(sibling), prefix)?.trunc());
            }
            out.push((Action::Drop, rest));
        }
        Ok(out)
    }
    pub fn key(&self, action: Action) -> String {
        format!("service-{}-{action:?}", self.id)
    }
}

/// Check intentions independently of rule order or observed traffic.
pub fn validate(items: &[Protection]) -> Result<Vec<String>> {
    ensure!(items.len() <= 128, "At most 128 protections");
    let mut warnings = vec![];
    let mut ids = HashSet::new();
    let mut groups: Vec<Vec<(Action, Vec<Ipv4Net>)>> = vec![];
    for a in items {
        ensure!(ids.insert(&a.id), "Duplicate protection ID");
        let parts = a.parts()?;
        let mut overlaps = false;
        for (b, other) in items.iter().zip(&groups) {
            if (a.protocol, a.direction, a.port) != (b.protocol, b.direction, b.port) {
                continue;
            }
            ensure!(
                &parts != other,
                "Duplicate protections: {} and {}",
                a.name,
                b.name
            );
            for (ax, xs) in &parts {
                for (by, ys) in other {
                    for x in xs {
                        for y in ys {
                            if x.contains(&y.network()) || y.contains(&x.network()) {
                                ensure!(
                                    ax == by,
                                    "Conflicting protections {} and {}: {:?} {:?} port {} remote {} requires both Allow and Drop",
                                    a.name,
                                    b.name,
                                    a.direction,
                                    a.protocol,
                                    a.port,
                                    x.network().max(y.network())
                                );
                                overlaps = true;
                            }
                        }
                    }
                }
            }
        }
        if overlaps {
            warnings.push(format!("{} overlaps compatible requirements. Covered traffic will remain independently protected.",a.name));
        }
        groups.push(parts);
    }
    Ok(warnings)
}

pub fn attach(policy: &mut Policy, items: &[Protection]) -> Result<()> {
    validate(items)?;
    let mut assertions = vec![];
    for item in items {
        for (expected, nets) in item.parts()? {
            let id = item.key(expected);
            ensure!(
                !policy.requirements.iter().any(|r| r.id == id),
                "Reserved assertion ID {id}"
            );
            let mut a = json!({"id":id,"direction":item.direction,"protocol":item.protocol,"state":"new","destination":{"ports":[item.port]},"expected":expected});
            let endpoint = if item.direction == Direction::Inbound {
                "source"
            } else {
                "destination"
            };
            a[endpoint]["addresses"] =
                json!(nets.iter().map(ToString::to_string).collect::<Vec<_>>());
            assertions.push(a);
        }
    }
    if !assertions.is_empty() {
        let compiled=Policy::parse(&json!({"schema_version":1,"name":"service checks","rules":[],"defaults":{"inbound":"drop","outbound":"drop"},"assertions":assertions}).to_string())?;
        policy.requirements.extend(compiled.requirements);
    }
    Ok(())
}

pub fn results(items: &[Protection], report: &Value) -> Vec<Value> {
    items
        .iter()
        .map(|item| {
            let failure = std::iter::once(item.expected)
                .chain(item.exclusive.then_some(Action::Drop))
                .find_map(|a| report["assertions"]["failures"].get(item.key(a)));
            let status = if failure.is_some() {
                "Conflict"
            } else if report["complete_grid"] == true {
                "Passing"
            } else {
                "Inconclusive"
            };
            json!({"service":item,"status":status,"failure":failure})
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn service(id: &str, remote: &str) -> Protection {
        Protection {
            id: id.into(),
            name: id.into(),
            description: String::new(),
            protocol: Protocol::Tcp,
            direction: Direction::Inbound,
            port: 443,
            remote: remote.into(),
            expected: Action::Allow,
            exclusive: false,
        }
    }
    #[test]
    fn intersection() -> Result<()> {
        let a = service("a", "10.0.0.0/24");
        let mut b = service("b", "10.0.0.1");
        assert!(validate(&[b.clone(), service("c", "10.0.0.1/32")]).is_err());
        assert_eq!(validate(&[a.clone(), b.clone()])?.len(), 1);
        b.expected = Action::Drop;
        assert!(
            validate(&[a.clone(), b.clone()])
                .err()
                .context("Expected conflict")?
                .to_string()
                .contains("10.0.0.1")
        );
        for independent in [
            Protection {
                port: 22,
                ..b.clone()
            },
            Protection {
                direction: Direction::Outbound,
                ..b.clone()
            },
            Protection {
                protocol: Protocol::Udp,
                ..b.clone()
            },
            Protection {
                remote: "10.0.1.1".into(),
                ..b
            },
        ] {
            validate(&[a.clone(), independent])?;
        }
        Ok(())
    }
    #[test]
    fn complement() -> Result<()> {
        for remote in [
            "0.0.0.0",
            "255.255.255.255",
            "10.0.0.0/24",
            "192.0.2.128/25",
        ] {
            let a = Protection {
                exclusive: true,
                ..service("a", remote)
            };
            let parts = a.parts()?;
            for ip in (0..256)
                .map(|v| 0xc0000200 + v)
                .chain([0, u32::MAX, 0x0a0000ff, 0x0a000100])
            {
                assert_eq!(
                    parts
                        .iter()
                        .flat_map(|(_, ns)| ns)
                        .filter(|n| n.contains(&Ipv4Addr::from(ip)))
                        .count(),
                    1
                );
            }
            assert!(validate(&[a, service("b", "any")]).is_err());
        }
        Ok(())
    }
    #[test]
    fn outbound_destination_and_exclusive_host() -> Result<()> {
        let mut p = Policy::parse(
            r#"{"name":"test","schema_version":1,"defaults":{"inbound":"drop","outbound":"drop"},"rules":[
        {"id":"dns","direction":"outbound","protocol":"udp","destination":{"addresses":["1.1.1.1"],"ports":[53]},"action":"allow"},
        {"id":"private","direction":"inbound","protocol":"tcp","source":{"addresses":["10.1.0.0/24"]},"destination":{"ports":[443]},"action":"allow"}]}"#,
        )?;
        let dns = Protection {
            direction: Direction::Outbound,
            protocol: Protocol::Udp,
            port: 53,
            ..service("dns", "1.1.1.1")
        };
        let private = Protection {
            exclusive: true,
            ..service("private", "10.1.0.0/24")
        };
        let items = [dns, private];
        attach(&mut p, &items)?;
        let report = analysis::inspect(&p, None, &Default::default());
        assert!(
            results(&items, &report)
                .iter()
                .all(|r| r["status"] == "Passing")
        );
        Ok(())
    }
    #[test]
    fn dormant_and_identity() -> Result<()> {
        let mut p = Policy::parse(
            r#"{"name":"test","schema_version":1,"defaults":{"inbound":"drop","outbound":"allow"},"rules":[]}"#,
        )?;
        let version = p.version.clone();
        let items = [service("a", "10.0.0.1")];
        attach(&mut p, &items)?;
        assert_eq!(p.version, version);
        assert!(p.rules.is_empty());
        let report = analysis::inspect(&p, None, &Default::default());
        assert_eq!(results(&items, &report)[0]["status"], "Conflict");
        Ok(())
    }
}
