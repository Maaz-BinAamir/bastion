#![allow(clippy::unwrap_used)]
use bastion_core::{
    Action::{Allow, Drop},
    Direction::{Inbound as In, Outbound as Out},
    *,
};
use bastion_engine::Engine;
use proptest::prelude::*;
const SAMPLE: &str = include_str!("../../../examples/policies/m1.json");
fn engine(mode: Mode, cap: usize) -> Engine {
    Engine::new(
        Policy::parse(SAMPLE).unwrap(),
        Limits {
            max_connections: cap,
            ..Limits::default()
        },
        mode,
    )
}
fn packet(proto: u8, flags: u8, back: bool, port: u16) -> Vec<u8> {
    let len = if proto == 6 { 40 } else { 28 };
    let mut p = vec![0; len];
    p[0] = 69;
    p[3] = len as u8;
    p[9] = proto;
    let (a, b, src, dst) = if back {
        (1, 2, port, 40500)
    } else {
        (2, 1, 40500, port)
    };
    p[12..20].copy_from_slice(&[10, 10, 1, a, 10, 10, 1, b]);
    p[20..22].copy_from_slice(&src.to_be_bytes());
    p[22..24].copy_from_slice(&dst.to_be_bytes());
    match proto {
        6 => {
            p[32] = 80;
            p[33] = flags
        }
        17 => p[25] = 8,
        1 => {
            p[20] = flags;
            p[21] = 0;
            p[25] = 3
        }
        _ => {}
    }
    p
}
#[test]
fn duplicate_syn_keeps_handshake_progress() {
    let mut e = engine(Mode::Enforce, 1);
    for (flags, back) in [(2, false), (18, true), (2, false), (16, false)] {
        assert_eq!(
            e.inspect(
                &packet(6, flags, back, 18080),
                if back { Out } else { In },
                "lab1",
                0
            )
            .action,
            Allow
        );
    }
}

#[test]
fn handshake_reply_and_fin() {
    let mut e = engine(Mode::Enforce, 1);
    for (i, (flags, b)) in [
        (2, false),
        (18, true),
        (16, false),
        (24, true),
        (17, false),
        (16, true),
    ]
    .into_iter()
    .enumerate()
    {
        let d = e.inspect(
            &packet(6, flags, b, 18080),
            if b { Out } else { In },
            "lab1",
            i as u64,
        );
        assert_eq!(d.applied, Allow);
        if b {
            assert_eq!(d.reason, "tracked_reply")
        }
    }
    e.expire(35);
    assert_eq!(e.tracked(), 0);
    assert_eq!(
        e.inspect(&packet(6, 16, false, 18080), In, "", 36).reason,
        "invalid_state"
    );
}
#[test]
fn state_precedes_automatic_return() {
    let mut e = engine(Mode::Enforce, 1);
    assert_eq!(
        e.inspect(&packet(6, 2, false, 18081), In, "", 0).action,
        Allow
    );
    let d = e.inspect(&packet(6, 18, true, 18081), Out, "", 1);
    assert_eq!(d.action, Drop);
    assert_eq!(d.rule.as_deref(), Some("deny-established-18081"));
}
#[test]
fn denied_does_not_create_or_refresh() {
    let mut e = engine(Mode::Enforce, 1);
    assert_eq!(
        e.inspect(&packet(17, 0, false, 18082), In, "", 0).action,
        Drop
    );
    assert_eq!(e.tracked(), 0);
    e.inspect(&packet(17, 0, false, 18080), In, "", 0);
    assert_eq!(
        e.inspect(&packet(6, 2, false, 18080), In, "", 59).reason,
        "capacity"
    );
    assert_eq!(e.tracked(), 1);
    assert_eq!(
        e.inspect(&packet(6, 2, false, 18080), In, "", 60).action,
        Allow
    );
    assert_eq!(e.counters.expired, 1);
    assert_eq!(e.counters.capacity, 1);
}
#[test]
fn related_icmp_must_quote_live_exchange() {
    let mut e = engine(Mode::Enforce, 3);
    let original = packet(17, 0, false, 18080);
    let mut err = packet(1, 3, true, 0);
    err.extend_from_slice(&original);
    err[3] = 56;
    assert_eq!(e.inspect(&err, Out, "", 0).reason, "invalid_state");
    e.inspect(&original, In, "", 1);
    let d = e.inspect(&err, Out, "", 2);
    assert_eq!(d.state, Some(State::Related));
    assert_eq!(d.reason, "tracked_reply");
    e.expire(61);
    assert_eq!(e.tracked(), 0);
}
#[test]
fn echo_reply_consumed_once() {
    let mut e = engine(Mode::Enforce, 2);
    assert_eq!(e.inspect(&packet(1, 8, false, 0), In, "", 0).action, Allow);
    assert_eq!(
        e.inspect(&packet(1, 0, true, 0), Out, "", 1).reason,
        "tracked_reply"
    );
    assert_eq!(
        e.inspect(&packet(1, 0, true, 0), Out, "", 2).reason,
        "invalid_state"
    );
}
#[test]
fn monitor_rejects_hypothetically() {
    let mut e = engine(Mode::Monitor, 2);
    for p in [
        vec![],
        packet(47, 0, false, 0),
        packet(6, 18, false, 0),
        packet(17, 0, false, 53),
    ] {
        let d = e.inspect(&p, In, "", 0);
        assert_eq!(d.action, Drop);
        assert_eq!(d.applied, Allow);
    }
    assert_eq!(
        (
            e.counters.malformed,
            e.counters.unsupported,
            e.counters.invalid_state
        ),
        (1, 1, 1)
    );
}
#[test]
fn bad_lengths_and_fragments() {
    let mut e = engine(Mode::Enforce, 1);
    for (proto, offset, value) in [
        (6, 0, 68),
        (6, 32, 255),
        (17, 25, 7),
        (17, 6, 32),
        (6, 7, 1),
        (1, 21, 1),
    ] {
        let mut p = packet(proto, if proto == 1 { 8 } else { 2 }, false, 18080);
        p[offset] = value;
        assert_eq!(e.inspect(&p, In, "", 0).reason, "malformed")
    }
}
#[test]
fn ranges_interfaces_and_order() {
    let json = r#"{"schema_version":1,"name":"test","defaults":{"inbound":"allow","outbound":"drop"},
 "rules":[{"id":"r1","direction":"inbound","protocol":"udp","interfaces":["lab1"],"source":{"addresses":["10.10.1.0/24"]},"destination":{"ports":[[100,200]]},"action":"drop"},
 {"id":"r2","direction":"inbound","protocol":"udp","action":"allow"}]}"#;
    let mut e = Engine::new(
        Policy::parse(json).unwrap(),
        Limits::default(),
        Mode::Enforce,
    );
    for (port, dev, rule) in [
        (99, "lab1", "r2"),
        (100, "lab1", "r1"),
        (200, "lab1", "r1"),
        (201, "lab1", "r2"),
        (100, "lab2", "r2"),
    ] {
        assert_eq!(
            e.inspect(&packet(17, 0, false, port), In, dev, 0)
                .rule
                .as_deref(),
            Some(rule)
        )
    }
}
#[test]
fn schema_errors() {
    for p in [
        SAMPLE.replace("[18081]", "[]"),
        SAMPLE.replace("trusted-tcp", "trusted-udp"),
        SAMPLE.replace("10.10.1.2", "10.10.1.2/24"),
        SAMPLE.replace("address_group\"", "typo\""),
        SAMPLE.replace("port_group\":\"echo", "port_group\":\"none"),
        SAMPLE.replace("18080", "[80,22]"),
        SAMPLE.replace("\"tcp\"", "\"icmp\""),
        SAMPLE.replace("schema_version", "version"),
    ] {
        assert!(Policy::parse(&p).is_err(), "{p}");
    }
    assert!(Settings::parse(include_str!("../../../examples/bastion.json")).is_ok());
    assert!(Settings::parse(r#"{"schema_version":2}"#).is_err());
}

#[test]
fn truncated_transport_headers_are_never_admitted() {
    let mut e = engine(Mode::Enforce, 1);
    for proto in [1, 6, 17] {
        let raw = packet(proto, 2, false, 18080);
        for end in 0..raw.len() {
            let mut short = raw[..end].to_vec();
            if end >= 4 {
                short[3] = end as u8;
            }
            assert_eq!(e.inspect(&short, In, "", 0).reason, "malformed");
        }
    }
    assert_eq!(e.tracked(), 0)
}

#[test]
fn outbound_udp_return_loses_permission_at_idle_deadline() {
    let mut e = engine(Mode::Enforce, 2);
    let request = packet(17, 0, true, 53);
    let response = packet(17, 0, false, 53);
    assert_eq!(e.inspect(&request, Out, "", 0).action, Allow);
    assert_eq!(e.inspect(&response, In, "", 1).reason, "tracked_reply");
    assert_eq!(e.inspect(&response, In, "", 61).action, Drop);
    assert_eq!(e.tracked(), 0)
}
proptest! {
 #[test]
 fn arbitrary_datagrams_never_block_in_monitor(bytes in proptest::collection::vec(any::<u8>(),0..512)){
 let mut e=engine(Mode::Monitor,1);
 prop_assert_eq!(e.inspect(&bytes,In,"",0).applied,Allow);
 }
}

#[test]
fn publish_preserves_only_explicitly_retained_state() {
    let mut e = engine(Mode::Enforce, 4);
    let request = packet(17, 0, false, 18080);
    let reply = packet(17, 0, true, 18080);
    assert_eq!(e.inspect(&request, In, "lab1", 0).applied, Allow);
    e.publish(Policy::parse(SAMPLE).unwrap(), true);
    assert_eq!(e.inspect(&reply, Out, "lab1", 1).reason, "tracked_reply");
    let mut restricted = Policy::parse(SAMPLE).unwrap();
    restricted.defaults.outbound = Drop;
    e.publish(restricted, false);
    assert_eq!(e.inspect(&reply, Out, "lab1", 2).applied, Drop);
}

#[test]
fn restored_temporary_rule_never_renews_a_flow() {
    let mut e = engine(Mode::Enforce, 4);
    let request = packet(17, 0, false, 18080);
    let reply = packet(17, 0, true, 18080);
    let mut restored = Policy::parse(SAMPLE).unwrap();
    restored.defaults.outbound = Drop;
    restored.rules[3].expires_at = Some(1);
    assert_eq!(e.inspect(&request, In, "lab1", 0).applied, Allow);
    e.publish(restored, true);
    assert_eq!(e.inspect(&reply, Out, "lab1", 1).applied, Drop);
    assert_eq!(e.inspect(&request, In, "lab1", 2).applied, Drop);
    assert_eq!(e.tracked(), 0);
}

#[test]
fn indexed_agreement_across_replacement() {
    let mut reference = engine(Mode::Enforce, 100);
    let mut indexed = engine(Mode::Enforce, 100);
    indexed.enable_index();
    for policy in [
        SAMPLE,
        include_str!("../../../examples/m5/policy.json"),
        include_str!("../../../examples/m2/candidate.json"),
    ] {
        for e in [&mut reference, &mut indexed] {
            e.publish(Policy::parse(policy).unwrap(), false);
        }
        for port in (0..512).chain([18080, 18081, 19000]) {
            for (proto, flags, back) in [
                (17, 0, false),
                (17, 0, true),
                (6, 2, false),
                (6, 18, true),
                (1, 8, false),
                (1, 0, true),
            ] {
                let data = packet(proto, flags, back, port);
                let dir = if back { Out } else { In };
                assert_eq!(
                    reference.inspect(&data, dir, "lab1", port.into()),
                    indexed.inspect(&data, dir, "lab1", port.into()),
                    "{port} {proto} {back}"
                );
            }
        }
    }
}
