//! Accelerated, labelled experiment. Management and live tests separately
//! verify approval, persistence and the telemetry-to-detector path.
use super::*;
use std::{
    fs::File,
    io::{BufRead, BufReader, BufWriter, Write},
};

#[derive(Deserialize)]
struct Trial {
    profile: String,
    seed: u64,
    train: Vec<Row>,
    tune: Vec<Row>,
    trusted_refresh: Vec<Row>,
    test: Vec<Row>,
}

fn event(at: u64) -> Value {
    json!({"at":at,"evidence":{"input":{"direction":"outbound","dst":"192.0.2.7"}}})
}

fn train_events(rows: &[Row]) -> Vec<Value> {
    let mut packets = 0;
    let mut events = vec![];
    // The same 4096-event limit as management, applied to a clean suffix.
    for row in rows.iter().rev() {
        packets += row.packets;
        if packets > 4096 {
            break;
        }
        events.extend((0..row.packets).map(|_| event(row.at)));
    }
    events.reverse();
    events
}

fn replay(p: &mut Profiles, rows: &[Row]) -> Vec<Value> {
    rows.iter()
        .filter_map(|row| {
            let mut alert = None;
            for _ in 0..row.packets {
                let mut e = event(row.at);
                p.observe(&mut e);
                if let Some(values) = e["alerts"].as_array()
                    && let Some(host) = values.iter().find(|value| value["scope"] == "host")
                {
                    assert!(alert.is_none());
                    alert = Some(host.clone());
                }
            }
            alert
        })
        .collect()
}

#[test]
#[ignore = "requires labelled experiment files"]
fn replay_held_out_rates() -> Result<()> {
    let input = std::env::var("BASTION_RATES_INPUT")?;
    let output = std::env::var("BASTION_RATES_OUTPUT")?;
    let mut output = BufWriter::new(File::options().write(true).create_new(true).open(output)?);
    for raw in BufReader::new(File::open(input)?).lines() {
        let trial: Trial = serde_json::from_str(&raw?)?;
        assert_eq!(
            (trial.train.len(), trial.tune.len(), trial.test.len()),
            (1500, 500, 500)
        );
        assert!(
            trial
                .train
                .iter()
                .chain(&trial.trusted_refresh)
                .all(|r| !r.anomaly)
        );
        let training = train_events(&trial.train);
        let mut initial = Profiles::default();
        initial.learn(
            &training,
            training[0]["at"].as_u64().context("train start")?,
            trial.train[1499].at,
        )?;
        let frozen = serde_json::to_string(&initial)?;
        let host = initial.review()[0].clone();
        let cutoff = host["alert_at"].as_f64().context("threshold")?;
        let fixed = replay(&mut initial, &trial.test);
        let expected: Vec<_> = trial
            .test
            .iter()
            .filter(|r| f64::from(r.packets) >= cutoff)
            .map(|r| r.at)
            .collect();
        assert_eq!(
            expected,
            fixed
                .iter()
                .filter_map(|a| a["at"].as_u64())
                .collect::<Vec<_>>()
        );

        let mut best = (-1., 3, String::new());
        let mut tuning = BTreeMap::new();
        for k in [3, 2, 4, 5] {
            let mut profiles: Profiles = serde_json::from_str(&frozen)?;
            let (_, model) = profiles.set_sensitivity("host", k)?;
            let threshold = model["alert_at"].as_f64().context("threshold")?;
            let stats = metrics(&trial.tune, threshold, &|count| count);
            tuning.insert(k, stats.clone());
            let f1 = stats["f1"].as_f64().context("tuning F1")?;
            if f1 > best.0 {
                best = (f1, k, serde_json::to_string(&profiles)?);
            }
        }
        let mut tuned: Profiles = serde_json::from_str(&best.2)?;
        replay(&mut tuned, &trial.tune);
        let warning = tuned.review()[0]["baseline_deviation"].clone();
        let mut refined: Profiles = serde_json::from_str(&serde_json::to_string(&tuned)?)?;
        let mut approved = Value::Null;
        if trial.profile == "drift" && !warning.is_null() {
            let training = train_events(&trial.trusted_refresh);
            let end = trial.trusted_refresh.last().context("refresh end")?.at;
            let refresh = refined.review_refresh(
                "host",
                &training,
                training[0]["at"].as_u64().context("refresh start")?,
                end,
            )?;
            approved = refresh.review.clone();
            refresh.apply(&mut refined);
        }
        let tuned_alerts = replay(&mut tuned, &trial.test);
        let refined_alerts = replay(&mut refined, &trial.test);
        let result = json!({"profile":trial.profile,"seed":trial.seed,"tuning":tuning,"sensitivity":best.1,
            "original_baseline":host,"refreshed_baseline":approved,"warning_after_tune":warning,
            "models":{"original":fixed,"sensitivity_only":tuned_alerts,"refined":refined_alerts},
            "refined_groups":group_alerts(refined_alerts, 0)});
        writeln!(output, "{}", result)?;
    }
    output.flush()?;
    Ok(())
}
