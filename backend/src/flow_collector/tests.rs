// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Fuzz-style tests: random and mutated datagrams through every decoder and the collector.
//! They must never panic, and what they produce stays within the caps.

use super::*;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

const ROUNDS: usize = 20_000;

fn exporter() -> IpAddr {
    "192.0.2.1".parse().unwrap()
}

fn random_bytes(rng: &mut StdRng, max: usize) -> Vec<u8> {
    let len = rng.gen_range(0..=max);
    (0..len).map(|_| rng.gen()).collect()
}

/// A valid datagram with a few random bytes flipped, cut or extended.
fn mutate(rng: &mut StdRng, valid: &[u8]) -> Vec<u8> {
    let mut out = valid.to_vec();
    for _ in 0..rng.gen_range(1..8) {
        if out.is_empty() {
            break;
        }
        let at = rng.gen_range(0..out.len());
        match rng.gen_range(0..4) {
            0 => out[at] = rng.gen(),
            1 => out[at] = 0xff,
            2 => out.truncate(at),
            _ => out.extend_from_slice(&random_bytes(rng, 64)),
        }
    }
    out
}

fn with_version(rng: &mut StdRng, version: &[u8], max: usize) -> Vec<u8> {
    let mut out = version.to_vec();
    out.extend_from_slice(&random_bytes(rng, max));
    out
}

#[test]
fn random_bytes_never_panic_any_decoder() {
    let mut rng = StdRng::seed_from_u64(7);
    let mut cache = TemplateCache::new(64, 16);
    for _ in 0..ROUNDS {
        let junk = random_bytes(&mut rng, 1500);
        let _ = netflow_v5::decode(&junk);
        let _ = netflow_v9::decode(exporter(), &junk, &mut cache);
        let _ = ipfix::decode(exporter(), &junk, &mut cache);
        let _ = sflow::decode(&junk);
        // with the right version in front, the decoders go further into the junk
        let _ = netflow_v5::decode(&with_version(&mut rng, &[0, 5], 1500));
        let _ = sflow::decode(&with_version(&mut rng, &[0, 0, 0, 5, 0, 0, 0, 1], 1500));
        if let Ok(d) = netflow_v9::decode(exporter(), &with_version(&mut rng, &[0, 9], 1500), &mut cache) {
            assert!(d.flows.len() <= templates::MAX_RECORDS_PER_DATAGRAM);
        }
        let mut ipfix_junk = with_version(&mut rng, &[0, 10], 1500);
        let len = (ipfix_junk.len() as u16).to_be_bytes();
        if ipfix_junk.len() >= 4 {
            ipfix_junk[2..4].copy_from_slice(&len);
        }
        if let Ok(d) = ipfix::decode(exporter(), &ipfix_junk, &mut cache) {
            assert!(d.flows.len() <= templates::MAX_RECORDS_PER_DATAGRAM);
        }
        assert!(cache.len() <= 64);
    }
}

#[test]
fn mutated_valid_datagrams_never_panic() {
    let mut rng = StdRng::seed_from_u64(11);
    let mut cache = TemplateCache::new(64, 16);
    let v5 = netflow_v5::build(&[([10, 0, 0, 1], [10, 0, 0, 2], 1, 502, 6, 1, 60); 3], 0);
    let v9 = netflow_v9::build(&[([10, 0, 0, 1], [10, 0, 0, 2], 1, 102, 6, 60, 1); 3], true);
    let fix = ipfix::build(&[([10, 0, 0, 1], [10, 0, 0, 2], 4840, 6, 60); 3]);
    let sf = sflow::build::datagram([192, 0, 2, 3], 100, 60, &sflow::build::tcp_frame([10, 0, 0, 1], [10, 0, 0, 2], 1, 44818));
    for _ in 0..ROUNDS {
        let _ = netflow_v5::decode(&mutate(&mut rng, &v5));
        let _ = netflow_v9::decode(exporter(), &mutate(&mut rng, &v9), &mut cache);
        let _ = ipfix::decode(exporter(), &mutate(&mut rng, &fix), &mut cache);
        if let Ok(d) = sflow::decode(&mutate(&mut rng, &sf)) {
            assert!(d.flows.len() <= 256 && d.counters.len() <= 256 * 64);
        }
    }
    assert!(cache.len() <= 64);
}

#[test]
fn huge_template_counts_do_not_allocate() {
    // a template claiming 65535 fields in a 30-byte set is refused before any allocation
    let mut cache = TemplateCache::new(64, 16);
    let mut msg = vec![0, 9, 0, 1];
    msg.extend_from_slice(&[0; 16]);
    msg.extend_from_slice(&[0, 0, 0, 30, 1, 0, 0xff, 0xff]);
    msg.extend_from_slice(&[0; 22]);
    assert!(netflow_v9::decode(exporter(), &msg, &mut cache).is_ok());
    assert!(cache.is_empty());
}

#[test]
fn collector_drops_bad_datagrams_and_rolls_minutes() {
    let collector = FlowCollector::new(true);
    let mut rng = StdRng::seed_from_u64(3);
    for _ in 0..2_000 {
        let junk = random_bytes(&mut rng, 600);
        let _ = collector.ingest(Kind::Netflow, exporter(), &junk, 600);
        let _ = collector.ingest(Kind::Sflow, exporter(), &junk, 600);
    }
    let v5 = netflow_v5::build(&[([10, 0, 0, 1], [10, 0, 0, 2], 40000, 502, 6, 2, 120)], 0);
    assert!(collector.ingest(Kind::Netflow, exporter(), &v5, 600).is_none());
    assert!(collector.netflow.decode_errors.load(Ordering::Relaxed) > 0);
    let summary = collector.roll(660).expect("the minute ended");
    assert_eq!(summary.ts, 600);
    assert!(summary.total.flows >= 1);
    assert!(summary.ot.iter().any(|s| s.server && s.ip == "10.0.0.2".parse::<IpAddr>().unwrap()));
    // the history keeps only the top lists
    assert!(collector.overview(60).minutes == 1);
    assert!(collector.roll(720).is_none(), "an empty minute leaves no summary");
}

#[test]
fn sflow_counters_become_rates() {
    let collector = FlowCollector::new(false);
    let sf = sflow::build::datagram([192, 0, 2, 3], 100, 60, &[]);
    collector.ingest(Kind::Sflow, exporter(), &sf, 1000);
    assert!(collector.take_samples().is_empty(), "the first counter sample has no rate yet");
    // same counters 10 s later: zero rate, and the error counters as they are
    collector.ingest(Kind::Sflow, exporter(), &sf, 1010);
    let samples = collector.take_samples();
    let get = |metric: &str| samples.iter().find(|s| s.metric == metric).map(|s| s.value);
    assert_eq!(get("if.3.in_bps"), Some(0.0));
    assert_eq!(get("if.3.out_errors"), Some(9.0));
    assert!(samples.iter().all(|s| s.target == "ip:192.0.2.1"));
}

#[test]
fn exporter_list_matches_mapped_addresses() {
    let collector = FlowCollector::new(false);
    collector.set_exporters(&["10.1.2.3".parse().unwrap()]);
    assert!(collector.is_exporter("10.1.2.3".parse().unwrap()));
    assert!(collector.is_exporter("::ffff:10.1.2.3".parse().unwrap()));
    assert!(!collector.is_exporter("10.1.2.4".parse().unwrap()));
}

#[test]
fn threat_hits_are_reported_once_a_day() {
    let collector = FlowCollector::new(false);
    let hit = |ts| ThreatHit { ts, local: "10.0.0.5".parse().unwrap(), remote: "203.0.113.9".parse().unwrap(), feed: "f".into(), threat: "t".into(), bytes: 1, flows: 1 };
    assert!(collector.note_threat_hit(hit(100)));
    assert!(!collector.note_threat_hit(hit(160)));
    assert!(collector.note_threat_hit(hit(100 + REPORT_AGAIN_AFTER_SECS)));
    assert_eq!(collector.threat_hits().len(), 3);
}
