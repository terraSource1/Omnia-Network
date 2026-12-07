// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
//! Switch forwarding tables: which MAC was learned on which port, read with WALK from
//! Q-BRIDGE-MIB (`dot1qTpFdbPort`, VLAN-aware) or, when the switch has none, BRIDGE-MIB
//! (`dot1dTpFdbPort`). Bridge ports are turned into interface indexes with
//! `dot1dBasePortIfIndex` and named with `ifName` (or `ifDescr`). MACs come from the OID
//! numbers, never from text; port names are display-only, cleaned and cut.

use super::ber::{Oid, Value};
use super::client::{Session, SnmpResult};
use super::store::MacEntry;
use std::collections::HashMap;

const DOT1D_BASE_PORT_IF_INDEX: &str = "1.3.6.1.2.1.17.1.4.1.2";
const DOT1D_TP_FDB_PORT: &str = "1.3.6.1.2.1.17.4.3.1.2";
const DOT1Q_TP_FDB_PORT: &str = "1.3.6.1.2.1.17.7.1.2.2.1.2";
const IF_NAME: &str = "1.3.6.1.2.1.31.1.1.1.1";
const IF_DESCR: &str = "1.3.6.1.2.1.2.2.1.2";
const MAX_PORTS: usize = 1024;
pub const MAX_PORT_NAME_CHARS: usize = 64;

fn oid(text: &str) -> Oid {
    Oid::parse(text).expect("constant OID")
}

fn mac_of(parts: &[u32]) -> Option<String> {
    if parts.len() != 6 || parts.iter().any(|p| *p > 255) {
        return None;
    }
    Some(parts.iter().map(|p| format!("{p:02X}")).collect::<Vec<_>>().join(":"))
}

fn int_of(value: &Value) -> Option<i64> {
    match value {
        Value::Integer(v) => Some(*v),
        Value::Gauge32(v) | Value::Counter32(v) => Some(i64::from(*v)),
        _ => None,
    }
}

/// Column rows keyed by their single-number index.
pub fn by_index(rows: &[(Oid, Value)], column: &Oid) -> HashMap<i64, Value> {
    rows.iter()
        .filter_map(|(o, v)| match o.suffix_after(column) {
            Some([i]) => Some((i64::from(*i), v.clone())),
            _ => None,
        })
        .collect()
}

pub fn clean_name(value: &Value) -> String {
    value.display(MAX_PORT_NAME_CHARS).trim().to_string()
}

/// The entries from the walked columns (pure, for the tests). `q_rows` win when present.
pub fn entries_from(q_rows: &[(Oid, Value)], d_rows: &[(Oid, Value)], base_ports: &HashMap<i64, Value>, names: &HashMap<i64, Value>, cap: usize) -> Vec<MacEntry> {
    let (q_col, d_col) = (oid(DOT1Q_TP_FDB_PORT), oid(DOT1D_TP_FDB_PORT));
    let parsed: Vec<(String, i64, Option<i64>)> = if !q_rows.is_empty() {
        q_rows
            .iter()
            .filter_map(|(o, v)| {
                let suffix = o.suffix_after(&q_col)?;
                let (fdb, mac) = suffix.split_first()?;
                Some((mac_of(mac)?, int_of(v)?, Some(i64::from(*fdb))))
            })
            .collect()
    } else {
        d_rows.iter().filter_map(|(o, v)| Some((mac_of(o.suffix_after(&d_col)?)?, int_of(v)?, None))).collect()
    };
    let mut out = Vec::new();
    for (mac, bridge_port, vlan) in parsed {
        // port 0: learned on no port (the switch itself, or unknown)
        if bridge_port <= 0 {
            continue;
        }
        let if_index = base_ports.get(&bridge_port).and_then(int_of).filter(|i| *i > 0).unwrap_or(bridge_port);
        let port_name = names.get(&if_index).map(clean_name).unwrap_or_default();
        out.push(MacEntry { mac, port_index: if_index, port_name, vlan });
        if out.len() >= cap {
            break;
        }
    }
    out
}

/// Reads the forwarding table of the switch behind `session` (at most `cap` entries).
pub async fn read_mac_table(session: &mut Session, cap: usize) -> SnmpResult<Vec<MacEntry>> {
    let q_rows = session.walk(&oid(DOT1Q_TP_FDB_PORT), cap).await?;
    let d_rows = if q_rows.is_empty() { session.walk(&oid(DOT1D_TP_FDB_PORT), cap).await? } else { Vec::new() };
    if q_rows.is_empty() && d_rows.is_empty() {
        return Ok(Vec::new());
    }
    let base_col = oid(DOT1D_BASE_PORT_IF_INDEX);
    let base_ports = by_index(&session.walk(&base_col, MAX_PORTS).await?, &base_col);
    let name_col = oid(IF_NAME);
    let mut names = by_index(&session.walk(&name_col, MAX_PORTS).await?, &name_col);
    if names.is_empty() {
        let descr_col = oid(IF_DESCR);
        names = by_index(&session.walk(&descr_col, MAX_PORTS).await?, &descr_col);
    }
    Ok(entries_from(&q_rows, &d_rows, &base_ports, &names, cap))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(prefix: &str, suffix: &[u32], value: Value) -> (Oid, Value) {
        (oid(prefix).child(suffix), value)
    }

    #[test]
    fn q_bridge_rows_give_vlan_and_named_ports() {
        let q = vec![
            row(DOT1Q_TP_FDB_PORT, &[10, 0, 0x1B, 0x21, 0xAA, 0xBB, 0xCC], Value::Integer(3)),
            row(DOT1Q_TP_FDB_PORT, &[1, 0xDE, 0xAD, 0xBE, 0xEF, 0, 1], Value::Integer(0)),
            row(DOT1Q_TP_FDB_PORT, &[1, 300, 1, 2, 3, 4, 5], Value::Integer(4)),
        ];
        let base = HashMap::from([(3, Value::Integer(10003))]);
        let names = HashMap::from([(10003, Value::OctetString(b"Gi1/0/3\n<b>".to_vec()))]);
        let entries = entries_from(&q, &[], &base, &names, 100);
        assert_eq!(entries, vec![MacEntry { mac: "00:1B:21:AA:BB:CC".into(), port_index: 10003, port_name: "Gi1/0/3<b>".into(), vlan: Some(10) }]);
    }

    #[test]
    fn bridge_rows_are_used_without_q_bridge_and_capped() {
        let d: Vec<_> = (1..=10u32).map(|i| row(DOT1D_TP_FDB_PORT, &[0, 0x11, 0x22, 0x33, 0x44, i], Value::Integer(2))).collect();
        let entries = entries_from(&[], &d, &HashMap::new(), &HashMap::new(), 4);
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0], MacEntry { mac: "00:11:22:33:44:01".into(), port_index: 2, port_name: String::new(), vlan: None });
    }
}
