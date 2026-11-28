use prometheus::{Encoder, GaugeVec, Opts, Registry, TextEncoder};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::process::Command;
use std::sync::Arc;
use std::thread;
use sysinfo::Networks;
use tiny_http::{Response, Server};

use crate::backend::nftables::{DROP_COUNTER_SUFFIX, MATCH_COUNTER_SUFFIX, TABLE_NAME};

#[derive(Debug, Deserialize)]
struct NftOutput {
    nftables: Vec<NftObject>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
#[allow(dead_code)]
enum NftObject {
    Counter { counter: NamedCounter },
    Other(serde_json::Value),
}

/// A named counter object, as listed by `nft -j`
#[derive(Debug, Deserialize)]
struct NamedCounter {
    name: String,
    table: String,
    packets: u64,
    bytes: u64,
}

/// Collected metrics for a single rule
#[derive(Debug, Default, PartialEq)]
struct RuleMetrics {
    rule: String,
    matched_packets: u64,
    matched_bytes: u64,
    dropped_packets: u64,
    dropped_bytes: u64,
}

/// Turn `nft -j list table` output into per-rule metrics.
///
/// Each rule owns counters named `<rule id>_m` (matched, not dropped
/// outright) and/or `<rule id>_d` (dropped): a drop rule has only `_d`, an
/// accept rule only `_m`, a rate-limited rule both. A rule's matched total
/// is whichever counter saw every packet: `_m` when present, else `_d`.
fn parse_nft_metrics(json: &str) -> Vec<RuleMetrics> {
    let Ok(output) = serde_json::from_str::<NftOutput>(json) else {
        return Vec::new();
    };

    let mut rules: BTreeMap<String, (Option<NamedCounter>, Option<NamedCounter>)> = BTreeMap::new();
    for object in output.nftables {
        let NftObject::Counter { counter } = object else {
            continue;
        };
        if counter.table != TABLE_NAME {
            continue;
        }
        if let Some(rule) = counter.name.strip_suffix(MATCH_COUNTER_SUFFIX) {
            let rule = rule.to_string();
            rules.entry(rule).or_default().0 = Some(counter);
        } else if let Some(rule) = counter.name.strip_suffix(DROP_COUNTER_SUFFIX) {
            let rule = rule.to_string();
            rules.entry(rule).or_default().1 = Some(counter);
        }
    }

    rules
        .into_iter()
        .map(|(rule, (matched, dropped))| {
            let total = matched.as_ref().or(dropped.as_ref());
            RuleMetrics {
                rule,
                matched_packets: total.map_or(0, |c| c.packets),
                matched_bytes: total.map_or(0, |c| c.bytes),
                dropped_packets: dropped.as_ref().map_or(0, |c| c.packets),
                dropped_bytes: dropped.as_ref().map_or(0, |c| c.bytes),
            }
        })
        .collect()
}

/// Query nftables and collect metrics for all rules
fn collect_nft_metrics() -> Vec<RuleMetrics> {
    let output = Command::new("nft")
        .args(["-j", "list", "table", "inet", TABLE_NAME])
        .output();

    match output {
        Ok(o) if o.status.success() => parse_nft_metrics(&String::from_utf8_lossy(&o.stdout)),
        _ => Vec::new(),
    }
}

/// Start the metrics HTTP server on the given port
pub fn start_server(port: u16) {
    let addr = format!("0.0.0.0:{}", port);

    // Create prometheus registry and gauges
    let registry = Arc::new(Registry::new());

    let matched_packets_gauge = GaugeVec::new(
        Opts::new(
            "flowspec_rule_matched_packets_total",
            "Total packets matched by FlowSpec rule",
        ),
        &["rule"],
    )
    .unwrap();

    let matched_bytes_gauge = GaugeVec::new(
        Opts::new(
            "flowspec_rule_matched_bytes_total",
            "Total bytes matched by FlowSpec rule",
        ),
        &["rule"],
    )
    .unwrap();

    let dropped_packets_gauge = GaugeVec::new(
        Opts::new(
            "flowspec_rule_dropped_packets_total",
            "Total packets dropped by FlowSpec rule (rate-limited or blocked)",
        ),
        &["rule"],
    )
    .unwrap();

    let dropped_bytes_gauge = GaugeVec::new(
        Opts::new(
            "flowspec_rule_dropped_bytes_total",
            "Total bytes dropped by FlowSpec rule (rate-limited or blocked)",
        ),
        &["rule"],
    )
    .unwrap();

    // Network interface metrics
    let net_rx_bytes_gauge = GaugeVec::new(
        Opts::new(
            "network_receive_bytes_total",
            "Total bytes received on network interface",
        ),
        &["interface"],
    )
    .unwrap();

    let net_tx_bytes_gauge = GaugeVec::new(
        Opts::new(
            "network_transmit_bytes_total",
            "Total bytes transmitted on network interface",
        ),
        &["interface"],
    )
    .unwrap();

    let net_rx_packets_gauge = GaugeVec::new(
        Opts::new(
            "network_receive_packets_total",
            "Total packets received on network interface",
        ),
        &["interface"],
    )
    .unwrap();

    let net_tx_packets_gauge = GaugeVec::new(
        Opts::new(
            "network_transmit_packets_total",
            "Total packets transmitted on network interface",
        ),
        &["interface"],
    )
    .unwrap();

    let net_rx_errors_gauge = GaugeVec::new(
        Opts::new(
            "network_receive_errors_total",
            "Total receive errors on network interface",
        ),
        &["interface"],
    )
    .unwrap();

    let net_tx_errors_gauge = GaugeVec::new(
        Opts::new(
            "network_transmit_errors_total",
            "Total transmit errors on network interface",
        ),
        &["interface"],
    )
    .unwrap();

    registry
        .register(Box::new(matched_packets_gauge.clone()))
        .unwrap();
    registry
        .register(Box::new(matched_bytes_gauge.clone()))
        .unwrap();
    registry
        .register(Box::new(dropped_packets_gauge.clone()))
        .unwrap();
    registry
        .register(Box::new(dropped_bytes_gauge.clone()))
        .unwrap();
    registry
        .register(Box::new(net_rx_bytes_gauge.clone()))
        .unwrap();
    registry
        .register(Box::new(net_tx_bytes_gauge.clone()))
        .unwrap();
    registry
        .register(Box::new(net_rx_packets_gauge.clone()))
        .unwrap();
    registry
        .register(Box::new(net_tx_packets_gauge.clone()))
        .unwrap();
    registry
        .register(Box::new(net_rx_errors_gauge.clone()))
        .unwrap();
    registry
        .register(Box::new(net_tx_errors_gauge.clone()))
        .unwrap();

    thread::spawn(move || {
        let server = match Server::http(&addr) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("Failed to start metrics server: {}", e);
                return;
            }
        };

        println!("Metrics server listening on http://{}/metrics", addr);

        for request in server.incoming_requests() {
            let path = request.url();

            let response = if path == "/metrics" {
                // Reset gauges and collect fresh data
                matched_packets_gauge.reset();
                matched_bytes_gauge.reset();
                dropped_packets_gauge.reset();
                dropped_bytes_gauge.reset();
                net_rx_bytes_gauge.reset();
                net_tx_bytes_gauge.reset();
                net_rx_packets_gauge.reset();
                net_tx_packets_gauge.reset();
                net_rx_errors_gauge.reset();
                net_tx_errors_gauge.reset();

                // Collect nftables metrics
                for m in collect_nft_metrics() {
                    matched_packets_gauge
                        .with_label_values(&[&m.rule])
                        .set(m.matched_packets as f64);
                    matched_bytes_gauge
                        .with_label_values(&[&m.rule])
                        .set(m.matched_bytes as f64);
                    dropped_packets_gauge
                        .with_label_values(&[&m.rule])
                        .set(m.dropped_packets as f64);
                    dropped_bytes_gauge
                        .with_label_values(&[&m.rule])
                        .set(m.dropped_bytes as f64);
                }

                // Collect network interface metrics
                let networks = Networks::new_with_refreshed_list();
                for (name, data) in &networks {
                    net_rx_bytes_gauge
                        .with_label_values(&[name])
                        .set(data.total_received() as f64);
                    net_tx_bytes_gauge
                        .with_label_values(&[name])
                        .set(data.total_transmitted() as f64);
                    net_rx_packets_gauge
                        .with_label_values(&[name])
                        .set(data.total_packets_received() as f64);
                    net_tx_packets_gauge
                        .with_label_values(&[name])
                        .set(data.total_packets_transmitted() as f64);
                    net_rx_errors_gauge
                        .with_label_values(&[name])
                        .set(data.total_errors_on_received() as f64);
                    net_tx_errors_gauge
                        .with_label_values(&[name])
                        .set(data.total_errors_on_transmitted() as f64);
                }

                // Encode metrics
                let encoder = TextEncoder::new();
                let metric_families = registry.gather();
                let mut buffer = Vec::new();
                encoder.encode(&metric_families, &mut buffer).unwrap();

                Response::from_data(buffer).with_header(
                    tiny_http::Header::from_bytes(
                        &b"Content-Type"[..],
                        encoder.format_type().as_bytes(),
                    )
                    .unwrap(),
                )
            } else {
                Response::from_string("Not Found").with_status_code(404)
            };

            let _ = request.respond(response);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_nft_metrics() {
        // Shape of `nft -j list table inet flowspec`: metainfo, table, named
        // counters, chains and rules mixed in one array
        let json = r#"{"nftables": [
            {"metainfo": {"version": "1.0.9", "json_schema_version": 1}},
            {"table": {"family": "inet", "name": "flowspec", "handle": 1}},
            {"counter": {"family": "inet", "name": "fs_aa_d", "table": "flowspec", "handle": 2, "packets": 7, "bytes": 700}},
            {"counter": {"family": "inet", "name": "fs_bb_m", "table": "flowspec", "handle": 3, "packets": 100, "bytes": 9000}},
            {"counter": {"family": "inet", "name": "fs_bb_d", "table": "flowspec", "handle": 4, "packets": 40, "bytes": 3600}},
            {"counter": {"family": "inet", "name": "fs_cc_m", "table": "flowspec", "handle": 5, "packets": 3, "bytes": 180}},
            {"counter": {"family": "inet", "name": "unrelated", "table": "flowspec", "handle": 6, "packets": 1, "bytes": 1}},
            {"counter": {"family": "inet", "name": "fs_zz_d", "table": "other", "handle": 7, "packets": 1, "bytes": 1}},
            {"chain": {"family": "inet", "table": "flowspec", "name": "filter", "handle": 8}},
            {"rule": {"family": "inet", "table": "flowspec", "chain": "filter", "handle": 9, "expr": []}}
        ]}"#;

        let metrics = parse_nft_metrics(json);
        let rule = |name: &str, m: (u64, u64), d: (u64, u64)| RuleMetrics {
            rule: name.to_string(),
            matched_packets: m.0,
            matched_bytes: m.1,
            dropped_packets: d.0,
            dropped_bytes: d.1,
        };
        assert_eq!(
            metrics,
            vec![
                // drop rule: everything matched was dropped
                rule("fs_aa", (7, 700), (7, 700)),
                // rate limit: 100 matched, 40 of them over the limit
                rule("fs_bb", (100, 9000), (40, 3600)),
                // accept rule: nothing dropped
                rule("fs_cc", (3, 180), (0, 0)),
            ]
        );
    }

    #[test]
    fn test_parse_nft_metrics_garbage() {
        assert!(parse_nft_metrics("").is_empty());
        assert!(parse_nft_metrics("{}").is_empty());
    }
}
