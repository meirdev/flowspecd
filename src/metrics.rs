use serde::Deserialize;
use std::collections::BTreeMap;
use std::process::Command;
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

/// Per-interface totals: rx/tx bytes, packets and errors
#[derive(Debug, Default, PartialEq)]
struct InterfaceMetrics {
    name: String,
    rx_bytes: u64,
    tx_bytes: u64,
    rx_packets: u64,
    tx_packets: u64,
    rx_errors: u64,
    tx_errors: u64,
}

fn collect_interface_metrics() -> Vec<InterfaceMetrics> {
    let networks = Networks::new_with_refreshed_list();
    let mut interfaces: Vec<InterfaceMetrics> = networks
        .iter()
        .map(|(name, data)| InterfaceMetrics {
            name: name.clone(),
            rx_bytes: data.total_received(),
            tx_bytes: data.total_transmitted(),
            rx_packets: data.total_packets_received(),
            tx_packets: data.total_packets_transmitted(),
            rx_errors: data.total_errors_on_received(),
            tx_errors: data.total_errors_on_transmitted(),
        })
        .collect();
    interfaces.sort_by(|a, b| a.name.cmp(&b.name));
    interfaces
}

/// Escape a label value for the Prometheus text format
fn label_value(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

/// Append one counter family in Prometheus text exposition format
fn write_counter<T>(
    out: &mut String,
    name: &str,
    help: &str,
    label: &str,
    samples: &[T],
    sample: impl Fn(&T) -> (&str, u64),
) {
    if samples.is_empty() {
        return;
    }
    out.push_str(&format!("# HELP {} {}\n# TYPE {} counter\n", name, help, name));
    for item in samples {
        let (label_text, value) = sample(item);
        out.push_str(&format!(
            "{}{{{}=\"{}\"}} {}\n",
            name,
            label,
            label_value(label_text),
            value
        ));
    }
}

/// Render everything served on /metrics. The values are kernel counters,
/// so they are exposed as counters and may reset (a rule re-created, an
/// interface re-plugged).
fn render_metrics(rules: &[RuleMetrics], interfaces: &[InterfaceMetrics]) -> String {
    let mut out = String::new();

    type RuleField = fn(&RuleMetrics) -> u64;
    let rule_families: [(&str, &str, RuleField); 4] = [
        (
            "flowspec_rule_matched_packets_total",
            "Total packets matched by FlowSpec rule",
            |m| m.matched_packets,
        ),
        (
            "flowspec_rule_matched_bytes_total",
            "Total bytes matched by FlowSpec rule",
            |m| m.matched_bytes,
        ),
        (
            "flowspec_rule_dropped_packets_total",
            "Total packets dropped by FlowSpec rule (rate-limited or blocked)",
            |m| m.dropped_packets,
        ),
        (
            "flowspec_rule_dropped_bytes_total",
            "Total bytes dropped by FlowSpec rule (rate-limited or blocked)",
            |m| m.dropped_bytes,
        ),
    ];
    for (name, help, field) in rule_families {
        write_counter(&mut out, name, help, "rule", rules, |m| (&m.rule, field(m)));
    }

    type InterfaceField = fn(&InterfaceMetrics) -> u64;
    let interface_families: [(&str, &str, InterfaceField); 6] = [
        (
            "network_receive_bytes_total",
            "Total bytes received on network interface",
            |i| i.rx_bytes,
        ),
        (
            "network_transmit_bytes_total",
            "Total bytes transmitted on network interface",
            |i| i.tx_bytes,
        ),
        (
            "network_receive_packets_total",
            "Total packets received on network interface",
            |i| i.rx_packets,
        ),
        (
            "network_transmit_packets_total",
            "Total packets transmitted on network interface",
            |i| i.tx_packets,
        ),
        (
            "network_receive_errors_total",
            "Total receive errors on network interface",
            |i| i.rx_errors,
        ),
        (
            "network_transmit_errors_total",
            "Total transmit errors on network interface",
            |i| i.tx_errors,
        ),
    ];
    for (name, help, field) in interface_families {
        write_counter(&mut out, name, help, "interface", interfaces, |i| {
            (&i.name, field(i))
        });
    }

    out
}

/// Start the metrics HTTP server on the given address and port
pub fn start_server(address: &str, port: u16) {
    let addr = format!("{}:{}", address, port);

    thread::spawn(move || {
        let server = match Server::http(&addr) {
            Ok(s) => s,
            Err(e) => {
                error!("Failed to start metrics server on {}: {}", addr, e);
                return;
            }
        };

        info!("Metrics server listening on http://{}/metrics", addr);

        for request in server.incoming_requests() {
            let response = if request.url() == "/metrics" {
                let body = render_metrics(&collect_nft_metrics(), &collect_interface_metrics());
                Response::from_string(body).with_header(
                    tiny_http::Header::from_bytes(
                        &b"Content-Type"[..],
                        &b"text/plain; version=0.0.4; charset=utf-8"[..],
                    )
                    .expect("static header is valid"),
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
    fn test_render_metrics() {
        let rules = vec![RuleMetrics {
            rule: "fs_aa".to_string(),
            matched_packets: 100,
            matched_bytes: 9000,
            dropped_packets: 40,
            dropped_bytes: 3600,
        }];
        let interfaces = vec![InterfaceMetrics {
            name: "eth\"0".to_string(),
            rx_bytes: 5,
            ..Default::default()
        }];
        let text = render_metrics(&rules, &interfaces);

        assert!(text.contains("# TYPE flowspec_rule_matched_packets_total counter\n"));
        assert!(text.contains("flowspec_rule_matched_packets_total{rule=\"fs_aa\"} 100\n"));
        assert!(text.contains("flowspec_rule_dropped_bytes_total{rule=\"fs_aa\"} 3600\n"));
        // Label values are escaped
        assert!(text.contains("network_receive_bytes_total{interface=\"eth\\\"0\"} 5\n"));
        // Every sample line belongs to a declared family
        assert_eq!(text.matches("# TYPE ").count(), 10);

        // No rules: no rule families at all, rather than empty ones
        assert!(!render_metrics(&[], &interfaces).contains("flowspec_rule"));
    }

    #[test]
    fn test_parse_nft_metrics_garbage() {
        assert!(parse_nft_metrics("").is_empty());
        assert!(parse_nft_metrics("{}").is_empty());
    }
}
