use log::{error, info};
use std::thread;
use sysinfo::Networks;
use tiny_http::{Response, Server};

use crate::backend::{RuleStats, StatsSource};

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
    out.push_str(&format!(
        "# HELP {} {}\n# TYPE {} counter\n",
        name, help, name
    ));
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
fn render_metrics(rules: &[RuleStats], interfaces: &[InterfaceMetrics]) -> String {
    let mut out = String::new();

    type RuleField = fn(&RuleStats) -> u64;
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

/// Start the metrics HTTP server on the given address and port. Rule
/// counters are read from `rule_stats` on every scrape.
pub fn start_server(address: &str, port: u16, rule_stats: StatsSource) {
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
                let body = render_metrics(&rule_stats(), &collect_interface_metrics());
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
    fn test_render_metrics() {
        let rules = vec![RuleStats {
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
}
