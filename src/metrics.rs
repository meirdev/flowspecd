//! The metrics endpoint, in the OpenMetrics text format.
//!
//! Nothing is counted here: the values are the kernel's counters, read when
//! a scrape asks for them. They are exposed as counters and may reset (a
//! rule re-created, an interface re-plugged).

use std::fmt;
use std::thread;

use log::{error, info};
use prometheus_client::collector::Collector;
use prometheus_client::encoding::text::encode;
use prometheus_client::encoding::{DescriptorEncoder, EncodeMetric};
use prometheus_client::metrics::counter::ConstCounter;
use prometheus_client::metrics::MetricType;
use prometheus_client::registry::Registry;
use sysinfo::Networks;
use tiny_http::{Header, Response, Server};

use crate::backend::{RuleStats, StatsSource};

/// What a scrape is answered with (OpenMetrics 1.0)
const CONTENT_TYPE: &str = "application/openmetrics-text; version=1.0.0; charset=utf-8";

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

/// One counter family: its name (the encoder appends `_total`), its help
/// text, and where its value is in `T`
type Family<T> = (&'static str, &'static str, fn(&T) -> u64);

const RULE_FAMILIES: [Family<RuleStats>; 4] = [
    (
        "flowspec_rule_matched_packets",
        "Total packets matched by FlowSpec rule",
        |m| m.matched_packets,
    ),
    (
        "flowspec_rule_matched_bytes",
        "Total bytes matched by FlowSpec rule",
        |m| m.matched_bytes,
    ),
    (
        "flowspec_rule_dropped_packets",
        "Total packets dropped by FlowSpec rule (rate-limited or blocked)",
        |m| m.dropped_packets,
    ),
    (
        "flowspec_rule_dropped_bytes",
        "Total bytes dropped by FlowSpec rule (rate-limited or blocked)",
        |m| m.dropped_bytes,
    ),
];

const INTERFACE_FAMILIES: [Family<InterfaceMetrics>; 6] = [
    (
        "network_receive_bytes",
        "Total bytes received on network interface",
        |i| i.rx_bytes,
    ),
    (
        "network_transmit_bytes",
        "Total bytes transmitted on network interface",
        |i| i.tx_bytes,
    ),
    (
        "network_receive_packets",
        "Total packets received on network interface",
        |i| i.rx_packets,
    ),
    (
        "network_transmit_packets",
        "Total packets transmitted on network interface",
        |i| i.tx_packets,
    ),
    (
        "network_receive_errors",
        "Total receive errors on network interface",
        |i| i.rx_errors,
    ),
    (
        "network_transmit_errors",
        "Total transmit errors on network interface",
        |i| i.tx_errors,
    ),
];

/// Encode `families` with one sample per item, labelled `label` with the
/// item's name. No items: no families at all, rather than empty ones.
fn encode_families<T>(
    encoder: &mut DescriptorEncoder,
    families: &[Family<T>],
    label: &str,
    items: &[T],
    name: fn(&T) -> &str,
) -> fmt::Result {
    if items.is_empty() {
        return Ok(());
    }
    for (family, help, value) in families {
        let mut family_encoder =
            encoder.encode_descriptor(family, help, None, MetricType::Counter)?;
        for item in items {
            let labels = [(label, name(item))];
            ConstCounter::new(value(item)).encode(family_encoder.encode_family(&labels)?)?;
        }
    }
    Ok(())
}

/// The rule counters of the backend and the interface counters of the
/// system, read anew for every scrape
struct KernelCounters {
    rules: StatsSource,
    interfaces: fn() -> Vec<InterfaceMetrics>,
}

impl fmt::Debug for KernelCounters {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KernelCounters").finish_non_exhaustive()
    }
}

impl Collector for KernelCounters {
    fn encode(&self, mut encoder: DescriptorEncoder) -> fmt::Result {
        encode_families(&mut encoder, &RULE_FAMILIES, "rule", &(self.rules)(), |m| {
            &m.rule
        })?;
        encode_families(
            &mut encoder,
            &INTERFACE_FAMILIES,
            "interface",
            &(self.interfaces)(),
            |i| &i.name,
        )
    }
}

/// Render everything served on /metrics
fn render(registry: &Registry) -> Result<String, fmt::Error> {
    let mut body = String::new();
    encode(&mut body, registry)?;
    Ok(body)
}

/// Start the metrics HTTP server on the given address and port. Rule
/// counters are read from `rule_stats` on every scrape.
pub fn start_server(address: &str, port: u16, rule_stats: StatsSource) {
    let addr = format!("{}:{}", address, port);
    let mut registry = Registry::default();
    registry.register_collector(Box::new(KernelCounters {
        rules: rule_stats,
        interfaces: collect_interface_metrics,
    }));

    thread::spawn(move || {
        let server = match Server::http(&addr) {
            Ok(s) => s,
            Err(e) => {
                error!("Failed to start metrics server on {}: {}", addr, e);
                return;
            }
        };
        let content_type = Header::from_bytes(&b"Content-Type"[..], CONTENT_TYPE.as_bytes())
            .expect("static header is valid");

        info!("Metrics server listening on http://{}/metrics", addr);

        for request in server.incoming_requests() {
            let response = if request.url() != "/metrics" {
                Response::from_string("Not Found").with_status_code(404)
            } else {
                match render(&registry) {
                    Ok(body) => Response::from_string(body).with_header(content_type.clone()),
                    Err(e) => {
                        error!("Failed to encode the metrics: {}", e);
                        Response::from_string("Internal Server Error").with_status_code(500)
                    }
                }
            };

            let _ = request.respond(response);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(rules: Vec<RuleStats>, interfaces: fn() -> Vec<InterfaceMetrics>) -> String {
        let mut registry = Registry::default();
        registry.register_collector(Box::new(KernelCounters {
            rules: Box::new(move || rules.clone()),
            interfaces,
        }));
        render(&registry).unwrap()
    }

    fn interfaces() -> Vec<InterfaceMetrics> {
        vec![InterfaceMetrics {
            name: "eth\"0".to_string(),
            rx_bytes: 5,
            ..Default::default()
        }]
    }

    #[test]
    fn test_render_metrics() {
        let rules = vec![RuleStats {
            rule: "fs_aa".to_string(),
            matched_packets: 100,
            matched_bytes: 9000,
            dropped_packets: 40,
            dropped_bytes: 3600,
        }];
        let text = text(rules, interfaces);

        assert!(text.contains("# TYPE flowspec_rule_matched_packets counter\n"));
        assert!(text.contains("flowspec_rule_matched_packets_total{rule=\"fs_aa\"} 100\n"));
        assert!(text.contains("flowspec_rule_dropped_bytes_total{rule=\"fs_aa\"} 3600\n"));
        // Label values are escaped
        assert!(text.contains("network_receive_bytes_total{interface=\"eth\\\"0\"} 5\n"));
        // Every sample line belongs to a declared family
        assert_eq!(text.matches("# TYPE ").count(), 10);
        assert_eq!(
            text.lines().filter(|line| !line.starts_with('#')).count(),
            10
        );
        assert!(text.ends_with("# EOF\n"));
    }

    #[test]
    fn test_no_rules_no_rule_families() {
        let text = text(Vec::new(), interfaces);
        assert!(!text.contains("flowspec_rule"));
        assert!(text.contains("network_receive_bytes_total"));
        assert_eq!(self::text(Vec::new(), Vec::new), "# EOF\n");
    }
}
