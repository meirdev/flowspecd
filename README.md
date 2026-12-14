# flowspecd

<div align="center">
  <img src="logo.png" width="300" />
</div>

&nbsp;
&nbsp;

A BGP FlowSpec daemon that receives FlowSpec rules via BGP and enforces them with nftables or with an XDP program.

## Docs

- [Dissemination of Flow Specification Rules](https://datatracker.ietf.org/doc/html/rfc8955)
- [Dissemination of Flow Specification Rules for IPv6](https://datatracker.ietf.org/doc/html/rfc8956)
- [A Border Gateway Protocol 4 (BGP-4)](https://datatracker.ietf.org/doc/html/rfc4271)

## Features

- **BGP**: RFC 4271 session state machine for a single peer, with 4-octet AS numbers (RFC 6793), iBGP or eBGP path attributes, Graceful Restart (RFC 4724, RFC 8538) and Route Refresh (RFC 2918)
- **FlowSpec support**: IPv4 (RFC 8955) and IPv6 (RFC 8956) FlowSpec
- **Sampling**: Rules can ask for a sample of the packets they match to be logged
- **nftables backend**: Enforces the rules in an `inet flowspec` table, replaced atomically on every change and ordered by RFC precedence
- **XDP backend**: Enforces the same rules in an eBPF program on the receive path of chosen interfaces, before the kernel network stack
- **Named pipe control**: Inject FlowSpec commands locally via FIFO

## Usage

```bash
# Passive mode (listen for incoming connections)
flowspecd --listen 0.0.0.0:179 --pipe /tmp/flowspec.pipe

# Active mode (connect to peer)
flowspecd --connect 10.0.0.2:179 --my-as 65001 --pipe /tmp/flowspec.pipe
```

### Options

- `--backend`: `nftables` (default) or `xdp` (only in a build with the `xdp` feature)
- `--xdp-interface`: Interface to attach the XDP program to; repeat for several (required with `--backend xdp`)
- `--xdp-mode`: `default` (native if the driver supports it), `skb` (generic, slower) or `driver`
- `--my-as`: Local AS number, 2- or 4-octet (default: 65001)
- `--peer-as`: Required AS number of the peer; any AS is accepted if not set
- `--bgp-id`: BGP router ID as dotted decimal or hex (default: 10.0.0.1)
- `--hold-time`: Hold time in seconds (default: 180)
- `--listen`: Listen address ip:port (default: 127.0.0.1:1179)
- `--connect`: Connect to peer ip:port instead of listening
- `--dry-run`: Print nft commands without executing
- `--metrics-port`: Port of the Prometheus metrics endpoint, `/metrics` in the OpenMetrics text format (disabled if not set)
- `--pipe`: Path to command pipe (FIFO) for runtime FlowSpec injection
- `--connect-retry`: Seconds between connection attempts in `--connect` mode (default: 120)
- `--metrics-address`: Address the metrics server binds to (default: 0.0.0.0)
- `--log-level`: `off`, `error`, `warn`, `info`, `debug` or `trace` (default: info; `debug` includes message hex dumps). `RUST_LOG` overrides it.
- `--restart-delay`: Seconds to wait before starting a new session after one ends (default: 5)
- `--graceful-restart-time`: Graceful Restart: the Restart Time advertised to the peer, in seconds; 0 turns Graceful Restart off (default: 120)
- `--stale-time`: Graceful Restart: the longest the rules of a lost session are kept, in seconds (default: 180)
- `--sample-rate`: Sampling: the most packets per second logged for one rule that asks for sampling; 0 turns sampling off (default: 10)
- `--sample-nflog-group`: Sampling with the nftables backend: the NFLOG group the sampled packets pass through (default: 8955)

### Lifecycle

- The daemon keeps running when a session ends and starts a new one after `--restart-delay`. The rules learned from the ended session are removed, unless Graceful Restart applies (below).
- On SIGINT/SIGTERM or a `shutdown` command it sends a NOTIFICATION (Cease) to the peer, removes all installed rules and exits.
- Rules announced through the pipe are remembered and sent again whenever a session is established, including ones given before the first session.
- After a crash or `kill -9` the rules stay in place until the next start, which begins from an empty table.

### Graceful Restart

Without it there is a gap in filtering from the moment a session drops until the peer is back and has announced its rules again. With Graceful Restart (RFC 4724, RFC 8538), on by default, the rules stay installed across the outage:

1. The session ends. If the peer advertised Graceful Restart for a FlowSpec family, its rules of that family are kept and marked stale; rules of a family it did not list are removed. A stale rule filters exactly like any other.
2. The peer has its advertised Restart Time to come back, and never longer than `--stale-time`. If it does not, the stale rules are removed.
3. When the peer is back, each rule it announces again is confirmed. When it signals the end of its initial update (End-of-RIB), the rules it did not announce again are removed.

Which ways of ending a session keep the rules:

| How the session ended | Rules kept |
|---|---|
| Connection lost, or the peer opens a new connection | yes |
| Hold timer expired, or a NOTIFICATION either way | only if both sides set the N bit (RFC 8538); this daemon always sets it |
| The peer sends a Hard Reset (Cease, subcode 9) | no |
| This daemon is stopped (`shutdown`, SIGINT, SIGTERM) | no; it sends a Hard Reset if the peer set the N bit, otherwise Cease / Administrative Shutdown |

Three details of the retention:

- A reconnect attempt that fails before the session is up does not affect the retained rules; they stay until their timer runs out.
- The stale time counts from the first loss. A peer that keeps flapping without confirming its rules does not extend it.
- If the session is lost a second time before the peer finished confirming, rules that were still stale are removed, unless both sides set the N bit (RFC 4724 Section 4.2, RFC 8538 Section 4.1).

A new connection replaces an established session only if it comes from the same address and the peer listed at least one family in its Graceful Restart capability.

Two conditions are the peer's to meet. It must advertise Graceful Restart for the FlowSpec families, and when it reconnects its OPEN must set the forwarding-state bit for them; without that bit the RFC requires the stale rules to be removed at once, before the peer announces them again.

In the other direction the daemon sends End-of-RIB after its own rules, sets the restart bit on its first session after starting, and answers and sends ROUTE-REFRESH (RFC 2918).

### Named Pipe Commands

Send FlowSpec commands via the control pipe at `/tmp/flowspec.pipe`:

```bash
# Announce a discard rule
echo "announce flowspec source 10.0.0.0/24 destination-port =80 then discard" > /tmp/flowspec.pipe

# Withdraw a rule
echo "withdraw flowspec source 10.0.0.0/24 destination-port =80" > /tmp/flowspec.pipe

# Ask the peer to send its rules again (ROUTE-REFRESH)
echo "refresh" > /tmp/flowspec.pipe

# Graceful shutdown
echo "shutdown" > /tmp/flowspec.pipe
```

### Command syntax

`announce flowspec <match fields> then <action>` and `withdraw flowspec <match fields>`. The log prints rules in this same syntax.

| Field | Value |
|---|---|
| `source`, `destination` | IPv4 or IPv6 prefix. IPv6 also accepts `address/length/offset` (RFC 8956 Section 3.1) |
| `protocol` (IPv6: `next-header`) | number or `tcp`, `udp`, `icmp`, `icmpv6`, `gre`, `esp`, `ah`, `sctp` |
| `port`, `destination-port`, `source-port` | 0-65535; `port` matches source or destination |
| `icmp-type`, `icmp-code`, `dscp`, `packet-length` | number |
| `flow-label` | IPv6 only |
| `tcp-flags` | `fin`, `syn`, `rst`, `psh`, `ack`, `urg`, `ece`, `cwr` |
| `fragment` | `dont-fragment`, `is-fragment`, `first-fragment`, `last-fragment`, `not-a-fragment` |

Numeric values take an operator (`=`, `!=`, `<`, `<=`, `>`, `>=`; none means `=`). Join terms with `&` for AND, and put alternatives in brackets for OR:

```bash
destination-port >=1024&<=2000
destination-port [ =80 =443 >=8000&<=8080 ]
protocol !=tcp
```

Flag values are names joined by `+`. Plain means any of them is set, `=` all of them, `!` none of them, `!=` at least one clear:

```bash
tcp-flags syn                # SYN set
tcp-flags =syn+ack           # SYN and ACK set
tcp-flags =syn&!ack          # SYN set and ACK clear
tcp-flags [ syn rst ]        # SYN or RST set
fragment [ first-fragment is-fragment ]   # any fragment
```

After `then` come one or more actions:

| Action | Effect |
|---|---|
| `discard` | drop matching traffic |
| `accept` | accept it and stop evaluating further rules |
| `continue` | go on to the rules that follow (sets the T bit) |
| `sample` | log a sample of the matching packets (sets the S bit) |
| `rate-limit <bytes/s>` | drop what exceeds the rate |
| `mark <dscp>` | rewrite the DSCP field |
| `redirect <asn>:<value>` | route-target redirect (sent to the peer; not enforced by this daemon) |

```bash
then discard
then rate-limit 8000 mark 10
then mark 46 continue
then discard sample
```

Without `then`, a rule is announced as `discard`.

### Rules that do not stop evaluation

Rules are evaluated most specific first, and normally the first one that matches a packet decides. A rule received with the T bit of the traffic-action community set (RFC 8955 Section 7.3; `continue` here, `action terminal` in GoBGP and ExaBGP) is different: after it has been applied, evaluation goes on with the rules that follow, and their actions apply as well.

```bash
# Mark traffic to one host, and still subject it to the broader rule below
announce flowspec destination 10.2.0.2/32 then mark 46 continue
announce flowspec destination 10.2.0.0/24 protocol =icmp then discard
```

- A rule that drops the packet (`discard`, or a rate limit that is exceeded) ends evaluation whether or not it has the T bit.
- If no later rule matches, the packet is accepted.
- Each rule applied counts the packet in its own counters.

### Sampling

A rule received with the S bit of the traffic-action community set (RFC 8955 Section 7.3; `sample` here, `action sample` in GoBGP and ExaBGP) has a sample of the packets it matches written to the daemon's log, one line per packet:

```
[2026-11-29T21:21:57Z INFO  flowspecd::sample] sample fs_3dc1f2978d0fa3d1: 10.1.0.2:54446 > 10.2.0.2:53 udp len 58 dscp 0
[2026-11-29T21:21:57Z INFO  flowspecd::sample] sample fs_e0e0f4b751657360: 10.1.0.2:55322 > 10.2.0.2:8080 tcp flags S len 60 dscp 0
[2026-11-29T21:21:57Z INFO  flowspecd::sample] sample fs_e0e0fbb751657f45: 10.1.0.2 > 10.2.0.2 icmp type 8 code 0 len 84 dscp 0
```

This shows what a rule is hitting, for example whether a mitigation rule is dropping the attack or legitimate traffic. The line names the rule by its id, the same id as in the metrics and in the log line that reports the rule being installed.

- The sample is of everything the rule matches, including what it then drops or rate-limits. The rule's other actions are unaffected.
- Each rule is sampled at up to `--sample-rate` packets per second (default 10), counted per rule, so a rule matching an attack cannot flood the log. The cap is enforced in the data plane; packets beyond it cost nothing extra.
- The lines are logged at `info` level under the target `flowspecd::sample`, so `RUST_LOG=warn,flowspecd::sample=info` keeps only them, and `RUST_LOG=info,flowspecd::sample=off` drops them.
- `--sample-rate 0` turns sampling off: the S bit is then ignored.
- Sampling needs the same privileges as enforcing. If the daemon cannot set it up (with nftables: another program is already listening on the NFLOG group), it says so at startup and runs without sampling.
- With `continue`, a packet can go through several sampled rules. It is logged once for each, against that rule's own allowance.

A rule is IPv6 if it has an IPv6 prefix or `flow-label`; otherwise it is IPv4:

```bash
echo "announce flowspec destination 2001:db8::/32 next-header =icmpv6 then discard" > /tmp/flowspec.pipe
```

## Backends

Both backends enforce the same rules with the same first-match order. They differ in where and how:

| | nftables | XDP |
|---|---|---|
| Where packets are judged | `forward` hook: only traffic routed through the box | ingress of each `--xdp-interface`: forwarded traffic and traffic to the box itself |
| Capacity | no fixed limit | 512 rules; per field at most 4 separate ranges, 4 flag alternatives |
| TCP flags | the low 8 flag bits | all 12 header flag bits |
| Sampled packets reach the daemon | through an NFLOG group (`--sample-nflog-group`) | through a BPF ring buffer |
| Daemon killed (`kill -9`, crash) | rules stay until the next start | program detaches, filtering stops |
| Needs | `nft`, root | Linux 5.17+, root or `CAP_BPF` + `CAP_NET_ADMIN` |

```bash
flowspecd --backend xdp --xdp-interface eth0 --listen 0.0.0.0:179
```

The XDP backend is behind the `xdp` Cargo feature, which is off by default; the release binaries are built without it. Build it with:

```bash
cargo build --release --features xdp
```

The XDP program is `bpf/flowspec.bpf.c`. With the feature on, it is compiled with clang when the daemon is built and embedded in the binary, so clang is a build requirement but nothing extra is needed at run time. Rate limits use a token bucket holding one second of traffic; under multi-CPU contention the enforced rate is approximate.

A packet is not compared with every rule. On each ruleset change the daemon builds a longest-prefix-match index on the destination or the source address, whichever narrows the search more, and a packet is only compared with the rules whose prefix contains its address, plus the rules that have no prefix on that address. The cost per packet therefore follows the number of rules that could apply to its address: 512 rules for 512 different hosts cost the same as one rule, while 512 rules on the same host are still tried one by one.

## nftables layout

The daemon owns the table `inet flowspec` and recreates it on startup. Do not put your own rules in it.

- `filter` (forward hook, priority -10) holds one or more nft rules per FlowSpec rule, most specific first; the first match decides.
- Each FlowSpec rule has an id `fs_<16 hex>` derived from its NLRI. It appears as the rule comment and as the `rule` label in the metrics.
- Named counters `<id>_m` (matched) and `<id>_d` (dropped) keep counting across ruleset changes for as long as the rule exists.
- A rate-limited rule has its own chain named after its id, and a named limiter `<id>_l` whose state also carries over.
- A sampled rule has a named limiter `<id>_s` and, ahead of the nft rule that acts on its packets, one that logs them to the NFLOG group, as far as the limiter allows. The daemon is the listener on that group; no other program can listen on it at the same time.

```bash
nft list table inet flowspec
```

## RFC conformance

What is implemented follows the RFCs listed at the top; received UPDATEs are validated per RFC 4271 Section 6.3 with the error handling of RFC 7606 (a malformed UPDATE costs its own rules, not the session, wherever the RFC allows). The following is **not** implemented or deviates, by design or for now:

**FlowSpec (RFC 8955, RFC 8956)**

- **Validation procedure (Section 6).** Rules are not checked against unicast routing, because the daemon carries no unicast routes. The only origin check is that an eBGP peer's AS is the left-most in AS_PATH. Peer with a router or controller you trust.
- **Sampling (Section 7.3).** The RFC says only that the S bit "enables traffic sampling and logging". Here that is a capped number of packets per second per rule, logged as header fields; see "Sampling". Packets are not kept in a capture format or exported to a collector (sFlow, IPFIX).
- **Redirect actions** (rt-redirect, including the IPv6 form) cannot be enforced. A rule carrying one is not installed, even if it has other actions.
- **Conflicting actions (Section 7.7).** A byte rate and a packet rate on the same rule are refused unless one of them is zero or infinite. If an action is given twice on one rule, the first one counts. If several rules apply to a packet (the T bit) and more than one sets the DSCP, the last one applied wins.
- **FlowSpec VPN** (SAFI 134) is not supported.
- **Packet logging** of filtered traffic (Section 9) is not provided; there are per-rule counters.

**BGP (RFC 4271, RFC 5492, RFC 6793)**

- **One peer, one role.** A run either listens or connects, never both, so there is no connection collision handling. In listen mode the first host to connect becomes the peer; use `--peer-as` and restrict access to the port.
- **Timers.** No jitter is applied, and timers are not serviced while a connect or a write is blocked.
- **Capability fallback (RFC 5492 Section 3).** If the peer rejects the capabilities, the daemon does not retry without them; it keeps reconnecting with the same OPEN.
- **AS4_PATH from an old (2-octet) peer** is not merged into AS_PATH, so loop detection there sees only the 2-octet path.

**Graceful Restart (RFC 4724, RFC 8538)**

- The daemon keeps nothing across a restart of its own process: it starts with an empty ruleset and reports its state as not preserved.
- `--graceful-restart-time 0` removes the capability altogether; there is no helper-only mode.
- `--stale-time` also caps the peer's Restart Time.
- Enhanced Route Refresh (RFC 7313) and Long-Lived Graceful Restart (RFC 9494) are not implemented.

## Testing

```bash
make test       # unit tests, no privileges needed
make lint       # formatting and clippy, as CI checks them
make test-xdp   # XDP program tests, needs root
make test-e2e   # against real BGP implementations, no privileges needed
```

`make test-e2e` runs the daemon on loopback against [GoBGP](https://github.com/osrg/gobgp) and [ExaBGP](https://github.com/Exa-Networks/exabgp) and checks what each side ends up with: the rules the daemon would install for what the peer announces, and what the peer learns from the daemon. It covers IPv4 and IPv6 rules, withdrawals, ordering, the sampling and non-terminal action bits, iBGP and eBGP with 2- and 4-octet AS numbers, Route Refresh, and Graceful Restart across a killed and restarted peer. A third part uses a scripted peer for what real implementations do not produce: malformed messages and the corner cases of Graceful Restart. The tests need `gobgpd`, `gobgp` and `exabgp` (version 5) on `PATH`, or `GOBGP_DIR` and `EXABGP_BIN` pointing at them; tests for a missing one are skipped.

`make test-xdp` loads the XDP program and runs it in the kernel on crafted packets with `BPF_PROG_TEST_RUN`; no network interface is involved. It checks every match field, the actions, the counters and sampling, and compares the kernel's verdict with an independent reference matcher on 24,000 random rule and packet combinations. It also prints the per-packet cost of scanning 0 to 512 rules. One test guards the program's size as the kernel's verifier sees it: the kernel refuses a program it cannot check within a million instructions, how many it needs varies between kernel versions, and the test fails if the program takes more than a quarter of that on the kernel it runs on.
