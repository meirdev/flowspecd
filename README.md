# flowspecd

A BGP FlowSpec daemon that receives FlowSpec rules via BGP and enforces them with nftables or with an XDP program.

## Docs

- [Dissemination of Flow Specification Rules](https://datatracker.ietf.org/doc/html/rfc8955)
- [Dissemination of Flow Specification Rules for IPv6](https://datatracker.ietf.org/doc/html/rfc8956)
- [A Border Gateway Protocol 4 (BGP-4)](https://datatracker.ietf.org/doc/html/rfc4271)

## Features

- **BGP**: RFC 4271 session state machine for a single peer, with 4-octet AS numbers (RFC 6793), iBGP or eBGP path attributes, Graceful Restart (RFC 4724, RFC 8538) and Route Refresh (RFC 2918)
- **FlowSpec support**: IPv4 (RFC 8955) and IPv6 (RFC 8956) FlowSpec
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

- `--backend`: `nftables` (default) or `xdp`
- `--xdp-interface`: Interface to attach the XDP program to; repeat for several (required with `--backend xdp`)
- `--xdp-mode`: `default` (native if the driver supports it), `skb` (generic, slower) or `driver`
- `--my-as`: Local AS number, 2- or 4-octet (default: 65001)
- `--peer-as`: Required AS number of the peer; any AS is accepted if not set
- `--bgp-id`: BGP router ID as dotted decimal or hex (default: 10.0.0.1)
- `--hold-time`: Hold time in seconds (default: 180)
- `--listen`: Listen address ip:port (default: 127.0.0.1:1179)
- `--connect`: Connect to peer ip:port instead of listening
- `--dry-run`: Print nft commands without executing
- `--metrics-port`: Prometheus metrics port (disabled if not set)
- `--pipe`: Path to command pipe (FIFO) for runtime FlowSpec injection
- `--connect-retry`: Seconds between connection attempts in `--connect` mode (default: 120)
- `--metrics-address`: Address the metrics server binds to (default: 0.0.0.0)
- `--log-level`: `off`, `error`, `warn`, `info`, `debug` or `trace` (default: info; `debug` includes message hex dumps). `RUST_LOG` overrides it.
- `--restart-delay`: Seconds to wait before starting a new session after one ends (default: 5)
- `--graceful-restart-time`: Graceful Restart: the Restart Time advertised to the peer, in seconds; 0 turns Graceful Restart off (default: 120)
- `--stale-time`: Graceful Restart: the longest the rules of a lost session are kept, in seconds (default: 180)

### Lifecycle

- The daemon keeps running when a session ends and starts a new one after `--restart-delay`. The rules learned from the ended session are removed, unless Graceful Restart applies (below).
- On SIGINT/SIGTERM or a `shutdown` command it sends a NOTIFICATION (Cease) to the peer, removes all installed rules and exits.
- Rules announced through the pipe are remembered and sent again whenever a session is established, including ones given before the first session.
- After a crash or `kill -9` the rules stay in place until the next start, which begins from an empty table.

### Graceful Restart

Without it there is a gap in filtering from the moment a session drops until the peer is back and has announced its rules again. With Graceful Restart (RFC 4724, RFC 8538), on by default, the rules stay installed across the outage:

1. The session ends. If the peer advertised Graceful Restart, its rules are kept and marked stale. A stale rule filters exactly like any other.
2. The peer has its advertised Restart Time to come back, and never longer than `--stale-time`. If it does not, the stale rules are removed.
3. When the peer is back, each rule it announces again is confirmed. When it signals the end of its initial update (End-of-RIB), the rules it did not announce again are removed.

Which ways of ending a session keep the rules:

| How the session ended | Rules kept |
|---|---|
| Connection lost, or the peer opens a new connection | yes |
| Hold timer expired, or a NOTIFICATION either way | only if both sides set the N bit (RFC 8538); this daemon always sets it |
| The peer sends a Hard Reset (Cease, subcode 9) | no |
| This daemon is stopped (`shutdown`, SIGINT, SIGTERM) | no; it sends a Hard Reset |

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

Actions: `discard`, `accept`, `rate-limit <bytes/s>`, `mark <dscp>`, `redirect <asn>:<value>`. Without `then`, a rule is announced as `discard`.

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
| Daemon killed (`kill -9`, crash) | rules stay until the next start | program detaches, filtering stops |
| Needs | `nft`, root | Linux 5.17+, root or `CAP_BPF` + `CAP_NET_ADMIN` |

```bash
flowspecd --backend xdp --xdp-interface eth0 --listen 0.0.0.0:179
```

The XDP program is `bpf/flowspec.bpf.c`. It is compiled with clang when the daemon is built and embedded in the binary, so clang is a build requirement but nothing extra is needed at run time. Rate limits use a token bucket holding one second of traffic; under multi-CPU contention the enforced rate is approximate.

A packet is not compared with every rule. On each ruleset change the daemon builds a longest-prefix-match index on the destination or the source address, whichever narrows the search more, and a packet is only compared with the rules whose prefix contains its address, plus the rules that have no prefix on that address. The cost per packet therefore follows the number of rules that could apply to its address: 512 rules for 512 different hosts cost the same as one rule, while 512 rules on the same host are still tried one by one.

## nftables layout

The daemon owns the table `inet flowspec` and recreates it on startup. Do not put your own rules in it.

- `filter` (forward hook, priority -10) holds one or more nft rules per FlowSpec rule, most specific first; the first match decides.
- Each FlowSpec rule has an id `fs_<16 hex>` derived from its NLRI. It appears as the rule comment and as the `rule` label in the metrics.
- Named counters `<id>_m` (matched) and `<id>_d` (dropped) keep counting across ruleset changes for as long as the rule exists.
- A rate-limited rule has its own chain named after its id, and a named limiter `<id>_l` whose state also carries over.

```bash
nft list table inet flowspec
```

## Testing

```bash
make test       # unit tests, no privileges needed
make test-xdp   # XDP program tests, needs root
```

`make test-xdp` loads the XDP program and runs it in the kernel on crafted packets with `BPF_PROG_TEST_RUN`; no network interface is involved. It checks every match field, the actions and the counters, and compares the kernel's verdict with an independent reference matcher on 24,000 random rule and packet combinations. It also prints the per-packet cost of scanning 0 to 512 rules.
