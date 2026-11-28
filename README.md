# flowspecd

A BGP FlowSpec daemon that receives FlowSpec rules via BGP and translates them into nftables firewall rules.

## Docs

- [Dissemination of Flow Specification Rules](https://datatracker.ietf.org/doc/html/rfc8955)
- [Dissemination of Flow Specification Rules for IPv6](https://datatracker.ietf.org/doc/html/rfc8956)
- [A Border Gateway Protocol 4 (BGP-4)](https://datatracker.ietf.org/doc/html/rfc4271)

## Features

- **BGP FSM**: Full RFC 4271 compliant finite state machine
- **FlowSpec support**: IPv4 (RFC 8955) and IPv6 (RFC 8956) FlowSpec
- **nftables backend**: Enforces the rules in an `inet flowspec` table, replaced atomically on every change and ordered by RFC precedence
- **Named pipe control**: Inject FlowSpec commands locally via FIFO

## Usage

```bash
# Passive mode (listen for incoming connections)
flowspecd --listen 0.0.0.0:179 --pipe /tmp/flowspec.pipe

# Active mode (connect to peer)
flowspecd --connect 10.0.0.2:179 --my-as 65001 --pipe /tmp/flowspec.pipe
```

### Options

- `--my-as`: Local AS number (default: 65001)
- `--bgp-id`: BGP router ID as dotted decimal or hex (default: 10.0.0.1)
- `--hold-time`: Hold time in seconds (default: 180)
- `--listen`: Listen address ip:port (default: 127.0.0.1:1179)
- `--connect`: Connect to peer ip:port instead of listening
- `--dry-run`: Print nft commands without executing
- `--metrics-port`: Prometheus metrics port (disabled if not set)
- `--pipe`: Path to command pipe (FIFO) for runtime FlowSpec injection
- `--restart-delay`: Seconds to wait before starting a new session after one ends (default: 5)

### Lifecycle

- The daemon keeps running when a session ends: it removes the rules learned from that session and starts a new one after `--restart-delay`.
- On SIGINT/SIGTERM or a `shutdown` command it sends a NOTIFICATION (Cease) to the peer, removes all installed rules and exits.
- Rules announced through the pipe are remembered and sent again whenever a session is established, including ones given before the first session.
- After a crash or `kill -9` the rules stay in place until the next start, which begins from an empty table.

### Named Pipe Commands

Send FlowSpec commands via the control pipe at `/tmp/flowspec.pipe`:

```bash
# Announce a discard rule
echo "announce flowspec source 10.0.0.0/24 destination-port =80 then discard" > /tmp/flowspec.pipe

# Withdraw a rule
echo "withdraw flowspec source 10.0.0.0/24 destination-port =80" > /tmp/flowspec.pipe

# Graceful shutdown
echo "shutdown" > /tmp/flowspec.pipe
```

IPv6 rules are selected by using an IPv6 prefix or `flow-label`:

```bash
echo "announce flowspec destination 2001:db8::/32 next-header =icmpv6 then discard" > /tmp/flowspec.pipe

# Match only address bits 64..104 (address/length/offset, RFC 8956 Section 3.1)
echo "announce flowspec source ::1234:5678:9a00:0/104/64 then discard" > /tmp/flowspec.pipe
```

## nftables layout

The daemon owns the table `inet flowspec` and recreates it on startup. Do not put your own rules in it.

- `filter` (forward hook, priority -10) holds one or more nft rules per FlowSpec rule, most specific first; the first match decides.
- Each FlowSpec rule has an id `fs_<16 hex>` derived from its NLRI. It appears as the rule comment and as the `rule` label in the metrics.
- Named counters `<id>_m` (matched) and `<id>_d` (dropped) keep counting across ruleset changes for as long as the rule exists.
- A rate-limited rule has its own chain named after its id.

```bash
nft list table inet flowspec
```
