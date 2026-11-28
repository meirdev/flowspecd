# flowspecd

A BGP FlowSpec daemon that receives FlowSpec rules via BGP and translates them into nftables firewall rules.

## Docs

- [Dissemination of Flow Specification Rules](https://datatracker.ietf.org/doc/html/rfc8955)
- [Dissemination of Flow Specification Rules for IPv6](https://datatracker.ietf.org/doc/html/rfc8956)
- [A Border Gateway Protocol 4 (BGP-4)](https://datatracker.ietf.org/doc/html/rfc4271)

## Features

- **BGP FSM**: Full RFC 4271 compliant finite state machine
- **FlowSpec support**: IPv4 (RFC 8955) and IPv6 (RFC 8956) FlowSpec
- **nftables backend**: Translates FlowSpec rules to nftables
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
