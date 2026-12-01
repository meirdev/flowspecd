// SPDX-License-Identifier: (GPL-2.0-only OR MIT)
//
// flowspecd XDP data plane.
//
// User space compiles each FlowSpec rule into a fixed-size `struct fs_rule`
// and writes the ruleset, in evaluation order, into the `rules` array. For
// every IPv4/IPv6 packet this program extracts the fields FlowSpec can match
// on and scans the rules; the first rule that matches decides.
//
// The file has no #include on purpose: it needs nothing but clang to build,
// so the kernel definitions it relies on (all stable ABI) are spelled out.
//
// Layouts shared with src/backend/xdp.rs: fs_rule, fs_stats, fs_bucket,
// fs_sample.

typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;

#define SEC(name) __attribute__((section(name), used))
#define __always_inline inline __attribute__((always_inline))
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name

#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define ntohs(x) __builtin_bswap16(x)
#define ntohl(x) __builtin_bswap32(x)
#else
#define ntohs(x) (x)
#define ntohl(x) (x)
#endif
#define htons(x) ntohs(x)

// --- kernel ABI ------------------------------------------------------------

struct xdp_md {
	__u32 data;
	__u32 data_end;
	__u32 data_meta;
	__u32 ingress_ifindex;
	__u32 rx_queue_index;
	__u32 egress_ifindex;
};

enum { XDP_ABORTED = 0, XDP_DROP = 1, XDP_PASS = 2 };

enum {
	BPF_MAP_TYPE_HASH = 1,
	BPF_MAP_TYPE_ARRAY = 2,
	BPF_MAP_TYPE_PERCPU_HASH = 5,
	BPF_MAP_TYPE_PERCPU_ARRAY = 6,
	BPF_MAP_TYPE_LRU_HASH = 9,
	BPF_MAP_TYPE_RINGBUF = 27,
};

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long (*bpf_map_update_elem)(void *map, const void *key,
				   const void *value, __u64 flags) = (void *)2;
static __u64 (*bpf_ktime_get_ns)(void) = (void *)5;
// Linux 5.8+
static void *(*bpf_ringbuf_reserve)(void *ringbuf, __u64 size,
				    __u64 flags) = (void *)131;
static void (*bpf_ringbuf_submit)(void *data, __u64 flags) = (void *)132;
// Linux 5.17+
static long (*bpf_loop)(__u32 nr_loops, void *callback_fn, void *callback_ctx,
			__u64 flags) = (void *)181;

#define ETH_P_IP 0x0800
#define ETH_P_IPV6 0x86DD
#define ETH_P_8021Q 0x8100
#define ETH_P_8021AD 0x88A8

#define IPPROTO_ICMP 1
#define IPPROTO_TCP 6
#define IPPROTO_UDP 17
#define IPPROTO_ICMPV6 58

#define NEXTHDR_HOP 0
#define NEXTHDR_ROUTING 43
#define NEXTHDR_FRAGMENT 44
#define NEXTHDR_AUTH 51
#define NEXTHDR_DEST 60

struct ethhdr {
	__u8 h_dest[6];
	__u8 h_source[6];
	__u16 h_proto;
};

struct vlanhdr {
	__u16 tci;
	__u16 h_proto;
};

struct iphdr {
	__u8 ver_ihl;
	__u8 tos;
	__u16 tot_len;
	__u16 id;
	__u16 frag_off;
	__u8 ttl;
	__u8 protocol;
	__u16 check;
	__u32 saddr;
	__u32 daddr;
};

struct ipv6hdr {
	__u32 ver_tc_flow;
	__u16 payload_len;
	__u8 nexthdr;
	__u8 hop_limit;
	__u32 saddr[4];
	__u32 daddr[4];
};

struct ipv6_opt_hdr {
	__u8 nexthdr;
	__u8 hdrlen;
};

struct frag_hdr {
	__u8 nexthdr;
	__u8 reserved;
	__u16 frag_off;
	__u32 identification;
};

// Ports are the first four bytes of both TCP and UDP
struct l4ports {
	__u16 source;
	__u16 dest;
};

struct icmphdr {
	__u8 type;
	__u8 code;
};

// --- shared with user space --------------------------------------------------

#define FS_MAX_RULES 512
#define FS_MAX_RANGES 4
#define FS_MAX_BITS 4

enum {
	FS_ACCEPT = 0,
	FS_DROP = 1,
	FS_LIMIT_BYTES = 2,
	FS_LIMIT_PACKETS = 3,
};

// Fragment component bits (RFC 8955 Section 4.2.2.12)
#define FS_FRAG_DF 0x01
#define FS_FRAG_ISF 0x02
#define FS_FRAG_FF 0x04
#define FS_FRAG_LF 0x08

// Inclusive range of values
struct fs_range {
	__u32 lo;
	__u32 hi;
};

// (field & mask) == value
struct fs_bits {
	__u16 mask;
	__u16 value;
};

// One compiled rule. A field with a zero count places no constraint;
// otherwise the packet must satisfy any one of its entries. All present
// fields must match. Addresses are in network byte order, IPv4 in word 0.
struct fs_rule {
	__u64 id;
	__u64 rate;  // FS_LIMIT_*: units per second
	__u64 burst; // FS_LIMIT_*: bucket size in the same units
	__u8 family; // 4 or 6
	__u8 verdict;
	__u8 set_dscp;
	__u8 dscp;
	__u8 has_dst;
	__u8 has_src;
	__u8 n_proto;
	__u8 n_port; // source OR destination port
	__u8 n_dport;
	__u8 n_sport;
	__u8 n_icmp_type;
	__u8 n_icmp_code;
	__u8 n_len;
	__u8 n_dscp;
	__u8 n_flow;
	__u8 n_tcp;
	__u8 n_frag;
	__u8 non_terminal; // T bit: go on to the following rules
	__u8 pad[2];
	__u32 sample_rate; // S bit: samples per second to report; 0 for none
	__u32 dst[4];
	__u32 dst_mask[4];
	__u32 src[4];
	__u32 src_mask[4];
	struct fs_range proto[FS_MAX_RANGES];
	struct fs_range port[FS_MAX_RANGES];
	struct fs_range dport[FS_MAX_RANGES];
	struct fs_range sport[FS_MAX_RANGES];
	struct fs_range icmp_type[FS_MAX_RANGES];
	struct fs_range icmp_code[FS_MAX_RANGES];
	struct fs_range len[FS_MAX_RANGES];
	struct fs_range dscp_match[FS_MAX_RANGES];
	struct fs_range flow[FS_MAX_RANGES];
	struct fs_bits tcp[FS_MAX_BITS];
	struct fs_bits frag[FS_MAX_BITS];
};
_Static_assert(sizeof(struct fs_rule) == 432, "fs_rule layout");

// Per-rule, per-CPU counters. A dropped packet counts as matched too.
struct fs_stats {
	__u64 matched_packets;
	__u64 matched_bytes;
	__u64 dropped_packets;
	__u64 dropped_bytes;
};

// Token bucket of a rate-limited rule
struct fs_bucket {
	__u64 last_ns;
	__u64 tokens;
};

// One sampled packet, as sent to user space: the rule that matched it and
// the fields the program extracted (see struct pkt)
struct fs_sample {
	__u64 id;
	__u32 src[4];
	__u32 dst[4];
	__u32 len;
	__u16 sport;
	__u16 dport;
	__u16 tcp_flags;
	__u8 family;
	__u8 proto;
	__u8 dscp;
	__u8 frag;
	__u8 has_proto;
	__u8 has_ports;
	__u8 has_tcp;
	__u8 has_icmp;
	__u8 icmp_type;
	__u8 icmp_code;
	__u8 pad[4];
};
_Static_assert(sizeof(struct fs_sample) == 64, "fs_sample layout");

// Everything that describes a ruleset exists twice, in two "banks". User
// space fills the bank the program is not reading and then switches
// `active` (a single 32-bit write), so a packet is always judged by one
// complete ruleset.
//
// A bank holds:
//   rules       the rules in evaluation order; a rule's position is its slot
//   candidates  lists of slots, each in ascending (evaluation) order
//   prefixes    longest-prefix-match index from an address to one such list
//   layout      where the lists are and which address the index is keyed by
//
// Scanning every rule for every packet is linear in the ruleset. Instead the
// packet's address is looked up in `prefixes`, which yields the slots of
// exactly those rules whose prefix covers it. Rules that cannot be indexed
// (no prefix on the indexed address, or an IPv6 prefix with an offset) are in
// the bank's "wild" list. The two lists are merged by slot, so rules are
// still tried in evaluation order and the first match decides.

//
// A list whose slots are consecutive (s, s+1, s+2, ...) is not stored at
// all: its `start` is the first slot with FS_RUN set, and the program
// counts through it. That is every single-rule list, the wild list of an
// unindexed ruleset, and any group of rules announced for one prefix, and it
// saves a map lookup per candidate.

// Slots in one bank's candidate lists (FS_MAX_CANDIDATES in user space)
#define FS_MAX_CANDIDATES (8 * FS_MAX_RULES)
#define FS_NO_SLOT 0xffffffffu
// In a list's `start`: the rest is the first slot of a consecutive run,
// not a position in candidates
#define FS_RUN 0x80000000u

enum {
	FS_INDEX_NONE = 0, // every rule is in the wild list
	FS_INDEX_DST = 1,
	FS_INDEX_SRC = 2,
};

struct fs_layout {
	__u32 wild_start; // within the bank's candidates
	__u32 wild_count;
	__u32 index_kind;
	__u32 pad;
};

// A candidate list, as a span of the bank's candidates
struct fs_span {
	__u32 start;
	__u32 count;
};

// LPM key: the bank and family are matched exactly, being covered by every
// entry's prefix length, then the address by its own prefix length
struct fs_lpm_key {
	__u32 prefixlen; // 16 + address prefix length
	__u8 bank;
	__u8 family;
	__u8 addr[16]; // IPv4 in the first four bytes
	__u8 pad[2];
};
_Static_assert(sizeof(struct fs_lpm_key) == 24, "fs_lpm_key layout");

#define BPF_MAP_TYPE_LPM_TRIE 11
#define BPF_F_NO_PREALLOC 1

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 2 * FS_MAX_RULES);
	__type(key, __u32);
	__type(value, struct fs_rule);
} rules SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 2 * FS_MAX_CANDIDATES);
	__type(key, __u32);
	__type(value, __u32);
} candidates SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 2 * FS_MAX_RULES);
	__type(key, struct fs_lpm_key);
	__type(value, struct fs_span);
} prefixes SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, struct fs_layout);
} layout SEC(".maps");

// The bank in use: 0 or 1
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} active SEC(".maps");

// Keyed by rule id so counters survive a rule moving to another slot
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_HASH);
	__uint(max_entries, 2 * FS_MAX_RULES);
	__type(key, __u64);
	__type(value, struct fs_stats);
} stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 2 * FS_MAX_RULES);
	__type(key, __u64);
	__type(value, struct fs_bucket);
} buckets SEC(".maps");

// Sample limiters, by rule id. The program creates an entry the first time
// a sampled rule matches, and the least recently used ones make room, so
// user space has nothing to maintain here.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 2 * FS_MAX_RULES);
	__type(key, __u64);
	__type(value, struct fs_bucket);
} samplers SEC(".maps");

// Sampled packets on their way to user space (struct fs_sample). When user
// space falls behind, samples are lost, not packets delayed.
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} samples SEC(".maps");

// --- packet fields -----------------------------------------------------------

struct pkt {
	__u32 src[4];
	__u32 dst[4];
	__u32 len;  // whole IP packet
	__u32 flow; // IPv6 flow label
	__u16 sport;
	__u16 dport;
	__u16 tcp_flags;
	__u8 family;
	__u8 proto; // IPv4 protocol / IPv6 upper-layer protocol
	__u8 dscp;
	__u8 frag; // FS_FRAG_* bits this packet has
	__u8 has_proto; // proto is known (the IPv6 header chain was walked)
	__u8 has_ports;
	__u8 has_tcp;
	__u8 has_icmp;
	__u8 icmp_type;
	__u8 icmp_code;
};

// One candidate list being read: the next slot it offers, and where the
// following ones are
struct cursor {
	__u32 head; // FS_NO_SLOT when the list is exhausted
	__u32 next; // what follows head: a slot (run) or a candidates index
	__u32 end;
	__u32 run; // the list is a consecutive run of slots
};

// Everything the scan changes as it goes: where it is in the two candidate
// lists, and what the rules applied so far decided, to be acted on when it
// is over.
//
// It lives in a map, not on the stack, for the verifier's sake. The
// verifier follows the values written to the stack, and checks the scan
// again for every combination of them that an iteration can leave behind
// (a list exhausted or not, a packet dropped or not, ...). With this state
// on the stack it had to check several times as many instructions, close
// to the million at which the kernel refuses a program. What is read from
// a map is just a number to the verifier. The verifier_headroom test
// reports where the program stands.
struct fs_work {
	struct cursor indexed;
	struct cursor wild;
	__u64 sample_id;   // the rule to report the packet as a sample of...
	__u32 sample_rate; // ...at up to this many per second; 0 for no sample
	__u8 drop;
	__u8 set_dscp;
	__u8 dscp;
	__u8 pad;
};

// One per CPU: a packet is handled start to finish on one CPU
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct fs_work);
} work SEC(".maps");

// What the scan only reads, and where its changing state is
struct scan {
	struct pkt p;
	__u32 rule_base; // first index of the bank in rules
	__u32 single_run; // the candidates are one run of slots...
	__u32 run_first;  // ...starting at this one
	struct fs_work *w;
};

static __always_inline int in_ranges(const struct fs_range *r, __u8 n, __u32 v)
{
	for (int i = 0; i < FS_MAX_RANGES; i++) {
		if (i >= n)
			break;
		if (v >= r[i].lo && v <= r[i].hi)
			return 1;
	}
	return 0;
}

static __always_inline int in_bits(const struct fs_bits *b, __u8 n, __u16 v)
{
	for (int i = 0; i < FS_MAX_BITS; i++) {
		if (i >= n)
			break;
		if ((v & b[i].mask) == b[i].value)
			return 1;
	}
	return 0;
}

static __always_inline int addr_matches(const __u32 *addr, const __u32 *want,
					const __u32 *mask)
{
	return ((addr[0] & mask[0]) == want[0]) &&
	       ((addr[1] & mask[1]) == want[1]) &&
	       ((addr[2] & mask[2]) == want[2]) &&
	       ((addr[3] & mask[3]) == want[3]);
}

static __always_inline int rule_matches(const struct fs_rule *r,
					const struct pkt *p)
{
	if (r->family != p->family)
		return 0;
	if (r->has_dst && !addr_matches(p->dst, r->dst, r->dst_mask))
		return 0;
	if (r->has_src && !addr_matches(p->src, r->src, r->src_mask))
		return 0;
	if (r->n_proto &&
	    (!p->has_proto || !in_ranges(r->proto, r->n_proto, p->proto)))
		return 0;

	// Port components never match a packet without TCP/UDP ports: another
	// protocol, or a fragment that does not carry the transport header
	// (RFC 8955 Section 4.2.2.4)
	if (r->n_port || r->n_dport || r->n_sport) {
		if (!p->has_ports)
			return 0;
		if (r->n_port && !in_ranges(r->port, r->n_port, p->dport) &&
		    !in_ranges(r->port, r->n_port, p->sport))
			return 0;
		if (r->n_dport && !in_ranges(r->dport, r->n_dport, p->dport))
			return 0;
		if (r->n_sport && !in_ranges(r->sport, r->n_sport, p->sport))
			return 0;
	}

	if (r->n_icmp_type || r->n_icmp_code) {
		if (!p->has_icmp)
			return 0;
		if (r->n_icmp_type &&
		    !in_ranges(r->icmp_type, r->n_icmp_type, p->icmp_type))
			return 0;
		if (r->n_icmp_code &&
		    !in_ranges(r->icmp_code, r->n_icmp_code, p->icmp_code))
			return 0;
	}

	if (r->n_tcp && (!p->has_tcp || !in_bits(r->tcp, r->n_tcp, p->tcp_flags)))
		return 0;
	if (r->n_len && !in_ranges(r->len, r->n_len, p->len))
		return 0;
	if (r->n_dscp && !in_ranges(r->dscp_match, r->n_dscp, p->dscp))
		return 0;
	if (r->n_flow && !in_ranges(r->flow, r->n_flow, p->flow))
		return 0;
	if (r->n_frag && !in_bits(r->frag, r->n_frag, p->frag))
		return 0;

	return 1;
}

// Move a cursor to its next slot
static __always_inline void cursor_advance(struct cursor *c)
{
	c->head = FS_NO_SLOT;
	if (c->next >= c->end)
		return;
	if (c->run) {
		c->head = c->next;
	} else {
		__u32 key = c->next;
		__u32 *slot = bpf_map_lookup_elem(&candidates, &key);
		if (slot)
			c->head = *slot;
	}
	c->next++;
}

// Point a cursor at a list of `count` slots: a run starting at the slot in
// `start`, or candidates[base + start ..]
static __always_inline void cursor_open(struct cursor *c, __u32 base,
					__u32 start, __u32 count)
{
	c->run = (start & FS_RUN) != 0;
	c->next = c->run ? (start & ~FS_RUN) : base + start;
	c->end = c->next + count;
	cursor_advance(c);
}

// Returns 1 if the token bucket `b` has `cost` tokens to give, and takes
// them. Updates are not atomic across CPUs; under contention the enforced
// rate is approximate, which is acceptable for a mitigation limiter.
static __always_inline int bucket_take(struct fs_bucket *b, __u64 rate,
				       __u64 burst, __u64 cost)
{
	__u64 now, elapsed_us, add, tokens;

	now = bpf_ktime_get_ns();
	elapsed_us = (now - b->last_ns) / 1000;
	tokens = b->tokens;

	if (elapsed_us >= 1000000) {
		// At least a second idle refills the bucket completely
		tokens = burst;
		b->last_ns = now;
	} else {
		add = elapsed_us * rate / 1000000;
		if (add) {
			tokens += add;
			if (tokens > burst)
				tokens = burst;
			b->last_ns = now;
		}
	}

	if (tokens < cost) {
		b->tokens = tokens;
		return 0;
	}
	b->tokens = tokens - cost;
	return 1;
}

// Returns 1 if the rate limiter of rule `id` admits a packet of `cost`
static __always_inline int bucket_admits(__u64 id, __u64 rate, __u64 burst,
					 __u64 cost)
{
	struct fs_bucket *b = bpf_map_lookup_elem(&buckets, &id);

	if (!b)
		return 1; // no limiter state: fail open
	return bucket_take(b, rate, burst, cost);
}

// Report the packet to user space as a sample of rule `id`, unless the rule
// has had its `rate` samples for this second
static __always_inline void sample_packet(__u64 id, __u64 rate,
					  const struct pkt *p)
{
	struct fs_bucket *b = bpf_map_lookup_elem(&samplers, &id);

	if (b) {
		if (!bucket_take(b, rate, rate, 1))
			return;
	} else {
		// First sample of this rule: it takes one token of a full bucket
		struct fs_bucket fresh = {
			.last_ns = bpf_ktime_get_ns(),
			.tokens = rate - 1,
		};
		bpf_map_update_elem(&samplers, &id, &fresh, 0);
	}

	struct fs_sample *e = bpf_ringbuf_reserve(&samples, sizeof(*e), 0);
	if (!e)
		return; // the buffer is full
	e->id = id;
	__builtin_memcpy(e->src, p->src, sizeof(e->src));
	__builtin_memcpy(e->dst, p->dst, sizeof(e->dst));
	e->len = p->len;
	e->sport = p->sport;
	e->dport = p->dport;
	e->tcp_flags = p->tcp_flags;
	e->family = p->family;
	e->proto = p->proto;
	e->dscp = p->dscp;
	e->frag = p->frag;
	e->has_proto = p->has_proto;
	e->has_ports = p->has_ports;
	e->has_tcp = p->has_tcp;
	e->has_icmp = p->has_icmp;
	e->icmp_type = p->icmp_type;
	e->icmp_code = p->icmp_code;
	__builtin_memset(e->pad, 0, sizeof(e->pad));
	bpf_ringbuf_submit(e, 0);
}

// Test the rule in `slot` and, if it matches, apply it: count it, charge
// its rate limiter, note its DSCP marking and whether to sample it. Returns what a bpf_loop callback
// returns: 1 to stop scanning, 0 to go on.
//
// Scanning stops at a matching rule unless the rule has the T bit, in which
// case the rules after it get their turn too and their actions add up
// (RFC 8955 Section 7.3). A drop is final regardless. Of several markings
// the last one applied wins, as in the nftables backend.
static __always_inline long try_slot(struct scan *s, __u32 slot)
{
	__u32 key = s->rule_base + slot;
	struct fs_rule *r = bpf_map_lookup_elem(&rules, &key);

	if (!r)
		return 1;
	if (!rule_matches(r, &s->p))
		return 0;

	int drop = r->verdict == FS_DROP;
	if (r->verdict == FS_LIMIT_BYTES)
		drop = !bucket_admits(r->id, r->rate, r->burst, s->p.len);
	else if (r->verdict == FS_LIMIT_PACKETS)
		drop = !bucket_admits(r->id, r->rate, r->burst, 1);

	__u64 id = r->id;
	struct fs_stats *st = bpf_map_lookup_elem(&stats, &id);
	if (st) {
		st->matched_packets += 1;
		st->matched_bytes += s->p.len;
		if (drop) {
			st->dropped_packets += 1;
			st->dropped_bytes += s->p.len;
		}
	}

	// Sampling is of what the rule matched, dropped or not. The sample is
	// sent once the scan is over: doing it here would have the verifier
	// walk that code for every way a rule can match. A packet that goes
	// through several sampled rules is reported for the first.
	struct fs_work *res = s->w;
	if (r->sample_rate && !res->sample_rate) {
		res->sample_rate = r->sample_rate;
		res->sample_id = id;
	}

	if (drop) {
		res->drop = 1;
		return 1;
	}
	if (r->set_dscp) {
		res->set_dscp = 1;
		res->dscp = r->dscp;
	}
	return r->non_terminal ? 0 : 1;
}

// bpf_loop callback: test the next candidate rule.
//
// In the common simple case the candidates are one consecutive run of
// slots and `index` leads straight to the rule. Otherwise there are two
// lists, both in ascending slot order, and taking the lower head each time
// visits the candidates in evaluation order.
//
// This is deliberately one callback with a branch rather than two
// callbacks: the kernel inlines bpf_loop only where the callback is a
// single known function, and two call sites get merged by the compiler
// into one with a variable callback.
static long scan_rule(__u32 index, void *data)
{
	struct scan *s = data;
	__u32 slot;

	if (s->single_run) {
		slot = s->run_first + index;
	} else {
		struct fs_work *w = s->w;

		if (w->indexed.head <= w->wild.head) {
			slot = w->indexed.head;
			cursor_advance(&w->indexed);
		} else {
			slot = w->wild.head;
			cursor_advance(&w->wild);
		}
		if (slot == FS_NO_SLOT)
			return 1;
	}
	// One call site: try_slot is inlined, and the verifier checks every
	// copy of it separately
	return try_slot(s, slot);
}

// Fragment bits of an IP packet from its offset and more-fragments flag
static __always_inline __u8 frag_bits(__u16 offset, int more)
{
	if (offset)
		return more ? FS_FRAG_ISF : (FS_FRAG_ISF | FS_FRAG_LF);
	return more ? FS_FRAG_FF : 0;
}

// Offsets into the packet are kept small and checked before every use so
// the verifier can bound them.
#define FS_MAX_HDR_OFFSET 1024

SEC("xdp")
int flowspec(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	struct scan s = {};
	struct pkt *p = &s.p;
	__u32 l3_off, l4_off;
	__u16 eth_proto;

	// Ethernet, then up to two VLAN tags
	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end)
		return XDP_PASS;
	eth_proto = eth->h_proto;
	l3_off = sizeof(*eth);

	for (int i = 0; i < 2; i++) {
		if (eth_proto != htons(ETH_P_8021Q) &&
		    eth_proto != htons(ETH_P_8021AD))
			break;
		struct vlanhdr *vlan = data + l3_off;
		if ((void *)(vlan + 1) > data_end)
			return XDP_PASS;
		eth_proto = vlan->h_proto;
		l3_off += sizeof(*vlan);
	}

	if (eth_proto == htons(ETH_P_IP)) {
		struct iphdr *ip = data + l3_off;
		if ((void *)(ip + 1) > data_end)
			return XDP_PASS;
		if ((ip->ver_ihl >> 4) != 4)
			return XDP_PASS;

		__u32 ihl = (ip->ver_ihl & 0x0f) * 4;
		if (ihl < sizeof(*ip))
			return XDP_PASS;
		__u16 frag_off = ntohs(ip->frag_off);

		p->family = 4;
		p->src[0] = ip->saddr;
		p->dst[0] = ip->daddr;
		p->proto = ip->protocol;
		p->has_proto = 1;
		p->len = ntohs(ip->tot_len);
		p->dscp = ip->tos >> 2;
		p->frag = frag_bits(frag_off & 0x1fff, frag_off & 0x2000);
		if (frag_off & 0x4000)
			p->frag |= FS_FRAG_DF;

		l4_off = l3_off + ihl;
	} else if (eth_proto == htons(ETH_P_IPV6)) {
		struct ipv6hdr *ip6 = data + l3_off;
		if ((void *)(ip6 + 1) > data_end)
			return XDP_PASS;

		__u32 vtf = ntohl(ip6->ver_tc_flow);
		if ((vtf >> 28) != 6)
			return XDP_PASS;

		p->family = 6;
		__builtin_memcpy(p->src, ip6->saddr, sizeof(p->src));
		__builtin_memcpy(p->dst, ip6->daddr, sizeof(p->dst));
		p->len = ntohs(ip6->payload_len) + sizeof(*ip6);
		p->dscp = (vtf >> 22) & 0x3f;
		p->flow = vtf & 0xfffff;

		// Walk extension headers to the upper-layer protocol
		// (RFC 8956 Section 3.3). Fragment state comes from the fragment
		// header, if there is one.
		//
		// If the walk cannot be completed (a header runs past the
		// packet or past what we are willing to follow, or there are
		// more headers than the loop allows) the upper-layer protocol
		// and everything behind it are unknown. The packet is still
		// judged: rules on addresses, length, DSCP or flow label apply,
		// and components that need the unknown fields do not match.
		// Passing such a packet unjudged would let an attacker skip
		// every rule by adding a large extension header.
		__u8 next = ip6->nexthdr;
		__u16 frag_offset = 0;
		int walked = 0;
		l4_off = l3_off + sizeof(*ip6);

		for (int i = 0; i < 6; i++) {
			if (l4_off > FS_MAX_HDR_OFFSET)
				break;

			if (next == NEXTHDR_FRAGMENT) {
				struct frag_hdr *fh = data + l4_off;
				if ((void *)(fh + 1) > data_end)
					break;
				__u16 fo = ntohs(fh->frag_off);
				frag_offset = fo >> 3;
				p->frag = frag_bits(frag_offset, fo & 1);
				next = fh->nexthdr;
				l4_off += sizeof(*fh);
				// Later fragments do not carry the headers that
				// would follow
				if (frag_offset) {
					walked = 1;
					break;
				}
			} else if (next == NEXTHDR_HOP || next == NEXTHDR_ROUTING ||
				   next == NEXTHDR_DEST || next == NEXTHDR_AUTH) {
				struct ipv6_opt_hdr *oh = data + l4_off;
				if ((void *)(oh + 1) > data_end)
					break;
				// AH counts 4-octet units, the others 8-octet
				__u32 hdr_len = next == NEXTHDR_AUTH ?
							(oh->hdrlen + 2) * 4 :
							(oh->hdrlen + 1) * 8;
				next = oh->nexthdr;
				l4_off += hdr_len;
			} else {
				walked = 1;
				break;
			}
		}
		// The loop may also end with the last header consumed and an
		// upper-layer protocol in hand
		if (!walked && l4_off <= FS_MAX_HDR_OFFSET &&
		    next != NEXTHDR_FRAGMENT && next != NEXTHDR_HOP &&
		    next != NEXTHDR_ROUTING && next != NEXTHDR_DEST &&
		    next != NEXTHDR_AUTH)
			walked = 1;
		if (walked) {
			p->proto = next;
			p->has_proto = 1;
		}
	} else {
		return XDP_PASS;
	}

	// Transport fields exist only in an unfragmented packet or a first
	// fragment, and only if the header is really there
	if (p->has_proto && !(p->frag & FS_FRAG_ISF) &&
	    l4_off <= FS_MAX_HDR_OFFSET) {
		if (p->proto == IPPROTO_TCP || p->proto == IPPROTO_UDP) {
			struct l4ports *ports = data + l4_off;
			if ((void *)(ports + 1) <= data_end) {
				p->sport = ntohs(ports->source);
				p->dport = ntohs(ports->dest);
				p->has_ports = 1;
			}
			if (p->proto == IPPROTO_TCP) {
				// Octets 12-13: data offset and the 12 flag bits
				__u16 *flags = data + l4_off + 12;
				if ((void *)(flags + 1) <= data_end) {
					p->tcp_flags = ntohs(*flags) & 0x0fff;
					p->has_tcp = 1;
				}
			}
		} else if ((p->family == 4 && p->proto == IPPROTO_ICMP) ||
			   (p->family == 6 && p->proto == IPPROTO_ICMPV6)) {
			struct icmphdr *icmp = data + l4_off;
			if ((void *)(icmp + 1) <= data_end) {
				p->icmp_type = icmp->type;
				p->icmp_code = icmp->code;
				p->has_icmp = 1;
			}
		}
	}

	// Find the candidate rules in the active bank
	__u32 zero = 0;
	__u32 *active_bank = bpf_map_lookup_elem(&active, &zero);
	if (!active_bank)
		return XDP_PASS;
	__u32 bank = *active_bank & 1;
	struct fs_layout *lay = bpf_map_lookup_elem(&layout, &bank);
	if (!lay)
		return XDP_PASS;

	__u32 cand_base = bank * FS_MAX_CANDIDATES;
	__u32 wild_start = lay->wild_start;
	__u32 wild_count = lay->wild_count;
	__u32 indexed_start = 0;
	__u32 indexed_count = 0;
	s.rule_base = bank * FS_MAX_RULES;

	if (lay->index_kind != FS_INDEX_NONE) {
		struct fs_lpm_key key = {};
		key.prefixlen = 16 + (p->family == 4 ? 32 : 128);
		key.bank = bank;
		key.family = p->family;
		if (lay->index_kind == FS_INDEX_DST)
			__builtin_memcpy(key.addr, p->dst, sizeof(key.addr));
		else
			__builtin_memcpy(key.addr, p->src, sizeof(key.addr));

		struct fs_span *span = bpf_map_lookup_elem(&prefixes, &key);
		if (span) {
			indexed_start = span->start;
			indexed_count = span->count;
		}
	}
	if (indexed_count > FS_MAX_RULES)
		indexed_count = FS_MAX_RULES;
	if (wild_count > FS_MAX_RULES)
		wild_count = FS_MAX_RULES;
	if (!indexed_count && !wild_count)
		return XDP_PASS;

	struct fs_work *res = bpf_map_lookup_elem(&work, &zero);
	if (!res)
		return XDP_PASS;
	res->sample_rate = 0;
	res->drop = 0;
	res->set_dscp = 0;
	s.w = res;

	// With only one list in play, and that list a run, the loop counts
	// through it; otherwise it merges the two lists
	__u32 only_start = !indexed_count ? wild_start :
			   !wild_count ? indexed_start : 0;
	if (only_start & FS_RUN) {
		s.single_run = 1;
		s.run_first = only_start & ~FS_RUN;
	} else {
		cursor_open(&res->indexed, cand_base, indexed_start,
			    indexed_count);
		cursor_open(&res->wild, cand_base, wild_start, wild_count);
	}

	// Each iteration consumes one candidate; a rule is in one list only
	bpf_loop(indexed_count + wild_count, scan_rule, &s, 0);
	if (res->sample_rate)
		sample_packet(res->sample_id, res->sample_rate, p);
	if (res->drop)
		return XDP_DROP;

	if (res->set_dscp) {
		// Packet pointers must be re-derived after helper calls
		data = (void *)(long)ctx->data;
		data_end = (void *)(long)ctx->data_end;
		if (l3_off > 64)
			return XDP_PASS;

		if (p->family == 4) {
			struct iphdr *ip = data + l3_off;
			if ((void *)(ip + 1) > data_end)
				return XDP_PASS;

			// Incremental checksum update (RFC 1624) for the
			// 16-bit word holding version/IHL and TOS
			__u8 tos = (ip->tos & 0x03) | (res->dscp << 2);
			__u32 old_word = ((__u32)ip->ver_ihl << 8) | ip->tos;
			__u32 new_word = ((__u32)ip->ver_ihl << 8) | tos;
			__u32 sum = (~ntohs(ip->check) & 0xffff) +
				    (~old_word & 0xffff) + new_word;
			sum = (sum & 0xffff) + (sum >> 16);
			sum = (sum & 0xffff) + (sum >> 16);
			ip->check = htons(~sum & 0xffff);
			ip->tos = tos;
		} else {
			struct ipv6hdr *ip6 = data + l3_off;
			if ((void *)(ip6 + 1) > data_end)
				return XDP_PASS;

			// Traffic class is bits 4..11; DSCP its top six bits
			__u32 vtf = ntohl(ip6->ver_tc_flow);
			vtf = (vtf & ~(0x3fu << 22)) | ((__u32)res->dscp << 22);
			ip6->ver_tc_flow = ntohl(vtf);
		}
	}

	return XDP_PASS;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
