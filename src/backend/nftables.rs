use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::process::{Command, Stdio};

use log::warn;
use serde::Deserialize;
use thiserror::Error;

use crate::rule::{
    AddrMatch, BitMatch, Family, FlowMatch, RangeSet, Rule, Verdict, FRAG_DONT_FRAGMENT,
    FRAG_FIRST_FRAGMENT, FRAG_IS_FRAGMENT, FRAG_LAST_FRAGMENT,
};

use crate::sample::Sampling;

use super::{nflog, Backend, BackendError, RuleStats, StatsSource};

const TABLE_NAME: &str = "flowspec";
/// Scratch table name used to validate a rule with `nft --check`
const CHECK_TABLE_NAME: &str = "flowspec_check";
const CHAIN_NAME: &str = "filter";
const BASE_CHAIN_SPEC: &str = "{ type filter hook forward priority -10; policy accept; }";

/// Each rule owns named counters `<rule id><suffix>`. Being named objects,
/// they keep their values when the ruleset around them is replaced.
/// `_m` counts packets a rule matched without dropping them outright,
/// `_d` counts packets it dropped.
const MATCH_COUNTER_SUFFIX: &str = "_m";
const DROP_COUNTER_SUFFIX: &str = "_d";
/// A rate-limited rule also owns the limiter `<rule id>_l`. As a named
/// object its token bucket carries over when the ruleset is replaced.
const LIMIT_SUFFIX: &str = "_l";
/// A sampled rule owns the limiter `<rule id>_s`, which caps its samples
const SAMPLE_LIMIT_SUFFIX: &str = "_s";
/// Chain holding the alternatives of a rule that must act once per packet
const ALTERNATIVES_SUFFIX: &str = "_alt";

/// nft's `tcp flags` covers the low 8 flag bits (FIN..CWR)
const NFT_TCP_FLAGS_BITS: u16 = 0x00FF;

const PROTO_ICMP: u32 = 1;
const PROTO_TCP: u32 = 6;
const PROTO_UDP: u32 = 17;
const PROTO_ICMPV6: u32 = 58;

/// Upper bound on nft rules generated for one FlowSpec rule
const MAX_ALTERNATIVES: usize = 64;

#[derive(Debug, Error)]
pub enum NftError {
    #[error("nft failed: {0}")]
    Command(String),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("not expressible in nftables: {0}")]
    Unsupported(String),
}

/// Named objects a commit leaves in the table besides the base chain
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Objects {
    /// Per-rule chains (used by rate-limited rules)
    chains: BTreeSet<String>,
    counters: BTreeSet<String>,
    /// Rate limiters by name, with their rate
    limits: BTreeMap<String, String>,
}

pub struct Nftables {
    /// Print transactions instead of running nft
    dry_run: bool,
    /// What the last successful commit left in the table. `None` means the
    /// table's content is unknown (startup, or a failed commit) and the next
    /// commit rebuilds it from scratch.
    committed: Option<Objects>,
    /// `None`: rules asking for sampling are installed without it
    sampling: Option<Sampling>,
}

impl Nftables {
    /// With `sampling`, the packets of sampled rules are logged to its
    /// NFLOG group, and this process listens there and reports them.
    pub fn new(dry_run: bool, mut sampling: Option<Sampling>) -> Self {
        if let (Some(config), false) = (sampling, dry_run) {
            if let Err(e) = nflog::start(config.nflog_group) {
                warn!("Sampling is off: {}", e);
                sampling = None;
            }
        }
        Self {
            dry_run,
            committed: None,
            sampling,
        }
    }

    /// Feed a script to `nft -f -`, which applies it as one transaction
    fn run_script(script: &str, check_only: bool) -> Result<(), NftError> {
        let mut command = Command::new("nft");
        if check_only {
            command.arg("--check");
        }
        let mut child = command
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?;

        // Dropping stdin after the write closes the pipe so nft sees EOF
        child
            .stdin
            .take()
            .expect("stdin was requested as piped")
            .write_all(script.as_bytes())?;

        let output = child.wait_with_output()?;
        if !output.status.success() {
            return Err(NftError::Command(
                String::from_utf8_lossy(&output.stderr).trim().to_string(),
            ));
        }
        Ok(())
    }
}

impl Nftables {
    fn check_rule(&self, rule: &Rule) -> Result<(), NftError> {
        let (body, _) =
            render_ruleset(CHECK_TABLE_NAME, std::slice::from_ref(rule), self.sampling)?;
        if self.dry_run {
            return Ok(());
        }
        // Rendering catches what cannot be expressed; nft itself catches
        // what it refuses to load (for example an out-of-range rate)
        let script = format!(
            "add table inet {t}\nadd chain inet {t} {c} {spec}\n{body}",
            t = CHECK_TABLE_NAME,
            c = CHAIN_NAME,
            spec = BASE_CHAIN_SPEC,
            body = body
        );
        Self::run_script(&script, true)
    }

    fn commit_rules(&mut self, rules: &[Rule]) -> Result<(), NftError> {
        let (body, objects) = render_ruleset(TABLE_NAME, rules, self.sampling)?;
        let script = transaction(TABLE_NAME, &body, &objects, self.committed.as_ref());

        if self.dry_run {
            for line in script.lines() {
                println!("  [dry-run] nft {}", line);
            }
        } else if let Err(e) = Self::run_script(&script, false) {
            // A failed transaction changes nothing, but stop trusting our
            // picture of the table and rebuild it next time
            self.committed = None;
            return Err(e);
        }

        self.committed = Some(objects);
        Ok(())
    }
}

impl Backend for Nftables {
    fn check(&self, rule: &Rule) -> Result<(), BackendError> {
        Ok(self.check_rule(rule)?)
    }

    fn commit(&mut self, rules: &[Rule]) -> Result<(), BackendError> {
        Ok(self.commit_rules(rules)?)
    }

    fn stats_source(&self) -> StatsSource {
        if self.dry_run {
            return Box::new(Vec::new);
        }
        Box::new(|| {
            let output = Command::new("nft")
                .args(["-j", "list", "table", "inet", TABLE_NAME])
                .output();
            match output {
                Ok(o) if o.status.success() => parse_stats(&String::from_utf8_lossy(&o.stdout)),
                _ => Vec::new(),
            }
        })
    }
}

#[derive(Debug, Deserialize)]
struct NftOutput {
    nftables: Vec<NftObject>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum NftObject {
    Counter {
        counter: NamedCounter,
    },
    /// Everything else in the listing, which only has to parse
    Other(#[allow(dead_code)] serde::de::IgnoredAny),
}

/// A named counter object, as listed by `nft -j`
#[derive(Debug, Deserialize)]
struct NamedCounter {
    name: String,
    table: String,
    packets: u64,
    bytes: u64,
}

/// Turn `nft -j list table` output into per-rule counters.
///
/// A drop rule has only `<id>_d`, an accept rule only `<id>_m`, a
/// rate-limited rule both. A rule's matched total is whichever counter saw
/// every packet: `_m` when present, else `_d`.
fn parse_stats(json: &str) -> Vec<RuleStats> {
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
            RuleStats {
                rule,
                matched_packets: total.map_or(0, |c| c.packets),
                matched_bytes: total.map_or(0, |c| c.bytes),
                dropped_packets: dropped.as_ref().map_or(0, |c| c.packets),
                dropped_bytes: dropped.as_ref().map_or(0, |c| c.bytes),
            }
        })
        .collect()
}

/// Build the script that replaces the table content with `body`.
///
/// nft applies a script atomically, so packets are filtered by the old
/// ruleset until the whole new one is in place. With `previous` known, the
/// table is kept and only its rules are replaced, which preserves the named
/// counters and rate limiters of rules present before and after. Otherwise the table is
/// recreated, clearing whatever an earlier run left behind.
fn transaction(table: &str, body: &str, objects: &Objects, previous: Option<&Objects>) -> String {
    // `add table` first so the `delete` below cannot fail on a missing table
    let mut script = format!("add table inet {}\n", table);

    match previous {
        None => {
            script += &format!("delete table inet {t}\nadd table inet {t}\n", t = table);
            script += &format!(
                "add chain inet {} {} {}\n",
                table, CHAIN_NAME, BASE_CHAIN_SPEC
            );
        }
        Some(previous) => {
            // Removes the rules of every chain; chains and counters stay
            script += &format!("flush table inet {}\n", table);
            // The table was flushed, so no rule refers to these any more
            for chain in previous.chains.difference(&objects.chains) {
                script += &format!("delete chain inet {} {}\n", table, chain);
            }
            for counter in previous.counters.difference(&objects.counters) {
                script += &format!("delete counter inet {} {}\n", table, counter);
            }
            // nft keeps an existing limiter as it is, so one whose rate
            // changed has to be deleted for the new rate to take effect
            for (limit, rate) in &previous.limits {
                if objects.limits.get(limit) != Some(rate) {
                    script += &format!("delete limit inet {} {}\n", table, limit);
                }
            }
        }
    }

    script + body
}

/// Render `rules`, in evaluation order, as nft commands for `table`, and
/// list the named objects those commands create.
///
/// With `sampling`, a rule that asks for it (the S bit) gets a statement
/// that logs its packets to the NFLOG group, behind a limiter that lets
/// through the configured number per second. An nft rule stops at a
/// limiter that is over its rate, so the statement is a rule of its own,
/// placed where every packet the FlowSpec rule matches passes it exactly
/// once.
fn render_ruleset(
    table: &str,
    rules: &[Rule],
    sampling: Option<Sampling>,
) -> Result<(String, Objects), NftError> {
    let mut script = Script {
        table,
        commands: String::new(),
        objects: Objects::default(),
    };
    for rule in rules {
        script.rule(rule, sampling)?;
    }
    Ok((script.commands, script.objects))
}

/// The nft commands that fill a table, and the named objects they create
struct Script<'a> {
    table: &'a str,
    commands: String,
    objects: Objects,
}

/// What one FlowSpec rule is rendered from
struct Parts {
    id: String,
    /// The match statements; one nft rule per alternative
    alternatives: Vec<String>,
    /// The statement that samples the rule's packets, if it is sampled
    sample: Option<String>,
    /// The statement that rewrites the DSCP, with a trailing space, or
    /// nothing
    mark: String,
    /// The rate above which packets are dropped, if the rule is limited
    rate: Option<String>,
}

impl Script<'_> {
    /// Append `add <kind> inet <table> <definition>`
    fn add(&mut self, kind: &str, definition: &str) {
        self.commands.push_str(&format!(
            "add {} inet {} {}\n",
            kind, self.table, definition
        ));
    }

    /// Append an nft rule to `chain`
    fn add_rule(&mut self, chain: &str, statements: &str) {
        self.add("rule", &format!("{} {}", chain, statements));
    }

    /// Create a chain of the rule's own
    fn add_chain(&mut self, name: &str) {
        self.add("chain", name);
        self.objects.chains.insert(name.to_string());
    }

    /// Create the counter `<id><suffix>`; returns the statement that
    /// counts into it
    fn counter(&mut self, id: &str, suffix: &str) -> String {
        let name = format!("{}{}", id, suffix);
        self.add("counter", &name);
        self.objects.counters.insert(name.clone());
        format!("counter name \"{}\"", name)
    }

    /// Create the limiter `<id><suffix>`, which matches packets over
    /// `rate` if `over` and packets within it otherwise; returns the
    /// statement that consults it
    fn limiter(&mut self, id: &str, suffix: &str, over: bool, rate: String) -> String {
        let name = format!("{}{}", id, suffix);
        let over = if over { "over " } else { "" };
        self.add("limit", &format!("{} {{ rate {}{} }}", name, over, rate));
        self.objects.limits.insert(name.clone(), rate);
        format!("limit name \"{}\"", name)
    }

    /// Render one FlowSpec rule at the end of the main chain
    fn rule(&mut self, rule: &Rule, sampling: Option<Sampling>) -> Result<(), NftError> {
        let id = rule.id.to_string();
        let alternatives = render_matches(rule)?;

        let sample = match sampling {
            Some(config) if rule.action.sample => {
                let rate = format!("{r}/second burst {r} packets", r = config.rate);
                let limiter = self.limiter(&id, SAMPLE_LIMIT_SUFFIX, false, rate);
                Some(format!(
                    "{} log prefix \"{}\" group {} snaplen {}",
                    limiter,
                    id,
                    config.nflog_group,
                    nflog::SNAPLEN
                ))
            }
            _ => None,
        };
        let mark = match (rule.action.dscp, rule.matches.family) {
            (Some(dscp), Family::Ipv4) => format!("ip dscp set {} ", dscp),
            (Some(dscp), Family::Ipv6) => format!("ip6 dscp set {} ", dscp),
            (None, _) => String::new(),
        };
        let rate = match rule.action.verdict {
            Verdict::LimitBytes(rate) => Some(format!("{} bytes/second", rate)),
            Verdict::LimitPackets(rate) => Some(format!("{}/second", rate)),
            Verdict::Accept | Verdict::Drop => None,
        };
        let parts = Parts {
            id,
            alternatives,
            sample,
            mark,
            rate,
        };

        // A rule with the T bit set does not end evaluation: unless it
        // drops the packet, the rules after it are tried as well (RFC 8955
        // Section 7.3). Dropping is final either way.
        if rule.action.continues && rule.action.verdict != Verdict::Drop {
            self.continuing_rule(parts);
        } else {
            self.final_rule(parts, rule.action.verdict == Verdict::Drop);
        }
        Ok(())
    }

    /// A rule after which evaluation goes on: its statements end without a
    /// verdict, so nft carries on with the next rule
    fn continuing_rule(&mut self, parts: Parts) {
        let Parts {
            id,
            alternatives,
            sample,
            mark,
            rate,
        } = parts;

        let matched = self.counter(&id, MATCH_COUNTER_SUFFIX);
        let mut statements = format!("{} {}", matched, mark);
        if let Some(rate) = rate {
            let dropped = self.counter(&id, DROP_COUNTER_SUFFIX);
            let limiter = self.limiter(&id, LIMIT_SUFFIX, true, rate);
            statements.push_str(&format!("{} {} drop", limiter, dropped));
        }
        let statements = statements.trim_end();

        if let [matches] = alternatives.as_slice() {
            if let Some(sample) = &sample {
                self.add_rule(CHAIN_NAME, &format!("{} {}", matches, sample));
            }
            self.add_rule(
                CHAIN_NAME,
                &format!("{} {} comment \"{}\"", matches, statements, id),
            );
            return;
        }

        // A packet can satisfy several alternatives, but the rule must act
        // on it once. The alternatives go in a chain of their own, each
        // handing over to the action chain with `goto`: the first that
        // matches runs the actions, and since `goto` does not return to
        // the alternatives, evaluation resumes after the `jump` in the
        // main chain.
        let alternatives_chain = format!("{}{}", id, ALTERNATIVES_SUFFIX);
        self.add_chain(&id);
        if let Some(sample) = &sample {
            self.add_rule(&id, sample);
        }
        self.add_rule(&id, statements);
        self.add_chain(&alternatives_chain);
        for matches in &alternatives {
            self.add_rule(&alternatives_chain, &format!("{} goto {}", matches, id));
        }
        self.add_rule(
            CHAIN_NAME,
            &format!("jump {} comment \"{}\"", alternatives_chain, id),
        );
    }

    /// A rule that decides: every packet it matches is dropped or accepted
    fn final_rule(&mut self, parts: Parts, drop: bool) {
        let Parts {
            id,
            alternatives,
            sample,
            mark,
            rate,
        } = parts;

        let action = match rate {
            _ if drop => format!("{} drop", self.counter(&id, DROP_COUNTER_SUFFIX)),
            None => format!("{} {}accept", self.counter(&id, MATCH_COUNTER_SUFFIX), mark),
            Some(rate) => {
                // A rate-limited rule gets its own chain: every alternative
                // jumps to it, so they share one limiter, and traffic under
                // the limit is accepted there instead of falling through to
                // lower-precedence rules.
                let matched = self.counter(&id, MATCH_COUNTER_SUFFIX);
                let dropped = self.counter(&id, DROP_COUNTER_SUFFIX);
                let limiter = self.limiter(&id, LIMIT_SUFFIX, true, rate);
                self.add_chain(&id);
                self.add_rule(&id, &format!("{} {} drop", limiter, dropped));
                self.add_rule(&id, &format!("{}accept", mark));
                format!("{} goto {}", matched, id)
            }
        };

        for matches in alternatives {
            // A packet stops at the first alternative it matches, so it is
            // sampled once
            if let Some(sample) = &sample {
                self.add_rule(CHAIN_NAME, &format!("{} {}", matches, sample));
            }
            self.add_rule(
                CHAIN_NAME,
                &format!("{} {} comment \"{}\"", matches, action, id),
            );
        }
    }
}

/// Render the match part of a rule as nft statements.
///
/// nft ANDs the statements of one rule and has no OR across different
/// fields, so a FlowSpec rule with alternatives ("source or destination
/// port", "SYN or RST set") yields several statement lists, one per
/// alternative; each becomes its own nft rule.
fn render_matches(rule: &Rule) -> Result<Vec<String>, NftError> {
    let m = &rule.matches;
    let (l3, nfproto, icmp) = match m.family {
        Family::Ipv4 => ("ip", "ipv4", "icmp"),
        Family::Ipv6 => ("ip6", "ipv6", "icmpv6"),
    };

    // Statements shared by every alternative. The table is `inet`, so the
    // family is always pinned: a rule must never spill into the other one.
    let mut base = vec![format!("meta nfproto {}", nfproto)];
    if let Some(addr) = &m.dst {
        base.push(addr_expr(l3, "daddr", addr));
    }
    if let Some(addr) = &m.src {
        base.push(addr_expr(l3, "saddr", addr));
    }
    if let Some(set) = transport_protocols(m)? {
        // `icmp type` / `icmpv6 type` already pin the protocol
        if m.icmp_type.is_none() && m.icmp_code.is_none() {
            base.push(format!("meta l4proto {}", set_expr(&set)));
        }
    }
    let fields = [
        ("th dport".to_string(), &m.dst_port),
        ("th sport".to_string(), &m.src_port),
        (format!("{} type", icmp), &m.icmp_type),
        (format!("{} code", icmp), &m.icmp_code),
        // The whole IP packet, in both families
        ("meta length".to_string(), &m.packet_len),
        (format!("{} dscp", l3), &m.dscp),
        ("ip6 flowlabel".to_string(), &m.flow_label),
    ];
    for (field, set) in fields {
        if let Some(set) = set {
            base.push(format!("{} {}", field, set_expr(set)));
        }
    }

    // Each of these multiplies the number of nft rules
    let mut alternatives = vec![base.join(" ")];
    if let Some(set) = &m.port {
        let set = set_expr(set);
        alternatives = product(
            alternatives,
            vec![format!("th dport {}", set), format!("th sport {}", set)],
        )?;
    }
    if let Some(tests) = &m.tcp_flags {
        let options = tests.iter().map(tcp_flags_expr).collect::<Result<_, _>>()?;
        alternatives = product(alternatives, options)?;
    }
    if let Some(tests) = &m.fragment {
        alternatives = product(alternatives, fragment_options(m.family, tests)?)?;
    }

    Ok(alternatives)
}

/// The transport protocols a rule can match, if anything in it narrows
/// them down.
///
/// Ports, TCP flags and ICMP fields each imply a transport protocol. They
/// are folded into the protocol component so nft gets one consistent
/// constraint instead of statements it rejects as conflicting.
fn transport_protocols(m: &FlowMatch) -> Result<Option<RangeSet>, NftError> {
    let mut protocols = m.protocol.clone();
    let mut restrict = |allowed: &[u32]| {
        let allowed = RangeSet::of(allowed);
        protocols = Some(match &protocols {
            Some(current) => current.intersect(&allowed),
            None => allowed,
        });
    };
    if m.port.is_some() || m.dst_port.is_some() || m.src_port.is_some() {
        // Port components only match TCP and UDP; `th` alone would read the
        // first bytes of any transport header
        restrict(&[PROTO_TCP, PROTO_UDP]);
    }
    if m.tcp_flags.is_some() {
        restrict(&[PROTO_TCP]);
    }
    if m.icmp_type.is_some() || m.icmp_code.is_some() {
        restrict(&[match m.family {
            Family::Ipv4 => PROTO_ICMP,
            Family::Ipv6 => PROTO_ICMPV6,
        }]);
    }

    match protocols {
        Some(set) if set.is_empty() => Err(NftError::Unsupported(
            "protocol, port, TCP flag and ICMP components exclude each other".to_string(),
        )),
        protocols => Ok(protocols),
    }
}

/// The nft statements, any one of which is the fragment component `tests`
fn fragment_options(family: Family, tests: &[BitMatch]) -> Result<Vec<String>, NftError> {
    let mut options: Vec<String> = Vec::new();
    for test in tests {
        for option in fragment_alternatives(family, test) {
            if !options.contains(&option) {
                options.push(option);
            }
        }
    }
    if options.is_empty() {
        return Err(NftError::Unsupported(
            "fragment component that no packet can satisfy".to_string(),
        ));
    }
    Ok(options)
}

/// Combine every existing alternative with every option
fn product(alternatives: Vec<String>, options: Vec<String>) -> Result<Vec<String>, NftError> {
    if alternatives.len() * options.len() > MAX_ALTERNATIVES {
        return Err(NftError::Unsupported(format!(
            "rule expands to more than {} nft rules",
            MAX_ALTERNATIVES
        )));
    }
    Ok(alternatives
        .iter()
        .flat_map(|alt| {
            options.iter().map(move |opt| match opt.is_empty() {
                true => alt.clone(),
                false => format!("{} {}", alt, opt),
            })
        })
        .collect())
}

fn addr_expr(l3: &str, field: &str, addr: &AddrMatch) -> String {
    match addr {
        AddrMatch::V4 { addr, len } => format!("{} {} {}/{}", l3, field, addr, len),
        AddrMatch::V6 { value, mask } => {
            let mask_bits = u128::from(*mask);
            let prefix_len = mask_bits.leading_ones();
            if mask_bits.count_ones() == prefix_len {
                format!("{} {} {}/{}", l3, field, value, prefix_len)
            } else {
                // Prefix with an offset: compare under an explicit mask
                format!("{} {} & {} == {}", l3, field, mask, value)
            }
        }
    }
}

/// A value, a range, or an anonymous set of both
fn set_expr(set: &RangeSet) -> String {
    let element = |&(lo, hi): &(u32, u32)| match lo == hi {
        true => lo.to_string(),
        false => format!("{}-{}", lo, hi),
    };
    match set.ranges() {
        [single] => element(single),
        ranges => format!(
            "{{ {} }}",
            ranges.iter().map(element).collect::<Vec<_>>().join(", ")
        ),
    }
}

fn tcp_flags_expr(test: &BitMatch) -> Result<String, NftError> {
    if test.mask & !NFT_TCP_FLAGS_BITS != 0 {
        return Err(NftError::Unsupported(
            "TCP flag bits beyond the low 8".to_string(),
        ));
    }
    if test.mask == 0 {
        // No flag constraint left; the caller already restricts to TCP
        return Ok(String::new());
    }
    Ok(format!(
        "tcp flags & 0x{:02x} == 0x{:02x}",
        test.mask, test.value
    ))
}

/// The fragmentation states a packet can be in. The FlowSpec fragment bits
/// are facts about this state, not header bits (RFC 8955 Section 4.2.2.12):
/// IsF = "a fragment other than the first", FF = "first", LF = "last".
#[derive(Clone, Copy, PartialEq, Eq)]
enum FragState {
    /// Not fragmented: offset 0, no more fragments
    Whole,
    /// Offset 0, more fragments
    First,
    /// Offset not 0, more fragments
    Middle,
    /// Offset not 0, no more fragments
    Last,
}

impl FragState {
    const ALL: [FragState; 4] = [Self::Whole, Self::First, Self::Middle, Self::Last];

    /// The IsF/FF/LF bits a packet in this state has
    fn bits(self) -> u16 {
        match self {
            Self::Whole => 0,
            Self::First => FRAG_FIRST_FRAGMENT,
            Self::Middle => FRAG_IS_FRAGMENT,
            Self::Last => FRAG_IS_FRAGMENT | FRAG_LAST_FRAGMENT,
        }
    }
}

/// nft statements selecting a set of fragment states, widest sets first.
/// A set may need several rules, hence a list per entry.
type FragCover = (&'static [FragState], &'static [&'static str]);

/// IPv4: `ip frag-off` is DF (0x4000), MF (0x2000) and a 13-bit offset
const FRAG_COVERS_V4: &[FragCover] = &[
    (
        &[FragState::Middle, FragState::Last],
        &["ip frag-off & 0x1fff != 0"],
    ),
    (
        &[FragState::Whole, FragState::First],
        &["ip frag-off & 0x1fff == 0"],
    ),
    (
        &[FragState::First, FragState::Middle],
        &["ip frag-off & 0x2000 != 0"],
    ),
    (
        &[FragState::Whole, FragState::Last],
        &["ip frag-off & 0x2000 == 0"],
    ),
    (&[FragState::Whole], &["ip frag-off & 0x3fff == 0"]),
    (&[FragState::First], &["ip frag-off & 0x3fff == 0x2000"]),
    (
        &[FragState::Middle],
        &["ip frag-off & 0x1fff != 0 ip frag-off & 0x2000 != 0"],
    ),
    (
        &[FragState::Last],
        &["ip frag-off & 0x1fff != 0 ip frag-off & 0x2000 == 0"],
    ),
];

/// IPv6: the fragment extension header, present only on fragments. A whole
/// packet either lacks it or carries an "atomic" one (offset 0, M 0).
const FRAG_COVERS_V6: &[FragCover] = &[
    (
        &[FragState::Middle, FragState::Last],
        &["frag frag-off != 0"],
    ),
    (
        &[FragState::Whole, FragState::First],
        &["exthdr frag missing", "frag frag-off 0"],
    ),
    (
        &[FragState::First, FragState::Middle],
        &["frag more-fragments 1"],
    ),
    (
        &[FragState::Whole, FragState::Last],
        &["exthdr frag missing", "frag more-fragments 0"],
    ),
    (
        &[FragState::Whole],
        &[
            "exthdr frag missing",
            "frag frag-off 0 frag more-fragments 0",
        ],
    ),
    (
        &[FragState::First],
        &["frag frag-off 0 frag more-fragments 1"],
    ),
    (
        &[FragState::Middle],
        &["frag frag-off != 0 frag more-fragments 1"],
    ),
    (
        &[FragState::Last],
        &["frag frag-off != 0 frag more-fragments 0"],
    ),
];

/// Render one fragment bit test as alternative statement lists.
///
/// The test is evaluated against each fragmentation state, and the states
/// that pass are selected with as few statements as possible. An empty
/// result means no packet can pass; one empty string means every packet does.
fn fragment_alternatives(family: Family, test: &BitMatch) -> Vec<String> {
    let state_bits = FRAG_IS_FRAGMENT | FRAG_FIRST_FRAGMENT | FRAG_LAST_FRAGMENT;
    let passes =
        |state: &FragState| (state.bits() & test.mask & state_bits) == (test.value & state_bits);
    let mut remaining: Vec<FragState> = FragState::ALL.into_iter().filter(passes).collect();
    let allowed = remaining.clone();

    let mut options: Vec<String> = Vec::new();
    if allowed.len() == FragState::ALL.len() {
        options.push(String::new());
    } else {
        let covers = match family {
            Family::Ipv4 => FRAG_COVERS_V4,
            Family::Ipv6 => FRAG_COVERS_V6,
        };
        for (states, statements) in covers {
            // Use a cover only if it stays inside the allowed states and
            // every state in it is still needed
            if states
                .iter()
                .all(|s| allowed.contains(s) && remaining.contains(s))
            {
                remaining.retain(|s| !states.contains(s));
                options.extend(statements.iter().map(|s| s.to_string()));
            }
        }
    }

    // DF is an independent IPv4 header bit
    if family == Family::Ipv4 && test.mask & FRAG_DONT_FRAGMENT != 0 {
        let df = match test.value & FRAG_DONT_FRAGMENT != 0 {
            true => "ip frag-off & 0x4000 != 0",
            false => "ip frag-off & 0x4000 == 0",
        };
        for option in &mut options {
            *option = match option.is_empty() {
                true => df.to_string(),
                false => format!("{} {}", option, df),
            };
        }
    }

    options
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::flowspec::FlowSpecNlri;
    use crate::bgp::Afi;

    const DISCARD: [u8; 8] = [0x80, 0x06, 0, 0, 0, 0, 0, 0];
    const MARK_46: [u8; 8] = [0x80, 0x09, 0, 0, 0, 0, 0, 46];

    fn rate_bytes(rate: f32) -> Vec<u8> {
        let mut c = vec![0x80, 0x06, 0, 0];
        c.extend_from_slice(&rate.to_be_bytes());
        c
    }

    /// Compile wire-format NLRI components into a rule
    fn rule(afi: Afi, components: &[u8], communities: &[u8]) -> Rule {
        let mut nlri = vec![components.len() as u8];
        nlri.extend_from_slice(components);
        let (nlri, _) = FlowSpecNlri::parse(&nlri, afi).unwrap();
        Rule::compile(&nlri, communities).unwrap()
    }

    fn nft(afi: Afi, components: &[u8]) -> Result<Vec<String>, NftError> {
        render_matches(&rule(afi, components, &DISCARD))
    }

    fn nft4(components: &[u8]) -> Vec<String> {
        nft(Afi::Ipv4, components).unwrap()
    }

    fn nft6(components: &[u8]) -> Vec<String> {
        nft(Afi::Ipv6, components).unwrap()
    }

    /// Script for a ruleset, with rule ids replaced by A, B, ... in order
    fn ruleset(rules: &[Rule]) -> (Vec<String>, Objects) {
        let (script, objects) = render_ruleset("t", rules, None).unwrap();
        let mut script = script;
        for (i, rule) in rules.iter().enumerate() {
            let letter = ((b'A' + i as u8) as char).to_string();
            script = script.replace(&rule.id.to_string(), &letter);
        }
        (script.lines().map(str::to_string).collect(), objects)
    }

    #[test]
    fn test_destination_port() {
        assert_eq!(
            nft4(&[0x05, 0x81, 0x50]),
            ["meta nfproto ipv4 meta l4proto { 6, 17 } th dport 80"]
        );
    }

    #[test]
    fn test_prefix() {
        assert_eq!(
            nft4(&[0x01, 0x18, 0xC0, 0xA8, 0x01]),
            ["meta nfproto ipv4 ip daddr 192.168.1.0/24"]
        );
    }

    #[test]
    fn test_port_range_uses_and_bit() {
        // dport >=1024 AND <=65535
        assert_eq!(
            nft4(&[0x05, 0x13, 0x04, 0x00, 0xd5, 0xff, 0xff]),
            ["meta nfproto ipv4 meta l4proto { 6, 17 } th dport 1024-65535"]
        );
    }

    #[test]
    fn test_protocol_not_equal_is_kept() {
        // dest 10.0.0.0/24, protocol != 6
        assert_eq!(
            nft4(&[0x01, 0x18, 0x0a, 0x00, 0x00, 0x03, 0x86, 0x06]),
            ["meta nfproto ipv4 ip daddr 10.0.0.0/24 meta l4proto { 0-5, 7-255 }"]
        );
    }

    #[test]
    fn test_any_port_expands_to_two_alternatives() {
        // port =53: destination OR source
        assert_eq!(
            nft4(&[0x04, 0x81, 0x35]),
            [
                "meta nfproto ipv4 meta l4proto { 6, 17 } th dport 53",
                "meta nfproto ipv4 meta l4proto { 6, 17 } th sport 53",
            ]
        );
    }

    #[test]
    fn test_tcp_flags() {
        // match bit: SYN and ACK both set
        assert_eq!(
            nft4(&[0x09, 0x81, 0x12]),
            ["meta nfproto ipv4 meta l4proto 6 tcp flags & 0x12 == 0x12"]
        );
        // SYN set AND ACK clear
        assert_eq!(
            nft4(&[0x09, 0x01, 0x02, 0xc2, 0x10]),
            ["meta nfproto ipv4 meta l4proto 6 tcp flags & 0x12 == 0x02"]
        );
        // no match bit: SYN or RST set -> one alternative each
        assert_eq!(nft4(&[0x09, 0x80, 0x06]).len(), 2);
    }

    #[test]
    fn test_protocol_constraints_are_merged() {
        // protocol =6 with a port: one l4proto statement, not two
        assert_eq!(
            nft4(&[0x03, 0x81, 0x06, 0x05, 0x81, 0x50]),
            ["meta nfproto ipv4 meta l4proto 6 th dport 80"]
        );
        // port with TCP flags: TCP only (nft rejects "{ tcp, udp }" here)
        assert_eq!(
            nft4(&[0x05, 0x81, 0x50, 0x09, 0x81, 0x02]),
            ["meta nfproto ipv4 meta l4proto 6 th dport 80 tcp flags & 0x02 == 0x02"]
        );
        // protocol =17 with TCP flags, or =6 with an ICMP type, never matches
        assert!(nft(Afi::Ipv4, &[0x03, 0x81, 0x11, 0x09, 0x81, 0x02]).is_err());
        assert!(nft(Afi::Ipv4, &[0x03, 0x81, 0x06, 0x07, 0x81, 0x08]).is_err());
        // ICMP type alone needs no l4proto statement
        assert_eq!(nft4(&[0x07, 0x81, 0x08]), ["meta nfproto ipv4 icmp type 8"]);
    }

    #[test]
    fn test_fragment_v4() {
        // is-fragment
        assert_eq!(
            nft4(&[0x0c, 0x81, 0x02]),
            ["meta nfproto ipv4 ip frag-off & 0x1fff != 0"]
        );
        // first-fragment and last-fragment
        assert_eq!(
            nft4(&[0x0c, 0x81, 0x04]),
            ["meta nfproto ipv4 ip frag-off & 0x3fff == 0x2000"]
        );
        assert_eq!(
            nft4(&[0x0c, 0x81, 0x08]),
            ["meta nfproto ipv4 ip frag-off & 0x1fff != 0 ip frag-off & 0x2000 == 0"]
        );
        // not last-fragment: whole or first (offset 0), or a middle fragment
        assert_eq!(
            nft4(&[0x0c, 0x82, 0x08]),
            [
                "meta nfproto ipv4 ip frag-off & 0x1fff == 0",
                "meta nfproto ipv4 ip frag-off & 0x1fff != 0 ip frag-off & 0x2000 != 0",
            ]
        );
        // not-a-fragment (none of IsF, FF, LF)
        assert_eq!(
            nft4(&[0x0c, 0x82, 0x0e]),
            ["meta nfproto ipv4 ip frag-off & 0x3fff == 0"]
        );
        // dont-fragment alone, and combined with first-fragment
        assert_eq!(
            nft4(&[0x0c, 0x81, 0x01]),
            ["meta nfproto ipv4 ip frag-off & 0x4000 != 0"]
        );
        assert_eq!(
            nft4(&[0x0c, 0x81, 0x05]),
            ["meta nfproto ipv4 ip frag-off & 0x3fff == 0x2000 ip frag-off & 0x4000 != 0"]
        );
        // first AND last at once is impossible
        assert!(matches!(
            nft(Afi::Ipv4, &[0x0c, 0x81, 0x0c]),
            Err(NftError::Unsupported(_))
        ));
    }

    #[test]
    fn test_ipv6_matches() {
        // dest 2001:db8::/32, next-header =58, icmp-type =128
        assert_eq!(
            nft6(&[0x01, 0x20, 0x00, 0x20, 0x01, 0x0d, 0xb8, 0x03, 0x81, 0x3a, 0x07, 0x81, 0x80]),
            ["meta nfproto ipv6 ip6 daddr 2001:db8::/32 icmpv6 type 128"]
        );
        // source bits 64..104, flow-label =0x12345
        assert_eq!(
            nft6(&[
                0x02, 0x68, 0x40, 0x12, 0x34, 0x56, 0x78, 0x9a, 0x0d, 0xa1, 0x00, 0x01, 0x23, 0x45
            ]),
            ["meta nfproto ipv6 ip6 saddr & ::ffff:ffff:ff00:0 == ::1234:5678:9a00:0 ip6 flowlabel 74565"]
        );
        assert_eq!(
            nft6(&[0x0c, 0x81, 0x04]),
            ["meta nfproto ipv6 frag frag-off 0 frag more-fragments 1"]
        );
        // not is-fragment: no fragment header at all, or offset 0
        assert_eq!(
            nft6(&[0x0c, 0x82, 0x02]),
            [
                "meta nfproto ipv6 exthdr frag missing",
                "meta nfproto ipv6 frag frag-off 0",
            ]
        );
        // not-a-fragment: no header, or an atomic fragment
        assert_eq!(
            nft6(&[0x0c, 0x82, 0x0e]),
            [
                "meta nfproto ipv6 exthdr frag missing",
                "meta nfproto ipv6 frag frag-off 0 frag more-fragments 0",
            ]
        );
    }

    #[test]
    fn test_ruleset_drop_and_accept() {
        let (script, objects) = ruleset(&[
            rule(Afi::Ipv4, &[0x05, 0x81, 0x50], &DISCARD),
            // No action community: accept
            rule(Afi::Ipv4, &[0x01, 0x20, 10, 0, 0, 1], &[]),
            rule(Afi::Ipv6, &[0x03, 0x81, 0x3a], &MARK_46),
        ]);
        assert_eq!(
            script,
            [
                "add counter inet t A_d",
                "add rule inet t filter meta nfproto ipv4 meta l4proto { 6, 17 } th dport 80 counter name \"A_d\" drop comment \"A\"",
                "add counter inet t B_m",
                "add rule inet t filter meta nfproto ipv4 ip daddr 10.0.0.1/32 counter name \"B_m\" accept comment \"B\"",
                "add counter inet t C_m",
                "add rule inet t filter meta nfproto ipv6 meta l4proto 58 counter name \"C_m\" ip6 dscp set 46 accept comment \"C\"",
            ]
        );
        assert!(objects.chains.is_empty());
        assert_eq!(objects.counters.len(), 3);
    }

    #[test]
    fn test_ruleset_rate_limit_uses_own_chain() {
        // any-port 53 (two alternatives), 1000 bytes/s, mark 46
        let mut communities = rate_bytes(1000.0);
        communities.extend_from_slice(&MARK_46);
        let (script, objects) = ruleset(&[rule(Afi::Ipv4, &[0x04, 0x81, 0x35], &communities)]);
        assert_eq!(
            script,
            [
                "add counter inet t A_m",
                "add counter inet t A_d",
                "add limit inet t A_l { rate over 1000 bytes/second }",
                "add chain inet t A",
                // One limiter shared by both alternatives; under the limit
                // the packet is marked and accepted
                "add rule inet t A limit name \"A_l\" counter name \"A_d\" drop",
                "add rule inet t A ip dscp set 46 accept",
                "add rule inet t filter meta nfproto ipv4 meta l4proto { 6, 17 } th dport 53 counter name \"A_m\" goto A comment \"A\"",
                "add rule inet t filter meta nfproto ipv4 meta l4proto { 6, 17 } th sport 53 counter name \"A_m\" goto A comment \"A\"",
            ]
        );
        assert_eq!(objects.chains.len(), 1);
    }

    #[test]
    fn test_ruleset_non_terminal_rules() {
        const CONTINUE: [u8; 8] = [0x80, 0x07, 0, 0, 0, 0, 0, 0x01];
        let with = |extra: &[u8]| [extra, &CONTINUE].concat();

        let (script, objects) = ruleset(&[
            // Count and carry on
            rule(Afi::Ipv4, &[0x05, 0x81, 0x50], &CONTINUE),
            // Mark and carry on
            rule(Afi::Ipv4, &[0x05, 0x81, 0x51], &with(&MARK_46)),
            // Drop what is over the rate, mark the rest and carry on
            rule(
                Afi::Ipv4,
                &[0x05, 0x81, 0x52],
                &with(&[&rate_bytes(1000.0)[..], &MARK_46].concat()),
            ),
            // Dropping is final whatever the T bit says
            rule(Afi::Ipv4, &[0x05, 0x81, 0x53], &with(&DISCARD)),
        ]);
        let port = |n: u8| {
            format!(
                "add rule inet t filter meta nfproto ipv4 meta l4proto {{ 6, 17 }} th dport {}",
                n
            )
        };
        assert_eq!(
            script,
            [
                "add counter inet t A_m".to_string(),
                // No verdict: evaluation continues with the next rule
                format!("{} counter name \"A_m\" comment \"A\"", port(80)),
                "add counter inet t B_m".to_string(),
                format!("{} counter name \"B_m\" ip dscp set 46 comment \"B\"", port(81)),
                "add counter inet t C_m".to_string(),
                "add counter inet t C_d".to_string(),
                "add limit inet t C_l { rate over 1000 bytes/second }".to_string(),
                format!(
                    "{} counter name \"C_m\" ip dscp set 46 limit name \"C_l\" counter name \"C_d\" drop comment \"C\"",
                    port(82)
                ),
                "add counter inet t D_d".to_string(),
                format!("{} counter name \"D_d\" drop comment \"D\"", port(83)),
            ]
        );
        assert!(objects.chains.is_empty());
    }

    #[test]
    fn test_ruleset_non_terminal_rule_with_alternatives_acts_once() {
        const CONTINUE: [u8; 8] = [0x80, 0x07, 0, 0, 0, 0, 0, 0x01];
        // port =53 is source or destination: a packet with both would
        // otherwise be counted and marked twice
        let communities = [&MARK_46[..], &CONTINUE].concat();
        let (script, objects) = ruleset(&[rule(Afi::Ipv4, &[0x04, 0x81, 0x35], &communities)]);
        assert_eq!(
            script,
            [
                "add counter inet t A_m",
                "add chain inet t A",
                "add rule inet t A counter name \"A_m\" ip dscp set 46",
                "add chain inet t A_alt",
                "add rule inet t A_alt meta nfproto ipv4 meta l4proto { 6, 17 } th dport 53 goto A",
                "add rule inet t A_alt meta nfproto ipv4 meta l4proto { 6, 17 } th sport 53 goto A",
                "add rule inet t filter jump A_alt comment \"A\"",
            ]
        );
        assert_eq!(objects.chains.len(), 2);
    }

    const SAMPLING: Option<Sampling> = Some(Sampling {
        rate: 10,
        nflog_group: 77,
    });
    /// traffic-action with the S bit, and with S and T
    const SAMPLE: [u8; 8] = [0x80, 0x07, 0, 0, 0, 0, 0, 0x02];
    const SAMPLE_CONTINUE: [u8; 8] = [0x80, 0x07, 0, 0, 0, 0, 0, 0x03];
    /// The statement that samples rule A
    const SAMPLE_A: &str = "limit name \"A_s\" log prefix \"A\" group 77 snaplen 128";

    /// Like `ruleset`, with sampling configured
    fn sampled_ruleset(rules: &[Rule]) -> (Vec<String>, Objects) {
        let (script, objects) = render_ruleset("t", rules, SAMPLING).unwrap();
        let mut script = script;
        for (i, rule) in rules.iter().enumerate() {
            let letter = ((b'A' + i as u8) as char).to_string();
            script = script.replace(&rule.id.to_string(), &letter);
        }
        (script.lines().map(str::to_string).collect(), objects)
    }

    #[test]
    fn test_ruleset_sampled_rules() {
        let dport = [0x05, 0x81, 0x50];
        let communities = [&DISCARD[..], &SAMPLE].concat();
        let rules = [
            rule(Afi::Ipv4, &dport, &communities),
            rule(Afi::Ipv4, &[0x05, 0x81, 0x51], &DISCARD),
        ];
        let (script, objects) = sampled_ruleset(&rules);
        let matches = "meta nfproto ipv4 meta l4proto { 6, 17 } th dport 80";
        assert_eq!(
            script,
            [
                // The sample limiter lets through, where a rate limiter
                // matches what is over
                "add limit inet t A_s { rate 10/second burst 10 packets }".to_string(),
                "add counter inet t A_d".to_string(),
                // Sampling comes first: the rule after it ends evaluation
                format!("add rule inet t filter {} {}", matches, SAMPLE_A),
                format!(
                    "add rule inet t filter {} counter name \"A_d\" drop comment \"A\"",
                    matches
                ),
                // A rule without the S bit is as it always was
                "add counter inet t B_d".to_string(),
                "add rule inet t filter meta nfproto ipv4 meta l4proto { 6, 17 } th dport 81 \
                 counter name \"B_d\" drop comment \"B\""
                    .to_string(),
            ]
        );
        // The limiter is tracked, so it is deleted with its rule
        assert_eq!(objects.limits.keys().count(), 1);

        // Without sampling configured the S bit changes nothing
        let (plain, objects) = ruleset(&rules[..1]);
        assert_eq!(
            plain,
            [
                "add counter inet t A_d".to_string(),
                format!(
                    "add rule inet t filter {} counter name \"A_d\" drop comment \"A\"",
                    matches
                ),
            ]
        );
        assert!(objects.limits.is_empty());
    }

    #[test]
    fn test_ruleset_sampled_rule_shapes() {
        let port = [0x04, 0x81, 0x35];
        let dport = "meta nfproto ipv4 meta l4proto { 6, 17 } th dport 53";
        let sport = "meta nfproto ipv4 meta l4proto { 6, 17 } th sport 53";

        // Alternatives: a packet stops at the first it matches, where it
        // is sampled
        let (script, _) = sampled_ruleset(&[rule(Afi::Ipv4, &port, &SAMPLE)]);
        assert_eq!(
            script[2..],
            [
                format!("add rule inet t filter {} {}", dport, SAMPLE_A),
                format!(
                    "add rule inet t filter {} counter name \"A_m\" accept comment \"A\"",
                    dport
                ),
                format!("add rule inet t filter {} {}", sport, SAMPLE_A),
                format!(
                    "add rule inet t filter {} counter name \"A_m\" accept comment \"A\"",
                    sport
                ),
            ]
        );

        // Rate limited: sampled before the limiter decides
        let communities = [&rate_bytes(1000.0)[..], &SAMPLE].concat();
        let (script, objects) =
            sampled_ruleset(&[rule(Afi::Ipv4, &[0x05, 0x81, 0x50], &communities)]);
        let matches = "meta nfproto ipv4 meta l4proto { 6, 17 } th dport 80";
        assert_eq!(
            script[7],
            format!("add rule inet t filter {} {}", matches, SAMPLE_A)
        );
        assert_eq!(
            script[8],
            format!(
                "add rule inet t filter {} counter name \"A_m\" goto A comment \"A\"",
                matches
            )
        );
        assert_eq!(objects.limits.len(), 2);

        // Evaluation goes on: no verdict after either rule
        let (script, _) =
            sampled_ruleset(&[rule(Afi::Ipv4, &[0x05, 0x81, 0x50], &SAMPLE_CONTINUE)]);
        assert_eq!(
            script[2..],
            [
                format!("add rule inet t filter {} {}", matches, SAMPLE_A),
                format!(
                    "add rule inet t filter {} counter name \"A_m\" comment \"A\"",
                    matches
                ),
            ]
        );

        // The same with alternatives: sampled once, in the chain that
        // acts once
        let (script, _) = sampled_ruleset(&[rule(Afi::Ipv4, &port, &SAMPLE_CONTINUE)]);
        assert_eq!(
            script[2..5],
            [
                "add chain inet t A".to_string(),
                format!("add rule inet t A {}", SAMPLE_A),
                "add rule inet t A counter name \"A_m\"".to_string(),
            ]
        );
        assert!(script[5..].iter().all(|line| !line.contains("log")));
    }

    #[test]
    fn test_transaction_replaces_sample_limiter_when_the_rate_changes() {
        let rules = [rule(
            Afi::Ipv4,
            &[0x05, 0x81, 0x50],
            &[&DISCARD[..], &SAMPLE].concat(),
        )];
        let (_, before) = render_ruleset("t", &rules, SAMPLING).unwrap();
        let faster = Some(Sampling {
            rate: 50,
            nflog_group: 77,
        });
        let (body, after) = render_ruleset("t", &rules, faster).unwrap();
        let limiter = format!("{}_s", rules[0].id);

        let script = transaction("t", &body, &after, Some(&before));
        assert!(script.contains(&format!("delete limit inet t {}\n", limiter)));
        // Unchanged, it is kept, with the allowance it has left
        let script = transaction("t", &body, &after, Some(&after));
        assert!(!script.contains("delete limit"));
    }

    #[test]
    fn test_ruleset_rate_units() {
        // A rate below 1 byte/s is not rounded down to the invalid "over 0"
        let (script, _) = ruleset(&[rule(Afi::Ipv4, &[0x03, 0x81, 0x11], &rate_bytes(0.5))]);
        assert!(script[2].contains("rate over 1 bytes/second"));

        let mut packets = vec![0x80, 0x0c, 0, 0];
        packets.extend_from_slice(&50.0f32.to_be_bytes());
        let (script, _) = ruleset(&[rule(Afi::Ipv4, &[0x03, 0x81, 0x11], &packets)]);
        assert!(script[2].contains("rate over 50/second"));
    }

    #[test]
    fn test_ruleset_keeps_rule_order() {
        let first = rule(Afi::Ipv4, &[0x01, 0x20, 10, 0, 0, 1], &[]);
        let second = rule(Afi::Ipv4, &[0x01, 0x08, 10], &DISCARD);
        let (script, _) = ruleset(&[first, second]);
        let rules: Vec<_> = script.iter().filter(|l| l.contains(" filter ")).collect();
        assert!(rules[0].contains("10.0.0.1/32") && rules[1].contains("10.0.0.0/8"));
    }

    #[test]
    fn test_transaction_from_unknown_state_recreates_table() {
        let objects = Objects::default();
        assert_eq!(
            transaction("t", "BODY\n", &objects, None),
            "add table inet t\n\
             delete table inet t\n\
             add table inet t\n\
             add chain inet t filter { type filter hook forward priority -10; policy accept; }\n\
             BODY\n"
        );
    }

    #[test]
    fn test_transaction_keeps_table_and_deletes_stale_objects() {
        let set = |names: &[&str]| names.iter().map(|n| n.to_string()).collect();
        let limits = |entries: &[(&str, &str)]| {
            entries
                .iter()
                .map(|(name, rate)| (name.to_string(), rate.to_string()))
                .collect()
        };
        let previous = Objects {
            chains: set(&["old", "kept"]),
            counters: set(&["old_m", "old_d", "kept_m"]),
            limits: limits(&[
                ("same_l", "10/second"),
                ("changed_l", "10/second"),
                ("old_l", "5/second"),
            ]),
        };
        let current = Objects {
            chains: set(&["kept"]),
            counters: set(&["kept_m", "new_d"]),
            // same_l keeps its bucket; changed_l must be recreated
            limits: limits(&[("same_l", "10/second"), ("changed_l", "20/second")]),
        };
        assert_eq!(
            transaction("t", "BODY\n", &current, Some(&previous)),
            "add table inet t\n\
             flush table inet t\n\
             delete chain inet t old\n\
             delete counter inet t old_d\n\
             delete counter inet t old_m\n\
             delete limit inet t changed_l\n\
             delete limit inet t old_l\n\
             BODY\n"
        );
    }

    #[test]
    fn test_dry_run_commit_tracks_state() {
        let mut backend = Nftables::new(true, None);
        let a = rule(Afi::Ipv4, &[0x05, 0x81, 0x50], &DISCARD);
        assert!(backend.check_rule(&a).is_ok());
        backend.commit_rules(std::slice::from_ref(&a)).unwrap();
        assert_eq!(backend.committed.as_ref().unwrap().counters.len(), 1);
        backend.commit_rules(&[]).unwrap();
        assert_eq!(backend.committed, Some(Objects::default()));
    }

    #[test]
    fn test_check_rejects_inexpressible_rule() {
        let backend = Nftables::new(true, None);
        // A flag bit above the low 8 that nft's `tcp flags` covers
        let high_flag_bit = rule(Afi::Ipv4, &[0x09, 0x91, 0x01, 0x00], &DISCARD);
        assert!(matches!(
            backend.check_rule(&high_flag_bit),
            Err(NftError::Unsupported(_))
        ));
    }

    #[test]
    fn test_parse_stats() {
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

        let stats = |name: &str, m: (u64, u64), d: (u64, u64)| RuleStats {
            rule: name.to_string(),
            matched_packets: m.0,
            matched_bytes: m.1,
            dropped_packets: d.0,
            dropped_bytes: d.1,
        };
        assert_eq!(
            parse_stats(json),
            vec![
                // drop rule: everything matched was dropped
                stats("fs_aa", (7, 700), (7, 700)),
                // rate limit: 100 matched, 40 of them over the limit
                stats("fs_bb", (100, 9000), (40, 3600)),
                // accept rule: nothing dropped
                stats("fs_cc", (3, 180), (0, 0)),
            ]
        );
        assert!(parse_stats("").is_empty());
        assert!(parse_stats("{}").is_empty());
    }
}
