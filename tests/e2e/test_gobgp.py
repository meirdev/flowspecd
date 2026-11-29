"""flowspecd against GoBGP.

Needs `gobgpd` and `gobgp` on PATH, or GOBGP_DIR pointing at the directory
that holds them.
"""

import re
import signal
import time
import unittest

from lib import EndToEndTest, GoBGP, GOBGP, GOBGPD, wait_for

V4 = "ipv4-flowspec"
V6 = "ipv6-flowspec"


@unittest.skipUnless(GOBGPD and GOBGP, "gobgpd/gobgp not found (set GOBGP_DIR)")
class GoBGPTest(EndToEndTest):
    def session(self, *daemon_args, daemon_kwargs=None, **gobgp_kwargs):
        """Start flowspecd and gobgpd and wait for the session."""
        self.daemon = self.flowspecd(*daemon_args, **(daemon_kwargs or {}))
        self.gobgp = self.start(GoBGP(self.workdir, self.daemon.port, **gobgp_kwargs)).start()
        self.daemon.wait_established()
        wait_for(self.gobgp.established, "gobgp to report the session established")


class RulesFromPeer(GoBGPTest):
    """Rules GoBGP announces become the right nftables rules."""

    def test_ipv4_matches_and_actions(self):
        self.session()
        cases = [
            # (gobgp rule, expected nftables match, expected action)
            (
                "match destination 10.0.0.0/24 protocol tcp destination-port >=1024&<=2000 then discard",
                "meta nfproto ipv4 ip daddr 10.0.0.0/24 meta l4proto 6 th dport 1024-2000",
                "drop",
            ),
            (
                "match source 192.0.2.0/24 protocol !=tcp then discard",
                "meta nfproto ipv4 ip saddr 192.0.2.0/24 meta l4proto { 0-5, 7-255 }",
                "drop",
            ),
            (
                "match destination 10.1.0.0/16 destination-port ==80 ==443 then accept",
                "meta nfproto ipv4 ip daddr 10.1.0.0/16 meta l4proto { 6, 17 } th dport { 80, 443 }",
                "accept",
            ),
            (
                "match destination 10.2.0.1/32 tcp-flags =S&!A then rate-limit 8000",
                "meta nfproto ipv4 ip daddr 10.2.0.1/32 meta l4proto 6 tcp flags & 0x12 == 0x02",
                "limit 8000 bytes/second",
            ),
            (
                "match destination 10.3.0.0/24 fragment is-fragment then discard",
                "meta nfproto ipv4 ip daddr 10.3.0.0/24 ip frag-off & 0x1fff != 0",
                "drop",
            ),
            (
                "match destination 10.4.0.0/24 packet-length >=100&<=200 dscp ==46 then mark 10",
                "meta nfproto ipv4 ip daddr 10.4.0.0/24 meta length 100-200 ip dscp 46",
                "ip dscp set 10 accept",
            ),
            (
                "match destination 10.5.0.0/24 protocol ==icmp icmp-type ==8 icmp-code ==0 then discard",
                "meta nfproto ipv4 ip daddr 10.5.0.0/24 icmp type 8 icmp code 0",
                "drop",
            ),
        ]
        for rule, _, _ in cases:
            self.gobgp.add(V4, rule)
        self.daemon.wait_rules([(match, action) for _, match, action in cases])

    def test_ipv6_matches_and_actions(self):
        self.session()
        cases = [
            (
                "match destination 2001:db8::/32 protocol ==58 then discard",
                "meta nfproto ipv6 ip6 daddr 2001:db8::/32 meta l4proto 58",
                "drop",
            ),
            (
                "match source 2001:db8:5::/48 destination-port ==443 then mark 10",
                "meta nfproto ipv6 ip6 saddr 2001:db8:5::/48 meta l4proto { 6, 17 } th dport 443",
                "ip6 dscp set 10 accept",
            ),
            (
                "match destination 2001:db8:9::/48 label ==77 then rate-limit 5000",
                "meta nfproto ipv6 ip6 daddr 2001:db8:9::/48 ip6 flowlabel 77",
                "limit 5000 bytes/second",
            ),
        ]
        for rule, _, _ in cases:
            self.gobgp.add(V6, rule)
        self.daemon.wait_rules([(match, action) for _, match, action in cases])

    def test_any_port_becomes_two_rules(self):
        self.session()
        self.gobgp.add(V4, "match destination 10.9.9.9/32 protocol ==udp port ==53 then discard")
        self.daemon.wait_ruleset([
            ("meta nfproto ipv4 ip daddr 10.9.9.9/32 meta l4proto 17 th dport 53", "drop"),
            ("meta nfproto ipv4 ip daddr 10.9.9.9/32 meta l4proto 17 th sport 53", "drop"),
        ])

    def test_rule_without_action_is_accept(self):
        self.session()
        self.gobgp.add(V4, "match destination 10.6.0.0/24 then accept")
        self.daemon.wait_ruleset([("meta nfproto ipv4 ip daddr 10.6.0.0/24", "accept")])

    def test_redirect_is_not_installed(self):
        self.session()
        self.gobgp.add(V4, "match destination 10.7.7.0/24 then redirect 65000:100")
        self.gobgp.add(V4, "match destination 10.7.8.0/24 then discard")
        # The second rule shows the first has been processed
        self.daemon.wait_ruleset([("meta nfproto ipv4 ip daddr 10.7.8.0/24", "drop")])
        self.assertIn("redirect action", self.daemon.log())

    def test_terminal_action_bit_lets_later_rules_apply(self):
        self.session()
        # gobgp's "action terminal" sets the T bit, which means: go on
        # evaluating the rules that follow (RFC 8955 Section 7.3)
        self.gobgp.add(V4, "match destination 10.2.0.2/32 then mark 46 action terminal")
        self.gobgp.add(V4, "match destination 10.2.0.3/32 then action terminal")
        self.gobgp.add(V4, "match destination 10.2.0.4/32 then rate-limit 8000 action terminal")
        self.gobgp.add(V4, "match destination 10.2.0.0/24 then discard")
        self.daemon.wait_ruleset([
            ("meta nfproto ipv4 ip daddr 10.2.0.2/32", "ip dscp set 46 continue"),
            ("meta nfproto ipv4 ip daddr 10.2.0.3/32", "continue"),
            ("meta nfproto ipv4 ip daddr 10.2.0.4/32", "limit 8000 bytes/second continue"),
            ("meta nfproto ipv4 ip daddr 10.2.0.0/24", "drop"),
        ])

    def test_non_terminal_rule_with_alternatives(self):
        self.session()
        # Source or destination port: two alternatives, one action
        self.gobgp.add(V4, "match destination 10.2.0.2/32 port ==53 then mark 46 action terminal")
        base = "meta nfproto ipv4 ip daddr 10.2.0.2/32 meta l4proto { 6, 17 } "
        self.daemon.wait_ruleset([
            (base + "th dport 53", "ip dscp set 46 continue"),
            (base + "th sport 53", "ip dscp set 46 continue"),
        ])

    def test_sample_action_bit(self):
        self.session("--sample-rate", "25")
        # The S bit, on its own and with the T bit; the rule's other
        # actions are unaffected
        self.gobgp.add(V4, "match destination 10.2.0.2/32 then discard action sample")
        self.gobgp.add(V4, "match destination 10.2.0.3/32 then action sample-terminal")
        self.gobgp.add(V4, "match destination 10.2.0.4/32 then rate-limit 8000 action sample")
        self.gobgp.add(V4, "match destination 10.2.0.5/32 then discard")
        self.gobgp.add(V6, "match destination 2001:db8::/32 then action sample")
        self.daemon.wait_rules([
            ("meta nfproto ipv4 ip daddr 10.2.0.2/32", "sample 25/second drop"),
            ("meta nfproto ipv4 ip daddr 10.2.0.3/32", "sample 25/second continue"),
            ("meta nfproto ipv4 ip daddr 10.2.0.4/32", "sample 25/second limit 8000 bytes/second"),
            ("meta nfproto ipv4 ip daddr 10.2.0.5/32", "drop"),
            ("meta nfproto ipv6 ip6 daddr 2001:db8::/32", "sample 25/second accept"),
        ])

    def test_sampled_rule_with_alternatives(self):
        self.session()
        base = "meta nfproto ipv4 ip daddr 10.2.0.2/32 meta l4proto { 6, 17 } "
        # Each alternative is sampled where it is acted on ...
        self.gobgp.add(V4, "match destination 10.2.0.2/32 port ==53 then discard action sample")
        self.daemon.wait_ruleset([
            (base + "th dport 53", "sample 10/second drop"),
            (base + "th sport 53", "sample 10/second drop"),
        ])
        # ... and a rule that lets evaluation go on samples a packet once,
        # like it applies its other actions once
        self.gobgp.add(V4, "match destination 10.2.0.2/32 port ==53 then mark 46 action sample-terminal")
        self.daemon.wait_ruleset([
            (base + "th dport 53", "sample 10/second ip dscp set 46 continue"),
            (base + "th sport 53", "sample 10/second ip dscp set 46 continue"),
        ])

    def test_sampling_turned_off(self):
        self.session("--sample-rate", "0")
        self.gobgp.add(V4, "match destination 10.2.0.2/32 then discard action sample")
        self.gobgp.add(V4, "match destination 10.2.0.3/32 then action sample-terminal")
        self.daemon.wait_rules([
            ("meta nfproto ipv4 ip daddr 10.2.0.2/32", "drop"),
            ("meta nfproto ipv4 ip daddr 10.2.0.3/32", "continue"),
        ])

    def test_withdraw(self):
        self.session()
        keep = "match destination 10.0.0.0/24 then discard"
        drop = "match destination 10.0.1.0/24 protocol udp then discard"
        self.gobgp.add(V4, keep)
        self.gobgp.add(V4, drop)
        self.daemon.wait_rules([
            ("meta nfproto ipv4 ip daddr 10.0.0.0/24", "drop"),
            ("meta nfproto ipv4 ip daddr 10.0.1.0/24 meta l4proto 17", "drop"),
        ])
        self.gobgp.delete(V4, "match destination 10.0.1.0/24 protocol udp")
        self.daemon.wait_ruleset([("meta nfproto ipv4 ip daddr 10.0.0.0/24", "drop")])

    def test_reannounce_with_new_action_replaces(self):
        self.session()
        self.gobgp.add(V4, "match destination 10.0.0.0/24 then discard")
        self.daemon.wait_ruleset([("meta nfproto ipv4 ip daddr 10.0.0.0/24", "drop")])
        self.gobgp.add(V4, "match destination 10.0.0.0/24 then rate-limit 1000")
        self.daemon.wait_ruleset([("meta nfproto ipv4 ip daddr 10.0.0.0/24", "limit 1000 bytes/second")])

    def test_rules_are_ordered_by_precedence_not_arrival(self):
        self.session()
        # Broadest first on the wire; the most specific must be evaluated first
        self.gobgp.add(V4, "match destination-port ==80 then discard")
        self.gobgp.add(V4, "match destination 10.0.0.0/8 then discard")
        self.gobgp.add(V4, "match destination 10.2.0.0/16 then accept")
        self.gobgp.add(V4, "match destination 10.2.0.2/32 then discard")
        self.daemon.wait_ruleset([
            ("meta nfproto ipv4 ip daddr 10.2.0.2/32", "drop"),
            ("meta nfproto ipv4 ip daddr 10.2.0.0/16", "accept"),
            ("meta nfproto ipv4 ip daddr 10.0.0.0/8", "drop"),
            ("meta nfproto ipv4 meta l4proto { 6, 17 } th dport 80", "drop"),
        ])


class RulesToPeer(GoBGPTest):
    """Rules given on the pipe reach GoBGP as intended."""

    def test_announce_and_withdraw(self):
        self.session()
        self.daemon.command(
            "announce flowspec destination 198.51.100.0/24 protocol =udp "
            "destination-port [ =53 >=5000&<=5100 ] then discard"
        )
        self.daemon.command(
            "announce flowspec source 203.0.113.0/24 fragment not-a-fragment "
            "packet-length >1200 then mark 12"
        )
        self.daemon.command(
            "announce flowspec destination 2001:db8:1::/48 next-header =tcp "
            "tcp-flags =syn&!ack then rate-limit 5000"
        )

        v4 = wait_for(lambda: len(self.gobgp.received(V4)) == 2 and self.gobgp.received(V4), "two IPv4 rules")
        by_nlri = {nlri: (as_path, attributes) for nlri, as_path, attributes in v4}
        dns = "[destination: 198.51.100.0/24][protocol: ==udp][destination-port: ==53 >=5000&<=5100]"
        frag = "[source: 203.0.113.0/24][packet-length: >1200][fragment: !is-fragment+first-fragment+last-fragment]"
        self.assertEqual(sorted(by_nlri), sorted([dns, frag]))
        # eBGP: our AS in the path, no LOCAL_PREF
        self.assertEqual(by_nlri[dns][0], "65001")
        self.assertIn("[discard]", by_nlri[dns][1])
        self.assertNotIn("LocalPref", by_nlri[dns][1])
        self.assertIn("[remark: 12]", by_nlri[frag][1])

        v6 = wait_for(lambda: self.gobgp.received(V6), "the IPv6 rule")
        self.assertEqual(v6[0][0], "[destination: 2001:db8:1::/48/0][protocol: ==tcp][tcp-flags: =S&!A]")
        self.assertIn("rate: 5000", v6[0][2])

        self.daemon.command(
            "withdraw flowspec destination 198.51.100.0/24 protocol =udp "
            "destination-port [ =53 >=5000&<=5100 ]"
        )
        wait_for(lambda: [nlri for nlri, _, _ in self.gobgp.received(V4)] == [frag], "the withdrawal")

    def test_several_actions_and_the_terminal_bit(self):
        self.session()
        self.daemon.command("announce flowspec destination 198.51.100.0/24 then mark 46 continue")
        self.daemon.command("announce flowspec destination 198.51.101.0/24 then rate-limit 8000 mark 10")
        self.daemon.command("announce flowspec destination 198.51.102.0/24 then accept")
        received = wait_for(lambda: len(self.gobgp.received(V4)) == 3 and self.gobgp.received(V4), "three rules")
        attributes = {nlri: text for nlri, _, text in received}
        marked = attributes["[destination: 198.51.100.0/24]"]
        self.assertIn("remark: 46", marked)
        self.assertIn("action: terminal", marked)
        limited = attributes["[destination: 198.51.101.0/24]"]
        self.assertIn("rate: 8000", limited)
        self.assertIn("remark: 10", limited)
        self.assertNotIn("terminal", limited)
        # accept stops evaluation: the traffic-action community without T
        self.assertNotIn("terminal", attributes["[destination: 198.51.102.0/24]"])

    def test_sample_bit_is_sent(self):
        self.session()
        self.daemon.command("announce flowspec destination 198.51.100.0/24 then discard sample")
        self.daemon.command("announce flowspec destination 198.51.101.0/24 then sample continue")
        received = wait_for(lambda: len(self.gobgp.received(V4)) == 2 and self.gobgp.received(V4), "two rules")
        attributes = {nlri: text for nlri, _, text in received}
        dropped = attributes["[destination: 198.51.100.0/24]"]
        self.assertIn("discard", dropped)
        self.assertIn("action: sample", dropped)
        self.assertNotIn("terminal", dropped)
        self.assertIn("action: terminal-sample", attributes["[destination: 198.51.101.0/24]"])

    def test_rules_given_before_the_session_are_sent(self):
        self.daemon = self.flowspecd()
        self.daemon.command("announce flowspec destination 198.51.100.0/24 then discard")
        self.gobgp = self.start(GoBGP(self.workdir, self.daemon.port)).start()
        self.daemon.wait_established()
        wait_for(lambda: len(self.gobgp.received(V4)) == 1, "the rule given before the session")

    def test_ibgp_with_four_octet_as(self):
        big = 4200000001
        self.session(daemon_kwargs={"local_as": big, "peer_as": big}, local_as=big, peer_as=big)
        self.assertIn("Peer AS: %d (iBGP)" % big, self.daemon.log())
        self.daemon.command("announce flowspec destination 198.51.100.0/24 then discard")
        nlri, as_path, attributes = wait_for(lambda: self.gobgp.received(V4), "the rule")[0]
        # iBGP: empty AS_PATH, LOCAL_PREF present
        self.assertEqual(as_path, "")
        self.assertIn("LocalPref: 100", attributes)

    def test_ebgp_with_four_octet_as(self):
        ours, theirs = 4200000001, 4200000002
        self.session(daemon_kwargs={"local_as": ours, "peer_as": theirs}, local_as=theirs, peer_as=ours)
        self.assertIn("Peer AS: %d (eBGP)" % theirs, self.daemon.log())
        self.daemon.command("announce flowspec destination 198.51.100.0/24 then discard")
        _, as_path, _ = wait_for(lambda: self.gobgp.received(V4), "the rule")[0]
        self.assertEqual(as_path, str(ours))


class Lifecycle(GoBGPTest):
    def test_peer_as_mismatch_is_refused(self):
        self.daemon = self.flowspecd(peer_as=65099)
        self.gobgp = self.start(GoBGP(self.workdir, self.daemon.port)).start()
        self.daemon.wait_log(r"Peer AS 65002 does not match configured 65099")
        self.assertEqual(self.daemon.log_count(r"Session established!"), 0)

    def test_shutdown_tells_the_peer(self):
        self.session()
        self.daemon.process.send_signal(signal.SIGTERM)
        self.assertEqual(self.daemon.process.process.wait(timeout=5), 0)
        # Graceful Restart with the N bit is in use, so an administrative
        # stop has to be a Hard Reset: Cease (6), subcode 9, carrying the
        # Cease / Administrative Shutdown (06 02) it stands for
        log = wait_for(
            lambda: "received notification" in self.gobgp.process.output() and self.gobgp.process.output(),
            "gobgpd to log the NOTIFICATION",
        )
        self.assertRegex(log, r'"Code":6,"Data":"BgI=".*"Subcode":9')
        wait_for(lambda: '"Reason":"hard-reset"' in self.gobgp.process.output(), "gobgpd to report a hard reset")

    def test_shutdown_command(self):
        self.session()
        self.daemon.command("shutdown")
        self.assertEqual(self.daemon.process.process.wait(timeout=5), 0)

    def test_route_refresh_makes_the_peer_send_again(self):
        self.session()
        self.gobgp.add(V4, "match destination 10.0.0.0/24 then discard")
        self.gobgp.add(V6, "match destination 2001:db8::/32 then discard")
        self.daemon.wait_log(r"FlowSpec ADD", count=2)
        self.daemon.command("refresh")
        # Both rules arrive a second time and change nothing
        self.daemon.wait_log(r"FlowSpec ADD", "the rules to be sent again", count=4)
        self.assertEqual(len(self.daemon.ruleset()), 2)

    def test_session_without_graceful_restart_loses_rules_at_once(self):
        self.session(graceful_restart=False)
        self.assertIn("Peer does not do Graceful Restart", self.daemon.log())
        self.gobgp.add(V4, "match destination 10.0.0.0/24 then discard")
        self.daemon.wait_ruleset([("meta nfproto ipv4 ip daddr 10.0.0.0/24", "drop")])
        self.gobgp.kill()
        self.daemon.wait_ruleset([], "the rules to be removed")


class GracefulRestart(GoBGPTest):
    RULES = [
        ("meta nfproto ipv4 ip daddr 10.0.0.0/24 meta l4proto 6", "drop"),
        ("meta nfproto ipv4 ip daddr 10.0.1.0/24 meta l4proto 17", "drop"),
        ("meta nfproto ipv6 ip6 daddr 2001:db8::/32", "drop"),
    ]

    def announce_three(self):
        self.gobgp.add(V4, "match destination 10.0.0.0/24 protocol tcp then discard")
        self.gobgp.add(V4, "match destination 10.0.1.0/24 protocol udp then discard")
        self.gobgp.add(V6, "match destination 2001:db8::/32 then discard")
        self.daemon.wait_rules(self.RULES)

    def test_rules_survive_a_peer_restart(self):
        self.session()
        self.announce_three()

        self.gobgp.kill()
        self.daemon.wait_log(r"keeping 3 rules while the peer restarts")
        # Nothing was removed, and it stays that way while the peer is away
        time.sleep(1.5)
        self.assertEqual(sorted(self.daemon.ruleset()), sorted(self.RULES))

        # The peer comes back saying its state was kept, announces one rule
        # again, and ends its initial update
        self.gobgp.start(restarting=True)
        self.gobgp.add(V4, "match destination 10.0.0.0/24 protocol tcp then discard")
        self.daemon.wait_established(count=2)
        self.assertIn("it has restarted", self.daemon.log())
        self.daemon.wait_ruleset([self.RULES[0]], "only the re-announced rule to remain", timeout=30)
        # One End-of-RIB per family in each of the two sessions
        self.assertEqual(self.daemon.log_count(r"End-of-RIB for Ipv4"), 2)
        self.assertEqual(self.daemon.log_count(r"End-of-RIB for Ipv6"), 2)

    def test_rules_are_removed_if_the_peer_does_not_return(self):
        self.session(restart_time=3)
        self.announce_three()
        self.gobgp.kill()
        self.daemon.wait_log(r"keeping 3 rules while the peer restarts")
        self.assertEqual(len(self.daemon.ruleset()), 3)
        self.daemon.wait_ruleset([], "the rules to expire after the restart time", timeout=10)
        self.assertIn("did not confirm 3 retained rules in time", self.daemon.log())

    def test_stale_time_caps_the_peer_restart_time(self):
        self.session("--stale-time", "2", restart_time=120)
        self.announce_three()
        self.gobgp.kill()
        self.daemon.wait_log(r"keeping 3 rules")
        self.daemon.wait_ruleset([], "the rules to expire after the stale time", timeout=8)

    def test_restart_without_preserved_state_drops_rules(self):
        self.session()
        self.announce_three()
        self.gobgp.kill()
        self.daemon.wait_log(r"keeping 3 rules")
        # Without -r gobgpd does not claim to have kept anything
        self.gobgp.start(restarting=False)
        self.daemon.wait_established(count=2)
        self.daemon.wait_ruleset([], "the retained rules to be dropped")
        self.assertIn("the peer did not preserve them", self.daemon.log())

    def test_disabled_locally(self):
        self.session("--graceful-restart-time", "0")
        self.announce_three()
        self.gobgp.kill()
        self.daemon.wait_ruleset([], "the rules to be removed")
        self.assertEqual(self.daemon.log_count(r"keeping"), 0)

    def test_our_capability_as_the_peer_sees_it(self):
        self.session()
        neighbor = self.gobgp.cli("neighbor", "127.0.0.1").stdout
        remote = re.search(r"Remote: (.*)", neighbor).group(1)
        # First session since flowspecd started: the restart flag is set
        self.assertIn("restart time 120 sec", remote)
        self.assertIn("restart flag set", remote)
        self.assertIn("notification flag set", remote)


if __name__ == "__main__":
    unittest.main()
