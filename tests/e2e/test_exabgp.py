"""flowspecd against ExaBGP.

Needs `exabgp` (version 5) on PATH, or EXABGP_BIN pointing at it.
"""

import unittest

from lib import EndToEndTest, ExaBGP, EXABGP, wait_for


@unittest.skipUnless(EXABGP, "exabgp not found (set EXABGP_BIN)")
class ExaBGPTest(EndToEndTest):
    def session(self, *daemon_args, **exabgp_kwargs):
        """Start flowspecd and ExaBGP and wait for the session."""
        self.daemon = self.flowspecd(*daemon_args)
        self.exabgp = self.start(ExaBGP(self.workdir, self.daemon.port, **exabgp_kwargs)).start()
        self.daemon.wait_established()
        wait_for(lambda: "up" in self.exabgp.states(), "ExaBGP to report the session up")


class RulesFromPeer(ExaBGPTest):
    """Rules ExaBGP announces become the right nftables rules."""

    def test_ipv4_matches_and_actions(self):
        self.session()
        cases = [
            # (ExaBGP match, ExaBGP action, expected nftables match, expected action)
            (
                "destination 10.0.0.0/24; protocol tcp; destination-port >=1024&<=2000",
                "discard",
                "meta nfproto ipv4 ip daddr 10.0.0.0/24 meta l4proto 6 th dport 1024-2000",
                "drop",
            ),
            (
                "source 10.0.0.9/32; destination 192.168.0.1/32; port [ =80 =8080 ]; protocol [ udp tcp ]",
                "discard",
                None,  # two nftables rules, checked below
                None,
            ),
            (
                "destination 10.1.0.0/16; source-port >1024; destination-port [ >8080&<8088 =3128 ]",
                "rate-limit 9600",
                "meta nfproto ipv4 ip daddr 10.1.0.0/16 meta l4proto { 6, 17 } "
                "th dport { 3128, 8081-8087 } th sport 1025-65535",
                "limit 9600 bytes/second",
            ),
            (
                "destination 10.2.0.1/32; tcp-flags [ syn rst ]",
                "discard",
                None,  # SYN or RST: two nftables rules
                None,
            ),
            (
                "destination 10.3.0.0/24; fragment [ first-fragment last-fragment ]",
                "discard",
                None,
                None,
            ),
            (
                "destination 10.4.0.0/24; packet-length [ >200&<300 >400&<500 ]; dscp 46",
                "mark 10",
                "meta nfproto ipv4 ip daddr 10.4.0.0/24 meta length { 201-299, 401-499 } ip dscp 46",
                "ip dscp set 10 accept",
            ),
            (
                "destination 10.5.0.0/24; protocol icmp; icmp-type [ echo-request echo-reply ]; icmp-code 0",
                "discard",
                "meta nfproto ipv4 ip daddr 10.5.0.0/24 icmp type { 0, 8 } icmp code 0",
                "drop",
            ),
        ]
        for match, then, _, _ in cases:
            self.exabgp.announce(match, then)

        expected = [(match, action) for _, _, match, action in cases if match]
        base = "meta nfproto ipv4 ip daddr 192.168.0.1/32 ip saddr 10.0.0.9/32 meta l4proto { 6, 17 } "
        expected += [
            (base + "th dport { 80, 8080 }", "drop"),
            (base + "th sport { 80, 8080 }", "drop"),
            ("meta nfproto ipv4 ip daddr 10.2.0.1/32 meta l4proto 6 tcp flags & 0x02 == 0x02", "drop"),
            ("meta nfproto ipv4 ip daddr 10.2.0.1/32 meta l4proto 6 tcp flags & 0x04 == 0x04", "drop"),
            ("meta nfproto ipv4 ip daddr 10.3.0.0/24 ip frag-off & 0x3fff == 0x2000", "drop"),
            (
                "meta nfproto ipv4 ip daddr 10.3.0.0/24 ip frag-off & 0x1fff != 0 ip frag-off & 0x2000 == 0",
                "drop",
            ),
        ]
        self.daemon.wait_rules(expected)

    def test_ipv6_matches_and_actions(self):
        self.session()
        cases = [
            (
                "destination 2001:db8::/32; next-header udp; flow-label 2013",
                "discard",
                "meta nfproto ipv6 ip6 daddr 2001:db8::/32 meta l4proto 17 ip6 flowlabel 2013",
                "drop",
            ),
            (
                "source 2001:db8:5::/48; destination-port =443; next-header tcp",
                "rate-limit 5000",
                "meta nfproto ipv6 ip6 saddr 2001:db8:5::/48 meta l4proto 6 th dport 443",
                "limit 5000 bytes/second",
            ),
            (
                "destination 2001:db8:9::1/128; next-header 58; icmp-type 128",
                "discard",
                "meta nfproto ipv6 ip6 daddr 2001:db8:9::1/128 icmpv6 type 128",
                "drop",
            ),
        ]
        for match, then, _, _ in cases:
            self.exabgp.announce(match, then)
        self.daemon.wait_rules([(match, action) for _, _, match, action in cases])

    def test_packet_rate_limit(self):
        self.session()
        self.exabgp.announce("destination 10.0.0.0/24", "rate-limit 1000 packets")
        self.daemon.wait_ruleset([("meta nfproto ipv4 ip daddr 10.0.0.0/24", "limit 1000/second")])

    def test_terminal_action_bit_lets_later_rules_apply(self):
        self.session()
        # ExaBGP's "action terminal" sets the T bit: go on evaluating
        self.exabgp.announce("destination 10.2.0.2/32", "mark 46; action terminal")
        self.exabgp.announce("destination 10.2.0.0/24", "discard")
        self.daemon.wait_ruleset([
            ("meta nfproto ipv4 ip daddr 10.2.0.2/32", "ip dscp set 46 continue"),
            ("meta nfproto ipv4 ip daddr 10.2.0.0/24", "drop"),
        ])

    def test_sample_action_bit(self):
        self.session()
        self.exabgp.announce("destination 10.2.0.2/32", "discard; action sample")
        self.exabgp.announce("destination 10.2.0.3/32", "mark 46; action sample-terminal")
        self.exabgp.announce("destination 10.2.0.4/32", "discard")
        self.daemon.wait_rules([
            ("meta nfproto ipv4 ip daddr 10.2.0.2/32", "sample 10/second drop"),
            ("meta nfproto ipv4 ip daddr 10.2.0.3/32", "sample 10/second ip dscp set 46 continue"),
            ("meta nfproto ipv4 ip daddr 10.2.0.4/32", "drop"),
        ])

    def test_redirect_is_not_installed(self):
        self.session()
        self.exabgp.announce("destination 10.7.7.0/24", "redirect 65500:12345")
        self.exabgp.announce("destination 10.7.8.0/24", "discard")
        self.daemon.wait_ruleset([("meta nfproto ipv4 ip daddr 10.7.8.0/24", "drop")])
        self.assertIn("redirect action", self.daemon.log())

    def test_withdraw(self):
        self.session()
        self.exabgp.announce("destination 10.0.0.0/24", "discard")
        self.exabgp.announce("destination 10.0.1.0/24; protocol udp", "discard")
        self.daemon.wait_rules([
            ("meta nfproto ipv4 ip daddr 10.0.0.0/24", "drop"),
            ("meta nfproto ipv4 ip daddr 10.0.1.0/24 meta l4proto 17", "drop"),
        ])
        self.exabgp.withdraw("destination 10.0.1.0/24; protocol udp")
        self.daemon.wait_ruleset([("meta nfproto ipv4 ip daddr 10.0.0.0/24", "drop")])

    def test_rules_are_ordered_by_precedence_not_arrival(self):
        self.session()
        self.exabgp.announce("destination-port =80", "discard")
        self.exabgp.announce("destination 10.0.0.0/8", "discard")
        self.exabgp.announce("destination 10.2.0.2/32", "rate-limit 1000")
        self.daemon.wait_ruleset([
            ("meta nfproto ipv4 ip daddr 10.2.0.2/32", "limit 1000 bytes/second"),
            ("meta nfproto ipv4 ip daddr 10.0.0.0/8", "drop"),
            ("meta nfproto ipv4 meta l4proto { 6, 17 } th dport 80", "drop"),
        ])


class RulesToPeer(ExaBGPTest):
    """Rules given on the pipe reach ExaBGP as intended."""

    V4 = "flow destination-ipv4 198.51.100.0/24 protocol =udp destination-port [ =53 >=5000&<=5100 ]"
    V6 = "flow destination-ipv6 2001:db8:1::/48/0 next-header =tcp tcp-flags [ =syn&!ack ]"

    def announce_both(self):
        self.daemon.command(
            "announce flowspec destination 198.51.100.0/24 protocol =udp "
            "destination-port [ =53 >=5000&<=5100 ] then discard"
        )
        self.daemon.command(
            "announce flowspec destination 2001:db8:1::/48 next-header =tcp "
            "tcp-flags =syn&!ack then rate-limit 5000"
        )
        return wait_for(
            lambda: len(self.exabgp.received()) == 2 and self.exabgp.received(), "both rules"
        )

    def test_announce_and_withdraw(self):
        self.session()
        received = self.announce_both()
        self.assertEqual(sorted(received), sorted([self.V4, self.V6]))

        attributes = received[self.V4]
        self.assertEqual(attributes["origin"], "igp")
        # eBGP: our AS in the path, no LOCAL_PREF
        self.assertEqual(attributes["as-path"]["0"]["value"], [65001])
        self.assertNotIn("local-preference", attributes)
        self.assertEqual(attributes["extended-community"][0]["string"], "rate-limit:0")
        self.assertEqual(received[self.V6]["extended-community"][0]["string"], "rate-limit:5000")

        self.daemon.command(
            "withdraw flowspec destination 198.51.100.0/24 protocol =udp "
            "destination-port [ =53 >=5000&<=5100 ]"
        )
        wait_for(lambda: list(self.exabgp.received()) == [self.V6], "the withdrawal")

    def test_more_match_fields(self):
        self.session()
        self.daemon.command(
            "announce flowspec source 203.0.113.0/24 icmp-type =8 icmp-code =0 "
            "packet-length >1200 dscp =46 fragment is-fragment then mark 12"
        )
        self.daemon.command(
            "announce flowspec source 2001:db8:7::/48 flow-label =77 port =53 then discard"
        )
        received = wait_for(
            lambda: len(self.exabgp.received()) == 2 and self.exabgp.received(), "both rules"
        )
        self.assertIn(
            "flow source-ipv4 203.0.113.0/24 icmp-type =echo-request icmp-code =0 "
            "packet-length >1200 dscp =46 fragment is-fragment",
            received,
        )
        self.assertIn("flow source-ipv6 2001:db8:7::/48/0 port =53 flow-label =77", received)

    def test_several_actions_and_the_terminal_bit(self):
        self.session()
        self.daemon.command("announce flowspec destination 198.51.100.0/24 then mark 46 continue")
        nlri = "flow destination-ipv4 198.51.100.0/24"
        received = wait_for(lambda: self.exabgp.received().get(nlri), "the rule")
        communities = sorted(c["string"] for c in received["extended-community"])
        self.assertEqual(communities, ["action terminal", "mark 46"])

    def test_sample_bit_is_sent(self):
        self.session()
        self.daemon.command("announce flowspec destination 198.51.100.0/24 then discard sample")
        self.daemon.command("announce flowspec destination 198.51.101.0/24 then sample continue")
        received = wait_for(lambda: len(self.exabgp.received()) == 2 and self.exabgp.received(), "two rules")
        communities = {
            nlri: sorted(c["string"] for c in route["extended-community"])
            for nlri, route in received.items()
        }
        self.assertEqual(communities, {
            "flow destination-ipv4 198.51.100.0/24": ["action sample", "rate-limit:0"],
            "flow destination-ipv4 198.51.101.0/24": ["action sample-terminal"],
        })

    def test_end_of_rib_is_sent_for_both_families(self):
        self.session()
        wait_for(lambda: len(self.exabgp.end_of_rib()) == 2, "End-of-RIB for both families")
        self.assertEqual(
            sorted(self.exabgp.end_of_rib()), [("ipv4", "flow"), ("ipv6", "flow")]
        )

    def test_route_refresh_from_the_peer(self):
        self.session()
        self.announce_both()
        self.assertEqual(self.exabgp.announcements(self.V4), 1)

        # ExaBGP asks for IPv4 FlowSpec again: only that family is repeated
        self.exabgp.command("announce route-refresh ipv4 flow")
        wait_for(lambda: self.exabgp.announcements(self.V4) == 2, "the IPv4 rule to be sent again")
        self.assertEqual(self.exabgp.announcements(self.V6), 1)
        self.daemon.wait_log(r"Peer asked for Ipv4 FlowSpec routes again")


class Lifecycle(ExaBGPTest):
    def test_rules_survive_a_peer_restart(self):
        self.session()
        self.exabgp.announce("destination 10.0.0.0/24", "discard")
        self.exabgp.announce("destination 10.0.1.0/24", "discard")
        rules = [
            ("meta nfproto ipv4 ip daddr 10.0.0.0/24", "drop"),
            ("meta nfproto ipv4 ip daddr 10.0.1.0/24", "drop"),
        ]
        self.daemon.wait_rules(rules)

        self.exabgp.kill()
        self.daemon.wait_log(r"keeping 2 rules while the peer restarts")
        self.assertEqual(sorted(self.daemon.ruleset()), sorted(rules))

        # A new ExaBGP that announces only one of the two
        self.exabgp = self.start(ExaBGP(self.workdir, self.daemon.port)).start()
        self.exabgp.announce("destination 10.0.0.0/24", "discard")
        self.daemon.wait_established(count=2)
        self.daemon.wait_ruleset([rules[0]], "only the re-announced rule to remain", timeout=30)

    def test_peer_without_graceful_restart(self):
        self.session(graceful_restart=0)
        self.assertIn("Peer does not do Graceful Restart", self.daemon.log())
        self.exabgp.announce("destination 10.0.0.0/24", "discard")
        self.daemon.wait_ruleset([("meta nfproto ipv4 ip daddr 10.0.0.0/24", "drop")])
        self.exabgp.kill()
        self.daemon.wait_ruleset([], "the rules to be removed")

    def test_shutdown_tells_the_peer(self):
        self.session()
        self.daemon.command("shutdown")
        self.assertEqual(self.daemon.process.process.wait(timeout=5), 0)
        notifications = wait_for(
            lambda: [e for e in self.exabgp.events() if e.get("type") == "notification"],
            "ExaBGP to receive the NOTIFICATION",
        )
        # Cease
        self.assertEqual(notifications[0]["neighbor"]["notification"]["code"], 6)


if __name__ == "__main__":
    unittest.main()
