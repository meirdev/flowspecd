"""flowspecd against a scripted peer.

Real BGP implementations do not send malformed messages or fail at chosen
moments, so the error handling and the corner cases of Graceful Restart are
driven here by a peer that speaks just enough BGP over a socket.
"""

import socket
import struct
import time
import unittest

from lib import EndToEndTest, PEER_AS, wait_for

MARKER = b"\xff" * 16
OPEN, UPDATE, NOTIFICATION, KEEPALIVE, ROUTE_REFRESH = 1, 2, 3, 4, 5
NAMES = {1: "OPEN", 2: "UPDATE", 3: "NOTIFICATION", 4: "KEEPALIVE", 5: "ROUTE-REFRESH"}

FLOWSPEC = 133


def message(kind, body=b""):
    return MARKER + struct.pack("!HB", 19 + len(body), kind) + body


def capability(code, value=b""):
    return bytes([code, len(value)]) + value


def graceful_restart(restart_time=120, notification=True, families=((1, True), (2, True))):
    head = restart_time | (0x4000 if notification else 0)
    value = struct.pack("!H", head)
    for afi, forwarding in families:
        value += struct.pack("!HBB", afi, FLOWSPEC, 0x80 if forwarding else 0)
    return capability(64, value)


def open_message(asn=PEER_AS, families=(1, 2), extra=b"", raw_params=None, hold=90):
    capabilities = b"".join(capability(1, struct.pack("!HBB", afi, 0, FLOWSPEC)) for afi in families)
    capabilities += capability(65, struct.pack("!I", asn)) + capability(2) + extra
    params = bytes([2, len(capabilities)]) + capabilities if raw_params is None else raw_params
    fixed = struct.pack("!BHHIB", 4, asn if asn < 65536 else 23456, hold, 0x0A000002, len(params))
    return message(OPEN, fixed + params)


def attribute(flags, code, value):
    return bytes([flags, code, len(value)]) + value


ORIGIN = attribute(0x40, 1, b"\x00")
DISCARD = attribute(0xC0, 16, b"\x80\x06" + b"\x00" * 6)


def as_path(*asns):
    if not asns:
        return attribute(0x40, 2, b"")
    return attribute(0x40, 2, bytes([2, len(asns)]) + b"".join(struct.pack("!I", a) for a in asns))


def nlri_port(port):
    """destination-port =<port>, with its length prefix"""
    return bytes([3, 5, 0x81, port])


def reach(nlri, afi=1, flags=0x80):
    return attribute(flags, 14, struct.pack("!HB", afi, FLOWSPEC) + b"\x00\x00" + nlri)


def unreach(nlri, afi=1):
    return attribute(0x80, 15, struct.pack("!HB", afi, FLOWSPEC) + nlri)


def update(*attributes):
    body = b"".join(attributes)
    return message(UPDATE, b"\x00\x00" + struct.pack("!H", len(body)) + body)


def announce(port, path=None, actions=DISCARD):
    return update(reach(nlri_port(port)), ORIGIN, as_path(PEER_AS) if path is None else path, actions)


def end_of_rib(afi):
    return update(attribute(0x80, 15, struct.pack("!HB", afi, FLOWSPEC)))


def rule(port, action="drop"):
    return ("meta nfproto ipv4 meta l4proto { 6, 17 } th dport %d" % port, action)


class Peer:
    """One TCP connection to flowspecd."""

    def __init__(self, port, source="127.0.0.1"):
        self.sock = socket.socket()
        self.sock.bind((source, 0))
        self.sock.connect(("127.0.0.1", port))
        self.buffer = b""

    def send(self, data):
        self.sock.sendall(data)

    def handshake(self, **kwargs):
        self.send(open_message(**kwargs))
        self.send(message(KEEPALIVE))
        return self

    def read(self, seconds=0.5):
        """Messages received within `seconds`: `(name, body)`, then "EOF"
        if the daemon closed the connection."""
        self.sock.settimeout(0.1)
        closed = False
        deadline = time.time() + seconds
        while time.time() < deadline and not closed:
            try:
                data = self.sock.recv(65536)
                closed = not data
                self.buffer += data
            except socket.timeout:
                pass
            except OSError:
                closed = True
        messages = []
        while len(self.buffer) >= 19:
            length = struct.unpack("!H", self.buffer[16:18])[0]
            if len(self.buffer) < length:
                break
            messages.append((NAMES.get(self.buffer[18], "?"), self.buffer[19:length]))
            self.buffer = self.buffer[length:]
        return messages + ([("EOF", b"")] if closed else [])

    def notification(self, seconds=1.0):
        """The (code, subcode, data) of a NOTIFICATION, if one arrives."""
        for name, body in self.read(seconds):
            if name == "NOTIFICATION":
                return body[0], body[1], body[2:]
        return None

    def close(self):
        self.sock.close()

    stop = close


class ProtocolTest(EndToEndTest):
    def session(self, *daemon_args, **open_kwargs):
        self.daemon = self.flowspecd(*daemon_args)
        self.peer = self.connect(**open_kwargs)
        self.daemon.wait_established()

    def connect(self, source="127.0.0.1", **open_kwargs):
        peer = self.start(Peer(self.daemon.port, source))
        return peer.handshake(**open_kwargs)

    def assert_session_alive(self, peer=None):
        peer = peer or self.peer
        peer.send(message(KEEPALIVE))
        self.assertNotIn("EOF", [name for name, _ in peer.read(0.4)])


class MalformedUpdates(ProtocolTest):
    """RFC 7606: a bad UPDATE costs its routes, not the session."""

    def test_missing_mandatory_attribute_withdraws_the_rule(self):
        self.session()
        self.peer.send(announce(80))
        self.daemon.wait_ruleset([rule(80)])

        # The same rule again, this time without ORIGIN
        self.peer.send(update(reach(nlri_port(80)), as_path(PEER_AS), DISCARD))
        self.daemon.wait_ruleset([], "the rule to be withdrawn")
        self.assertIn("ORIGIN is missing", self.daemon.log())
        self.assert_session_alive()

        # A sound announcement afterwards works as usual
        self.peer.send(announce(81))
        self.daemon.wait_ruleset([rule(81)])

    def test_as_path_checks(self):
        self.session()
        # Not starting with the peer's AS, containing our AS, and empty
        self.peer.send(announce(80, path=as_path(64999, PEER_AS)))
        self.peer.send(announce(81, path=as_path(PEER_AS, 65001)))
        self.peer.send(announce(82, path=as_path()))
        self.peer.send(announce(83))
        self.daemon.wait_ruleset([rule(83)])
        log = self.daemon.log()
        self.assertIn("AS_PATH does not start with the peer's AS 65002", log)
        self.assertIn("AS_PATH contains our own AS 65001", log)
        self.assert_session_alive()

    def test_malformed_attribute_values(self):
        self.session()
        self.peer.send(update(reach(nlri_port(80)), attribute(0x40, 1, b"\x07"), as_path(PEER_AS), DISCARD))
        self.peer.send(update(reach(nlri_port(81)), ORIGIN, as_path(PEER_AS), attribute(0xC0, 16, b"\x80\x06\x00")))
        self.peer.send(update(reach(nlri_port(82)), attribute(0xC0, 1, b"\x00"), as_path(PEER_AS), DISCARD))
        self.peer.send(announce(83))
        self.daemon.wait_ruleset([rule(83)])
        self.assert_session_alive()

    def test_duplicate_action_attribute_is_discarded(self):
        self.session()
        rate = attribute(0xC0, 16, b"\x80\x06\x00\x00" + struct.pack("!f", 1000.0))
        # Discard first, a rate limit second: only the first counts
        self.peer.send(update(reach(nlri_port(80)), ORIGIN, as_path(PEER_AS), DISCARD, rate))
        self.daemon.wait_ruleset([rule(80, "drop")])

    def test_unknown_component_skips_only_that_rule(self):
        self.session()
        unknown = bytes([3, 14, 0x81, 80])
        self.peer.send(update(reach(nlri_port(80) + unknown + nlri_port(81)), ORIGIN, as_path(PEER_AS), DISCARD))
        self.daemon.wait_rules([rule(80), rule(81)])
        self.assert_session_alive()

    def test_family_that_was_not_negotiated_is_ignored(self):
        self.session(families=(1,))
        self.peer.send(update(reach(nlri_port(80), afi=2), ORIGIN, as_path(PEER_AS), DISCARD))
        self.peer.send(announce(81))
        self.daemon.wait_ruleset([rule(81)])
        self.assertIn("the peer did not advertise that family", self.daemon.log())


class SessionResets(ProtocolTest):
    """Errors that do end the session, and the NOTIFICATION they produce."""

    def expect_notification(self, data, code, subcode):
        self.peer.send(data)
        got = self.peer.notification()
        self.assertIsNotNone(got, "no NOTIFICATION received")
        self.assertEqual(got[:2], (code, subcode))
        return got[2]

    def test_mp_reach_with_wrong_flags(self):
        self.session()
        bad = reach(nlri_port(80), flags=0xC0)
        # Attribute Flags Error, carrying the attribute
        data = self.expect_notification(update(bad, ORIGIN, as_path(PEER_AS)), 3, 4)
        self.assertEqual(data, bad)

    def test_duplicate_mp_reach(self):
        self.session()
        self.expect_notification(
            update(reach(nlri_port(80)), reach(nlri_port(81)), ORIGIN, as_path(PEER_AS)), 3, 1
        )

    def test_unrecognized_well_known_attribute(self):
        self.session()
        strange = attribute(0x40, 99, b"\x01\x02")
        data = self.expect_notification(update(reach(nlri_port(80)), ORIGIN, as_path(PEER_AS), strange), 3, 2)
        self.assertEqual(data, strange)

    def test_flowspec_nlri_longer_than_its_attribute(self):
        self.session()
        self.expect_notification(update(reach(bytes([9, 5, 0x81, 80])), ORIGIN, as_path(PEER_AS)), 3, 9)

    def test_bad_prefix_in_withdrawn_routes(self):
        self.session()
        # Prefix length 33: Invalid Network Field
        self.expect_notification(message(UPDATE, b"\x00\x05\x21\x01\x02\x03\x04\x00\x00"), 3, 10)

    def test_bad_message_length_and_type(self):
        self.session()
        data = self.expect_notification(MARKER + struct.pack("!HB", 5, KEEPALIVE), 1, 2)
        self.assertEqual(data, struct.pack("!H", 5))

        self.daemon.wait_log(r"restarting in")
        self.peer = self.connect()
        self.daemon.wait_established(count=2)
        data = self.expect_notification(MARKER + struct.pack("!HB", 19, 9), 1, 3)
        self.assertEqual(data, b"\x09")


class OpenErrors(ProtocolTest):
    def refused(self, open_kwargs, code, subcode):
        self.daemon = self.flowspecd()
        peer = self.start(Peer(self.daemon.port))
        peer.send(open_message(**open_kwargs))
        got = peer.notification(2.0)
        self.assertIsNotNone(got, "no NOTIFICATION received")
        self.assertEqual(got[:2], (code, subcode))
        self.assertEqual(self.daemon.log_count(r"Session established!"), 0)

    def test_unsupported_optional_parameter(self):
        self.refused({"raw_params": bytes([9, 1, 0])}, 2, 4)

    def test_malformed_capability(self):
        # A 4-octet AS capability of three octets
        self.refused({"raw_params": bytes([2, 5, 65, 3, 0, 0, 1])}, 2, 0)

    def test_unacceptable_hold_time(self):
        self.refused({"hold": 2}, 2, 6)

    def test_bad_peer_as(self):
        self.refused({"asn": 65099}, 2, 2)

    def test_unknown_capability_is_accepted(self):
        self.session(extra=capability(200, b"\x01\x02"))
        self.assert_session_alive()


class GracefulRestartCorners(ProtocolTest):
    def retained(self):
        """A session with two rules, then lost."""
        self.session(extra=graceful_restart())
        self.peer.send(announce(80))
        self.peer.send(announce(81))
        self.daemon.wait_rules([rule(80), rule(81)])
        self.peer.close()
        self.daemon.wait_log(r"keeping 2 rules while the peer restarts")

    def test_failed_reconnect_attempt_keeps_the_rules(self):
        self.retained()
        self.daemon.wait_log(r"restarting in")

        # The peer connects and goes away again before the session is up
        attempt = self.start(Peer(self.daemon.port))
        attempt.read(0.5)
        attempt.close()
        self.daemon.wait_log(r"State: OpenSent -> ")
        time.sleep(0.5)
        self.assertEqual(sorted(self.daemon.ruleset()), [rule(80), rule(81)])

        # ...and so does one that is refused with a NOTIFICATION
        refused = self.start(Peer(self.daemon.port))
        wait_for(lambda: refused.read(0.3), "the daemon's OPEN")
        refused.send(open_message(hold=2))
        self.assertEqual(refused.notification()[:2], (2, 6))
        time.sleep(0.5)
        self.assertEqual(sorted(self.daemon.ruleset()), [rule(80), rule(81)])

        # The real reconnect then confirms one rule and drops the other
        self.peer = self.connect(extra=graceful_restart())
        self.daemon.wait_established(count=2)
        self.peer.send(announce(80))
        self.peer.send(end_of_rib(1))
        self.daemon.wait_ruleset([rule(80)])

    def test_new_connection_from_the_same_address_replaces_the_session(self):
        self.session(extra=graceful_restart())
        self.peer.send(announce(80))
        self.daemon.wait_ruleset([rule(80)])

        replacement = self.connect(extra=graceful_restart())
        self.daemon.wait_established(count=2)
        self.assertIn("replaces the established one", self.daemon.log())
        self.assertEqual(self.daemon.ruleset(), [rule(80)])
        self.assertIn("EOF", [name for name, _ in self.peer.read(0.5)])
        self.assert_session_alive(replacement)

    def test_new_connection_from_another_address_is_refused(self):
        self.session(extra=graceful_restart())
        self.peer.send(announce(80))
        self.daemon.wait_ruleset([rule(80)])

        intruder = self.start(Peer(self.daemon.port, source="127.0.0.2"))
        self.assertIn("EOF", [name for name, _ in intruder.read(0.8)])
        self.assertIn("Refusing a second connection", self.daemon.log())
        # The real session and its rule are untouched
        self.assert_session_alive()
        self.assertEqual(self.daemon.ruleset(), [rule(80)])
        self.assertEqual(self.daemon.log_count(r"keeping"), 0)

    def test_peer_listing_no_family_is_not_replaced(self):
        self.session(extra=graceful_restart(families=()))
        second = self.start(Peer(self.daemon.port))
        self.assertIn("EOF", [name for name, _ in second.read(0.8)])
        self.assert_session_alive()

    def test_hard_reset_from_the_peer_removes_the_rules(self):
        self.session(extra=graceful_restart())
        self.peer.send(announce(80))
        self.daemon.wait_ruleset([rule(80)])
        self.peer.send(message(NOTIFICATION, bytes([6, 9, 6, 2])))
        self.daemon.wait_ruleset([], "the rules to be removed")
        self.assertIn("Hard Reset", self.daemon.log())

    def test_graceful_notification_keeps_the_rules(self):
        self.session(extra=graceful_restart())
        self.peer.send(announce(80))
        self.daemon.wait_ruleset([rule(80)])
        # Cease / Other Configuration Change, with the N bit exchanged
        self.peer.send(message(NOTIFICATION, bytes([6, 6])))
        self.daemon.wait_log(r"keeping 1 rules while the peer restarts")
        self.assertEqual(self.daemon.ruleset(), [rule(80)])

    def test_notification_without_the_n_bit_removes_the_rules(self):
        self.session(extra=graceful_restart(notification=False))
        self.peer.send(announce(80))
        self.daemon.wait_ruleset([rule(80)])
        self.peer.send(message(NOTIFICATION, bytes([6, 6])))
        self.daemon.wait_ruleset([], "the rules to be removed")

    def test_flapping_peer_cannot_keep_rules_past_the_stale_time(self):
        self.session("--stale-time", "4", extra=graceful_restart())
        self.peer.send(announce(80))
        self.daemon.wait_ruleset([rule(80)])
        started = time.time()

        # Keep losing and re-establishing the session without ever
        # announcing the rule again or sending End-of-RIB
        established = 1
        while time.time() - started < 3.0:
            self.peer.close()
            self.daemon.wait_log(r"restarting in", count=established)
            self.peer = self.connect(extra=graceful_restart())
            established += 1
            self.daemon.wait_established(count=established)
            self.assertEqual(self.daemon.ruleset(), [rule(80)])
        self.daemon.wait_ruleset([], "the stale time to end the retention", timeout=6)
        self.assertLess(time.time() - started, 7.0)


if __name__ == "__main__":
    unittest.main()
