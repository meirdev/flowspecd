"""Shared pieces of the end-to-end tests.

The tests run flowspecd against real BGP implementations (GoBGP, ExaBGP) on
loopback. flowspecd runs with `--dry-run`, so no privileges are needed: instead
of programming nftables it prints each transaction, and the tests read the
ruleset it would have installed from that output.
"""

import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
HERE = os.path.dirname(os.path.abspath(__file__))

FLOWSPECD = os.environ.get("FLOWSPECD_BIN", os.path.join(REPO, "target", "debug", "flowspecd"))

LOCAL_AS = 65001
PEER_AS = 65002


def find_tool(name, env_dir=None, env_path=None):
    """Locate an external program: an explicit path, a directory, or PATH."""
    if env_path and os.environ.get(env_path):
        return os.environ[env_path]
    if env_dir and os.environ.get(env_dir):
        candidate = os.path.join(os.environ[env_dir], name)
        if os.access(candidate, os.X_OK):
            return candidate
    return shutil.which(name)


GOBGPD = find_tool("gobgpd", env_dir="GOBGP_DIR")
GOBGP = find_tool("gobgp", env_dir="GOBGP_DIR")
EXABGP = find_tool("exabgp", env_path="EXABGP_BIN")

# Tests for a peer that is not installed are skipped, which is right on a
# developer's machine and wrong in CI, where it would hide a broken setup.
if os.environ.get("E2E_REQUIRE_PEERS"):
    _missing = [
        name
        for name, path in (("gobgpd", GOBGPD), ("gobgp", GOBGP), ("exabgp", EXABGP))
        if not path
    ]
    if _missing or not os.access(FLOWSPECD, os.X_OK):
        raise RuntimeError(
            "E2E_REQUIRE_PEERS is set but these are missing: %s"
            % ", ".join(_missing or [FLOWSPECD])
        )


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_for(check, what, timeout=15.0, interval=0.1):
    """Poll `check` until it returns something true; fail with `what`."""
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        last = check()
        if last:
            return last
        time.sleep(interval)
    raise AssertionError("timed out after %.0f s waiting for %s (last: %r)" % (timeout, what, last))


class Process:
    """A child process with its output in files, stopped on cleanup."""

    def __init__(self, argv, workdir, name, env=None):
        self.name = name
        self.stdout_path = os.path.join(workdir, name + ".out")
        self.stderr_path = os.path.join(workdir, name + ".err")
        # The child keeps its own copies of the descriptors
        with open(self.stdout_path, "a") as out, open(self.stderr_path, "a") as err:
            self.process = subprocess.Popen(
                argv, stdout=out, stderr=err, stdin=subprocess.DEVNULL, env=env, cwd=workdir
            )

    def alive(self):
        return self.process.poll() is None

    def send_signal(self, signum):
        if self.alive():
            self.process.send_signal(signum)

    def stop(self, signum=signal.SIGTERM, timeout=5):
        self.send_signal(signum)
        try:
            return self.process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.process.kill()
            return self.process.wait()

    def kill(self):
        return self.stop(signal.SIGKILL)

    def stdout(self):
        with open(self.stdout_path, errors="replace") as handle:
            return handle.read()

    def output(self):
        """Everything the process wrote, stdout then stderr."""
        return self.stdout() + self.stderr()

    def stderr(self):
        with open(self.stderr_path, errors="replace") as handle:
            return handle.read()


# The statement that samples a rule's packets, capturing its limiter
SAMPLE = r'limit name "(\S+)" log prefix "fs_[0-9a-f]{16}" group \d+ snaplen \d+'


class Flowspecd:
    """flowspecd in dry-run mode, listening for the peer on loopback."""

    TRANSACTION = "  [dry-run] nft add table inet flowspec\n"
    LINE = "  [dry-run] nft "

    def __init__(self, workdir, *extra, local_as=LOCAL_AS, peer_as=PEER_AS):
        self.port = free_port()
        self.pipe_path = os.path.join(workdir, "flowspec.pipe")
        argv = [
            FLOWSPECD,
            "--dry-run",
            "--listen", "127.0.0.1:%d" % self.port,
            "--my-as", str(local_as),
            "--peer-as", str(peer_as),
            "--bgp-id", "10.0.0.1",
            "--pipe", self.pipe_path,
            "--restart-delay", "1",
            *extra,
        ]
        self.process = Process(argv, workdir, "flowspecd")
        wait_for(lambda: os.path.exists(self.pipe_path), "flowspecd to create its pipe")

    def command(self, line):
        """Send a line to the command pipe."""
        with open(self.pipe_path, "w") as pipe:
            pipe.write(line + "\n")

    def log(self):
        return self.process.stderr()

    def log_count(self, pattern):
        return len(re.findall(pattern, self.log()))

    def wait_log(self, pattern, what=None, count=1, timeout=15.0):
        wait_for(
            lambda: self.log_count(pattern) >= count,
            what or "flowspecd to log %r %d time(s)" % (pattern, count),
            timeout=timeout,
        )

    def wait_established(self, count=1):
        self.wait_log(r"Session established!", "the BGP session to establish", count=count)

    def ruleset(self):
        """The rules flowspecd would have installed now, in evaluation order.

        Each rule is `(match, action)`: the nftables match statements, and
        what happens to matching packets. The action is `drop`, `accept`,
        `ip dscp set N accept`, or `limit <rate>` optionally followed by
        what is done under the limit. An action ending in `continue`
        belongs to a rule that does not stop evaluation (the T bit), and
        one starting with `sample <n>/second` to a rule whose packets are
        sampled at up to that rate (the S bit).
        """
        last = self.process.stdout().split(self.TRANSACTION)[-1]
        commands = [
            line[len(self.LINE):] for line in last.splitlines() if line.startswith(self.LINE)
        ]

        limits = {}  # limiter name -> rate
        chains = {}  # chain name -> its rules
        for command in commands:
            found = re.fullmatch(r"add limit inet flowspec (\S+) \{ rate over (.+) \}", command)
            if found:
                limits[found.group(1)] = found.group(2)
            found = re.fullmatch(
                r"add limit inet flowspec (\S+) \{ rate (\d+/second) burst \d+ packets \}", command
            )
            if found:
                limits[found.group(1)] = found.group(2)
            found = re.fullmatch(r"add rule inet flowspec (\S+) (.+)", command)
            if found:
                chains.setdefault(found.group(1), []).append(found.group(2))

        def statements(text):
            """Action statements without the bookkeeping: counters go, and a
            named limiter that drops becomes `limit <rate>`."""
            text = re.sub(r'counter name "\S+"', "", text)
            text = re.sub(SAMPLE, lambda found: "sample " + limits[found.group(1)], text)
            text = re.sub(
                r'limit name "(\S+)"\s+drop', lambda found: "limit " + limits[found.group(1)], text
            )
            return " ".join(text.split())

        def chain(name):
            return " ".join(filter(None, (statements(body) for body in chains[name])))

        def continuing(action):
            return (action + " continue").strip()

        rules = []
        sampled = None  # the match and rate of a sampling rule just seen
        for body in chains.get("filter", []):
            body = re.sub(r' comment "\S+"$', "", body)

            # Sampling is a rule of its own, ahead of the one that acts on
            # the same packets
            found = re.fullmatch("(.+?) " + SAMPLE, body)
            if found:
                sampled = (found.group(1), "sample " + limits[found.group(2)] + " ")
                continue
            prefix = ""
            if sampled:
                if not body.startswith(sampled[0] + " "):
                    raise AssertionError("sampling rule without its rule: " + sampled[0])
                prefix, sampled = sampled[1], None

            # A rule that does not stop evaluation and has alternatives:
            # they are in a chain of their own, each going to the actions
            found = re.fullmatch(r"jump (\S+)", body)
            if found:
                for alternative in chains[found.group(1)]:
                    match, actions = re.fullmatch(r"(.+) goto (\S+)", alternative).groups()
                    rules.append((match, continuing(chain(actions))))
                continue

            found = re.fullmatch(r'(.+?) (counter name "\S+".*)', body)
            if not found:
                raise AssertionError("unrecognised rule: " + body)
            match, rest = found.groups()

            # A rate-limited rule that stops: its chain drops what is over
            # the limit and accepts the rest. The accept is only spelled
            # out when something else (a marking) happens first.
            goto = re.fullmatch(r'counter name "\S+" goto (\S+)', rest)
            if goto:
                action = chain(goto.group(1))
                bare = re.fullmatch(r"(limit \S+(?: bytes/second)?) accept", action)
                rules.append((match, prefix + (bare.group(1) if bare else action)))
                continue

            # Written in the main chain: without a verdict at the end,
            # evaluation goes on with the next rule
            action = statements(rest)
            if action != "drop" and not action.endswith("accept"):
                action = continuing(action)
            rules.append((match, prefix + action))
        return rules

    def wait_ruleset(self, expected, what=None, timeout=15.0):
        """Wait until the ruleset is exactly `expected` (order matters)."""
        try:
            wait_for(lambda: self.ruleset() == list(expected), what or "the ruleset", timeout=timeout)
        except AssertionError as error:
            raise AssertionError(
                "%s\nexpected:\n  %s\nactual:\n  %s"
                % (error, "\n  ".join(map(str, expected)), "\n  ".join(map(str, self.ruleset())))
            ) from None

    def wait_rules(self, expected, what=None, timeout=15.0):
        """Wait until the ruleset holds exactly `expected`, in any order."""
        want = sorted(expected)
        try:
            wait_for(lambda: sorted(self.ruleset()) == want, what or "the ruleset", timeout=timeout)
        except AssertionError as error:
            raise AssertionError(
                "%s\nexpected:\n  %s\nactual:\n  %s"
                % (error, "\n  ".join(map(str, want)), "\n  ".join(map(str, sorted(self.ruleset()))))
            ) from None

    def stop(self):
        return self.process.stop()


class GoBGP:
    """gobgpd connecting to flowspecd, driven through the gobgp CLI."""

    def __init__(self, workdir, peer_port, local_as=PEER_AS, peer_as=LOCAL_AS,
                 graceful_restart=True, restart_time=120):
        self.workdir = workdir
        self.api_port = free_port()
        self.config_path = os.path.join(workdir, "gobgpd.toml")
        self.process = None
        gr = ""
        family_gr = ""
        if graceful_restart:
            gr = (
                "  [neighbors.graceful-restart.config]\n"
                "    enabled = true\n"
                "    restart-time = %d\n"
                "    notification-enabled = true\n" % restart_time
            )
            family_gr = "    [neighbors.afi-safis.mp-graceful-restart.config]\n      enabled = true\n"
        families = "".join(
            "  [[neighbors.afi-safis]]\n"
            "    [neighbors.afi-safis.config]\n"
            '      afi-safi-name = "%s"\n%s' % (name, family_gr)
            for name in ("ipv4-flowspec", "ipv6-flowspec")
        )
        with open(self.config_path, "w") as config:
            config.write(
                "[global.config]\n"
                "  as = %d\n"
                '  router-id = "10.0.0.2"\n'
                "  port = -1\n"  # do not listen: gobgpd connects to flowspecd
                "[[neighbors]]\n"
                "  [neighbors.config]\n"
                '    neighbor-address = "127.0.0.1"\n'
                "    peer-as = %d\n"
                "  [neighbors.transport.config]\n"
                "    remote-port = %d\n"
                "  [neighbors.timers.config]\n"
                "    connect-retry = 1\n"
                "%s%s" % (local_as, peer_as, peer_port, gr, families)
            )

    def start(self, restarting=False):
        """Start gobgpd; `restarting` passes -r, its graceful-restart flag."""
        argv = [GOBGPD, "-f", self.config_path, "--api-hosts", "127.0.0.1:%d" % self.api_port,
                "--log-level", "info"]
        if restarting:
            argv.append("-r")
        self.process = Process(argv, self.workdir, "gobgpd")
        wait_for(lambda: self.cli("neighbor", check=False).returncode == 0, "the gobgpd API")
        return self

    def cli(self, *args, check=True):
        result = subprocess.run(
            [GOBGP, "-p", str(self.api_port), *args], capture_output=True, text=True, timeout=20
        )
        if check and result.returncode != 0:
            raise AssertionError("gobgp %s failed: %s%s" % (" ".join(args), result.stdout, result.stderr))
        return result

    def add(self, family, rule):
        """Announce a rule, in gobgp's `match ... then ...` syntax."""
        self.cli("global", "rib", "-a", family, "add", *rule.split())

    def delete(self, family, match):
        self.cli("global", "rib", "-a", family, "del", *match.split())

    def established(self):
        return "Establ" in self.cli("neighbor", check=False).stdout

    def received(self, family):
        """Rules learned from flowspecd, as `(nlri, attributes)` text pairs."""
        output = self.cli("neighbor", "127.0.0.1", "adj-in", "-a", family, check=False).stdout
        rules = []
        for line in output.splitlines():
            found = re.search(r"(\[.*?\])\s+fictitious\s+(.*?)\s*\d\d:\d\d:\d\d\s+(\[.*\])\s*$", line)
            if found:
                nlri, as_path, attributes = found.groups()
                rules.append((nlri, as_path.strip(), attributes))
        return rules

    def kill(self):
        if self.process:
            self.process.kill()

    def stop(self):
        if self.process:
            self.process.stop()


class ExaBGP:
    """ExaBGP connecting to flowspecd, driven through its API process."""

    def __init__(self, workdir, peer_port, local_as=PEER_AS, peer_as=LOCAL_AS,
                 graceful_restart=120):
        self.workdir = workdir
        self.peer_port = peer_port
        self.commands_path = os.path.join(workdir, "exabgp.commands")
        self.events_path = os.path.join(workdir, "exabgp.events")
        self.config_path = os.path.join(workdir, "exabgp.conf")
        self.process = None
        open(self.commands_path, "w").close()
        open(self.events_path, "w").close()

        capability = "\t\troute-refresh;\n"
        if graceful_restart:
            capability += "\t\tgraceful-restart %d;\n" % graceful_restart
        with open(self.config_path, "w") as config:
            config.write(
                "process bridge {\n"
                "\trun %s %s %s %s;\n"
                "\tencoder json;\n"
                "}\n"
                "neighbor 127.0.0.1 {\n"
                "\trouter-id 10.0.0.2;\n"
                "\tlocal-address 127.0.0.1;\n"
                "\tlocal-as %d;\n"
                "\tpeer-as %d;\n"
                "\tgroup-updates false;\n"
                "\tfamily {\n\t\tipv4 flow;\n\t\tipv6 flow;\n\t}\n"
                "\tcapability {\n%s\t}\n"
                "\tapi {\n"
                "\t\tprocesses [ bridge ];\n"
                "\t\tneighbor-changes;\n"
                "\t\treceive {\n\t\t\tparsed;\n\t\t\tupdate;\n\t\t\tnotification;\n\t\t\trefresh;\n\t\t}\n"
                "\t}\n"
                "}\n"
                % (
                    sys.executable,
                    os.path.join(HERE, "exabgp_bridge.py"),
                    self.commands_path,
                    self.events_path,
                    local_as,
                    peer_as,
                    capability,
                )
            )

    def start(self):
        env = dict(os.environ)
        env.update({
            "exabgp.tcp.port": str(self.peer_port),
            "exabgp.tcp.bind": "",
            "exabgp.daemon.drop": "false",
            "exabgp.api.ack": "false",
            "exabgp.log.level": "INFO",
        })
        self.process = Process([EXABGP, "server", self.config_path], self.workdir, "exabgp", env=env)
        return self

    def command(self, line):
        with open(self.commands_path, "a") as commands:
            commands.write(line + "\n")

    def announce(self, match, then):
        """Announce a rule; `match` and `then` are `;`-separated statements."""
        self.command("announce flow route { match { %s; } then { %s; } }" % (match, then))

    def withdraw(self, match):
        self.command("withdraw flow route { match { %s; } }" % match)

    def events(self):
        events = []
        with open(self.events_path) as handle:
            for line in handle:
                try:
                    events.append(json.loads(line))
                except ValueError:
                    pass  # a line still being written
        return events

    def messages(self):
        """The `message` part of every UPDATE received from flowspecd."""
        return [
            event["neighbor"]["message"]
            for event in self.events()
            if event.get("type") == "update" and "message" in event.get("neighbor", {})
        ]

    def received(self):
        """Rules currently learned from flowspecd: `{nlri text: attributes}`."""
        rules = {}
        for message in self.messages():
            update = message.get("update", {})
            for routes in update.get("announce", {}).values():
                for nlris in routes.values():
                    for nlri in nlris:
                        rules[nlri["string"]] = update.get("attribute", {})
            for nlris in update.get("withdraw", {}).values():
                for nlri in nlris:
                    rules.pop(nlri["string"], None)
        return rules

    def announcements(self, nlri_text):
        """How many times flowspecd has announced this rule."""
        count = 0
        for message in self.messages():
            for routes in message.get("update", {}).get("announce", {}).values():
                for nlris in routes.values():
                    count += sum(1 for nlri in nlris if nlri["string"] == nlri_text)
        return count

    def end_of_rib(self):
        """Families flowspecd has sent End-of-RIB for."""
        return [
            (message["eor"]["afi"], message["eor"]["safi"])
            for message in self.messages()
            if "eor" in message
        ]

    def states(self):
        return [
            event["neighbor"]["state"]
            for event in self.events()
            if event.get("type") == "state"
        ]

    def kill(self):
        if self.process:
            self.process.kill()

    def stop(self):
        if self.process:
            self.process.stop()


class EndToEndTest(unittest.TestCase):
    """Base class: a scratch directory and cleanup of everything started."""

    def setUp(self):
        if not os.access(FLOWSPECD, os.X_OK):
            self.skipTest("flowspecd is not built at %s (run `cargo build`)" % FLOWSPECD)
        self.workdir = tempfile.mkdtemp(prefix="flowspecd-e2e-")
        self.started = []
        self.addCleanup(self._cleanup)

    def _cleanup(self):
        failed = any(error for _, error in getattr(self._outcome, "errors", []) if error) or (
            hasattr(self._outcome, "result") and (
                any(test is self for test, _ in self._outcome.result.failures + self._outcome.result.errors)
            )
        )
        for thing in reversed(self.started):
            try:
                thing.stop()
            except Exception:  # cleanup must not hide the test's own failure
                pass
        if failed or os.environ.get("E2E_KEEP"):
            sys.stderr.write("\n  logs kept in %s\n" % self.workdir)
        else:
            shutil.rmtree(self.workdir, ignore_errors=True)

    def start(self, thing):
        self.started.append(thing)
        return thing

    def flowspecd(self, *extra, **kwargs):
        return self.start(Flowspecd(self.workdir, *extra, **kwargs))
