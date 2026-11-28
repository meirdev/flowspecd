#!/usr/bin/env python3
"""API process for ExaBGP, used by the end-to-end tests.

ExaBGP runs this as a child process: every line it prints is an ExaBGP API
command, and every line ExaBGP writes to its stdin is an event encoded as
JSON. The tests cannot talk to those pipes directly, so this bridges them to
two files:

    exabgp_bridge.py COMMANDS EVENTS

Lines appended to COMMANDS are forwarded to ExaBGP; every event is appended to
EVENTS.
"""

import os
import sys
import threading
import time


def forward_commands(path):
    position = 0
    while True:
        try:
            with open(path) as commands:
                commands.seek(position)
                chunk = commands.read()
        except FileNotFoundError:
            chunk = ""
        # Only complete lines; a writer may be half way through one
        complete = chunk.rfind("\n") + 1
        if complete:
            sys.stdout.write(chunk[:complete])
            sys.stdout.flush()
            position += len(chunk[:complete].encode())
        time.sleep(0.05)


def main():
    commands_path, events_path = sys.argv[1], sys.argv[2]
    threading.Thread(target=forward_commands, args=(commands_path,), daemon=True).start()

    with open(events_path, "a") as events:
        # ExaBGP closes stdin when it exits
        while os.getppid() != 1:
            line = sys.stdin.readline()
            if not line:
                break
            events.write(line)
            events.flush()


if __name__ == "__main__":
    main()
