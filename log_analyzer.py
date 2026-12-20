#!/usr/bin/env python3
"""Find brute-force login attacks in Linux SSH authentication logs."""

import argparse
import json
import re
import sys
from collections import Counter, deque
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta

# Only lines written by sshd itself are matched: the program name must follow
# the timestamp and host name, so text quoted by another program is ignored.
LINE = re.compile(
    r"^(?P<time>[A-Z][a-z]{2} +\d{1,2} \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+) "
    r"\S+ sshd(?:-session)?(?:\[\d+\])?: (?P<message>.*)$"
)
REPEATED = re.compile(r"^message repeated (\d+) times: \[ ?(.*?)\]$")
# The user name is chosen by the attacker and may contain " from 1.2.3.4".
# Anchoring the address to the end of the line stops it faking the source.
LOGIN = re.compile(
    r"^(?P<result>Failed|Accepted) (?P<method>\S+) for (?:invalid user )?"
    r"(?P<user>.*) from (?P<ip>\S+) port \d+ ssh2(?:: .*)?$"
)


@dataclass(frozen=True)
class Event:
    time: datetime
    ip: str
    user: str
    success: bool


@dataclass(frozen=True)
class Alert:
    severity: str
    kind: str
    ip: str
    time: str
    detail: str


def parse(lines, year):
    """Turn log lines into login events, skipping everything else."""
    events = []
    previous = None
    for line in lines:
        found = LINE.match(line.rstrip("\r\n"))
        if not found:
            continue
        message, count = found["message"], 1
        repeated = REPEATED.match(message)
        if repeated:
            count, message = int(repeated[1]), repeated[2]
        login = LOGIN.match(message)
        if not login:
            continue
        stamp = found["time"]
        try:
            if stamp[0].isdigit():
                # Time zones are dropped: one log file comes from one machine.
                time = datetime.fromisoformat(stamp[:19])
            else:
                # Classic syslog has no year, so December to January adds one.
                time = datetime.strptime(f"{year} {stamp}", "%Y %b %d %H:%M:%S")
                if previous and previous - time > timedelta(days=180):
                    year += 1
                    time = time.replace(year=year)
        except ValueError:
            continue
        previous = time
        event = Event(time, login["ip"], login["user"], login["result"] == "Accepted")
        events.extend([event] * count)
    return events


def detect(events, threshold=5, spray_users=4, window_minutes=10):
    """Return alerts, most severe first. Each kind is reported once per address."""
    window = timedelta(minutes=window_minutes)
    failures = {}  # address -> recent failed events
    alerts = {}  # (kind, address) -> Alert

    def add(severity, kind, event, detail):
        alerts.setdefault(
            (kind, event.ip),
            Alert(severity, kind, event.ip, event.time.isoformat(" "), detail),
        )

    for event in sorted(events, key=lambda e: e.time):
        recent = failures.setdefault(event.ip, deque())
        while recent and event.time - recent[0].time > window:
            recent.popleft()

        if event.success:
            if len(recent) >= threshold:
                add("CRITICAL", "login-after-brute-force", event,
                    f"'{clean(event.user)}' logged in after {len(recent)} failures")
            continue

        recent.append(event)
        if len(recent) >= threshold:
            add("HIGH", "brute-force", event,
                f"{len(recent)} failed logins within {window_minutes} minutes")
        # Counting names is only needed until the address has been reported.
        if ("password-spray", event.ip) not in alerts:
            users = {e.user for e in recent}
            if len(users) >= spray_users:
                add("HIGH", "password-spray", event,
                    f"{len(users)} different user names tried")

    order = {"CRITICAL": 0, "HIGH": 1}
    return sorted(alerts.values(), key=lambda a: (order[a.severity], a.time))


def clean(text):
    """Make attacker-supplied text safe to print in a terminal."""
    return "".join(c if c.isprintable() else "?" for c in text)


def report(events, alerts):
    failed = [e for e in events if not e.success]
    lines = [f"Login events: {len(events)}  (failed: {len(failed)})", ""]
    if alerts:
        lines.append(f"Alerts: {len(alerts)}")
        for a in alerts:
            lines.append(f"  [{a.severity}] {a.kind}  {clean(a.ip)}  at {a.time}")
            lines.append(f"      {a.detail}")
    else:
        lines.append("No alerts.")
    if failed:
        lines += ["", "Most failed logins by address:"]
        for ip, count in Counter(e.ip for e in failed).most_common(5):
            lines.append(f"  {clean(ip):<20} {count}")
    return "\n".join(lines)


def positive(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return number


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("logfile", help="path to auth.log or a similar file")
    parser.add_argument("--threshold", type=positive, default=5,
                        help="failures that count as brute force (default: 5)")
    parser.add_argument("--spray-users", type=positive, default=4,
                        help="user names that count as spraying (default: 4)")
    parser.add_argument("--window", type=positive, default=10,
                        help="time window in minutes (default: 10)")
    parser.add_argument("--year", type=int, default=datetime.now().year,
                        help="year of the first line, for logs without one")
    parser.add_argument("--json", action="store_true", help="print JSON")
    args = parser.parse_args(argv)

    try:
        with open(args.logfile, encoding="utf-8", errors="replace") as handle:
            events = parse(handle, args.year)
    except OSError as error:
        print(f"Cannot read {args.logfile}: {error.strerror}", file=sys.stderr)
        return 2
    if not events:
        print("No SSH login events found. Is this an SSH authentication log?",
              file=sys.stderr)
        return 2

    alerts = detect(events, args.threshold, args.spray_users, args.window)
    if args.json:
        print(json.dumps([asdict(a) for a in alerts], indent=2))
    else:
        print(report(events, alerts))
    return 1 if alerts else 0


if __name__ == "__main__":
    sys.exit(main())
