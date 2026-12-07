#!/usr/bin/env python3
"""Failed-login detector - Week 3: multiple log formats, error handling, exports."""
import argparse
import csv
import json
import re
import sys
from collections import defaultdict
from dataclasses import dataclass, asdict
from datetime import datetime, timedelta
from pathlib import Path

THRESHOLD = 5                   # failures ...
WINDOW = timedelta(minutes=2)   # ... inside this window = alert
SPRAY_USERS = 3                 # different usernames from one IP in the window


class ParseError(ValueError):
    """Raised when a line cannot be read in the chosen format."""


@dataclass
class Event:
    time: datetime
    ip: str
    user: str


@dataclass
class Alert:
    time: str
    ip: str
    user: str
    count: int
    rule: str


# ---------------------------------------------------------------- parsers
# A parser returns an Event for a failed login, None for a line that is
# fine but not a failed login, or raises ParseError for an unreadable line.

# Groups: 1=timestamp, 2=status, 3=user, 4=ip
SIMPLE_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+(FAILED|SUCCESS)"
    r"\s+user=(\S+)\s+ip=(\S+)$"
)


def parse_simple(line, year):
    """2026-12-06 10:15:32 FAILED user=admin ip=203.0.113.10
    (Replace with your Week 2 parser if your format differs.)"""
    m = SIMPLE_RE.match(line)
    if not m:
        raise ParseError("does not match simple format")
    if m.group(2) != "FAILED":
        return None
    try:
        ts = datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S")
    except ValueError as exc:
        raise ParseError(f"bad timestamp: {exc}")
    return Event(ts, m.group(4), m.group(3))


# Groups: 1=month, 2=day, 3=clock, 4=message
AUTH_PREFIX_RE = re.compile(
    r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})"
    r"\s+\S+\s+[\w\-/.]+(?:\[\d+\])?:\s+(.*)$"
)
# Groups: 1=user, 2=ip
AUTH_FAILED_RE = re.compile(
    r"Failed (?:password|publickey) for (?:invalid user )?(\S+) "
    r"from ([0-9a-fA-F:.]+) port \d+"
)


def parse_authlog(line, year):
    """Dec  6 10:15:32 vm sshd[1234]: Failed password for admin from 203.0.113.10 port 4242 ssh2"""
    m = AUTH_PREFIX_RE.match(line)
    if not m:
        raise ParseError("does not look like a syslog/auth.log line")
    f = AUTH_FAILED_RE.search(m.group(4))
    if not f:
        return None  # valid line, just not a failed login
    try:
        ts = datetime.strptime(
            f"{year} {m.group(1)} {int(m.group(2))} {m.group(3)}",
            "%Y %b %d %H:%M:%S")
    except ValueError as exc:
        raise ParseError(f"bad timestamp: {exc}")
    return Event(ts, f.group(2), f.group(1))


PARSERS = {"simple": parse_simple, "authlog": parse_authlog}


# ------------------------------------------------------------ file reading
def read_events(path, fmt, year, max_bad_shown=5):
    """Return (events, stats). Raises clear errors for bad files."""
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"file not found: {path}")
    if p.is_dir():
        raise IsADirectoryError(f"{path} is a directory, not a log file")
    if p.stat().st_size == 0:
        raise ValueError(f"{path} is empty - nothing to analyse")

    parser = PARSERS[fmt]
    events = []
    stats = {"lines": 0, "failed": 0, "skipped": 0}
    shown = 0
    # errors="replace" so odd bytes never crash the run
    with p.open("r", encoding="utf-8", errors="replace") as fh:
        for n, raw in enumerate(fh, 1):
            line = raw.strip()
            if not line:
                continue
            stats["lines"] += 1
            try:
                ev = parser(line, year)
            except ParseError as exc:
                stats["skipped"] += 1
                if max_bad_shown > shown:
                    print(f"warning: line {n} skipped ({exc}): {line[:60]}",
                          file=sys.stderr)
                    shown += 1
                continue
            if ev:
                events.append(ev)
                stats["failed"] += 1
    if stats["lines"] == 0:
        raise ValueError(f"{path} has no readable lines (only blank lines)")
    if stats["skipped"] > shown:
        print(f"warning: ...and {stats['skipped'] - shown} more unreadable lines",
              file=sys.stderr)
    if stats["skipped"] == stats["lines"]:
        raise ValueError(f"no line matched format '{fmt}' - try a different --format")
    return events, stats


# -------------------------------------------------------------- detection
def detect(events):
    alerts = []
    by_ip = defaultdict(list)
    for e in sorted(events, key=lambda e: e.time):
        by_ip[e.ip].append(e)

    for ip, evs in by_ip.items():
        # Rule 1: BRUTE_FORCE - THRESHOLD or more failures inside WINDOW
        start = 0
        for i in range(len(evs)):
            while evs[i].time - evs[start].time > WINDOW:
                start += 1
            group = evs[start:i + 1]
            if len(group) >= THRESHOLD:
                users = sorted({g.user for g in group})
                alerts.append(Alert(group[0].time.isoformat(sep=" "), ip,
                                    ",".join(users), len(group), "BRUTE_FORCE"))
                start = i + 1  # use up these events so we do not alert twice

        # Rule 2: PASSWORD_SPRAY - many different usernames from one IP
        start = 0
        flagged = False
        for i in range(len(evs)):
            while evs[i].time - evs[start].time > WINDOW:
                start += 1
            group = evs[start:i + 1]
            users = sorted({g.user for g in group})
            if len(users) >= SPRAY_USERS and not flagged:
                alerts.append(Alert(group[0].time.isoformat(sep=" "), ip,
                                    ",".join(users), len(group), "PASSWORD_SPRAY"))
                flagged = True
    return sorted(alerts, key=lambda a: (a.time, a.ip))


# ---------------------------------------------------------------- output
def export(alerts, outdir):
    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    fields = ["time", "ip", "user", "count", "rule"]
    with (out / "alerts.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        w.writerows(asdict(a) for a in alerts)
    with (out / "alerts.json").open("w", encoding="utf-8") as fh:
        json.dump([asdict(a) for a in alerts], fh, indent=2)
    return out / "alerts.csv", out / "alerts.json"


def print_table(alerts):
    headers = ["TIME", "IP", "USER(S)", "COUNT", "RULE"]
    rows = [[a.time, a.ip, a.user, str(a.count), a.rule] for a in alerts]
    widths = [max(len(h), *(len(r[i]) for r in rows)) for i, h in enumerate(headers)]
    line = "+" + "+".join("-" * (w + 2) for w in widths) + "+"

    def fmt(cells):
        return "| " + " | ".join(c.ljust(w) for c, w in zip(cells, widths)) + " |"

    print(line)
    print(fmt(headers))
    print(line)
    for r in rows:
        print(fmt(r))
    print(line)


def print_summary(alerts, stats, fmt):
    print(f"\nFormat: {fmt} | lines read: {stats['lines']} | failed logins: "
          f"{stats['failed']} | unreadable: {stats['skipped']}")
    if not alerts:
        print("No alerts triggered.")
        return
    print(f"\n{len(alerts)} alert(s):\n")
    print_table(alerts)
    ips = defaultdict(int)
    for a in alerts:
        ips[a.ip] = max(ips[a.ip], a.count)
    top = sorted(ips.items(), key=lambda kv: -kv[1])[:5]
    print("\nTop offending IPs: " + ", ".join(f"{ip} ({n})" for ip, n in top))


# ------------------------------------------------------------------ main
def main(argv=None):
    ap = argparse.ArgumentParser(description="Detect brute-force / spray attempts in login logs.")
    ap.add_argument("logfile")
    ap.add_argument("--format", choices=sorted(PARSERS), default="simple",
                    help="log format (default: simple)")
    ap.add_argument("--year", type=int, default=datetime.now().year,
                    help="year to assume for auth.log lines, which have none")
    ap.add_argument("--outdir", default=".", help="where to write alerts.csv/json")
    args = ap.parse_args(argv)

    try:
        events, stats = read_events(args.logfile, args.format, args.year)
    except FileNotFoundError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    except PermissionError:
        print(f"error: no permission to read {args.logfile}", file=sys.stderr)
        return 2
    except (IsADirectoryError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    except OSError as e:
        print(f"error: could not read {args.logfile}: {e}", file=sys.stderr)
        return 2

    alerts = detect(events)
    try:
        csv_path, json_path = export(alerts, args.outdir)
    except OSError as e:
        print(f"error: could not write output files: {e}", file=sys.stderr)
        return 2

    print_summary(alerts, stats, args.format)
    print(f"\nSaved: {csv_path}  {json_path}")
    return 1 if alerts else 0


if __name__ == "__main__":
    sys.exit(main())