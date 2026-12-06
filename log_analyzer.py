import re
from collections import Counter
from datetime import datetime, timedelta

# Settings (you can change these later)
THRESHOLD = 5
WINDOW = timedelta(minutes=2)

LINE_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+"
    r"(?P<event>Failed|Successful)\s+login\s+from\s+"
    r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)


def parse_line(line):
    m = LINE_RE.match(line.strip())
    if not m or m["event"] != "Failed":
        return None
    time = datetime.strptime(m["ts"], "%Y-%m-%d %H:%M:%S")
    return time, m["ip"]


def collect_failures(path):
    failures = {}
    with open(path) as f:
        for line in f:
            result = parse_line(line)
            if result:
                time, ip = result
                if ip not in failures:
                    failures[ip] = []
                failures[ip].append(time)
    return failures


def top_ips(failures, n=5):
    counts = Counter()
    for ip, times in failures.items():
        counts[ip] = len(times)
    return counts.most_common(n)


def is_bruteforce(times, threshold=THRESHOLD, window=WINDOW):
    times = sorted(times)
    for i in range(len(times) - threshold + 1):
        if times[i + threshold - 1] - times[i] <= window:
            return True
    return False


def main():
    failures = collect_failures("sample.log")

    print("Top 5 IPs by failed logins:")
    for ip, count in top_ips(failures):
        print(" ", ip, count)

    print()
    print("Flagged IPs (5+ failures within 2 minutes):")
    for ip, times in failures.items():
        if is_bruteforce(times):
            print("  [!]", ip)


if __name__ == "__main__":
    main()