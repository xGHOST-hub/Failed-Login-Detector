# Failed Login Detector

A small Python tool that reads an authentication log, finds failed logins,
and flags IP addresses that look like brute-force attacks.

## What it does
- Parses log lines and converts timestamps to `datetime` objects
- Counts failed logins per IP and shows the top 5
- Flags any IP with 5 or more failures within 2 minutes (sliding window)
- Threshold and time window are configurable at the top of `log_analyzer.py`
- Includes pytest tests for cases that should and should not be flagged

## Log format
```
2026-12-06 10:01:10 Failed login from 10.0.0.9 user=root
```

## How to run
```
python log_analyzer.py
```

## Sample output
```
Top 5 IPs by failed logins:
  10.0.0.9 6
  172.16.0.4 2
  192.168.1.5 1

Flagged IPs (5+ failures within 2 minutes):
  [!] 10.0.0.9
```

## Run the tests
```
pip install pytest
pytest -v
```

## Configuration
Edit these at the top of `log_analyzer.py`:
```python
THRESHOLD = 5
WINDOW = timedelta(minutes=2)
```