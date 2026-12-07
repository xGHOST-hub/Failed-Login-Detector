Main project file: detector.py (other files are from an earlier task)

# Failed Login Detector

A Python tool that reads login logs and finds brute-force and password spray attempts.

## Features

- Reads two log formats and you choose one with `--format`
- Flags attackers with two rules
- Shows a summary table in the terminal
- Saves alerts to alerts.csv and alerts.json
- Gives clear error messages for bad files

## Log formats

- `simple`: 2026-12-06 10:15:32 FAILED user=admin ip=203.0.113.10
- `authlog`: Linux auth.log lines from sshd

## Usage

    python detector.py samples/auth_sample.log --format authlog --year 2026
    python detector.py samples/simple_sample.log --format simple

## Rules

- BRUTE_FORCE: 5 or more failed logins from one IP within 2 minutes
- PASSWORD_SPRAY: 3 or more different usernames from one IP within 2 minutes

## Output

- A summary table in the terminal
- alerts.csv and alerts.json with time, ip, user, count and rule

## Error handling

- A missing file, empty file, folder instead of file, or no permission gives a clear error message
- Lines that cannot be read are skipped with a warning and counted
- A wrong --format gives a hint to try a different one

## Sample data

All IPs and usernames in the samples folder are fake.
