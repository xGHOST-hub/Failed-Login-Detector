# 🛡️ Failed Login Detector

A Python tool that finds brute-force login attacks in log files. It has a command-line version and a Streamlit web dashboard.

## Demo
Download and watch the 60-second demo: [DemoVideo.mp4](DemoVideo.mp4) 

## Screenshots
![Summary](screenshots/screenshot1_summary1.png)
![Failed logins chart](screenshots/screenshot2_chart1.png)
![Flagged IPs](screenshots/screenshot3_flagged_ips.png)

## Features
- Reads login logs and counts total logins and failures
- Flags any IP with 5 or more failed logins within 2 minutes
- Shows if an attacker logged in successfully after failing
- Web dashboard with summary numbers, a chart and a table of flagged IPs
- Download the alerts as a CSV file
- Automated tests with pytest

## Setup
1. Install Python 3.10 or newer.
2. Download this project from GitHub.
3. Install the packages:
```
python -m pip install -r requirements.txt
```

## How to run the dashboard
```
python -m streamlit run app.py
```
Then click **Browse files** and upload `samples/sample_auth.log`.

## Screenshots
![Dashboard](screenshots/dashboard.png)
![Flagged IPs](screenshots/alerts.png)

## Example result
In the sample log, IP `198.51.100.23` failed 7 times in under a minute and then logged in successfully. This is a typical brute-force attack. See [INCIDENT.md](INCIDENT.md) for the full explanation.

## Ethical note
This tool is only for defending systems. Use it only on logs you own or have permission to analyse. The sample data is fake and uses reserved example IP addresses. Do not use this project to attack or spy on anyone.

## Limitations
This detects simple attacks only. Slow attacks, or attacks spread over many IPs, may be missed.
