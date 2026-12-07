# 🛡️ Failed Login Detector

A Python tool that finds brute-force login attacks in log files. It has a command-line version and a Streamlit web dashboard.

## Demo
Download and watch the 60-second demo: [DemoVideo.mp4](DemoVideo.mp4) 

## Screenshots
<img width="1282" height="329" alt="screenshot3_flagged_ips" src="https://github.com/user-attachments/assets/2ea49bc2-ca25-4e0d-a776-55dc0c9d73fd" />
<img width="1291" height="444" alt="screenshot2_chart1" src="https://github.com/user-attachments/assets/94aa744f-d64a-452c-924e-f746f4527796" />
<img width="1594" height="465" alt="screenshot1_summary1" src="https://github.com/user-attachments/assets/2c818d55-d34d-40ce-afc6-7850f5a2e98f" />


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
