# SSH Log Analyzer and Brute-Force Detector

A simple Python CLI tool that parses Linux SSH authentication logs (auth.log) to automatically detect potential brute-force attacks.

## Features
- Parses SSH log files using regular expressions
- Counts failed login attempts per source IP address
- Flags IP addresses that meet or exceed a configurable threshold 

## Usage
bash
python3 analyzer.py

# Sample output
SSH LOG SECURITY REPORT:
Analyzed file: sample_auth.log
Threshold: 3 failed attempts

ALERT 203.0.113.45 -> 5 failed attempts
ALERT 198.51.100.12 -> 3 failed attempts

# What I learned
- Structure of Linux SSH logs (auth.log)
- Extracting IP addresses with Python regular expressions
- Basic brute-force detection logic and why thresholds matter

# Limitations/Future ideas
- Does not yet account for time windows (e.g. 3 failed attempts in 1 minute vs 1 day)
- Only matches IPv4 addresses (no IPv6 support yet)

