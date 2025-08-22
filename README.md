Windows Event Log Security Monitor

This Python script monitors Windows Security Event Logs for suspicious login activity. It can detect brute-force login attempts and login attempts from default accounts or unauthorized IP addresses.

Features

Detects failed login attempts (Event ID 4625) and counts per user.

Detects successful login attempts (Event ID 4624) from default accounts.

Detects successful login attempts from unauthorized source IPs.

Handles missing or incomplete event data gracefully.

Requirements

Windows OS

Python 3.x

pywin32 module (pip install pywin32)

Setup

Clone or download the repository.

Create a defaults.txt file containing default account usernames, one per line.

Create an allowlist.txt file containing allowed source IP addresses, one per line.

Example:

defaults.txt

Administrator
Guest


allowlist.txt

192.168.1.10
10.0.0.5

Usage

Run the script using Python:

python event_monitor.py


It will output:

Users with failed login attempts and their counts.

Default accounts that attempted to log in.

Unauthorized login attempts from unknown IP addresses.

Notes

The script reads Security logs from the local machine. For remote servers, update the server variable.

Event log fields may vary between Windows versions. If errors occur, check StringInserts indices.

License

This project is open-source for personal or educational use.
