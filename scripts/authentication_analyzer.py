"""
SOC & SIEM Security Monitoring Lab
Authentication Security Analyzer
Author: Royce H. Potts IV

Purpose:
Analyze synthetic authentication events and identify
potential security threats for further investigation.
"""

import csv
from collections import Counter, defaultdict
from pathlib import Path
from datetime import datetime, timedelta


DATA_FILE = (
    Path(__file__).resolve().parent.parent
    / "data"
    / "authentication_events.csv"
)

FAILURE_THRESHOLD = 5
SPRAY_THRESHOLD = 3
DETECTION_WINDOW = timedelta(minutes=10)


def load_events():
    """Load authentication events from the CSV dataset."""

    with DATA_FILE.open(
        "r", encoding="utf-8-sig", newline=""
    ) as file:
        events = list(csv.DictReader(file))

    for event in events:
        event["time"] = datetime.fromisoformat(
            event["timestamp"].replace("Z", "+00:00")
        )

    return sorted(events, key=lambda event: event["time"])


def analyze_events(events):
    """Analyze authentication activity."""

    successful = 0
    failed = 0
    failed_ips = Counter()
    recent_failures = defaultdict(list)
    source_failures = defaultdict(list)
    alerts = set()

    for event in events:

        username = event["username"]
        source_ip = event["source_ip"]
        status = event["status"].strip().lower()
        timestamp = event["time"]

        key = (source_ip, username)
        cutoff = timestamp - DETECTION_WINDOW

        recent_failures[key] = [
            time for time in recent_failures[key]
            if time >= cutoff
        ]

        source_failures[source_ip] = [
            (time, user)
            for time, user in source_failures[source_ip]
            if time >= cutoff
        ]

        if status == "failure":

            failed += 1
            failed_ips[source_ip] += 1

            recent_failures[key].append(timestamp)
            source_failures[source_ip].append(
                (timestamp, username)
            )

            if len(recent_failures[key]) >= FAILURE_THRESHOLD:
                alerts.add(
                    f"HIGH | Potential brute-force activity | "
                    f"IP: {source_ip} | User: {username}"
                )

            targeted_users = {
                user for _, user
                in source_failures[source_ip]
            }

            if len(targeted_users) >= SPRAY_THRESHOLD:
                alerts.add(
                    f"MEDIUM | Possible password spraying | "
                    f"IP: {source_ip}"
                )

        elif status == "success":

            successful += 1

            if len(recent_failures[key]) >= 3:
                alerts.add(
                    f"HIGH | Successful login after repeated failures | "
                    f"IP: {source_ip} | User: {username}"
                )

            recent_failures[key].clear()

    print("=" * 65)
    print("SOC AUTHENTICATION SECURITY ANALYSIS")
    print("=" * 65)

    print(f"Total events: {len(events)}")
    print(f"Successful logins: {successful}")
    print(f"Failed logins: {failed}")
    print(f"Unique security alerts: {len(alerts)}")

    print("\nFAILED LOGIN ACTIVITY BY SOURCE IP")
    print("-" * 65)

    for ip, count in failed_ips.most_common():
        print(f"{ip}: {count} failed attempts")

    print("\nSECURITY ALERTS")
    print("-" * 65)

    if alerts:
        for alert in sorted(alerts):
            print(alert)
    else:
        print("No alerts triggered by the configured rules.")

    print("\nRECOMMENDED SECURITY ACTIONS")
    print("-" * 65)

    print("1. Investigate flagged authentication activity.")
    print("2. Review affected user accounts.")
    print("3. Correlate findings with additional security logs.")
    print("4. Review multi-factor authentication controls.")
    print("5. Document findings and remediation recommendations.")

    print("\nAnalysis complete.")


def main():
    try:
        events = load_events()
        analyze_events(events)

    except (OSError, KeyError, ValueError) as error:
        print(f"Analysis error: {error}")
        raise SystemExit(1)


if __name__ == "__main__":
    main()
