# Splunk SIEM Authentication Detection Queries

**Author:** Royce H. Potts IV

**Certification:** CompTIA Security+ CE

**Project:** SOC & SIEM Security Monitoring Lab

**Status:** Developed - Pending Splunk Validation

## 1. Overview

This document contains Splunk Search Processing Language
(SPL) queries designed to support security monitoring,
authentication log analysis, threat detection, security
alert prioritization, and incident investigation.

All queries are intended for a controlled cybersecurity
laboratory using synthetic authentication event data.

## 2. Data Source and Configuration

Dataset: authentication_events.csv

Proposed Splunk index: soc_lab

Proposed sourcetype: authentication_events

Expected normalized fields:

- timestamp
- username
- source_ip
- status

Field names and status values must be verified against
the CSV dataset during Splunk ingestion.

The following queries assume status values of
"success" and "failure".

## 3. Authentication Event Overview

Purpose: Display all authentication security events.

```spl
index=soc_lab sourcetype=authentication_events
| table _time username source_ip status
| sort 0 - _time
```

## 4. Authentication Statistics

Purpose: Calculate total authentication events and
successful and failed login attempts.

```spl
index=soc_lab sourcetype=authentication_events
| eval status=lower(status)
| stats count AS total_events
    count(eval(status="success")) AS successful_logins
    count(eval(status="failure")) AS failed_logins
| eval failure_percentage=round(
    failed_logins/total_events*100,2)
```

Expected laboratory results:

- Total events: 25
- Successful logins: 8
- Failed logins: 17
- Failure percentage: 68%

## 5. Failed Authentication Detection

Purpose: Identify failed authentication attempts
and their associated source IP addresses.

```spl
index=soc_lab sourcetype=authentication_events
| eval status=lower(status)
| where status="failure"
| stats count AS failed_attempts BY source_ip
| sort - failed_attempts
```

## 6. Potential Brute-Force Detection

Purpose: Identify source IP addresses generating
five or more failed authentication attempts against
the same account during a five-minute interval.

```spl
index=soc_lab sourcetype=authentication_events
| eval status=lower(status)
| where status="failure"
| bin _time span=5m
| stats count AS failed_attempts
    BY _time source_ip username
| where failed_attempts >= 5
| eval severity="HIGH"
| eval alert="Potential Brute-Force Activity"
```

MITRE ATT&CK: T1110.001 - Password Guessing

## 7. Possible Password Spraying Detection

Purpose: Identify source IP addresses generating
failed authentication attempts across multiple accounts.

```spl
index=soc_lab sourcetype=authentication_events
| eval status=lower(status)
| where status="failure"
| bin _time span=5m
| stats count AS failed_attempts
    dc(username) AS targeted_accounts
    values(username) AS accounts
    BY _time source_ip
| where failed_attempts >= 5
    AND targeted_accounts >= 3
| eval severity="MEDIUM"
| eval alert="Possible Password Spraying"
```

MITRE ATT&CK: T1110.003 - Password Spraying

## 8. Successful Login After Repeated Failures

Purpose: Identify successful authentication events
following at least five failures from the same
source IP address against the same account within
five minutes.

```spl
index=soc_lab sourcetype=authentication_events
| eval status=lower(status)
| sort 0 _time
| streamstats current=f time_window=5m
    count(eval(status="failure")) AS prior_failures
    BY source_ip username
| where status="success" AND prior_failures >= 5
| eval severity="HIGH"
| eval alert="Successful Login After Repeated Failures"
| table _time source_ip username prior_failures severity alert
```

Potential MITRE ATT&CK mapping: T1078 - Valid Accounts

This activity requires investigation and does not
independently establish account compromise.

## 9. Suspicious Source IP Activity

Purpose: Identify source IP addresses associated
with repeated authentication failures.

```spl
index=soc_lab sourcetype=authentication_events
| eval status=lower(status)
| stats count AS total_events
    count(eval(status="failure")) AS failed_attempts
    count(eval(status="success")) AS successful_logins
    dc(username) AS unique_accounts
    BY source_ip
| where failed_attempts >= 5
| sort - failed_attempts
```

## 10. Security Alert Prioritization

Purpose: Assign preliminary investigation priorities
based on authentication failure counts.

```spl
index=soc_lab sourcetype=authentication_events
| eval status=lower(status)
| where status="failure"
| stats count AS failed_attempts
    dc(username) AS targeted_accounts
    BY source_ip
| eval severity=case(
    failed_attempts>=5 AND targeted_accounts>=3,"MEDIUM",
    failed_attempts>=5,"HIGH",
    failed_attempts>=3,"MEDIUM",
    true(),"LOW")
| table source_ip failed_attempts targeted_accounts severity
| sort - failed_attempts
```

Severity assignments are illustrative laboratory
rules and require additional contextual assessment.

## 11. Security Monitoring Dashboard Metrics

Planned dashboard components:

- Total authentication events
- Successful login count
- Failed login count
- Authentication failure percentage
- Failed authentication attempts by source IP
- Potential brute-force alerts
- Possible password spraying alerts
- Suspicious successful authentication events
- Security alert severity distribution

## 12. Detection Validation

The Python authentication analyzer previously
processed 25 synthetic authentication events
and generated four security alerts.

Splunk validation will include:

- Importing the synthetic authentication dataset
- Verifying field extraction and timestamps
- Executing SPL detection queries
- Comparing results with Python analysis
- Investigating differences in detection logic
- Reviewing false positives
- Capturing execution screenshots
- Documenting detection limitations

## 13. Supporting Evidence

- [Authentication Dataset](../data/authentication_events.csv)
- [Python Authentication Analyzer](../scripts/authentication_analyzer.py)
- [Incident Investigation Report](../reports/authentication_incident_report.md)
- [Python Execution Results](../screenshots/authentication_analysis_results.png)

## 14. Project Status

- Python authentication analysis: Completed
- Automated GitHub Actions execution: Completed
- Incident investigation report: Completed
- SPL query development: Drafted
- Splunk data ingestion: Pending
- SPL query execution: Pending
- Detection validation: Pending
- SIEM dashboard development: Pending

## 15. Data Privacy and Ethical Use

All detection queries are intended for authorized
cybersecurity monitoring and educational laboratory
exercises.

No confidential information, production credentials,
or unauthorized systems are involved.

---

**Prepared by:** Royce H. Potts IV

**Certification:** CompTIA Security+ CE

**Project:** SOC & SIEM Security Monitoring Lab

**Purpose:** Cybersecurity Professional Portfolio
