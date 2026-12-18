# SOC & SIEM Security Monitoring Lab

**Author:** Royce H. Potts IV

**Certification:** CompTIA Security+ CE

**Project Status:** Core Splunk SIEM Detection Queries Successfully Validated

## Project Overview

This cybersecurity portfolio project focuses on Security
Operations Center (SOC) fundamentals, SIEM monitoring,
security log analysis, threat detection, alert investigation,
and incident response.

The lab is designed to demonstrate practical cybersecurity
skills through simulated security events in a controlled
environment.

## Project Objectives

- Analyze authentication and security event logs.
- Identify suspicious login activity.
- Investigate potential brute-force attacks.
- Develop SIEM detection queries.
- Correlate security events.
- Classify security alerts by severity.
- Document incident response procedures.
- Develop security investigation reports.
- Recommend appropriate security controls.

## Tools and Technologies

| Technology | Intended Application |
| --- | --- |
| Splunk | SIEM monitoring and event analysis |
| Python | Security automation and log analysis |
| Wireshark | Network traffic analysis |
| Windows | Security event monitoring |
| Linux | System and authentication logs |
| GitHub | Documentation and version control |
| AI-assisted tools | Research and analytical assistance |

## Planned Security Scenarios

1. Multiple failed login attempts
2. Suspicious successful authentication
3. Unauthorized access attempts
4. Suspicious network activity
5. Potential malware indicators
6. Security alert investigation
7. Incident response and remediation

## Planned Repository Structure

- data/ - Simulated security event logs
- scripts/ - Python security automation scripts
- queries/ - Splunk detection queries
- screenshots/ - Lab execution evidence
- reports/ - Security investigation reports
- documentation/ - Lab setup and procedures

## Skills Developed

- Security Operations Center (SOC) fundamentals
- Security Information and Event Management (SIEM)
- Threat detection and analysis
- Security event correlation
- Incident response
- Security log analysis
- Python automation
- Technical documentation
- Risk assessment

## Project Deliverables

- Simulated security event dataset
- Splunk search and detection queries
- Python log analysis scripts
- Security monitoring dashboard
- Incident investigation report
- Security recommendations

## Ethical and Security Considerations

All exercises will use synthetic data and authorized
laboratory environments. No confidential employer,
patient, customer, or production system information
will be used.

## Project Progress

- [x] GitHub repository created
- [ ] Professional README completed
- [ ] Laboratory environment configured
- [ ] Simulated security logs generated
- [ ] SIEM detection queries developed
- [ ] Python automation scripts developed
- [ ] Security dashboard created
- [ ] Incident investigation completed
- [ ] Final project documentation completed


## Splunk SIEM Laboratory Validation

**Validation Date:** December 18, 2026

**Environment:** Local Splunk Enterprise installation

**Index:** soc_lab

**Source Type:** authentication_events

### Validated Results

| Detection Metric | Result |
|---|---|
| Authentication events ingested | 25 |
| Failed authentication events | 17 |
| Successful authentication events | 8 |
| Source IPs with repeated failures | 3 |
| Potential password spraying sources | 1 |
| Suspicious successful login events | 1 |

### Security Investigation Findings

- Identified repeated authentication failures from three
  simulated source IP addresses.
- Detected a potential password spraying pattern involving
  five distinct user accounts.
- Identified a successful administrator login following
  six failed authentication attempts.
- Correlated authentication events using Splunk SPL.

### Technical Skills Demonstrated

- Splunk Enterprise installation and configuration
- SIEM index and source type configuration
- Security event ingestion and log analysis
- Splunk Search Processing Language (SPL)
- Potential brute-force attack detection
- Potential password spraying detection
- Authentication event correlation
- Security investigation and documentation
- GitHub technical portfolio management

### Validation Evidence

![Splunk Suspicious Successful Login Detection](screenshots/splunk_suspicious_successful_login.png)

### Laboratory Disclaimer

This independent cybersecurity portfolio project uses
synthetic authentication data in a controlled laboratory
environment. The findings represent simulated security
scenarios rather than actual production security incidents.
