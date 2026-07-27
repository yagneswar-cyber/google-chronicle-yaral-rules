# Google Chronicle (SecOps) YARA-L 2.0 Detection Rules

A curated collection of **production-ready YARA-L 2.0 detection rules** for **Google Chronicle Security Operations (SecOps)**. These rules leverage the **Unified Data Model (UDM)** and are mapped to the **MITRE ATT&CK Framework** to detect adversarial techniques through event correlation.

## Overview

This repository contains custom **YARA-L 2.0** detection rules developed for **Google Chronicle Security Operations (SecOps)**. The rules are designed to identify malicious behaviors by correlating normalized security events stored in Chronicle's **Unified Data Model (UDM)**.

Each detection is aligned with the **MITRE ATT&CK** framework and follows detection engineering best practices to help SOC analysts identify threats with reduced false positives.

This project demonstrates practical experience in **Detection Engineering**, **Threat Hunting**, **SIEM Rule Development**, and **Google Chronicle Security Operations**.


## Features

* Production-ready YARA-L 2.0 detection rules
* Built specifically for Google Chronicle SecOps
* Uses Chronicle Unified Data Model (UDM)
* MITRE ATT&CK mapped detections
* Correlation-based detection logic
* Sample UDM events for rule validation
* Modular and easy-to-extend repository structure


## Technologies & Frameworks

* Google Chronicle Security Operations (SecOps)
* YARA-L 2.0
* Unified Data Model (UDM)
* MITRE ATT&CK Framework
* Detection Engineering


## Repository Structure

```text
google-chronicle-yaral-rules/
├── rules/
│   └── ssh_brute_force.yaral
├── sample_udm_events/
│   └── ssh_brute_force_udm.json
└── README.md
```

### Directory Overview

| Directory              | Description                                                            |
| ---------------------- | ---------------------------------------------------------------------- |
| **rules/**             | Contains YARA-L 2.0 detection rules for Google Chronicle SecOps.       |
| **sample_udm_events/** | Sample UDM-formatted events used to validate and test detection rules. |
| **README.md**          | Project documentation and rule descriptions.                           |


## Detection Workflow

```text
Raw Security Logs
        │
        ▼
Log Ingestion
        │
        ▼
Unified Data Model (UDM)
        │
        ▼
YARA-L 2.0 Detection Rule
        │
        ▼
Chronicle Detection
        │
        ▼
SOC Analyst Investigation
```

## Included Detection Rules

| Rule Name         | MITRE Tactic      | MITRE Technique               | Description                                                                                                                               |
| ----------------- | ----------------- | ----------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| `ssh_brute_force` | Credential Access | T1110.001 – Password Guessing | Detects five or more failed SSH authentication attempts followed by a successful login from the same source IP within a 10-minute window. |



## Rule Example

```yara
rule ssh_brute_force {

  meta:
    author = "Your Name"
    description = "Detect SSH brute-force attacks followed by successful authentication"
    severity = "HIGH"
    mitre_attack_tactic = "Credential Access"
    mitre_attack_technique = "T1110.001"

  events:
    $fail.metadata.event_type = "USER_LOGIN"
    $fail.security_result.action = "BLOCK"
    $fail.principal.ip = $ip

    $success.metadata.event_type = "USER_LOGIN"
    $success.security_result.action = "ALLOW"
    $success.principal.ip = $ip

  match:
    $ip over 10m

  condition:
    #fail >= 5 and $success
}
```

## Sample UDM Event

The repository includes a sample UDM event for testing the detection rule.

**Location**

```text
sample_udm_events/ssh_brute_force_udm.json
```

The sample event can be used to:

* Validate detection logic
* Understand Chronicle UDM field mappings
* Test rule behavior before deployment
* Learn YARA-L event correlation


## MITRE ATT&CK Coverage

| Tactic            | Technique         | ID        |
| ----------------- | ----------------- | --------- |
| Credential Access | Password Guessing | T1110.001 |


## Detection Logic

The current rule detects the following attack sequence:

1. Multiple failed SSH login attempts.
2. Failed attempts originate from the same source IP.
3. A successful authentication occurs from the same IP.
4. The sequence happens within a 10-minute correlation window.
5. A high-severity detection is generated for SOC investigation.


## Detection Use Cases

This repository is intended for detecting:

* SSH brute-force attacks
* Credential guessing
* Account compromise attempts
* Authentication anomalies
* Multi-event attack correlation


## Best Practices

Each rule is designed to:

* Follow Google Chronicle YARA-L 2.0 syntax
* Use normalized UDM fields
* Reduce false positives through event correlation
* Align with MITRE ATT&CK techniques
* Be modular and reusable


## Learning Outcomes

This repository demonstrates hands-on experience with:

* Google Chronicle Security Operations (SecOps)
* Detection Engineering
* YARA-L 2.0 Rule Development
* Unified Data Model (UDM)
* MITRE ATT&CK Mapping
* Security Event Correlation
* Threat Hunting
* SOC Detection Content Development
