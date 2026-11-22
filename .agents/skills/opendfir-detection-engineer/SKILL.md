---
name: opendfir-detection-engineer
description: >-
  Detection Engineering skill for writing, testing, and validating YARA rules, Sigma rules,
  and Threat Intelligence IOCs in OpenDFIR. Activate when the user asks to write or test
  YARA signatures, create Sigma log detection rules, hunt for malware indicators, or expand
  OpenDFIR threat intelligence coverage.
---

# OpenDFIR Detection Engineer Skill (YARA, Sigma & IOC Hunting)

Use this skill to author and validate custom **YARA rules**, **Sigma YAML rules**, and **Threat Intelligence Indicators of Compromise (IOCs)** against evidence stored in OpenDFIR.

## 1. Writing & Testing YARA Rules in OpenDFIR
OpenDFIR's built-in YARA engine (`opendfir/engines/threat_intel.py`) supports standard YARA rule structure:
```yara
rule Suspicious_Ransomware_Payload {
    meta:
        author = "OpenDFIR Detection Team"
        severity = "CRITICAL"
        mitre_attack = "T1486"
        description = "Detects ransomware encryption routine and shadow copy deletion strings"
    strings:
        $s1 = "vssadmin.exe delete shadows /all /quiet" ascii wide nocase
        $s2 = "wbadmin DELETE SYSTEMSTATEBACKUP" ascii nocase
        $s3 = ".locked" ascii
        $hex1 = { 4D 5A 90 00 03 00 00 00 }
    condition:
        any of ($s*) or $hex1
}
```
- **Test via MCP**: Call `opendfir_evaluate_yara_rule` with `case_id` and `rule_content`.
- **Persist Rule**: Save `.yar` files to `opendfir/rules/yara/`.

## 2. Writing & Testing Sigma Rules in OpenDFIR
OpenDFIR evaluates Sigma YAML rules against extracted Windows Event Logs, Process Creation artifacts, Registry events, and Super-Timeline entries:
```yaml
title: Suspicious Encoded PowerShell Execution
id: 9f8e7d6c-5b4a-3c2d-1e0f-123456789abc
status: stable
description: Detects PowerShell execution with encoded command arguments often used by stagers
author: OpenDFIR Detection Team
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains:
            - '-enc '
            - '-EncodedCommand'
            - 'FromBase64String'
            - 'IEX('
    condition: selection
level: critical
tags:
    - attack.execution
    - attack.t1059.001
```
- **Test via MCP**: Call `opendfir_evaluate_sigma_rule` with `case_id` and `rule_yaml`.
- **Persist Rule**: Save `.yml` files to `opendfir/rules/sigma/`.
