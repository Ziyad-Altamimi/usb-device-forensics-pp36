# PP-36: USB Device Forensics

**Course:** IST 455 — Introduction to Digital Forensics  
**Department:** Information Science & Technology  
**Term:** Spring 2025  
**Category:** D — Memory and Malware Analysis  

---

## Overview

This repository contains the project proposal and all supporting documentation for **PP-36: USB Device Forensics**, developed as part of IST 455 at the Department of Information Science & Technology.

The project constructs a documented, reproducible methodology for extracting and correlating three classes of USB forensic artifacts from Windows systems: **connection history**, **device serial numbers**, and **indirect file transfer indicators**. All artifact sources — Windows registry hives and Windows Event Log files — are examined using browser-based or freely available tools, making the methodology accessible in academic and resource-limited environments.

No private or real-world evidence is included anywhere in this repository. All analysis references publicly available forensic sample datasets.

---

## Project Objectives

### Primary Objectives

1. Develop a step-by-step forensic methodology for extracting USB artifacts from the Windows registry (`USBSTOR`, `MountedDevices`, `MountPoints2`) and Windows Event Logs (Event IDs 20001, 20003) using only browser-based or free tools.
2. Identify, document, and annotate the specific registry keys and Event Log sources that yield forensically relevant USB evidence on Windows 10/11 systems.
3. Demonstrate how registry LastWrite timestamps and event log entries can be correlated into a unified device connection timeline using publicly available sample data.

### Secondary Objectives

1. Document the limitations of browser-based tools when applied to registry and event log analysis, so that findings are qualified appropriately.
2. Provide a supporting Python utility (`usb_detector.py`) that enumerates live USB registry artifacts in a structured JSON format for documentation and educational purposes.

---

## Scope

### In Scope

- Windows 10 and Windows 11 registry hive files: `SYSTEM`, `SOFTWARE`, `NTUSER.DAT`
- Windows Event Log files (`.evtx`): DriverFrameworks-UserMode/Operational, System
- Indirect file transfer indicators: LNK files, Shellbag entries, Prefetch files
- Analysis performed on publicly available forensic sample images only

### Out of Scope

- Live memory acquisition or volatile data analysis
- Network traffic capture or analysis
- Mobile device or cloud storage forensics
- Any real-world or privately collected evidence

### Constraints

- All tools must be browser-based or freely available; no commercial forensic suites are used
- Tools must be compatible with the course lab environment (Chrome/Firefox)
- Sample data is restricted to NIST CFReDS, Digital Corpora, and DFIR Training resources

---

## Repository Structure

```
usb-device-forensics-pp36/
│
├── proposal/
│   └── PP36_USB_Device_Forensics_Proposal.md   # Full 9-section IST 455 proposal
│
├── docs/
│   ├── methodology.md                           # Expanded 8-step forensic process
│   ├── legal_ethical_considerations.md          # ACPO compliance, CoC, privacy
│   ├── timeline_and_milestones.md               # Week-by-week plan with risk register
│   ├── tool_limitations.md                      # Per-tool constraint tables
│   └── requirements_checklist.md               # Rubric criteria and submission tracker
│
├── analysis/
│   ├── sample_artifacts_description.md          # Artifact structure reference (no findings)
│   ├── registry_artifacts.md                    # Registry key reference guide
│   ├── log_artifacts.md                         # Event log sources, Event IDs, procedure
│   ├── file_transfer_artifacts.md               # LNK, Shellbag, Prefetch reference
│   └── validation_methods.md                    # Hash verification and cross-tool protocol
│
├── usb-detector-tool/
│   ├── usb_detector.py                          # Supporting documentation tool (Python 3.8+)
│   ├── README.md                                # Tool usage, limitations, CoC guidance
│   └── sample_output.json                       # Synthetic sample output — NOT real evidence
│
├── screenshots/
│   └── README.md                                # Placeholder slots for pilot testing screenshots
│
├── references/
│   └── apa7_references.md                       # APA 7th Edition reference list (10 sources)
│
├── .gitignore                                   # Excludes evidence files, hives, .evtx, keys
├── LICENSE                                      # MIT License with forensic-use notice
└── README.md                                    # This file
```

---

## Key Artifact Sources

| Source Type | Artifact | Location |
|---|---|---|
| Registry | USB storage device history | `HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR` |
| Registry | All USB device classes | `HKLM\SYSTEM\CurrentControlSet\Enum\USB` |
| Registry | Drive letter assignments | `HKLM\SYSTEM\MountedDevices` |
| Registry | Per-user drive interactions | `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2` |
| Event Log | Device connected | Event ID 20001 (DriverFrameworks-UserMode/Operational) |
| Event Log | Device disconnected | Event ID 20003 (DriverFrameworks-UserMode/Operational) |
| Event Log | First-time driver install | Event ID 7045 (System) |
| File System | Files opened from USB drive | LNK files (`%APPDATA%\Microsoft\Windows\Recent\`) |
| File System | Folder navigation on USB drive | Shellbag entries (NTUSER.DAT) |
| File System | Executables run from USB drive | Prefetch files (`%SystemRoot%\Prefetch\`) |

---

## Tools and Platforms

All tools used in this project are browser-based or freely available and compatible with the IST 455 course lab environment.

| Tool | Category | Purpose |
|---|---|---|
| [CyberChef](https://gchq.github.io/CyberChef/) | Data manipulation | Hash verification (MD5/SHA-256), hex decoding, LNK parsing |
| Registry Viewer (free edition) | Registry analysis | Parsing SYSTEM, SOFTWARE, and NTUSER.DAT hive files |
| Online EVTX Viewer | Log analysis | Parsing Windows Event Log `.evtx` files |
| DB Browser for SQLite | Database analysis | SQLite artifact examination where applicable |
| DFIR Labs Environment | Course platform | Structured lab exercises and tool access |

No licensed or commercial forensic tools are required to reproduce the methodology described in this project.

---

## Evidence Handling Principles

This project is conducted in accordance with the **ACPO Good Practice Guide for Digital Evidence (v5, 2012)**:

| Principle | Application in This Project |
|---|---|
| **1 — Data Integrity** | All analysis is performed on working copies of sample files. MD5 and SHA-256 hashes are computed before and after analysis using CyberChef. Source files are never modified. |
| **2 — Competence** | All procedures are fully documented so that every action is explainable and reproducible by an independent examiner. |
| **3 — Audit Trail** | A chain of custody log is maintained recording file sources, hash values, tools used, and timestamps for every analysis step. |
| **4 — Overall Responsibility** | The student examiner is responsible for compliance throughout the project under the oversight of the course instructor. |

---

## Legal and Ethical Notice

- This project is developed for **educational purposes only** within IST 455, Spring 2025.
- All sample data is obtained from publicly available, legally accessible forensic repositories that explicitly permit training use: NIST CFReDS, Digital Corpora, and DFIR Training.
- No data involving identifiable real individuals is collected, stored, or examined at any stage.
- No acquisition from live systems, private networks, or third-party devices occurs.
- Findings produced during pilot testing are derived from publicly released sample images and are clearly identified as such in all documentation.
- Applicable frameworks informing this project include the ACPO Good Practice Guide, ISO/IEC 27037:2012, and the UK Computer Misuse Act 1990 (referenced for educational context only).

---

## USB Detector Tool

The `usb-detector-tool/` folder contains `usb_detector.py`, a Python utility that reads USB device artifacts from the live Windows registry and outputs a structured JSON report.

**Purpose:** Documentation support and educational demonstration only.

**What it does:**
- Reads `HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR` and enumerates connected USB storage devices
- Classifies each device instance ID as a manufacturer-supplied serial number or a Windows-generated identifier
- Reads `HKCU\...\Explorer\MountPoints2` to identify volumes the current user interacted with
- Produces a JSON report with a summary and a disclaimer embedded in the output

**What it does not do:**
- It does not enforce write-blocking or produce a forensic audit trail of its own actions
- It does not read offline registry hive files; for image-based analysis, use Registry Viewer or RegRipper
- It has not been validated under NIST or Daubert standards

> **This tool must not be used as primary forensic evidence in any legal, administrative, or disciplinary proceeding without independent validation by a certified forensic tool.**

A synthetic sample output is provided in [`usb-detector-tool/sample_output.json`](usb-detector-tool/sample_output.json). It is clearly labelled as simulated data and does not represent real forensic evidence.

---

## Evidence Disclaimer

**No private, real-world, or personally identifiable evidence is included in this repository.**

All artifact examples, reference structures, and sample outputs contained in this repository are one of the following:

- Generic structural descriptions of Windows artifact formats (no specific device data)
- Clearly labelled synthetic data generated for documentation purposes
- References to publicly available forensic sample datasets, not the datasets themselves

Registry hive files, event log files, disk images, and any other forensic evidence files are explicitly excluded by the `.gitignore` configuration. They must never be committed to this repository.

---

## References

A full APA 7th Edition reference list is maintained in [`references/apa7_references.md`](references/apa7_references.md).

Key sources include ACPO (2012), ISO/IEC 27037:2012, NIST CFReDS, and Microsoft's USB device registry documentation.

---

*IST 455 — Introduction to Digital Forensics | Department of Information Science & Technology | Spring 2025*
