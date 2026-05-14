# Log Artifacts — PP-36: USB Device Forensics

**Course:** IST 455 — Introduction to Digital Forensics  
**Document type:** Analysis reference — artifact explanation and forensic reasoning  

---

> **Language notice:** Findings from log artifacts are conditional on the log being enabled, present, and unmodified. This document uses terms such as "may indicate", "can support", "should be correlated with", and "does not prove by itself" deliberately throughout. No forensic findings are asserted.

---

## Overview

Windows records USB device activity across several distinct log sources. Unlike registry keys, which persist indefinitely, log files are subject to rotation (older entries are overwritten when the log reaches maximum capacity), deliberate clearing, and — for some logs — disabled recording. This means log artifacts can provide precise timestamps and event sequences, but they may also be absent or incomplete without this indicating anything about the underlying USB activity.

A missing log entry should never be interpreted as proof that an event did not occur. It should be interpreted as the absence of a record, which may have many causes unrelated to the activity being investigated.

This document covers the following log artifact sources:

1. [setupapi.dev.log — PnP Device Installation Log](#1-setupapidevlog--pnp-device-installation-log)
2. [DriverFrameworks-UserMode Event Log — Connection and Disconnection Events](#2-driverframeworks-usermode-event-log)
3. [System Event Log — Driver Service Installation](#3-system-event-log--driver-service-installation)
4. [Security Event Log — Log Clearing Indicator](#4-security-event-log--log-clearing-indicator)
5. [System Event Log — System Log Clearing Indicator](#5-system-event-log--system-log-clearing-indicator)

---

## 1. setupapi.dev.log — PnP Device Installation Log

### What This Artifact Is

`setupapi.dev.log` is a plain-text log file maintained by the Windows Plug and Play (PnP) subsystem. It records device installation activity — specifically, the process of installing drivers when a new device is connected for the first time. Each installation event is recorded as a timestamped block within the log.

**File path:**
```
%SystemRoot%\INF\setupapi.dev.log
```

An older version of the log may exist at:
```
%SystemRoot%\INF\setupapi.dev.log.bak
```

The log is written in UTF-16 LE encoding on Windows Vista and later. Each device installation block follows this general structure:

```
>>>  [Device Install (Hardware initiated) - USBSTOR\Disk&Ven_...&Prod_...&Rev_...\{InstanceID}]
>>>  Section start  [date]  [time (local)]
     ...
     Device instance:  USBSTOR\Disk&Ven_...\{InstanceID}
     ...
<<<  Section end  [date]  [time (local)]  Exit code 0x00000000
```

---

### Why It Matters in USB Forensics

`setupapi.dev.log` is significant because it records **first-time device connections** in circumstances where the Windows Event Log may be absent, disabled, or rotated. The log is written by the PnP kernel component directly and does not depend on the Windows Event Log service being configured correctly.

Critically, the log captures the moment a new device driver is installed, which corresponds to the first time a given USB device was connected to this specific Windows installation. Subsequent connections of the same device do not generate a new installation event unless the driver is removed and reinstalled.

---

### What It May Reveal

- **First connection date and time:** The section start timestamp in the log block records when driver installation began for a specific device instance. This timestamp is the closest approximation to a first-connection time available from any log source.
- **Device instance identifier:** The full USBSTOR instance string embedded in the log block matches the instance identifier in the USBSTOR registry key, allowing the log entry to be correlated with the corresponding registry data.
- **Installation outcome:** The exit code at the section end line indicates whether installation succeeded (`0x00000000`) or failed. A failed installation may indicate the device was connected but not usable on this system.
- **Historical devices from the backup log:** The `.bak` file may contain records of devices installed before the current log file was started, extending the historical record further back in time.

---

### How It Supports or Does Not Support Attribution

`setupapi.dev.log` **can support** the conclusion that a specific USB device was connected to this system for the first time on or around the date recorded in the log block. Because the log is written by the operating system kernel at installation time and not by user-space processes, it is relatively difficult to modify without leaving traces, making it one of the more reliable first-connection indicators available.

This artifact **does not prove by itself:**

- Who connected the device — the log records the technical event, not the identity of the person present.
- Any subsequent connections — the log only records the first driver installation, not recurring connections.
- Whether the device was used for any specific purpose after connection.

---

### Limitations and Risks of Misinterpretation

**Local time, not UTC:** Timestamps in `setupapi.dev.log` are recorded in the system's local time zone, not UTC. If the system time zone is not known or recorded, converting these timestamps to UTC for timeline correlation is not possible with certainty. The system time zone should always be recorded during the evidence identification phase.

**First connection only:** The log does not record repeat connections of a known device. If an investigation requires evidence of repeated usage over time, `setupapi.dev.log` alone cannot provide this. Event ID 20001 logs and USBSTOR FILETIME values should be consulted for subsequent connection evidence.

**Log file replacement:** Windows may rename the current log and create a new one in some circumstances (e.g., after major updates). The `.bak` file may contain records that predate those in the current log. Both files should always be examined.

**Deliberate tampering:** `setupapi.dev.log` is a plain text file with no cryptographic integrity protection. It could be modified using any text editor. Its content should be treated as supporting evidence rather than definitive proof, and corroborated with registry data and event log timestamps.

---

### Validation Using Other Artifacts

| setupapi finding | Corroborating artifact | What corroboration establishes |
|---|---|---|
| Device instance string | USBSTOR registry key — same instance ID | Confirms both sources reference the same physical device |
| First connection timestamp | USBSTOR Properties\0064 FILETIME value | Independent first-connection time from registry |
| Exit code (success) | USBSTOR `ConfigFlags` value of `0x00000000` | Confirms successful installation from registry side |
| First connection timestamp | Event ID 7045 in System.evtx | Third independent source for first driver installation time |

---

## 2. DriverFrameworks-UserMode Event Log

### What This Artifact Is

The Microsoft-Windows-DriverFrameworks-UserMode/Operational log records User Mode Driver Framework (UMDF) session activity. It is the primary Windows Event Log source for USB device connection and disconnection timestamps.

**Log name:** `Microsoft-Windows-DriverFrameworks-UserMode/Operational`  
**File path:**
```
%SystemRoot%\System32\winevt\Logs\
  Microsoft-Windows-DriverFrameworks-UserMode%4Operational.evtx
```

**Availability:** This log is **not enabled by default** on all Windows configurations. It must be manually enabled through the Event Viewer (enabling requires administrator access). On systems where it is not enabled, the log file may be absent or contain no events. This is a significant limitation that must be explicitly noted in any examination.

---

### Event ID 20001 — USB Device Connected

#### What This Event Is

Event ID 20001 is recorded when a USB device is connected and the UMDF driver session for that device starts. It represents the system-level recognition that a device's driver session has begun.

**Key fields:**

| Field | Description |
|---|---|
| `TimeCreated` | UTC timestamp of the driver session start |
| `LifetimeId` | A GUID uniquely identifying this connection session — links this event to its corresponding 20003 event |
| `InstanceId` | Full USB device instance path (e.g., `USB\VID_XXXX&PID_XXXX\{SerialOrGeneratedID}`) |
| `SessionId` | UMDF session identifier |

---

#### Why It Matters in USB Forensics

Event ID 20001 provides an operating-system-generated, UTC-timestamped record of a specific device connection event. Unlike registry timestamps — which may be updated by processes other than the connection event — Event ID 20001 is written by the UMDF subsystem at the moment the driver session starts in response to a physical device connection.

---

#### What It May Reveal

- **Connection timestamp:** The UTC `TimeCreated` value records when the device driver session started, which corresponds closely to the physical connection time.
- **Device identity:** The `InstanceId` field contains the same instance identifier found in the USBSTOR registry key, allowing this event to be correlated with the device's registry record.
- **Session tracking:** The `LifetimeId` GUID links this event to its corresponding Event ID 20003 (disconnection), making it possible to calculate the duration of a connection session.

---

#### How It Supports or Does Not Support Attribution

Event ID 20001 **can support** the conclusion that a device with the specified `InstanceId` was connected to the system at the UTC time recorded in the event. When the `InstanceId` is cross-referenced against the USBSTOR registry key to identify the device, and when the timestamp is correlated with other artifact sources, this event can form a key link in an evidential timeline.

This event **does not prove by itself:**

- Who connected the device.
- Whether any files were transferred during the session.
- That the connection was intentional (automatic mount on system startup or autorun could trigger the event without user action).

---

### Event ID 20003 — USB Device Disconnected

#### What This Event Is

Event ID 20003 is recorded when the UMDF driver session for a USB device ends. This typically corresponds to the physical removal of the device or an ejection command.

**Key fields:**

| Field | Description |
|---|---|
| `TimeCreated` | UTC timestamp of the driver session end |
| `LifetimeId` | Matches the `LifetimeId` of the corresponding Event ID 20001 |
| `InstanceId` | Same device instance path as the corresponding 20001 event |

---

#### Why It Matters in USB Forensics

Paired with Event ID 20001 for the same `LifetimeId`, Event ID 20003 establishes the duration of a specific device connection session. Session duration is relevant in investigations where the question is whether there was sufficient time for a particular volume of data to be transferred.

---

#### What It May Reveal

- **Disconnection timestamp:** When the device was removed or ejected.
- **Session duration:** When paired with Event ID 20001 using the `LifetimeId` field, the difference between the two timestamps gives the duration of a single connection session.
- **Unpaired events:** An Event ID 20001 with no corresponding 20003 may indicate the device was still connected at the time the image was acquired, or that the disconnection event was not logged (log rotation, log clearing, or system shutdown without clean logging).

---

#### Limitations and Risks of Misinterpretation

A device that is physically yanked from the port without being safely ejected may or may not generate a clean Event ID 20003. Some removal events may produce a disconnection log entry; others may not, depending on the speed and manner of removal and the driver's state. The absence of a corresponding 20003 event should be noted as an anomaly but does not confirm the device was not removed.

---

### Limitations Applicable to Both Events 20001 and 20003

**Log not enabled:** The DriverFrameworks-UserMode/Operational log must be enabled before events are recorded. On systems where it was never enabled, no connection or disconnection events will exist, regardless of how many USB devices were connected.

**Log rotation:** Once the log reaches its maximum configured size, older events are overwritten. The absence of events before a certain date may indicate rotation rather than inactivity.

**Log cleared:** Event ID 104 in the System log records when the DriverFrameworks-UserMode log is cleared (note: Event ID 104 applies to the System log; clearing of the DriverFrameworks log may produce an entry within the log itself or in the System log depending on Windows version). Any log clearing event should be documented as a potential anti-forensics indicator.

---

### Validation Using Other Artifacts

| Event log finding | Corroborating artifact | What corroboration establishes |
|---|---|---|
| Event 20001 InstanceId | USBSTOR registry instance ID | Confirms same device; adds manufacturer, model, and serial type |
| Event 20001 timestamp | USBSTOR Properties\0066 FILETIME | Cross-checks connection time from registry |
| Event 20003 timestamp | USBSTOR Properties\0067 FILETIME | Cross-checks removal time from registry |
| 20001–20003 session duration | LNK file `TimeCreated` timestamp | File access within session window is consistent with the timeline |

---

## 3. System Event Log — Driver Service Installation

### What This Artifact Is

The Windows System event log records system-level events including service and driver installation. Event ID 7045, generated by the Service Control Manager, is logged when a new driver service is installed — an event that typically coincides with the first-time connection of a USB device that requires driver installation.

**Log name:** `System`  
**File path:**
```
%SystemRoot%\System32\winevt\Logs\System.evtx
```

**Event ID 7045 key fields:**

| Field | Description |
|---|---|
| `TimeCreated` | UTC timestamp of service installation |
| `ServiceName` | Name of the installed service or driver |
| `ServiceType` | Driver type (kernel mode or user mode) |
| `ImagePath` | Path to the driver binary |

---

### Why It Matters in USB Forensics

Event ID 7045 provides a third independent timestamp source for the first-time connection of a USB device, complementing the `setupapi.dev.log` timestamp and the USBSTOR Properties\0064 FILETIME value. When all three sources agree on the same date and approximate time, the first-connection finding is well-corroborated.

---

### What It May Reveal

- **First-connection timestamp** (indirect): Driver installation occurs at first connection. The timestamp of Event ID 7045 for a USB-related driver service may approximate the first time the device was connected.
- **Driver service identity:** The `ServiceName` and `ImagePath` fields indicate which driver was installed. USB storage devices typically install under the `USBSTOR` or `disk` service.

---

### How It Supports or Does Not Support Attribution

Event ID 7045 **can support** the inference that a new USB device required driver installation at the recorded time. It does not identify the person who connected the device and, on its own, does not confirm which device was connected without corroboration from `setupapi.dev.log` or USBSTOR.

---

### Limitations and Risks of Misinterpretation

Event ID 7045 is not USB-specific. Any new hardware, software, or system update that installs a driver service will generate this event. Filtering for USB-relevant entries requires cross-referencing the `ServiceName` against known USB driver names (such as `USBSTOR`, `usbhub3`, `usbccgp`) and correlating the timestamp with `setupapi.dev.log` entries for the same period. Without this cross-reference, Event ID 7045 alone cannot be attributed to a specific USB device.

---

### Validation Using Other Artifacts

Cross-reference the Event ID 7045 timestamp with the `setupapi.dev.log` section start time for the same device instance. The two timestamps should be close (typically within seconds). A match between these two independent sources constitutes strong corroboration of the first-connection time.

---

## 4. Security Event Log — Log Clearing Indicator

### What This Artifact Is

Event ID **1102** in the Windows Security event log records when the Security log is cleared. It is generated at the moment of clearing and records the account that performed the action.

**Log name:** `Security`  
**File path:**
```
%SystemRoot%\System32\winevt\Logs\Security.evtx
```

**Event ID 1102 key fields:**

| Field | Description |
|---|---|
| `TimeCreated` | UTC timestamp of the clearing action |
| `SubjectUserName` | Account name that cleared the log |
| `SubjectDomainName` | Domain of the account |
| `SubjectLogonId` | Logon session ID |

---

### Why It Matters in USB Forensics

The presence of Event ID 1102 in the Security log is a potential **anti-forensics indicator**. Log clearing prior to or following a period of USB activity may suggest an attempt to remove evidence of that activity. However, log clearing also occurs in legitimate administrative contexts (IT maintenance, server management procedures), so its presence alone does not prove malicious intent.

---

### What It May Reveal

- **When the Security log was cleared:** The timestamp of Event ID 1102 establishes when the clearing occurred. If this timestamp falls within or just after a period of USB activity suggested by registry artifacts, the timing may be relevant to the investigation.
- **Which account performed the clearing:** The `SubjectUserName` field identifies the Windows account that cleared the log.

---

### How It Supports or Does Not Support Attribution

The presence of Event ID 1102 can support an inference that log evidence was removed, and the account identity recorded in the event can support attribution of the clearing action to a specific user account. However, log clearing **does not prove by itself** that the purpose was to conceal USB activity, and the account identified may not correspond to the person who physically performed the action if the account was shared or compromised.

---

### Limitations and Risks of Misinterpretation

Log clearing is a routine administrative task in many organisations. Its presence should be documented and its timing noted in relation to other USB artifacts, but it must not be characterised as evidence of wrongdoing without additional corroboration.

---

## 5. System Event Log — System Log Clearing Indicator

### What This Artifact Is

Event ID **104** in the Windows System event log records when the System log itself is cleared. It is the System log equivalent of Event ID 1102 in the Security log.

**Event ID 104 key fields:**

| Field | Description |
|---|---|
| `TimeCreated` | UTC timestamp of the clearing action |
| `SubjectUserName` | Account that performed the clearing (where recorded) |

---

### Why It Matters in USB Forensics

Since Event IDs 7045 (driver installation) and other system-level USB-related events are recorded in the System log, clearing of the System log removes these timestamps. The presence of Event ID 104 — particularly if its timestamp is close to a period indicated by registry artifacts as involving USB activity — should be documented as a potential indicator of deliberate evidence removal.

---

### Limitations and Risks of Misinterpretation

As with Security log clearing, System log clearing occurs for legitimate administrative reasons. The examiner should note the event, record its timestamp and any account information present, and consider it in the context of other evidence rather than treating it as conclusive.

---

## Log Artifact Recording Template

Use the following fields when documenting each event log finding during analysis:

| Field | Description |
|---|---|
| Finding ID | Sequential identifier (e.g., LOG-001) |
| Log source | Log name and file path |
| Event ID | Numeric identifier |
| TimeCreated (UTC) | Exact timestamp from the event record |
| LifetimeId | GUID linking paired 20001/20003 events (where applicable) |
| InstanceId | Device instance path string |
| Paired event | For 20001/20003 pairs — cross-reference to the partner event |
| Session duration | Calculated from paired timestamps (where both present) |
| Forensic interpretation | What this event may indicate, using qualified language |
| Corroborating artifact | Which other source cross-validates this finding |
| Validation result | Confirmed / Partial / Unconfirmed / Contradicted |
| Limitations noted | Caveats specific to this finding |

---

## Log Availability Summary

Before commencing log analysis, complete the following availability check for each log source:

| Log file | Present? | Oldest event date (UTC) | Log cleared? (Event ID 1102 / 104) | Notes |
|---|---|---|---|---|
| DriverFrameworks-UserMode%4Operational.evtx | [ ] Yes / [ ] No | — | — | — |
| System.evtx | [ ] Yes / [ ] No | — | — | — |
| Security.evtx | [ ] Yes / [ ] No | — | — | — |
| Setup.evtx | [ ] Yes / [ ] No | — | — | — |

Any log that is absent or empty must be recorded as a limitation in the final report. The absence of a log file is itself a finding and should be noted explicitly.
