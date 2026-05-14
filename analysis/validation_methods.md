# Validation Methods — PP-36: USB Device Forensics

**Course:** IST 455 — Introduction to Digital Forensics  
**Document type:** Analysis reference — validation procedures and quality standards  

---

> **Purpose of this document:** A forensic finding that rests on a single artifact source, parsed by a single tool, is a preliminary observation — not a validated finding. This document defines the validation procedures that elevate preliminary observations to corroborated findings suitable for inclusion in a forensic report. Every significant finding in this project must pass through at least one validation step before it is reported.

---

## Overview

Validation in digital forensics serves three distinct functions:

1. **Evidence integrity validation** — confirming that the source files examined have not been modified since acquisition, so that findings are derived from unaltered data.
2. **Finding accuracy validation** — confirming that a specific artifact value extracted by one tool is correct, by extracting the same value independently using a second method.
3. **Finding corroboration** — confirming that a forensic conclusion is supported by more than one independent artifact source, reducing the risk that a single erroneous or manipulated artifact leads to a false conclusion.

All three functions are necessary. A finding that passes integrity validation (the source file is unmodified) and accuracy validation (the tool parsed it correctly) may still be misleading if it rests on a single artifact source that is unreliable, misinterpreted, or incomplete.

---

## 1. Evidence Integrity Validation — Hash Verification

### Purpose

Before any artifact is analysed, and again after analysis concludes, the cryptographic hash of the source file must be verified against a pre-acquisition baseline. This process confirms that examination did not alter the source data and that findings are derived from the original acquired material.

### Algorithms

| Algorithm | Role |
|---|---|
| MD5 | Legacy compatibility; matches values published by NIST CFReDS and Digital Corpora reference datasets |
| SHA-256 | Current forensic standard; collision-resistant; primary integrity assurance algorithm |

Both algorithms are computed for every evidence file. Computing MD5 alone is insufficient for current forensic standards.

### Tool

**CyberChef** (`gchq.github.io/CyberChef`) performs all hash computation for this project. CyberChef processes files locally within the browser; no data is transmitted to a remote server, making it appropriate for use with forensic sample data.

### Pre-Analysis Procedure

1. Open CyberChef in a browser.
2. Load the source file via **Input → Open file**.
3. Add **MD5** and **SHA2-256** operations to the recipe in sequence.
4. Read both output values from the Output panel.
5. Record both values in the chain of custody log immediately, before any other action is taken on the file.

**Hash record format:**
```
File:            [filename]
Size (bytes):    [exact byte count]
MD5:             [32-character hex string]
SHA-256:         [64-character hex string]
Computed by:     CyberChef (local, browser-based)
Date/time (UTC): [YYYY-MM-DD HH:MM:SS]
Examiner:        [name / student ID]
Purpose:         Pre-analysis baseline
```

### Post-Analysis Procedure

After completing all analysis steps on a given source file:

1. Reload the **original source file** (not the working copy) in CyberChef.
2. Apply the same MD5 + SHA-256 recipe.
3. Compare both values character-by-character against the baseline record.
4. Record the comparison result in the chain of custody log.

**Expected outcome:** Both hash values must match exactly. Any single character difference indicates the file has been modified.

### Handling a Hash Mismatch

A hash mismatch is a critical incident. The appropriate response depends on which copy is affected:

| Scenario | Response |
|---|---|
| **Working copy** hash has changed | Discard the working copy. Create a new copy from the original. Re-verify the new copy before resuming analysis. Document the incident. |
| **Original source file** hash has changed | Stop all analysis. The acquisition may be compromised. Investigate the cause. Obtain a fresh copy from the source repository and restart from the beginning. Document fully. |

No findings derived from a file whose hash cannot be verified against the baseline should be included in the report.

---

## 2. Finding Accuracy Validation — Cross-Tool Verification

### Purpose

Parsing tools — including free and browser-based tools — can produce incorrect output due to software bugs, format version incompatibilities, encoding errors, or user error. Using a second independent tool or method to extract the same value confirms that the primary tool's output is accurate.

### Principle

A finding is considered **tool-validated** when:
- Two independent tools or methods produce the same decoded value for the same artifact field, or
- One tool's output is confirmed by independent manual inspection of the raw binary content.

A discrepancy between two tools is not an error in itself — it is a finding that requires investigation before either value is reported.

### Registry Value Cross-Validation

| Primary tool | Secondary method | Fields compared |
|---|---|---|
| Registry Viewer | CyberChef hex decode (From Hex → Decode Text) | Binary value decoded content |
| Registry Viewer | RegRipper (if available in lab environment) | Key names, value data, LastWrite timestamp |
| CyberChef FILETIME decode | Manual FILETIME calculation | UTC date and time from 64-bit hex FILETIME value |

**Procedure:**

1. Extract the target value using the primary tool. Record the output verbatim.
2. Using the secondary method, extract or decode the same value independently, without referring to the primary tool's output.
3. Compare the results field-by-field.
4. Record the outcome using the status categories in Section 5.

**Manual FILETIME calculation (for cross-checking CyberChef output):**

A Windows FILETIME is a 64-bit integer representing the number of 100-nanosecond intervals since 1 January 1601 00:00:00 UTC. To verify a CyberChef-decoded FILETIME value manually:

1. Copy the 8 raw bytes from the registry value (in little-endian order).
2. Reverse the byte order to big-endian.
3. Convert the 64-bit hex value to decimal.
4. Subtract 116444736000000000 (the number of 100-ns intervals between 1601 and 1970).
5. Divide by 10,000,000 to convert to Unix epoch seconds.
6. Convert to a human-readable UTC date and time using an online converter.
7. Compare this result against the CyberChef output. The two should match to within one second.

### Event Log Cross-Validation

| Primary method | Secondary method | Fields compared |
|---|---|---|
| Online EVTX viewer | Export to JSON/CSV and inspect field names manually | Timestamp, Event ID, InstanceId, LifetimeId |
| EVTX viewer timestamp | Registry LastWrite or FILETIME timestamp for same device | Temporal consistency check |

**Expected timestamp relationship:**

When an Event ID 20001 is found for a specific USB device, the timestamp of that event should fall within a plausible range relative to other timestamps for the same device. The following relationships are expected:

| Comparison | Expected relationship |
|---|---|
| Event 20001 timestamp vs. USBSTOR Properties\0066 (last connect) | Should be within seconds of each other, or match closely for the same session |
| Event 7045 timestamp vs. setupapi.dev.log first entry for same device | Should be within seconds — both record first driver installation |
| Event 20003 timestamp vs. USBSTOR Properties\0067 (last removal) | Should be within seconds for the same removal event |

A discrepancy larger than a few minutes between these paired values **may indicate** one of the following:

- The registry and event log entries refer to different sessions, not the same event.
- System clock skew — the system clock was inaccurate during the relevant period.
- The registry timestamp was updated by a process other than the connection event.
- Anti-forensics activity — one or more timestamps may have been manipulated.

Any discrepancy must be documented, the magnitude recorded, and a plausible explanation offered. Do not silently discard either timestamp.

### LNK File Cross-Validation

| Primary method | Secondary method | Fields compared |
|---|---|---|
| CyberChef Parse LNK recipe | Manual hex inspection at known byte offsets | DriveType value, volume serial number, target path string |

If CyberChef's LNK parser produces a path or timestamp that appears anomalous, load the raw file in CyberChef → From Hex and manually locate the `LocalBasePath` string (found in the `LinkInfo` block, beginning after the `VolumeID` structure). The path should appear as a null-terminated ASCII or UTF-16 string that is directly readable without further decoding.

---

## 3. Finding Corroboration — Cross-Artifact Validation

### Purpose

Cross-artifact validation addresses the risk that a single artifact is misleading, incomplete, or manipulated. A finding confirmed by two or more independent artifact sources is substantially more reliable than a finding resting on a single source.

### Corroboration Matrix

Use the following matrix to identify appropriate corroborating artifacts for each category of finding:

| Primary finding | Primary source | Corroborating source(s) | What corroboration adds |
|---|---|---|---|
| USB device connected to this system | USBSTOR key | `setupapi.dev.log` entry; Event ID 20001 | Independent confirmation that device was connected; additional timestamp |
| First connection date | USBSTOR Properties\0064 FILETIME | `setupapi.dev.log` section start timestamp; Event ID 7045 | Three independent sources for first connection — if all agree, high confidence |
| Last connection date | USBSTOR Properties\0066 FILETIME | Event ID 20001 timestamp (most recent) | Cross-checks registry FILETIME against event-based timestamp |
| Device serial number | USBSTOR instance ID (second-char rule) | USB Vendor ID database for the reported VID | Confirms whether manufacturer is known to supply genuine serial numbers |
| Drive letter assigned to USB device | MountedDevices binary volume signature | LNK file volume serial number and drive letter | Cross-confirms that the drive letter corresponds to the USB device |
| User account accessed USB drive | MountPoints2 GUID | LNK files in user's Recent folder on matching drive letter | Two sources linking the user's shell session to the USB volume |
| File opened from USB drive | LNK file (target path on removable drive) | Jump List entry for same file; RecentDocs MRU entry | Multiple sources confirming file access event |
| Folder browsed on USB drive | ShellBag entry | LNK file with matching folder path; MountPoints2 for same volume | Drive interaction confirmed independently |
| Executable run from USB drive | Prefetch file referencing USB volume path | RunMRU entry for the same path (if launched via Run dialog) | Confirms intentional execution |
| File creation/modification on USB volume | $MFT $STANDARD_INFORMATION timestamps | $MFT $FILE_NAME timestamps for same file | Cross-checks modifiable vs. harder-to-modify timestamps |

### Applying the Matrix

For each significant finding, identify the corroborating artifact from the matrix and examine it. The examination should be conducted **independently** — that is, the examiner should navigate to the corroborating source without using the primary finding as a guide to confirm a predetermined answer.

Record the corroborating finding using the same standards as the primary finding: source, tool, value, and timestamp.

---

## 4. Negative Finding Validation

### What Is a Negative Finding?

A negative finding is a documented conclusion that an expected artifact is absent or contains no relevant data. Negative findings are valid forensic observations. The failure to document them creates a misleading impression that every expected artifact was found and examined.

### Why Negative Findings Must Be Validated

Concluding that an artifact is absent requires confirming that:
1. The correct file or key path was examined (not a similar but wrong path).
2. The tool successfully loaded and parsed the file or hive (a silent tool failure produces a false negative).
3. The file or key actually does not contain the relevant data (rather than being inaccessible due to permissions or a tool limitation).

A negative finding reached without these confirmations is not a validated finding — it is an unexamined gap.

### Negative Finding Validation Procedure

For each expected artifact that is absent:

1. **Confirm the correct path was examined.** Cross-reference the key path or file path against a reliable reference source (Microsoft documentation, the IST 455 methodology documentation). Record the path examined.
2. **Confirm the tool loaded the source successfully.** Check for error messages, incomplete loading indicators, or anomalously short output. If uncertain, reload the source and re-examine.
3. **Attempt with an alternative tool.** Where possible, use a second tool to confirm the absence. If both tools find no relevant data, the negative finding is considered validated.
4. **Document the negative finding explicitly.** Write a specific statement: *"The key [full path] was examined in [tool] on [date]. No subkeys or values related to USB device history were present."*

### Expected Negative Findings and Their Causes

| Expected artifact | Common legitimate causes of absence | Anti-forensics indicator possibility |
|---|---|---|
| USBSTOR key | No USB storage devices ever connected to this system | Deliberate key deletion — uncommon but possible using registry editing tools |
| DriverFrameworks-UserMode log | Log not enabled on this system; log capacity exceeded and rotated | Log deliberately cleared (Event ID 104 would be expected) |
| MountPoints2 subkeys | User never opened USB drive in Windows Explorer | Key deleted; user only accessed USB via command line |
| LNK files for USB activity | No files were opened from USB drives; Recent folder was cleared | LNK files manually deleted by user |
| setupapi.dev.log USB entries | Device driver was pre-installed; no new driver installation occurred | Log file modified or replaced |
| $MFT of USB drive | Full USB drive image not available for examination | Not an anti-forensics indicator — a scope limitation |

When an absence has a plausible legitimate explanation, state that explanation in the report. When an absence is unusual given other evidence (e.g., USBSTOR records a device but no corresponding event log entry exists despite the log being enabled), note the inconsistency as an anomaly requiring explanation.

---

## 5. Validation Outcome Categories

All findings — both positive and negative — must be assigned one of the following validation status categories before being included in the report:

| Status | Definition |
|---|---|
| **Confirmed** | The finding was extracted by two independent methods or tools and both produced consistent results. At least one corroborating artifact from a different source type also supports the finding. |
| **Partially confirmed** | The finding was extracted by two methods that agree on the core value, but differ in secondary fields (e.g., timestamps differ by a small margin). Or: one independent corroborating artifact supports the finding but a second expected corroborator was absent or non-conclusive. |
| **Unconfirmed** | The finding was extracted by one method only, and the corroborating source was absent, inaccessible, or yielded no relevant data. The finding may be correct but cannot be validated with available tools and sources. |
| **Contradicted** | Two sources or methods produce inconsistent values for the same fact. The contradiction has not been resolved. Both values must be reported with the contradiction noted. |
| **Negative** | The expected artifact was absent. The absence was confirmed using a validated procedure (Section 4). |

**Reporting rule:** Only **Confirmed** and **Partially confirmed** findings should be presented as substantive conclusions. **Unconfirmed** findings should be reported as observations with explicit caveats. **Contradicted** findings must be reported with both values and the unresolved status. **Negative** findings must be reported explicitly.

---

## 6. Timeline Consistency Check

After the unified artifact timeline is constructed, it must pass a consistency review before being used to support any conclusion.

### Checks to Perform

| Check | What to look for | Action if anomaly found |
|---|---|---|
| **Chronological logic** | Connection event (20001) precedes disconnection event (20003) for the same device | If inverted: investigate timestamp source; check for clock skew; note anomaly |
| **File access within connection window** | LNK or ShellBag timestamp falls within a connection session (between 20001 and 20003 for the same device) | If outside window: check for timestamp manipulation; check for drive letter reassignment; note anomaly |
| **First connection consistency** | First connection date from `setupapi.dev.log`, USBSTOR Properties\0064, and Event ID 7045 agree within a plausible margin | If they disagree significantly: investigate which source is more reliable; apply precedence from methodology Section 8.3; note discrepancy |
| **EventRecordID sequence** | EventRecordIDs in the EVTX file are sequential with no gaps | Gaps in the sequence may indicate records were deleted |
| **UTC consistency** | All timestamps converted to UTC; no apparent timezone offset artifacts | Timestamps that appear offset by a whole number of hours may indicate a UTC conversion error |

### Clock Skew Considerations

If the source system's clock was inaccurate at the time of the relevant events, all timestamps from that system will be offset by the same amount from true UTC. Clock skew can be estimated by comparing system-generated timestamps against a known external reference (e.g., an email header timestamp or a network log with NTP-synchronised time). If clock skew is suspected, document the estimated offset and note that all timestamps from that system may be affected.

---

## 7. Reporting Standards for Validated Findings

When writing findings into the formal report, validated findings must be presented in a manner consistent with their validation status and the inherent limitations of the artifact type.

### Language Guidance

| Validation status | Appropriate reporting language |
|---|---|
| Confirmed | *"Analysis of [source] and corroborated by [source] indicates that..."* |
| Partially confirmed | *"Analysis of [source] suggests, with the caveat that [limitation], that..."* |
| Unconfirmed | *"[Source] contains a value that may indicate [finding]; however, this could not be validated using an additional independent source."* |
| Contradicted | *"[Source A] records [value A] while [source B] records [value B] for the same [fact]. This discrepancy has not been resolved and both values are reported."* |
| Negative | *"The [artifact] was examined at [path] using [tool]. No relevant data was found. This may be due to [cause]."* |

### What Must Never Be Written

- **"The evidence proves..."** — forensic evidence supports inferences; proof is a legal standard established by a court, not by examination.
- **"The user copied files to the USB drive."** — file transfer artifacts establish that files were accessed, not that they were copied.
- **"There is no evidence of USB device use."** — this can only be written if all relevant artifact sources were examined and confirmed empty. If any source was unavailable, the correct statement is: *"No USB device artifacts were found in the sources examined; however, [log/key] was not available for examination."*
- **Unqualified timestamps** — every timestamp must be accompanied by its source, the tool used to extract it, and whether it was validated.

---

## Validation Log Template

Maintain a running validation log throughout the examination. Add one row per finding at the time the validation is completed.

| Finding ID | Artifact type | Source file/key | Tool 1 | Tool 1 result | Tool 2 | Tool 2 result | Tool match? | Corroborating artifact | Corroborating result | Final status | Limitations noted |
|---|---|---|---|---|---|---|---|---|---|---|---|
| REG-001 | USBSTOR | SYSTEM hive | Registry Viewer | [value] | CyberChef hex | [value] | Yes/No | setupapi.dev.log | [entry found / not found] | Confirmed / Partial / Unconfirmed | [note] |
| LOG-001 | Event ID 20001 | EVTX file | EVTX Viewer | [timestamp] | JSON export | [timestamp] | Yes/No | USBSTOR Properties\0066 | [matching timestamp] | Confirmed / Partial / Unconfirmed | [note] |
| FT-001 | LNK file | Recent folder | CyberChef LNK | [path] | Hex inspection | [path] | Yes/No | MountedDevices | [drive confirmed] | Confirmed / Partial / Unconfirmed | [note] |

Keep the validation log as a permanent record and include a reference to it in the final report.
