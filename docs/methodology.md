# Forensic Methodology — PP-36: USB Device Forensics

**Course:** IST 455 — Introduction to Digital Forensics  
**Project:** PP-36 — USB Device Forensics  
**Document type:** Proposed forensic methodology  
**Proposal section:** IV — Methodology and Technical Approach  

---

> **Scope notice:** This document describes a proposed forensic methodology. It is written in the future tense or conditional form throughout because it has not yet been executed against real or sample evidence. No findings are asserted, no evidence is assumed to exist, and no results are described. This methodology will be applied during the pilot testing phase (Weeks 5–6) against publicly available forensic sample data.

---

## Table of Contents

1. [Evidence Identification](#1-evidence-identification)
2. [Evidence Acquisition](#2-evidence-acquisition)
3. [Hash Verification](#3-hash-verification)
4. [Chain of Custody Documentation](#4-chain-of-custody-documentation)
5. [Registry Artifact Review](#5-registry-artifact-review)
6. [Log Artifact Review](#6-log-artifact-review)
7. [File Transfer Artifact Review](#7-file-transfer-artifact-review)
8. [Timeline Reconstruction](#8-timeline-reconstruction)
9. [Cross-Artifact Validation](#9-cross-artifact-validation)
10. [Limitations and Error Handling](#10-limitations-and-error-handling)

---

## 1. Evidence Identification

### 1.1 Objective

Before any acquisition or analysis begins, the examiner must identify which specific files and data sources are expected to contain USB forensic artifacts on the target system. This step produces a prioritised evidence source list that guides subsequent acquisition decisions.

### 1.2 USB Artifact Source Map

The following table maps each category of USB forensic evidence to its source type, file, and location on a standard Windows 10/11 system. All sources will be assessed during the evidence identification phase.

| Evidence Category | Source Type | File / Key Location |
|---|---|---|
| USB device connection history | Registry hive | `SYSTEM` — `Enum\USBSTOR` |
| All USB device classes | Registry hive | `SYSTEM` — `Enum\USB` |
| Drive letter assignments | Registry hive | `SYSTEM` — `MountedDevices` |
| Per-user drive interaction | Registry hive | `NTUSER.DAT` — `MountPoints2` |
| First-time device installation log | Plain text log | `%SystemRoot%\INF\setupapi.dev.log` |
| Device connection timestamps | Windows Event Log | `Microsoft-Windows-DriverFrameworks-UserMode%4Operational.evtx` |
| Driver installation events | Windows Event Log | `System.evtx` |
| Recently opened files | Binary LNK files | `%APPDATA%\Microsoft\Windows\Recent\*.lnk` |
| Jump List file access history | Binary OLE files | `%APPDATA%\Microsoft\Windows\Recent\AutomaticDestinations\` |
| Recent items (legacy) | Binary LNK files | `%APPDATA%\Microsoft\Windows\Recent\` |
| Folder navigation history | Registry hive | `NTUSER.DAT` — `Shell\BagMRU`, `Shell\Bags` |
| File system timestamps | MFT record | `$MFT` (if a full disk image is available) |

### 1.3 Pre-Identification Checklist

Before proceeding to acquisition, confirm the following:

- [ ] The operating system of the source system is identified (Windows 10 or Windows 11 assumed for this project)
- [ ] The number of user profiles on the system is known (each profile requires a separate `NTUSER.DAT`)
- [ ] The number of Windows ControlSets present in the SYSTEM hive is noted
- [ ] Whether Prefetch is enabled on the source system is determined (controlled by `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters\EnablePrefetcher`)
- [ ] Whether the DriverFrameworks-UserMode/Operational event log is enabled (it is not enabled by default on all configurations)
- [ ] The time zone setting of the source system is recorded (required for UTC conversion)

### 1.4 Source Prioritisation

Evidence sources are prioritised in the following order for this project, based on their likelihood of containing direct USB artifacts:

| Priority | Source | Rationale |
|---|---|---|
| 1 | `SYSTEM` hive — `Enum\USBSTOR` | Primary USB storage device record |
| 2 | DriverFrameworks-UserMode Event Log | Direct connection and disconnection timestamps |
| 3 | `setupapi.dev.log` | First-time installation records with timestamps |
| 4 | `NTUSER.DAT` — `MountPoints2` | Links device to specific user account |
| 5 | LNK files and Jump Lists | Indirect file access evidence |
| 6 | ShellBag entries | Folder navigation on USB drive |
| 7 | `$MFT` | File system timestamps (requires full disk image) |

---

## 2. Evidence Acquisition

### 2.1 Objective

Obtain working copies of all identified evidence sources in a manner that preserves their forensic integrity. No modification of source data should occur during or after acquisition.

### 2.2 Acquisition Approach

This project uses sample forensic data from publicly available repositories. The following sources are approved:

- **NIST CFReDS** (Computer Forensics Reference Data Sets) — `cfreds.nist.gov`
- **Digital Corpora** — `digitalcorpora.org`
- **DFIR Training resources** — accessible via the course lab environment

For each selected dataset, the following applies:

- Download files directly from the official repository page.
- Do not download from mirror sites or third-party redistributors.
- Confirm the dataset licence permits forensic training use before downloading.

### 2.3 Files to Acquire

From the selected forensic image or dataset, acquire the following files. If a full disk image is available, extract individual files using Autopsy or the DFIR Labs environment. If only hive exports are available, proceed with those.

| File | Typical size | Where to find it in a disk image |
|---|---|---|
| `SYSTEM` hive | 5–30 MB | `%SystemRoot%\System32\config\SYSTEM` |
| `SOFTWARE` hive | 20–80 MB | `%SystemRoot%\System32\config\SOFTWARE` |
| `NTUSER.DAT` (per user) | 2–20 MB | `%USERPROFILE%\NTUSER.DAT` |
| `UsrClass.dat` (per user) | 1–10 MB | `%LOCALAPPDATA%\Microsoft\Windows\UsrClass.dat` |
| `setupapi.dev.log` | Variable | `%SystemRoot%\INF\setupapi.dev.log` |
| `Microsoft-Windows-DriverFrameworks-UserMode%4Operational.evtx` | Variable | `%SystemRoot%\System32\winevt\Logs\` |
| `System.evtx` | Variable | `%SystemRoot%\System32\winevt\Logs\` |
| `Setup.evtx` | Variable | `%SystemRoot%\System32\winevt\Logs\` |
| `*.lnk` files from Recent | Kilobytes each | `%APPDATA%\Microsoft\Windows\Recent\` |
| AutomaticDestinations Jump Lists | Variable | `%APPDATA%\Microsoft\Windows\Recent\AutomaticDestinations\` |
| `$MFT` | Large (proportional to volume) | Root of NTFS volume — requires Autopsy or file carving |

### 2.4 Extraction Using Autopsy (Free)

If a full disk image (`.E01`, `.dd`, `.img`) is available, use the **Autopsy** digital forensics platform (free, open-source) to extract individual files:

1. Open Autopsy and create a new case.
2. Add the disk image as a data source.
3. Allow Autopsy to complete its ingest modules.
4. Navigate to the file of interest in the **Directory Tree** panel.
5. Right-click the file → **Extract File(s)** → save to a working directory.
6. Record the extracted file's full path within the image in the chain of custody log.

If **Autopsy Web Interface** is available in the DFIR Labs environment, use it via the browser following the same logical steps.

### 2.5 Extraction Using the DFIR Labs Environment

If the course DFIR Labs environment provides access to pre-loaded forensic images:

1. Log in to the DFIR Labs environment.
2. Navigate to the provided image and use the built-in file browser to locate target files.
3. Export each file using the platform's export function.
4. Download to a local working directory.
5. Record the export date, time, and filename in the chain of custody log.

### 2.6 Working Copy Protocol

Immediately upon acquisition:

1. Create a dedicated working directory for the examination (e.g., `PP36_examination/working/`).
2. Copy acquired files into this directory. Never work on the original downloaded files.
3. Set the original downloaded files to read-only (`Properties` → uncheck `Read-only` to confirm it is set, or use `attrib +r filename` in PowerShell).
4. Verify the working copy's hash matches the original before proceeding to analysis.

---

## 3. Hash Verification

### 3.1 Objective

Establish cryptographic baselines for all acquired evidence files before analysis begins, and re-verify those baselines after analysis concludes. Any modification to source files during examination must be detected and documented.

### 3.2 Algorithms

Both MD5 and SHA-256 will be computed for every evidence file:

| Algorithm | Why it is used |
|---|---|
| MD5 | Widely published in NIST and DFIR reference datasets; fast to compute; used for cross-reference with published values |
| SHA-256 | Collision-resistant; current standard for forensic integrity verification; stronger assurance than MD5 alone |

MD5 alone is insufficient for modern forensic work. Using both algorithms provides backward compatibility with published reference values and meets current best-practice standards.

### 3.3 Tool: CyberChef

**URL:** `https://gchq.github.io/CyberChef/`

CyberChef runs entirely within the browser. It does not upload files to a remote server; all computation is performed locally in the browser's JavaScript engine. This makes it appropriate for use with forensic sample data.

#### Pre-Analysis Hash Procedure

1. Open CyberChef in a Chrome or Firefox browser.
2. In the **Input** panel, click **Open file** (folder icon) and select the source file.
3. In the **Recipe** panel, add the following operations in order:
   - `MD5` (from the Hash category)
   - `SHA2-256` (from the Hash category)
4. The **Output** panel will display both hash values.
5. Copy both values and record them in the chain of custody log (see Section 4).
6. Repeat for every evidence file before any analysis step is taken.

#### Post-Analysis Hash Procedure

After completing all analysis on a given evidence file:

1. Reload the source file (the original, not the working copy) in CyberChef.
2. Apply the same MD5 and SHA-256 recipe.
3. Compare output values character-by-character against the pre-analysis record.
4. Document the result (match or mismatch) in the chain of custody log.

### 3.4 Handling a Hash Mismatch

If a post-analysis hash does not match the pre-analysis baseline:

1. **Stop.** Do not use any findings derived from that file.
2. Determine whether the mismatch is on the original or the working copy.
3. If the original has changed: the acquisition or storage environment is compromised. Document fully and do not proceed.
4. If only the working copy has changed: discard the working copy, create a new one from the original, re-verify, and restart analysis from Step 5.
5. Document the incident in the chain of custody log with full details: file name, original hash, new hash, timestamp, and probable cause.

### 3.5 Hash Record Format

```
File:           SYSTEM
Size (bytes):   [record exact byte count]
MD5:            [32 hex characters]
SHA-256:        [64 hex characters]
Computed by:    CyberChef (browser-based, local computation)
Date/time UTC:  [YYYY-MM-DD HH:MM:SS]
Examiner:       [Name / Student ID]
Status:         Pre-analysis baseline
```

Repeat this block for every file. Add a corresponding post-analysis block after examination concludes.

---

## 4. Chain of Custody Documentation

### 4.1 Objective

Maintain a complete, chronological record of every action taken on every evidence file, from initial acquisition through final reporting. The chain of custody log must be sufficient for an independent examiner to reproduce the examination and verify its integrity.

### 4.2 Chain of Custody Log Structure

Maintain a single log file for the entire examination (e.g., `chain_of_custody.md` or a spreadsheet). Each entry records one discrete action.

#### Log Entry Fields

| Field | Description |
|---|---|
| Entry number | Sequential integer |
| Date and time (UTC) | When the action was taken |
| Examiner | Name and student ID |
| Action type | Acquisition / Hash verification / Analysis / Export / Report |
| File(s) affected | Exact filename(s) |
| Tool used | Tool name and version or URL |
| Input | What was provided to the tool |
| Output | What the tool produced (filename, hash, value, etc.) |
| Notes | Anomalies, decision points, or deviations from procedure |

#### Sample Entries

```
Entry 1
Date/Time UTC:   2025-MM-DD HH:MM:SS
Examiner:        [Name / ID]
Action type:     Acquisition
File(s):         SYSTEM (hive export)
Tool used:       Autopsy 4.x / DFIR Labs export function
Source:          NIST CFReDS dataset [dataset name and URL]
Output:          SYSTEM saved to PP36_examination/working/SYSTEM
Notes:           Working copy created. Original set to read-only.

Entry 2
Date/Time UTC:   2025-MM-DD HH:MM:SS
Examiner:        [Name / ID]
Action type:     Hash verification (pre-analysis)
File(s):         SYSTEM
Tool used:       CyberChef (gchq.github.io/CyberChef) — local browser computation
MD5:             [value]
SHA-256:         [value]
Notes:           Baseline established. Values recorded before any analysis.
```

### 4.3 Custody Principles

- The log must be written at the time of each action, not reconstructed after the fact.
- Each action entry must be completed before the next action begins.
- No evidence file is touched without a corresponding log entry.
- The log itself must be retained as part of the final project documentation.

### 4.4 System Time Verification

Before beginning analysis, record the system time of the examination machine in UTC. This establishes the examiner's clock baseline and allows any timestamps recorded during examination to be assessed for accuracy.

```
Examination machine:     [OS and version]
System time (UTC):       [YYYY-MM-DD HH:MM:SS]
Method:                  [NTP-synced / manual comparison to time.nist.gov]
```

---

## 5. Registry Artifact Review

### 5.1 Overview

The Windows registry is the primary source of USB device forensic evidence. This section covers each relevant registry key in examination order. All registry analysis will be performed using free or browser-accessible tools.

**Primary tool:** Registry Viewer (free edition)  
**Secondary tool / hex fallback:** CyberChef → From Hex → Decode Text  
**Alternative:** RegRipper (command-line, free) where accessible in the lab environment

#### General Registry Examination Procedure

For each hive file:

1. Load the hive into Registry Viewer.
2. Navigate to the target key path.
3. For each subkey and value of interest:
   a. Record the key path.
   b. Record each value: name, type, and decoded data.
   c. Record the key's LastWrite timestamp (shown in Registry Viewer's details panel).
4. Export the key tree using the tool's export function, or manually transcribe values into the artifact log.
5. For any binary (`REG_BINARY`) value, copy the raw hex content and decode it using CyberChef → **From Hex** → **Decode Text** (UTF-16-LE encoding for most Windows string data).

#### ControlSet Note

`CurrentControlSet` is a registry symlink. The hive may contain `ControlSet001`, `ControlSet002`, or both. Always check which ControlSet is active (indicated by `HKLM\SYSTEM\Select\Current`) and examine all ControlSets present, as historical entries from previous boot sessions may appear in an inactive ControlSet.

---

### 5.2 SYSTEM Hive — Top-Level Orientation

**Hive file:** `%SystemRoot%\System32\config\SYSTEM`  
**Purpose:** The SYSTEM hive contains hardware device enumeration data, ControlSet configurations, and system-level settings. It is the primary hive for USB artifact analysis.

#### 5.2.1 Identifying Active ControlSet

Before examining USB keys, determine the active ControlSet:

1. Navigate to `SYSTEM\Select` in Registry Viewer.
2. Read the value `Current` — this integer (1 or 2) indicates which ControlSet is active.
3. The active ControlSet is `ControlSet00[n]` where `[n]` matches the `Current` value.
4. Record this before proceeding. All subsequent registry paths in this section use `CurrentControlSet`; substitute the actual ControlSet name as appropriate.

| Value Name | Description |
|---|---|
| `Current` | Active ControlSet number |
| `LastKnownGood` | Last ControlSet confirmed to boot successfully |
| `Failed` | ControlSet that failed to boot (if applicable) |

---

### 5.3 Enum\USB

**Full key path:** `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Enum\USB`  
**Hive:** SYSTEM

This key enumerates **all** USB device classes connected to the system — not limited to storage devices. It includes keyboards, mice, hubs, cameras, network adapters, and any other USB device class.

#### Subkey Structure

```
Enum\USB\
  └── VID_{VendorID}&PID_{ProductID}          ← Device class level
        └── {SerialNumberOrGeneratedID}         ← Device instance level
              ├── DeviceDesc    (REG_SZ)
              ├── HardwareID    (REG_MULTI_SZ)
              ├── Mfg           (REG_SZ)
              ├── Class         (REG_SZ)
              ├── ClassGUID     (REG_SZ)
              └── Service       (REG_SZ)
```

#### Examination Steps

1. Expand the `Enum\USB` key in Registry Viewer.
2. Record all VID/PID combinations present. These identify connected device vendors and product lines.
3. For each VID/PID subkey, expand to the instance level. Record all instance identifiers.
4. Record the `DeviceDesc`, `Mfg`, and `Class` values for each instance.
5. Record the LastWrite timestamp for each instance subkey.
6. Note the `ClassGUID` value — cross-reference with known GUIDs to confirm device type:

| ClassGUID | Device Class |
|---|---|
| `{36fc9e60-c465-11cf-8056-444553540000}` | USB (generic) |
| `{4d36e967-e325-11ce-bfc1-08002be10318}` | Disk drives |
| `{4d36e96f-e325-11ce-bfc1-08002be10318}` | Mice |
| `{4d36e96b-e325-11ce-bfc1-08002be10318}` | Keyboards |

#### Forensic Value

The `Enum\USB` key supplements `Enum\USBSTOR` by showing non-storage USB devices connected at the same time as a storage device. A USB hub or USB keyboard present alongside a storage device may establish context for a session.

---

### 5.4 Enum\USBSTOR

**Full key path:** `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Enum\USBSTOR`  
**Hive:** SYSTEM

This is the primary key for USB mass storage device forensics. It records every USB storage class device connected to the system since the Windows installation.

#### Subkey Structure

```
Enum\USBSTOR\
  └── Disk&Ven_{Manufacturer}&Prod_{Model}&Rev_{Revision}   ← Device class
        └── {InstanceIdentifier}                             ← Device instance
              ├── FriendlyName      (REG_SZ)
              ├── HardwareID        (REG_MULTI_SZ)
              ├── Mfg               (REG_SZ)
              ├── DeviceDesc        (REG_SZ)
              ├── ClassGUID         (REG_SZ)
              ├── ConfigFlags       (REG_DWORD)
              └── Properties\       (subkey — additional timestamps)
                    └── {GUID}\
                          └── 0064  ← First connection time (binary FILETIME)
                          └── 0066  ← Last connection time (binary FILETIME)
                          └── 0067  ← Last removal time (binary FILETIME)
```

#### 5.4.1 Device Class Subkey Examination

For each device class subkey:

1. Record the full class string: `Disk&Ven_[X]&Prod_[Y]&Rev_[Z]`.
2. Parse the manufacturer (`Ven_`), product name (`Prod_`), and firmware revision (`Rev_`) from the class string.
3. Record the LastWrite timestamp of the class subkey.

#### 5.4.2 Device Instance Subkey Examination

For each instance subkey beneath a class subkey:

1. Record the full instance identifier string.
2. Determine serial number type using the following rule:

| Position | Character | Classification |
|---|---|---|
| Second character | Not `&` | Manufacturer-supplied serial number |
| Second character | `&` | Windows-generated identifier (device supplied no serial number) |

3. Record the following values:

| Value | Type | Forensic Significance |
|---|---|---|
| `FriendlyName` | REG_SZ | Human-readable device name as displayed in Windows |
| `HardwareID` | REG_MULTI_SZ | Compatible driver identifiers; confirms device class |
| `Mfg` | REG_SZ | Manufacturer name |
| `DeviceDesc` | REG_SZ | Device description |
| `ConfigFlags` | REG_DWORD | Configuration flags; value `0` indicates successful installation |

4. Record the LastWrite timestamp of the instance subkey. This represents the most recent time Windows updated any value within this key — typically the last connection.

#### 5.4.3 Properties Subkey — Granular Timestamps

Navigate to the `Properties` subkey beneath each device instance. Within the Properties tree, locate the GUID `{83da6326-97a6-4088-9453-a1923f573b29}` and examine subkeys `0064`, `0066`, and `0067`:

| Subkey | Content | Forensic Meaning |
|---|---|---|
| `0064` | Binary FILETIME (8 bytes) | First time this device was connected to this system |
| `0066` | Binary FILETIME (8 bytes) | Most recent time this device was connected |
| `0067` | Binary FILETIME (8 bytes) | Most recent time this device was safely removed or ejected |

**Decoding FILETIME values:**  
Windows FILETIME is a 64-bit integer representing the number of 100-nanosecond intervals since January 1, 1601, UTC. To decode using CyberChef:

1. Copy the raw hex bytes from the registry value.
2. Open CyberChef → **From Hex** → **Windows Filetime to UNIX Timestamp** → **From UNIX Timestamp**.
3. The output is a human-readable UTC date and time.
4. Record the decoded timestamp in the artifact log.

> **Note:** The `Properties` subkey and FILETIME values are present on Windows 7 and later. Their availability in a specific sample image depends on the Windows version and how the hive was acquired. If these subkeys are absent, rely on the instance subkey's LastWrite timestamp.

#### 5.4.4 Artifact Log Fields — USBSTOR

For each device instance identified, record:

```
Key path:           SYSTEM\CurrentControlSet\Enum\USBSTOR\[class]\[instance]
Instance ID:        [full string]
Serial number type: [manufacturer-supplied / windows-generated]
Friendly name:      [value or "not present"]
Manufacturer:       [value]
Device desc:        [value]
Hardware ID:        [first entry]
Last write (UTC):   [timestamp from Registry Viewer]
First connect (UTC):[decoded from Properties\0064, if present]
Last connect (UTC): [decoded from Properties\0066, if present]
Last removal (UTC): [decoded from Properties\0067, if present]
Cross-validated:    [Yes / No / Pending]
```

---

### 5.5 MountedDevices

**Full key path:** `HKEY_LOCAL_MACHINE\SYSTEM\MountedDevices`  
**Hive:** SYSTEM

This key maps volume identifiers (GUIDs and device signatures) to the drive letters or mount points assigned when a volume is mounted. It allows an examiner to correlate a specific USB device's volume GUID with the drive letter Windows assigned during connection.

#### Value Structure

| Value name format | Maps to |
|---|---|
| `\DosDevices\C:` | System volume (typically fixed disk) |
| `\DosDevices\E:` | Removable volume assigned to drive letter E |
| `\??\Volume{GUID}` | Volume GUID — not yet assigned a drive letter, or historically assigned |

Each value contains binary data encoding the device's volume signature. The structure differs between MBR and GPT disks:

- **MBR disk signature:** 12 bytes — disk signature (4 bytes) + partition offset (8 bytes)
- **GPT disk:** Contains the volume GUID in binary form

#### Examination Steps

1. Open the `MountedDevices` key in Registry Viewer.
2. List all value names.
3. Identify values with drive letter names in the format `\DosDevices\[Letter]:`.
4. For each drive letter value, copy the raw binary data.
5. Paste into CyberChef → **From Hex** → inspect the byte sequence.
6. Cross-reference the binary content with the volume GUIDs found in USBSTOR `Properties` subkeys.
7. If a match is found, the drive letter is confirmed as having been assigned to that specific USB device.
8. Record the association in the artifact log.

#### Forensic Value

This key answers: *what drive letter was assigned to the USB device?* This is essential for correlating drive letters found in LNK files and Jump Lists with specific physical USB devices.

---

### 5.6 MountPoints2 (NTUSER.DAT — Per User)

**Full key path:** `HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2`  
**Hive:** `NTUSER.DAT` (one per user profile)

This key records which volumes each specific user account interacted with through Windows Explorer. It is populated when a user opens or navigates to a mounted volume.

#### Examination Steps

1. Load each user's `NTUSER.DAT` hive into Registry Viewer.
2. Navigate to `Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2`.
3. List all subkey names — each is a volume GUID or drive letter.
4. Record the LastWrite timestamp of each subkey. This represents the last time the user interacted with that volume via Explorer.
5. Cross-reference each GUID against the GUIDs found in `MountedDevices` and USBSTOR `Properties` subkeys.

#### Forensic Interpretation

| Finding | Interpretation |
|---|---|
| GUID present in User A's MountPoints2 | User A's Explorer session opened this volume |
| GUID absent in User B's MountPoints2 | User B did not open this volume in Explorer during that session |
| Multiple user profiles contain the same GUID | Multiple users accessed the same USB volume (at different times) |

> **Caveat:** Absence of a GUID in MountPoints2 does not prove a user did not access files on the device. Access via the command line, scripts, or applications that bypass Windows Shell would not create a MountPoints2 entry.

---

## 6. Log Artifact Review

### 6.1 setupapi.dev.log

**File path:** `%SystemRoot%\INF\setupapi.dev.log`  
**Format:** Plain text (UTF-16 LE on Windows 7+, ANSI on earlier versions)

The `setupapi.dev.log` file records Windows Plug and Play (PnP) device installation activity. Every time a USB device is connected for the first time, Windows installs the appropriate driver and records this in the setup log. This makes the log a valuable source of **first-connection timestamps** that predate Windows Event Log entries.

#### 6.1.1 File Acquisition

Extract `setupapi.dev.log` from:
```
[Windows volume]\Windows\INF\setupapi.dev.log
```

On systems that have undergone Windows upgrades, an older log may exist at:
```
[Windows volume]\Windows\INF\setupapi.dev.log.bak
```
Both files should be acquired and examined.

#### 6.1.2 Examination Procedure

1. Open the log file in a browser-based text viewer or copy the content into an online text editor.
2. Search for the string `USBSTOR` using `Ctrl+F` (browser) or the text editor's find function.
3. For each match, read the surrounding log block. A typical USB device installation entry has the following structure:

```
>>>  [Device Install (Hardware initiated) - USBSTOR\Disk&Ven_...&Prod_...&Rev_...]
>>>  Section start [date] [time]
     ...
     Device instance: USBSTOR\Disk&Ven_[X]&Prod_[Y]&Rev_[Z]\[InstanceID]
     ...
<<<  Section end [date] [time] Exit code 0x00000000
```

4. Extract and record:
   - The full device instance string
   - The section start timestamp (date and time)
   - The exit code (code `0x00000000` indicates successful installation)
5. Repeat for all USBSTOR matches in the log.
6. Also search for `USB\VID_` to identify any non-storage USB devices installed at the same time.

#### 6.1.3 Forensic Value

| Data Point | Forensic Significance |
|---|---|
| First-occurrence timestamp | Confirms when a specific device was first connected to this Windows installation |
| Exit code | Confirms whether the installation succeeded or failed |
| Multiple entries for same device | May indicate reinstallation after driver removal, or use on multiple machines |

The `setupapi.dev.log` timestamp is typically the most reliable indicator of **first connection** because it is written at the time of driver installation and is not subject to the log rotation or enabling requirements of the Windows Event Log.

#### 6.1.4 Time Zone Handling

Timestamps in `setupapi.dev.log` are written in **local system time**, not UTC. Apply the system time zone offset recorded during the evidence identification phase to convert each timestamp to UTC before entering it in the unified timeline.

---

### 6.2 Windows Event Logs

**Format:** Binary EVTX (Windows Vista and later)  
**Tool:** Online EVTX viewer (browser-based); alternatively, the DFIR Labs environment's log viewer

#### 6.2.1 Log Files to Examine

| Log file | Path in disk image | Primary use |
|---|---|---|
| `Microsoft-Windows-DriverFrameworks-UserMode%4Operational.evtx` | `%SystemRoot%\System32\winevt\Logs\` | USB connection and disconnection |
| `System.evtx` | `%SystemRoot%\System32\winevt\Logs\` | Driver service installation |
| `Setup.evtx` | `%SystemRoot%\System32\winevt\Logs\` | Plug and Play setup activity |
| `Security.evtx` | `%SystemRoot%\System32\winevt\Logs\` | Check for Event ID 1102 (log cleared) |

#### 6.2.2 Log Availability Check

Before analysis, confirm each log file:

- **Exists:** Some logs may be absent if they were never enabled on the source system.
- **Is not empty:** Check file size. An EVTX file smaller than 69,632 bytes (the minimum valid header size) is likely corrupt or empty.
- **Has not been cleared:** Open each log and check for Event ID **1102** (Security log cleared) or Event ID **104** (System log cleared). Document any clearing events as potential anti-forensics activity.

Record availability status for each log in the chain of custody log.

#### 6.2.3 Examination Procedure — DriverFrameworks-UserMode Log

1. Upload the `.evtx` file to the selected online EVTX viewer.
2. If the viewer supports filtering, filter by the following Event IDs:

| Event ID | Provider | Meaning |
|---|---|---|
| **20001** | Microsoft-Windows-DriverFrameworks-UserMode | USB device plugged in (UMDF session started) |
| **20003** | Microsoft-Windows-DriverFrameworks-UserMode | USB device removed (UMDF session ended) |

3. For each Event ID 20001 entry, extract and record:
   - Timestamp (UTC)
   - `LifetimeId` — session identifier linking 20001 to its corresponding 20003
   - `InstanceId` — full device instance path (e.g., `USB\VID_XXXX&PID_XXXX\[InstanceID]`)
   - `UMDFVersion`

4. For each Event ID 20003 entry, extract and record:
   - Timestamp (UTC)
   - `LifetimeId` — must match a 20001 entry to reconstruct the full connection session
   - `InstanceId`

5. Pair each 20001 event with its corresponding 20003 event using the `LifetimeId`. The time difference between them represents the duration the device was connected during that session.

#### 6.2.4 Examination Procedure — System.evtx

Filter for:

| Event ID | Source | Meaning |
|---|---|---|
| **7045** | Service Control Manager | New service installed (first-time USB driver installation) |
| **7034** | Service Control Manager | Service terminated unexpectedly (rare; may indicate driver issue) |

For Event ID 7045 entries, record:
- Timestamp (UTC)
- `ServiceName`
- `ImagePath`
- `ServiceType`

Cross-reference the timestamp of a 7045 event with the corresponding `setupapi.dev.log` entry to confirm a first-time device connection.

#### 6.2.5 Artifact Log Fields — Event Logs

```
Log file:           [filename]
Event ID:           [number]
Timestamp UTC:      [YYYY-MM-DD HH:MM:SS.mmm]
LifetimeId:         [value, if present]
InstanceId:         [full device path string]
Paired event:       [20001 ↔ 20003 pairing, or "unpaired"]
Connection duration:[calculated, if both events present]
Notes:              [anomalies, missing pairs, partial records]
```

---

## 7. File Transfer Artifact Review

### 7.1 Overview

Windows does not maintain a native file transfer log for USB operations. The sources examined in this section provide **indirect** evidence that files were accessed from a USB-mounted volume. Each source confirms a different type of user interaction:

| Source | Confirms |
|---|---|
| LNK files | A file at a specific path was opened |
| Jump Lists | Files accessed via a specific application |
| Recent files | Files recently opened by the user |
| ShellBags | A folder on the USB volume was navigated to |
| `$MFT` timestamps | A file's creation, modification, or access time on the NTFS volume |

> All findings from this section must be qualified as indirect evidence. No source in this section alone proves that data was copied or exfiltrated — only that it was opened, viewed, or navigated to.

---

### 7.2 LNK Files

**Location:** `%USERPROFILE%\AppData\Roaming\Microsoft\Windows\Recent\`  
**Format:** Binary (Windows Shell Link — MS-SHLLINK specification)

LNK files are created or updated automatically by Windows when a user opens a file using Windows Explorer or a supported application. The LNK file records the target file's full path, volume information, and timestamps.

#### 7.2.1 Acquisition

From the forensic image, extract all `.lnk` files from:
```
[UserProfile]\AppData\Roaming\Microsoft\Windows\Recent\
```
Also check subfolders of `Recent\`, which may contain categorised shortcut files.

#### 7.2.2 Examination Using CyberChef

1. Open CyberChef.
2. Load a `.lnk` file via **Input → Open file**.
3. Search the **Operations** panel for `Parse LNK` and add it to the recipe.
4. The output will decode the LNK structure into readable fields.

Key fields to extract and record:

| LNK Field | Forensic Value |
|---|---|
| `Target path` | Full path of the opened file — if it begins with a removable drive letter, this indicates USB access |
| `Drive type` | `3` = Fixed disk; `2` = Removable disk |
| `Drive serial number` | Volume serial number of the drive at time of access |
| `Volume label` | Label of the target volume |
| `File size` | Size of the target file at time of access |
| `Created time` | File creation timestamp (from target) |
| `Modified time` | File modification timestamp (from target) |
| `Accessed time` | File last access timestamp (from target) |
| `Machine ID` | NetBIOS name of the machine where the file was accessed |

#### 7.2.3 Identifying USB-Related LNK Files

A LNK file is considered a candidate USB artifact if any of the following are true:

- `Drive type` value is `2` (Removable disk)
- `Target path` begins with a drive letter identified in the MountedDevices analysis as having been assigned to a USB device
- The file creation timestamp falls within a known USB connection window (from Event Log analysis)

#### 7.2.4 Fallback: Manual Hex Inspection

If CyberChef's LNK parser does not produce output (e.g., unsupported LNK version):

1. Load the file in CyberChef → **From Hex** to view raw bytes.
2. The LNK header is 76 bytes. Bytes 52–55 (`ShowCommand` field onwards) begin the link flags.
3. The `LocalBasePath` string (if present in the `LinkInfo` block) contains the target path in ASCII or UTF-16.
4. Manually locate and read the path string.

---

### 7.3 Jump Lists

**Location:** `%USERPROFILE%\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\`  
**Format:** OLE Compound Document (each file is a collection of LNK entries)

Jump Lists are created by Windows to support the taskbar's jump list functionality. Each file in `AutomaticDestinations\` corresponds to a specific application (identified by its AppID in the filename) and contains a list of recently accessed files for that application.

#### 7.3.1 Acquisition

Extract all files from:
```
[UserProfile]\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\
```

Files are named `{AppID}.automaticDestinations-ms`. Common application AppIDs include:

| AppID | Application |
|---|---|
| `1b4dd67f29cb1962` | Windows Explorer |
| `5f7b5f1e01b83767` | Microsoft Word (varies by version) |
| `b91c03afa5973c65` | Notepad |

#### 7.3.2 Examination Procedure

Jump List files are OLE Compound Documents. Each internal stream is a standard LNK file. Examine them as follows:

1. If the DFIR Labs environment or Autopsy provides a Jump List parser, use it to extract the internal LNK entries.
2. Alternatively, use a browser-based OLE viewer or export individual LNK streams from the compound document using a free OLE extraction tool.
3. For each extracted LNK entry, apply the same LNK examination procedure described in Section 7.2.
4. Record the AppID to identify which application accessed the file.

#### 7.3.3 Forensic Value

Jump Lists retain records of file access that may persist after the corresponding entry in the Recent folder has been overwritten. They can extend the history of files accessed from a USB drive beyond what LNK files alone reveal.

---

### 7.4 Recent Files (Shell MRU Lists)

**Location:** `NTUSER.DAT`  
**Key paths:**
```
Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs
Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU
Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\LastVisitedPidlMRU
```

These keys record the most recently accessed files and locations through different Windows interfaces.

#### 7.4.1 RecentDocs

`RecentDocs` stores the same information as LNK files but in registry form as binary Shell Item data. It is organised by file extension:

```
RecentDocs\
  └── .docx\    ← files with this extension
  └── .pdf\
  └── [Folder]\ ← recently accessed folders
```

Each value within these subkeys is a binary-encoded Shell Item (Shell Link target). To examine:

1. Load the `NTUSER.DAT` hive in Registry Viewer.
2. Navigate to `Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs`.
3. For each extension subkey of interest, examine the values.
4. Copy binary data for each value into CyberChef → **From Hex** to view raw content.
5. For full decoding, use a dedicated online Shell Item parser if available in the lab environment.
6. Look for path strings referencing drive letters associated with USB devices.

#### 7.4.2 OpenSavePidlMRU

Records paths used in Open and Save dialog boxes. If a user opened or saved a file to a USB drive via a dialog, the path may appear here.

1. Navigate to `Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU`.
2. Examine each extension subkey.
3. Values are binary Shell Item data; decode using the same method as RecentDocs.

---

### 7.5 ShellBags

**Location:** `NTUSER.DAT` and `UsrClass.dat`  
**Key paths:**
```
NTUSER.DAT:     Software\Microsoft\Windows\Shell\BagMRU
                Software\Microsoft\Windows\Shell\Bags
UsrClass.dat:   Local Settings\Software\Microsoft\Windows\Shell\BagMRU
                Local Settings\Software\Microsoft\Windows\Shell\Bags
```

ShellBags record Windows Explorer folder navigation history. When a user opens a folder — including the root of a USB drive or any subfolder — a ShellBag entry is created or updated.

#### 7.5.1 BagMRU Structure

The `BagMRU` key forms a tree that mirrors the folder hierarchy the user navigated. Each node in the tree contains:

- Binary Shell Item data encoding the folder path
- A `MRUListEx` value indicating the order in which subfolders were most recently accessed

#### 7.5.2 Examination Procedure

1. Load `NTUSER.DAT` (and `UsrClass.dat` if available) into Registry Viewer.
2. Navigate to `Software\Microsoft\Windows\Shell\BagMRU`.
3. Traverse the tree structure, expanding each subkey.
4. For each node, copy the binary value data into CyberChef → **From Hex** to view raw bytes.
5. Look for Shell Item type byte `0x2F` at the start of a Shell Item — this indicates a **drive or volume node**.
6. If a volume node is found, check whether the drive letter or GUID matches a known USB device from the registry analysis.
7. Record:
   - Full BagMRU key path
   - Decoded folder or volume identifier
   - LastWrite timestamp of the BagMRU subkey

#### 7.5.3 Forensic Value and Limitations

| Aspect | Detail |
|---|---|
| **Persistence** | ShellBag entries persist long after the USB device is removed |
| **Confirms** | User navigated to a specific folder on the USB volume |
| **Does not confirm** | Which files were accessed within the folder, or whether files were copied |
| **Multiple profiles** | Must be examined separately for each user account |

---

### 7.6 $MFT Timestamps (If a Disk Image Is Available)

**Applicability:** This step applies only if a full NTFS disk image of the USB drive itself is available. If only the host system's registry and logs are available, this step is not applicable and should be noted as a limitation.

**File:** `$MFT` — the NTFS Master File Table  
**Location:** Root of the NTFS volume (e.g., the USB drive's NTFS partition)

The `$MFT` contains one record for every file and directory on the volume, including four timestamps per file and per directory:

| Timestamp | NTFS Attribute | Description |
|---|---|---|
| Created (`$SI`) | `$STANDARD_INFORMATION` | File creation time (modifiable by applications) |
| Modified (`$SI`) | `$STANDARD_INFORMATION` | Last data modification time |
| MFT Modified (`$SI`) | `$STANDARD_INFORMATION` | Last time the MFT record was changed |
| Accessed (`$SI`) | `$STANDARD_INFORMATION` | Last access time |
| Created (`$FN`) | `$FILE_NAME` | File creation time (set by NTFS; harder to manipulate) |
| Modified (`$FN`) | `$FILE_NAME` | Last modification time (NTFS-level) |

#### 7.6.1 Examination Using Autopsy

If the USB drive's image is available:

1. Add the USB drive image as a data source in Autopsy.
2. Navigate to the root of the NTFS volume.
3. Locate `$MFT` in the metadata files section.
4. Use Autopsy's built-in MFT parser to examine file records.
5. Filter for files of interest: recently accessed files, executables, documents.
6. Record timestamps from both the `$STANDARD_INFORMATION` and `$FILE_NAME` attributes where available.

#### 7.6.2 Timestamp Discrepancy Analysis

If `$STANDARD_INFORMATION` timestamps differ significantly from `$FILE_NAME` timestamps for the same file, this may indicate:

- Timestamp manipulation (anti-forensics) — `$STANDARD_INFORMATION` timestamps can be altered by applications; `$FILE_NAME` timestamps are harder to modify
- File copy operations — copying a file from one location to another resets `$STANDARD_INFORMATION` creation time but not `$FILE_NAME` attributes

Document any observed discrepancies and their potential interpretations.

#### 7.6.3 Recording $MFT Findings

```
File name:              [filename]
MFT record number:      [decimal]
$SI Created (UTC):      [timestamp]
$SI Modified (UTC):     [timestamp]
$SI MFT Modified (UTC): [timestamp]
$SI Accessed (UTC):     [timestamp]
$FN Created (UTC):      [timestamp, if available]
$FN Modified (UTC):     [timestamp, if available]
Timestamp discrepancy:  [Yes / No — describe if Yes]
Notes:                  [File path, parent directory, relevance to USB activity]
```

---

## 8. Timeline Reconstruction

### 8.1 Objective

Consolidate all timestamps from Sections 5, 6, and 7 into a single chronological timeline that reconstructs the history of USB device connections, disconnections, and file access events on the target system.

### 8.2 Timeline Entry Format

Each entry in the unified timeline must include the following fields:

| Field | Description |
|---|---|
| Timestamp (UTC) | Exact date and time in `YYYY-MM-DD HH:MM:SS` format |
| Source | Artifact source (registry key, log file, LNK file, etc.) |
| Event type | What happened (device connected, file opened, folder browsed, etc.) |
| Device identifier | Instance ID, serial number, GUID, or drive letter |
| User context | Which user account is associated with this event (if determinable) |
| Tool used | Which tool produced this timestamp |
| Cross-validated | Whether this timestamp was confirmed by a second source |
| Notes | Qualifications, anomalies, or interpretive caveats |

### 8.3 Timestamp Sources and Precedence

Not all timestamp sources are equally reliable. Apply the following precedence when multiple sources provide conflicting timestamps for the same event:

| Priority | Source | Notes |
|---|---|---|
| 1 (highest) | `$FILE_NAME` attribute in `$MFT` | Hardest to manipulate; set by NTFS kernel |
| 2 | Windows Event Log (Event IDs 20001, 20003) | Written by the operating system at event time |
| 3 | `setupapi.dev.log` timestamps | Written by PnP manager at installation; reliable for first connection |
| 4 | USBSTOR Properties FILETIME values (0064, 0066, 0067) | Registry-stored; set by Windows; reliable if hive not manipulated |
| 5 | USBSTOR instance subkey LastWrite timestamp | Registry LastWrite; may be updated by non-connection events |
| 6 | `$STANDARD_INFORMATION` in `$MFT` | Modifiable by applications; use with caution |
| 7 (lowest) | LNK file internal timestamps | May reflect target file timestamps, not access time |

### 8.4 Timeline Construction Procedure

1. Open an online spreadsheet tool or a local CSV file.
2. Create columns matching the fields in Section 8.2.
3. Enter all timestamps from Section 5 (Registry), Section 6 (Logs), and Section 7 (File Transfer artifacts) as individual rows.
4. **Convert all timestamps to UTC** before entering. Apply the system time zone offset recorded in Section 4.4 to any local-time sources (e.g., `setupapi.dev.log`).
5. Sort all rows by the Timestamp column in ascending order.
6. Review the sorted timeline for logical consistency:
   - A disconnection event (20003) must follow a connection event (20001) for the same device
   - A file access (LNK timestamp) must fall within a known connection window where possible
   - First-connection timestamp (`setupapi.dev.log` or Properties\0064) must be the earliest event for a given device

### 8.5 Gap and Anomaly Analysis

After sorting, review the timeline for:

| Anomaly | Possible interpretation |
|---|---|
| Connection event with no corresponding disconnection | Log was rotated before removal; device was connected at time of image acquisition; log was cleared |
| File access outside a known connection window | Drive letter was reused by a different device; timestamps were manipulated; connection event was not logged |
| `$SI` Created time earlier than `$FN` Created time | Potential timestamp manipulation — document and qualify |
| Gap in event log record (sudden skip in EventRecordID sequence) | Log entries may have been deleted or the log was cleared and restarted |

Document every anomaly in the timeline Notes field. Do not omit anomalies or silently discard inconsistent timestamps — every discrepancy must be explained.

---

## 9. Cross-Artifact Validation

### 9.1 Objective

Verify each significant finding by confirming it against a second independent artifact source. A finding supported by a single artifact source is considered preliminary. A finding supported by two or more independent sources is considered cross-validated.

### 9.2 Validation Matrix

Use the following matrix to guide cross-validation. For each primary finding, identify which secondary source should be used to confirm it.

| Primary finding | From | Cross-validate using |
|---|---|---|
| Device instance ID | USBSTOR | Event Log InstanceId field; `setupapi.dev.log` instance string |
| First connection timestamp | `setupapi.dev.log` | USBSTOR Properties\0064 FILETIME; Event ID 7045 timestamp |
| Last connection timestamp | USBSTOR Properties\0066 | Event ID 20001 timestamp |
| Drive letter assignment | MountedDevices | LNK file drive letter; MountPoints2 GUID |
| User account interaction | MountPoints2 | LNK files in user's Recent folder; ShellBag entries in user's NTUSER.DAT |
| File access from USB drive | LNK target path | Jump List entry; RecentDocs registry value |
| Folder navigation on USB drive | ShellBag entry | LNK file path; Jump List |
| Device serial number type | USBSTOR instance ID (second-char rule) | Hardware documentation (if available); Event Log InstanceId |

### 9.3 Cross-Validation Procedure

For each finding to be validated:

1. Record the primary finding: source, tool, value, and timestamp.
2. Identify the secondary source from the validation matrix.
3. Navigate to the secondary source using the appropriate tool.
4. Look for a corresponding entry.
5. Record the secondary finding: source, tool, value, and timestamp.
6. Compare the two findings field-by-field.
7. Record the result:
   - **Confirmed:** Both sources agree on the core value.
   - **Partial:** Sources agree on some fields but not all (e.g., timestamps differ by a small margin — document the difference).
   - **Unconfirmed:** No corresponding entry found in the secondary source — record as a limitation.
   - **Contradicted:** Secondary source produces a value that conflicts with the primary — document both values and investigate the discrepancy before reporting either.

### 9.4 Tool Cross-Validation

Where two independent tools can parse the same artifact type, use both and compare outputs:

| Artifact | Tool 1 | Tool 2 |
|---|---|---|
| Registry hive | Registry Viewer | RegRipper (if available) |
| Binary FILETIME | CyberChef FILETIME decoder | Manual calculation from hex |
| LNK file | CyberChef Parse LNK | Browser-based hex inspection |
| EVTX log | Online EVTX viewer | DFIR Labs log viewer (if available) |

Record any discrepancy between tool outputs. If two tools disagree on a value, do not report the value until the discrepancy is resolved or both outputs are reported with the caveat.

### 9.5 Negative Finding Validation

A **negative finding** — an expected artifact that is absent — must also be validated:

1. Confirm that the correct key path or file location was examined.
2. Confirm that the tool successfully loaded the hive or file without error.
3. Confirm that the key or file was absent, not simply inaccessible due to a tool error.
4. Document the negative finding explicitly: *"The key [path] was examined in [tool]; no subkeys or values were present."*

Negative findings are valid forensic observations and must appear in the report.

---

## 10. Limitations and Error Handling

### 10.1 Tool Limitations

| Tool | Limitation | Impact | Mitigation |
|---|---|---|---|
| CyberChef | File size limit in browser; very large hive files may not load | Cannot hash or parse large hive files directly | Extract target keys to text first; hash individual extracted files |
| CyberChef LNK parser | May not support all LNK specification versions | Some LNK files may not parse | Fall back to manual hex inspection using the MS-SHLLINK specification |
| Registry Viewer (free) | Does not recover deleted registry keys | Unlinked device entries may be missed | Note limitation; recommend commercial tool for deleted key recovery if needed |
| Registry Viewer (free) | LastWrite timestamps shown per key, not per value | Cannot determine exactly when a specific value last changed | Supplement with event log timestamps |
| Online EVTX viewer | May not support all EVTX format revisions | Some log files may fail to parse | Test with a reference file first; try an alternative EVTX tool |
| Online EVTX viewer | File upload to external service | Suitable for sample data only; not for real-world private evidence | Only upload publicly available sample data; confirm tool's data handling policy |
| Autopsy (free) | Full analysis requires local installation and disk space | May not be available in all browser-only environments | Use the DFIR Labs environment's Autopsy Web interface if available |
| Browser-based hex viewer | Manual interpretation is error-prone | Misreading binary structures produces incorrect findings | Cross-validate with a second tool; document byte offsets |

### 10.2 Evidence Source Limitations

| Artifact Source | Limitation |
|---|---|
| USBSTOR LastWrite timestamp | Updated whenever any value in the key is changed — not only on connection. A registry repair, antivirus scan, or system update may update this timestamp. |
| DriverFrameworks-UserMode log | Not enabled by default on all Windows configurations. If the log is absent, event-based timestamps are unavailable. |
| `setupapi.dev.log` | Records only first-time driver installations. Subsequent connections of the same device do not generate new entries. |
| MountPoints2 | Only records Shell (Explorer) interactions. Command-line or programmatic access to a USB drive does not create a MountPoints2 entry. |
| LNK files | Record file *opening*, not file *copying*. Cannot be used to assert data exfiltration. |
| ShellBag entries | Persist long after the device is removed. Their presence does not indicate the device was connected at a specific time — only that it was connected at some point in the past. |
| `$MFT` timestamps (`$STANDARD_INFORMATION`) | Can be modified by applications. Treat with lower confidence than `$FILE_NAME` attributes. |
| Windows Event Log | Subject to log rotation. Older events may be overwritten if the log reached its maximum size. Always record the oldest event timestamp as the earliest observable point. |

### 10.3 Error Handling Procedures

#### Tool Failure During Analysis

If a tool fails mid-analysis (crashes, timeout, failed parse):

1. Note the failure in the chain of custody log: tool name, file being processed, error message, and timestamp.
2. Do not discard the evidence file — retain it for re-examination.
3. Attempt the same operation with an alternative tool or method.
4. If no alternative is available, document the failure and record the finding as **unexamined** in the final report.

#### Unparseable File

If a registry hive, EVTX file, or LNK file cannot be parsed by any available tool:

1. Confirm the file is not corrupt by checking its size and header bytes in CyberChef.
2. Record the expected file header for the format and compare it to the actual header.
3. If the header is malformed, the file may be corrupt or encrypted — document this.
4. If the file appears intact but is still unparseable, note the tool incompatibility and record the file as **unable to be examined with available tools**.

#### Contradictory Evidence

If two artifact sources produce conflicting values for the same fact (e.g., different timestamps for the same event from two different logs):

1. Record both values in full.
2. Consult the timestamp precedence table (Section 8.3) to determine which source is more reliable.
3. Do not silently discard either value.
4. Present both values in the report and state the basis for preferring one over the other, or state that the conflict cannot be resolved with available information.

#### Anti-Forensics Indicators

The following findings should be explicitly documented as potential anti-forensics activity:

| Indicator | What to record |
|---|---|
| Event ID 1102 in Security log | Log cleared — timestamp, account that cleared it (if present) |
| Event ID 104 in System log | System log cleared |
| Gap in EventRecordID sequence | Range of missing IDs, log file, and timestamp range |
| `$SI` timestamps earlier than corresponding `$FN` timestamps | File name, discrepancy magnitude, potential explanation |
| Absence of `setupapi.dev.log` or USBSTOR key where USB activity is evidenced by other sources | Inconsistency noted; may indicate log deletion or system wiping |

### 10.4 Scope Boundaries

The following are explicitly outside the scope of this methodology and must not be attempted:

- Live memory acquisition or volatile data capture
- Network traffic capture or analysis
- Decryption of encrypted files or volumes
- Access to or acquisition of evidence from real-world systems without documented authorisation
- Any action that modifies a source evidence file

If an investigation scenario encountered during pilot testing requires a step outside this scope, document the requirement and note that it falls outside the boundaries of this project.

---

*End of PP-36 Forensic Methodology*

---

**Document version:** 1.0  
**Last updated:** [Date to be recorded at submission]  
**Status:** Proposed — not yet executed against sample evidence
