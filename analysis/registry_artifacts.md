# Registry Artifacts — PP-36: USB Device Forensics

**Course:** IST 455 — Introduction to Digital Forensics  
**Document type:** Analysis reference — artifact explanation and forensic reasoning  

---

> **Language notice:** This document uses careful forensic language throughout. Terms such as "may indicate", "can support", "should be correlated with", and "does not prove by itself" are used deliberately. No forensic findings are asserted in this document. All interpretation guidance is conditional and requires corroboration from additional artifact sources.

---

## Overview

The Windows registry is the most consistently available source of USB forensic artifacts. When a USB storage device is connected to a Windows system, the operating system records information across several registry hives automatically and without user action. These records persist after the device is disconnected and, in most cases, survive system reboots and user logoffs.

However, the registry is not a forensic log. It was not designed to support investigation. Its data can be incomplete, ambiguous, or — in some circumstances — misleading. Every registry finding must be interpreted carefully, qualified appropriately, and corroborated with at least one independent artifact source before it is included in a forensic report.

This document covers the following registry artifact sources relevant to PP-36:

1. [USBSTOR — USB Storage Device History](#1-usbstor--usb-storage-device-history)
2. [Enum\USB — All USB Device Classes](#2-enumusb--all-usb-device-classes)
3. [MountedDevices — Drive Letter Assignments](#3-mounteddevices--drive-letter-assignments)
4. [MountPoints2 — Per-User Volume Interaction](#4-mountpoints2--per-user-volume-interaction)
5. [RecentDocs — Recently Opened Files](#5-recentdocs--recently-opened-files)
6. [RunMRU — Run Dialog History](#6-runmru--run-dialog-history)
7. [ComDlg32 MRU — Open and Save Dialog History](#7-comdlg32-mru--open-and-save-dialog-history)

---

## 1. USBSTOR — USB Storage Device History

### What This Artifact Is

The `USBSTOR` registry key is a subkey of the Windows Plug and Play device enumeration tree. It records every USB mass storage device that has been connected to the system and successfully recognised by the Windows storage driver stack. The key is stored in the `SYSTEM` hive and persists across reboots.

**Key path:**
```
HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Enum\USBSTOR
```

**Hive file:** `%SystemRoot%\System32\config\SYSTEM`

The key is organised in two levels. The first level contains one subkey per device class, identified by a string encoding the device's USB vendor, product name, and firmware revision:
```
Disk&Ven_{Manufacturer}&Prod_{Model}&Rev_{Revision}
```

The second level contains one subkey per device instance — a unique identifier for a specific physical device:
```
{InstanceIdentifier}
```

Within each instance subkey, Windows stores the following values:

| Value name | Type | Description |
|---|---|---|
| `FriendlyName` | REG_SZ | Human-readable device name |
| `HardwareID` | REG_MULTI_SZ | Compatible driver class identifiers |
| `Mfg` | REG_SZ | Manufacturer string |
| `DeviceDesc` | REG_SZ | Device description |
| `ClassGUID` | REG_SZ | Device class identifier |
| `ConfigFlags` | REG_DWORD | Installation status flags |

A further nested subkey, `Properties\{83da6326-97a6-4088-9453-a1923f573b29}`, may contain binary FILETIME values representing first connection (`0064`), last connection (`0066`), and last removal (`0067`) times.

---

### Why It Matters in USB Forensics

USBSTOR is the primary and most reliable registry source for establishing that a USB storage device was connected to a Windows system. Unlike event log entries — which can be absent due to log rotation or disabled logging — the USBSTOR key is populated by the Windows kernel's device enumeration process and does not depend on any logging service being enabled.

The key's persistence means that devices connected months or years before an examination may still be recoverable, provided the registry hive has not been wiped or the key deliberately deleted.

---

### What It May Reveal

- **Device identity:** The class subkey string encodes the device manufacturer, product name, and hardware revision. This can support identification of the device type and, in some cases, the specific product line.
- **Unique device identifier:** The instance identifier may be a manufacturer-supplied serial number, which could — in principle — be used to associate the device with other systems where the same serial number appears.
- **Connection history:** The `Properties` subkey's FILETIME values, where present, may reveal the date and time the device was first connected, most recently connected, and most recently safely removed from this system.
- **Installation success:** A `ConfigFlags` value of `0x00000000` indicates the device driver was installed successfully. A non-zero value may indicate the device was connected but not recognised correctly.

---

### How It Supports or Does Not Support Attribution

USBSTOR data **can support** the following conclusions when corroborated by other sources:

- A device of a specific type and model was connected to this system at some point.
- A device with a manufacturer-supplied serial number was connected to this system — and the same serial number appearing in USBSTOR records on another system may indicate the same physical device was used on both.
- The device was first connected on or around a specific date, based on `Properties\0064` FILETIME data.

USBSTOR data **does not prove by itself:**

- Who connected the device.
- When exactly the device was connected in a given session (LastWrite timestamps reflect the most recent registry update, not necessarily the most recent connection).
- Whether any files were accessed, copied, or transferred during the connection.
- That the device was used for any particular purpose.

The USBSTOR key identifies a device that was connected — it says nothing about the intent or actions of any person at the time of connection.

---

### Limitations and Risks of Misinterpretation

**Serial number ambiguity:** Not all instance identifiers are manufacturer serial numbers. If the second character of the instance identifier is `&`, Windows generated the identifier because the device did not supply one. A Windows-generated identifier is local to the system and cannot be used to track the same physical device across multiple machines.

**LastWrite timestamp unreliability:** The instance subkey's LastWrite timestamp reflects the most recent time any value within the key was modified by any process — not necessarily the most recent time the device was connected. A registry backup, antivirus scan, or system maintenance operation could update this timestamp without any USB activity occurring.

**Multiple ControlSets:** The SYSTEM hive may contain more than one ControlSet (`ControlSet001`, `ControlSet002`). `CurrentControlSet` is a pointer to the active set. Historical or backup ControlSets may contain entries for devices that are no longer present in the active set, or vice versa. All ControlSets should be examined.

**Deleted key recovery:** Standard registry parsing tools do not recover deleted registry keys. If a USBSTOR entry was deliberately removed, it will not appear in an examination using Registry Viewer. This means the absence of a USBSTOR entry does not prove that a specific device was never connected.

**Device impersonation:** A USB device can be programmed to report any manufacturer name, product name, or serial number string it chooses. A USBSTOR entry for a device labelled "SanDisk Ultra" does not guarantee that a SanDisk Ultra flash drive was the physical device connected.

---

### Validation Using Other Artifacts

USBSTOR findings should be correlated with the following sources:

| USBSTOR finding | Corroborating artifact | What corroboration provides |
|---|---|---|
| Device class and instance ID | `setupapi.dev.log` entry for the same instance ID | Confirms the same device string was recorded at driver installation; provides a first-connection timestamp from a separate source |
| First connection timestamp (Properties\0064) | Event ID 7045 in System.evtx; `setupapi.dev.log` timestamp | Independent timestamp sources for first driver installation |
| Last connection timestamp (Properties\0066) | Event ID 20001 in DriverFrameworks-UserMode log | Confirms the connection event was logged; timestamps should be close |
| Device manufacturer and model string | `Enum\USB` key for the same VID/PID | Corroborates the device class identification |
| Serial number classification | USB specification documentation for the reported VID/PID | Confirms whether the manufacturer is known to supply genuine serial numbers |

---

## 2. Enum\USB — All USB Device Classes

### What This Artifact Is

The `Enum\USB` key enumerates all USB devices connected to the system, not limited to mass storage. It includes keyboards, mice, hubs, cameras, network adapters, audio interfaces, and any other USB device class. Each entry is keyed by USB Vendor ID (VID) and Product ID (PID).

**Key path:**
```
HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Enum\USB
```

**Hive file:** `%SystemRoot%\System32\config\SYSTEM`

---

### Why It Matters in USB Forensics

`Enum\USB` provides a broader view of USB device activity than USBSTOR alone. In a USB forensics investigation, it can establish the overall USB device context — what types of devices were being used alongside any storage devices — and in some cases may reveal devices that did not appear in USBSTOR because they were not recognised as mass storage (for example, a device that presents as a Human Interface Device to avoid storage device monitoring).

---

### What It May Reveal

- **Non-storage USB devices:** Keyboards, mice, hubs, and similar devices connected at the same time as a storage device.
- **VID/PID identification:** Each entry's subkey name contains the USB Vendor ID and Product ID. Public USB ID databases (such as the USB ID Repository) can be consulted to identify the manufacturer and product from these values.
- **Device class context:** The `Class` and `ClassGUID` values indicate whether a device was registered as a storage device, HID, network adapter, or another class. A device registered as HID rather than mass storage may warrant further investigation.

---

### How It Supports or Does Not Support Attribution

`Enum\USB` findings can support the identification of the USB device ecosystem present on a system. In some scenarios, the presence of a specific VID/PID combination may support or contradict claims about which devices were used. However, this key does not by itself indicate who connected any device, when they did so within a specific session, or whether any data movement occurred.

---

### Limitations and Risks of Misinterpretation

VID/PID combinations are registered with the USB Implementers Forum, but enforcement is imperfect. A counterfeit or custom device may report a VID/PID that belongs to a legitimate product. Identifying a VID/PID from the registry does not guarantee that the physical device matches the reported identity.

---

### Validation Using Other Artifacts

Cross-reference `Enum\USB` VID/PID entries against `USBSTOR` class strings for the same session period. A VID/PID in `Enum\USB` with a corresponding `USBSTOR` entry provides corroborating confirmation that a storage device of that vendor and product was connected.

---

## 3. MountedDevices — Drive Letter Assignments

### What This Artifact Is

The `MountedDevices` key maps volume identifiers — both drive letters and volume GUIDs — to the device signatures of the volumes that occupied those mount points. It is updated when a volume is mounted and retains historical entries even after the volume is removed.

**Key path:**
```
HKEY_LOCAL_MACHINE\SYSTEM\MountedDevices
```

**Hive file:** `%SystemRoot%\System32\config\SYSTEM`

Each entry in this key is a named REG_BINARY value. The value name indicates the mount point:

| Value name format | Meaning |
|---|---|
| `\DosDevices\C:` | Drive letter C assigned to the volume whose binary signature is the value data |
| `\DosDevices\E:` | Drive letter E — typically assigned to a removable volume |
| `\??\Volume{GUID}` | Volume GUID mount point |

The binary value data encodes the volume's device signature. For MBR disks, this includes a disk signature and partition offset. For GPT disks, the volume GUID is embedded in the data.

---

### Why It Matters in USB Forensics

`MountedDevices` is the bridge between a physical USB device (identified by USBSTOR) and the drive letter that Windows assigned to it during the connection. This drive letter is frequently referenced in other artifact sources — LNK files, Jump Lists, ShellBag entries, and file paths in event logs. Without establishing the drive letter assignment, it may not be possible to confirm whether a file path observed in another artifact corresponds to a USB device or to a fixed disk.

---

### What It May Reveal

- **Drive letter assigned to a USB device:** By cross-referencing the binary volume signature in a `MountedDevices` entry against the GUID recorded in the USBSTOR `Properties` subkey, it may be possible to confirm that a specific drive letter (such as `E:`) was assigned to a specific USB device.
- **Historical assignments:** Entries persist in `MountedDevices` after the device is removed, meaning the key may contain records of drive letters that were assigned in the past.

---

### How It Supports or Does Not Support Attribution

The `MountedDevices` key **can support** a chain of evidence linking a physical USB device to a drive letter, and therefore to file paths found in other artifacts. For example: if USBSTOR records a device with a known GUID, and `MountedDevices` maps that GUID to drive letter `E:`, and an LNK file references a file at `E:\Documents\report.docx`, these three artifacts together may support the inference that `report.docx` was opened from that USB device.

However, this chain **does not prove by itself** that the file was copied, that the user was the person who connected the device, or that the content of the file was accessed in any particular way.

---

### Limitations and Risks of Misinterpretation

Drive letter assignments are dynamic. A given drive letter may have been assigned to different physical volumes at different points in time. If the same drive letter (e.g., `E:`) was used by a USB device at one time and by a network share or memory card at another time, an LNK file referencing `E:\` could correspond to either source. The binary volume signature in `MountedDevices` must be cross-referenced against the USBSTOR GUID to confirm the drive letter corresponds specifically to a USB device at the relevant time.

The `MountedDevices` key's LastWrite timestamp reflects the most recent write to the entire key, not to any individual value within it. It cannot be used to determine when a specific drive letter was assigned.

---

### Validation Using Other Artifacts

| MountedDevices finding | Corroborating artifact |
|---|---|
| Drive letter E: mapped to a volume GUID | USBSTOR `Properties\0064` or `0066` — confirms GUID matches a known USB device |
| Volume GUID | LNK file `Drive serial number` or `Volume label` fields — may confirm the same volume |
| Drive letter assignment | Event log InstanceId fields referencing the same device — timestamp correlation |

---

## 4. MountPoints2 — Per-User Volume Interaction

### What This Artifact Is

`MountPoints2` is a per-user registry key found in each user account's `NTUSER.DAT` hive. Windows Explorer populates this key when the user's shell session interacts with a mounted volume — typically when the user opens, browses, or accesses the volume through Windows Explorer or the file open/save dialog.

**Key path (in each user's NTUSER.DAT):**
```
Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2
```

Each subkey beneath `MountPoints2` is named after the volume's GUID or drive letter. The LastWrite timestamp of each subkey records the most recent time the user's shell interacted with that volume.

---

### Why It Matters in USB Forensics

While the USBSTOR key establishes that a device was connected to the system, it does not indicate which user account interacted with it. `MountPoints2` narrows the scope of user attribution by showing which user account's shell session opened or navigated to a particular volume. This is significant in multi-user environments where determining whether a specific user — rather than the system — interacted with a device is an investigative question.

---

### What It May Reveal

- **User-account-level interaction:** Presence of a volume GUID in a specific user's `MountPoints2` key may indicate that user's Windows Explorer session opened or navigated to that volume during a session when the device was connected.
- **Interaction timestamp:** The LastWrite timestamp of the `MountPoints2` subkey for a given GUID records the last time that user's shell interacted with the volume, which may be correlated with USB connection events.
- **Multiple users:** If the same volume GUID appears in `MountPoints2` keys from multiple user profiles, this may suggest multiple user accounts accessed the same device — though it does not indicate whether they did so simultaneously or at separate times.

---

### How It Supports or Does Not Support Attribution

`MountPoints2` findings **can support** — but do not prove — that a specific user account's shell session opened a volume corresponding to a USB device. In combination with USBSTOR connection timestamps, event log timestamps, and file access artifacts in the same user's profile, the presence of a GUID in `MountPoints2` strengthens the inference that the user's account was active when the device was connected and that Explorer was used to access it.

This finding **does not prove by itself:**

- That the human associated with the user account was personally present at the keyboard at that time.
- That the user deliberately connected the device (it may have been connected by another person using that account, or while the account was unlocked).
- That any files were opened, copied, or transferred — only that the volume was navigated to in Explorer.
- That the user had exclusive access to the device; another user on the same system may also have used the device if their profile shows the same GUID.

---

### Limitations and Risks of Misinterpretation

**Shell-only scope:** `MountPoints2` is populated only by Windows Shell (Explorer) interactions. If a user accessed files on a USB drive using the command prompt, PowerShell, a non-Shell application, or a script, no `MountPoints2` entry would be created. The absence of a `MountPoints2` entry for a given user does not prove that user did not access the device.

**Timestamp reliability:** The LastWrite timestamp reflects the most recent shell interaction with the volume. It does not provide a first-interaction time, and it may be updated by background Explorer processes without the user's direct action.

**Profile confusion in shared accounts:** In environments where multiple people share a single Windows user account, the presence of a GUID in `MountPoints2` cannot be attributed to any one individual.

---

### Validation Using Other Artifacts

| MountPoints2 finding | Corroborating artifact |
|---|---|
| GUID present in a user's MountPoints2 | LNK files in the same user's `Recent\` folder referencing a matching drive letter |
| LastWrite timestamp of GUID subkey | Event ID 20001 timestamp for the same device — should fall within the same or adjacent session |
| GUID absent for a user | Absence of USB-related LNK files in that user's Recent folder — consistent negative finding |

---

## 5. RecentDocs — Recently Opened Files

### What This Artifact Is

`RecentDocs` is a registry key within each user's `NTUSER.DAT` hive. Windows populates it with binary Shell Item data referencing recently opened files and folders. Entries are organised by file extension, with a separate subkey for each extension.

**Key path (in each user's NTUSER.DAT):**
```
Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs
```

---

### Why It Matters in USB Forensics

`RecentDocs` can provide a registry-based record of recently opened files, potentially including files opened from a USB-mounted drive letter. Because it is stored in the registry rather than as separate LNK files on disk, it may survive in situations where LNK files in the `Recent\` folder have been deleted or overwritten.

---

### What It May Reveal

- **File extensions of recently opened files:** Each subkey is named after a file extension (e.g., `.docx`, `.pdf`). The presence of entries under a given extension indicates the user recently opened files of that type.
- **File paths that may reference USB drive letters:** Binary Shell Item data within `RecentDocs` values may encode the path of the opened file, including a drive letter. If that drive letter has been correlated to a USB device via `MountedDevices`, the entry may indicate a file on that USB device was recently opened.

---

### How It Supports or Does Not Support Attribution

`RecentDocs` entries **can support** an inference that a file at a path including a removable drive letter was opened by the user whose `NTUSER.DAT` hive contains the entry. This should be corroborated with the corresponding LNK file in the `Recent\` folder and with `MountedDevices` data confirming the drive letter assignment.

This data **does not prove by itself** that the file was copied, modified, or exfiltrated — only that a file at that path was accessed through a Shell interface.

---

### Limitations and Risks of Misinterpretation

`RecentDocs` values contain binary Shell Item data that requires specialised parsing. Incorrect decoding of binary values can produce misleading path strings. All path values decoded from binary data should be confirmed against the corresponding LNK file content where possible.

The MRU list within `RecentDocs` has a finite capacity. Older entries are overwritten as the list fills. The absence of an entry does not indicate that a file was not recently opened.

---

### Validation Using Other Artifacts

Cross-reference `RecentDocs` binary data against LNK files in the user's `Recent\` folder. The LNK file should contain the same target path in a more directly parseable format. If both sources agree on the file path and drive letter, this constitutes a corroborated finding.

---

## 6. RunMRU — Run Dialog History

### What This Artifact Is

`RunMRU` is a registry key that records commands entered by the user in the Windows Run dialog (`Win+R`). Each entry is stored as a string value under the user's `NTUSER.DAT` hive.

**Key path (in each user's NTUSER.DAT):**
```
Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU
```

---

### Why It Matters in USB Forensics

In the specific context of USB forensics, `RunMRU` is a supplementary artifact of limited but potential relevance. If a user launched an executable from a USB drive using the Run dialog — for example, by typing `E:\setup.exe` — the command string may be retained in this key. This could support an inference that the user was aware of and deliberately interacted with software on a USB device.

---

### What It May Reveal

- Command strings that include removable drive letter paths, which may indicate deliberate execution of files from a USB device.
- Commands entered to navigate to or open content on a USB-mounted drive.

---

### How It Supports or Does Not Support Attribution

The presence of a command referencing a USB drive letter **can support** an inference that the user whose NTUSER.DAT hive contains the entry deliberately typed a command to interact with content on a removable drive. This is relatively strong evidence of user knowledge and intent compared with artifacts that are created passively, but it should still be corroborated with Prefetch files confirming the executable was run, and with USBSTOR and event log data confirming the device was connected at the relevant time.

---

### Limitations and Risks of Misinterpretation

The probability of finding USB-relevant `RunMRU` entries is relatively low in most investigations. The absence of such entries does not indicate the Run dialog was not used, nor that programs on USB devices were not executed. Programs can be launched many other ways without creating a `RunMRU` entry.

---

### Validation Using Other Artifacts

Corroborate any USB-referencing `RunMRU` entry with a Prefetch file for the same executable (indicating it was actually run) and a USBSTOR or event log entry confirming the referenced device was connected at that time.

---

## 7. ComDlg32 MRU — Open and Save Dialog History

### What This Artifact Is

The `ComDlg32` key group records paths accessed through the Windows common Open and Save dialog boxes. Two subkeys are particularly relevant:

**Key paths (in each user's NTUSER.DAT):**
```
Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU
Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\LastVisitedPidlMRU
```

`OpenSavePidlMRU` records the locations recently used in Open/Save dialogs, organised by file extension. `LastVisitedPidlMRU` records the last folder location visited by each application in an Open/Save dialog.

---

### Why It Matters in USB Forensics

These keys can reveal whether a user navigated to a USB-mounted drive letter using a file open or save dialog within a specific application. This can support an inference about deliberate, application-mediated file access from a USB device.

---

### What It May Reveal

- File paths or folder locations including removable drive letters, accessed through Open/Save dialogs.
- Application-level context: `LastVisitedPidlMRU` records which application was used to access a given location, which may support or limit interpretations about how data was transferred.

---

### How It Supports or Does Not Support Attribution

Presence of a USB drive letter path in `OpenSavePidlMRU` or `LastVisitedPidlMRU` **can support** an inference that the user actively chose to open or save a file using a specific application from a removable drive. This is a more deliberate action than simply connecting a device, and may strengthen attribution arguments when combined with USBSTOR, event log, and LNK file evidence.

This finding **does not prove** that a file was successfully transferred, only that the user navigated to the location using a dialog.

---

### Limitations and Risks of Misinterpretation

These values contain binary Shell Item (PIDL) data. As with `RecentDocs`, incorrect decoding produces misleading results. All decoded path values must be corroborated against LNK files or other independently readable sources.

---

### Validation Using Other Artifacts

Corroborate with LNK files referencing the same file path and application-specific Jump List entries confirming the same application accessed the same location. The drive letter in the path should be confirmed against `MountedDevices` and USBSTOR data.

---

## Artifact Recording Template

Use the following fields when documenting each registry artifact finding during analysis:

| Field | Description |
|---|---|
| Finding ID | Sequential identifier (e.g., REG-001) |
| Registry key | Full path including hive name |
| Hive file | Source hive filename |
| Value name | Name of the specific registry value |
| Value type | REG_SZ, REG_BINARY, REG_MULTI_SZ, REG_DWORD |
| Decoded value | Plaintext or decoded content |
| LastWrite timestamp (UTC) | Key LastWrite time from registry viewer |
| Forensic interpretation | What this finding may indicate, using qualified language |
| Corroborating artifact | Which other artifact was used to cross-validate |
| Validation result | Confirmed / Partial / Unconfirmed / Contradicted |
| Limitations noted | Specific caveats applicable to this finding |
