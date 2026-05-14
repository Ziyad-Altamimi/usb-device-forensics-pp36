# Sample Artifacts Description — PP-36

**Document type:** Analysis reference  
**Purpose:** Describes what each USB-related artifact source looks like — its structure, location, and the type of data it holds — without fabricating specific forensic findings.

> **Important:** This document describes artifact structures and formats. It does not contain real forensic findings. All examples shown are generic structural illustrations, not results from real evidence.

---

## Artifact Source 1: USBSTOR Registry Key

**Full path:**
```
HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Enum\USBSTOR
```

**What it looks like:**  
The USBSTOR key contains a hierarchy of subkeys. The first level of subkeys represents device class strings. The second level represents individual device instances.

**Level 1 — Device Class Subkey (example structure, not real data):**
```
Disk&Ven_[Manufacturer]&Prod_[Model]&Rev_[Revision]
```

**Level 2 — Device Instance Subkey (example structure, not real data):**
```
[SerialNumberOrGeneratedID]
    └── FriendlyName    REG_SZ     "[Manufacturer] [Model] USB Device"
    └── HardwareID      REG_MULTI_SZ
    └── Mfg             REG_SZ     "[Manufacturer]"
    └── DeviceDesc      REG_SZ     "USB Mass Storage Device"
    └── ClassGUID       REG_SZ     "{36fc9e60-c465-11cf-8056-444553540000}"
```

**Key forensic values:**
- The Level 2 subkey name itself = serial number or Windows-generated ID
- LastWrite timestamp of the Level 2 subkey = most recent connection time for that device
- `FriendlyName` = human-readable device description
- `HardwareID` = device class and compatibility identifiers

**Where the timestamp comes from:**  
The Windows registry records a LastWrite timestamp for each key (not each value). The LastWrite time on the instance subkey updates when any value within it changes — typically when the device connects and Windows updates device properties.

---

## Artifact Source 2: MountedDevices Registry Key

**Full path:**
```
HKEY_LOCAL_MACHINE\SYSTEM\MountedDevices
```

**What it looks like:**  
This key contains binary values. Each value name corresponds to either a drive letter assignment or a volume mount point.

**Example value name formats (structural, not real data):**
```
\DosDevices\C:    REG_BINARY    [binary signature — maps to system volume]
\DosDevices\E:    REG_BINARY    [binary signature — maps to USB-connected volume]
\??\Volume{GUID}  REG_BINARY    [binary signature — volume GUID mapping]
```

**Forensic value:**  
By decoding the binary data, an examiner can correlate a USB device's volume GUID with the drive letter it was assigned. Combined with USBSTOR data, this links a specific physical device to a specific drive letter (e.g., `E:`).

**Decoding method:**  
Binary values can be decoded using CyberChef → **From Hex** to reveal the embedded device signature bytes.

---

## Artifact Source 3: MountPoints2 Registry Key

**Full path (per user):**
```
HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2
```
*(Loaded from each user's NTUSER.DAT hive)*

**What it looks like:**  
A flat list of subkey names, each being a drive letter or volume GUID. The presence of a subkey indicates that the logged-in user navigated to that drive in Windows Explorer.

**Example subkey names (structural, not real data):**
```
{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}   ← Volume GUID
E:                                         ← Drive letter (less common in newer Windows)
```

**Forensic value:**  
Confirms which user account interacted with a USB-mounted drive. If a GUID appears in User A's MountPoints2 but not User B's, User B's session did not open the drive.

---

## Artifact Source 4: Windows Event Log Entries

**Log file path (in disk image):**
```
%SystemRoot%\System32\winevt\Logs\
    Microsoft-Windows-DriverFrameworks-UserMode%4Operational.evtx
```

**What a relevant log entry looks like (structural, not real data):**

```
Event ID:      20001
Time Created:  [UTC timestamp]
Provider:      Microsoft-Windows-DriverFrameworks-UserMode
Level:         Information
Data Fields:
    InstanceId:    USB\VID_XXXX&PID_XXXX\[InstanceID]
    Parent UMDF:   ...
```

**Event IDs and their meaning:**

| Event ID | Meaning |
|---|---|
| 20001 | A USB device was connected to the system |
| 20003 | A USB device was disconnected from the system |
| 7045 (System log) | A new driver service was installed (first-time device connection) |

**Forensic value:**  
Provides connection and disconnection timestamps. Correlating the `InstanceId` field with the USBSTOR registry key links the log timestamp to a specific known device.

---

## Artifact Source 5: LNK (Shell Link) Files

**Location in user profile:**
```
%APPDATA%\Microsoft\Windows\Recent\
```

**What they look like:**  
Binary files with a `.lnk` extension. Each file is created when a user opens a file from any location, including a USB drive. The LNK file contains a header, shell item ID list, link info block, and string data.

**Key fields of forensic interest:**
- Target path — full path of the file that was opened (may include drive letter from USB, e.g., `E:\Documents\report.docx`)
- Creation, modification, and access timestamps of the target file
- Volume type (removable disk flag) and volume serial number
- Drive type: indicates whether the target was on a fixed disk, removable disk, network share, etc.

**Parsing method:**  
CyberChef includes a "Parse LNK" operation. Alternatively, the binary structure can be inspected manually in a hex editor: the header is 76 bytes, followed by the Shell Item ID List if present.

---

## Artifact Source 6: Shellbag Entries

**Location in NTUSER.DAT:**
```
Software\Microsoft\Windows\Shell\BagMRU
Software\Microsoft\Windows\Shell\Bags
```

**What they look like:**  
Nested registry keys containing binary data. The BagMRU tree mirrors the folder navigation hierarchy the user browsed. Each node holds a binary Shell Item value encoding the folder's path, timestamps, and type.

**Forensic value:**  
Records folder navigation, including navigation into removable drive folders. Can confirm a user opened the USB drive's root folder or a specific subfolder.

---

## Artifact Source 7: Prefetch Files

**Location:**
```
%SystemRoot%\Prefetch\
```

**What they look like:**  
Binary files named `EXECUTABLENAME-XXXXXXXX.pf`. The hash in the filename is derived from the full path of the executable. If an executable ran from a USB drive path (e.g., `\DEVICE\HARDDISKVOLUME5\SETUP.EXE`), this is reflected in the hash and internal path strings.

**Forensic value:**  
Confirms that an executable was run from a USB-mounted volume. The Prefetch file also records run count and up to eight most recent run timestamps.

**Note:** Prefetch must be enabled on the system (default on consumer Windows, disabled on Windows Server). Absence of Prefetch files for a given executable may indicate the system has Prefetch disabled or the file was never executed.
