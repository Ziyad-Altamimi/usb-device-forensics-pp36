# File Transfer Artifacts — PP-36: USB Device Forensics

**Course:** IST 455 — Introduction to Digital Forensics  
**Document type:** Analysis reference — artifact explanation and forensic reasoning  

---

> **Critical qualification:** Windows does not maintain a native file transfer log for USB operations. Every artifact source in this document provides **indirect** evidence only. An examiner can establish that a file was opened, that a folder was browsed, or that a program was executed from a USB-mounted drive. None of these findings — individually or in combination — constitutes proof that data was copied, exfiltrated, or transferred to or from the device. All interpretations must be carefully qualified in any report.

---

## Overview

When a user interacts with files on a USB-mounted drive, Windows records traces of that interaction across several artifact sources as a side effect of normal operating system behaviour. These artifacts were not designed for forensic purposes; they exist to support features such as the Recent Items menu, application jump lists, and folder view persistence. As a result, their forensic value is real but must be interpreted within precise limits.

This document covers the following file transfer-related artifact sources:

1. [LNK Files — Shell Link Shortcuts](#1-lnk-files--shell-link-shortcuts)
2. [Jump Lists — Application File Access History](#2-jump-lists--application-file-access-history)
3. [Recent Files — Shell MRU Lists](#3-recent-files--shell-mru-lists)
4. [ShellBags — Folder Navigation History](#4-shellbags--folder-navigation-history)
5. [$MFT Timestamps — NTFS File System Records](#5-mft-timestamps--ntfs-file-system-records)

---

## 1. LNK Files — Shell Link Shortcuts

### What This Artifact Is

LNK files (Shell Link files, extension `.lnk`) are binary files created automatically by Windows when a user opens a file through Windows Explorer, the desktop, the Start menu, or a file open/save dialog in a supported application. They function as shortcuts that Windows uses to populate the Recent Items list and the Open dialog's history.

**Primary location:**
```
%USERPROFILE%\AppData\Roaming\Microsoft\Windows\Recent\
```

LNK files may also be created in other locations, including application-specific data folders. The format is defined by the Microsoft Shell Link Binary File Format specification (MS-SHLLINK).

A single LNK file encodes, among other information:

- The full path of the target file at the time of access
- The type of volume the target was stored on (fixed disk, removable disk, network share, etc.)
- The volume serial number of the drive
- The volume label, where recorded
- The size, creation time, modification time, and access time of the target file at the moment the LNK was created or updated
- The NetBIOS name of the machine on which the file was accessed

---

### Why It Matters in USB Forensics

LNK files are among the most directly informative file-level artifacts for USB investigations. When a user opens a file that resides on a USB-mounted drive, the resulting LNK file encodes both the file path (including the drive letter) and a flag indicating the volume type was removable. This combination can link a specific file access event to a USB-mounted drive.

Crucially, LNK files persist after the USB device is removed. A file opened from a USB device last week will typically still be represented by a LNK file today, even if the device has not been reconnected.

---

### What It May Reveal

- **That a file at a specific path was opened:** The LNK target path records the full path of the file that was accessed, including the drive letter at the time of access.
- **That the file was on a removable drive:** The `DriveType` field within the LNK's `VolumeID` structure encodes the type of drive. A value of `2` (DRIVE_REMOVABLE) may indicate the file was opened from a USB-mounted volume.
- **The volume's serial number:** The volume serial number encoded in the LNK can be compared against `MountedDevices` registry data to identify which specific volume was assigned that letter at that time.
- **Timestamps of the target file:** The LNK file records the creation, modification, and last access timestamps of the target file as they were at the moment of access. These timestamps can be compared against $MFT records if the USB drive's image is available.
- **The machine name:** If the file was accessed on the same machine being examined, the NetBIOS name in the LNK should match the machine name in the system registry.

---

### How It Supports or Does Not Support Attribution

LNK files **can support** the following inferences when corroborated:

- A file at the specified path on a removable drive was opened by the user account whose profile contains the LNK file.
- The file access occurred at approximately the time the LNK was created or last modified.
- The drive letter in the target path was assigned to a removable volume, which — when cross-referenced with `MountedDevices` and USBSTOR — may be linked to a specific USB device.

LNK files **do not prove by itself:**

- That the file was copied from the USB drive to the local disk, or vice versa. Opening a file is not copying it.
- That data was exfiltrated. File access is a necessary but not sufficient condition for exfiltration.
- That the specific human associated with the user account was personally present and acting voluntarily. An open user session can be accessed by any person with physical access to the machine.
- That the contents of the file were read, modified, or even displayed — some applications open files programmatically without user viewing.

---

### Limitations and Risks of Misinterpretation

**Drive letter reassignment:** Windows assigns drive letters dynamically. A drive letter such as `E:` may have been assigned to different physical devices at different times. An LNK file with target path `E:\filename.docx` does not inherently prove the file was on a USB device — the examiner must cross-reference the LNK's volume serial number against `MountedDevices` data and confirm that the drive letter was assigned to a USB device at the relevant time.

**LNK file creation vs. file access time:** The LNK file's own timestamps (creation, modification) reflect when the LNK was created or updated, not necessarily when the target file was accessed. For a file that was opened multiple times, the LNK may be updated each time, overwriting evidence of earlier accesses.

**Application behaviour variation:** Not all applications create LNK files. Command-line tools, scripts, and many specialised applications do not trigger Windows Shell's LNK creation mechanism. The absence of an LNK file does not indicate that a file was not accessed.

**Anti-forensics:** LNK files can be manually deleted. Their absence from the Recent folder does not prove that no files were opened from a USB device.

**Machine ID mismatch:** If the NetBIOS name recorded in the LNK does not match the machine being examined, the LNK may have been copied from another machine, or the machine may have been renamed. This should be investigated.

---

### Validation Using Other Artifacts

| LNK finding | Corroborating artifact | What corroboration establishes |
|---|---|---|
| Target path on removable drive letter | `MountedDevices` — drive letter mapped to USB volume GUID | Confirms drive letter was assigned to a USB device |
| Volume serial number | USBSTOR + MountedDevices volume GUID chain | Links the volume in the LNK to a specific physical USB device |
| LNK creation timestamp | Event ID 20001 — connection event for the device | Confirms device was connected at the time of file access |
| File name and extension | Jump List entry for the same file | Independent corroboration that the file was accessed |
| Target file timestamps | $MFT record for the same file (if USB image available) | Cross-checks LNK-recorded timestamps against MFT records |

---

## 2. Jump Lists — Application File Access History

### What This Artifact Is

Jump Lists are a Windows 7+ feature that enables the taskbar to display recently accessed files for each pinned or recently used application. They are stored as OLE Compound Document files in the user's profile. The `AutomaticDestinations` folder contains Jump Lists created automatically by Windows; the `CustomDestinations` folder contains those explicitly maintained by applications.

**Primary location:**
```
%USERPROFILE%\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\
%USERPROFILE%\AppData\Roaming\Microsoft\Windows\Recent\CustomDestinations\
```

Each file in `AutomaticDestinations\` is named by an application identifier (AppID) — a hash derived from the application's executable path. The file is an OLE Compound Document; each internal stream is a standard LNK file representing a file accessed by that application.

---

### Why It Matters in USB Forensics

Jump Lists extend and complement LNK file evidence in two important ways. First, they are organised by application, meaning an examiner can determine not just that a file at a given path was opened, but which specific application opened it. Second, Jump Lists can retain records of file access that persist beyond the capacity of the Recent folder's LNK file list — giving a longer history of file access events.

---

### What It May Reveal

- **Application-specific file access history:** Which application opened a file from a USB drive, and in what order files were accessed.
- **Older file access records:** Where LNK files in the Recent folder have been overwritten by newer entries, Jump List entries for the same application may still retain older access records.
- **File access sequence:** The order of entries within a Jump List may reflect the sequence in which files were accessed within a session.

---

### How It Supports or Does Not Support Attribution

Jump List findings **can support** a more specific version of the LNK file inference: not only that a file at a given path was opened, but that it was opened using a specific application. This level of specificity can be relevant when the investigation concerns what was done with a file, not merely that it was accessed.

Jump List findings **do not prove by itself** that data was transferred, that the application was used to copy or exfiltrate the file, or that the action was performed by the person whose account profile contains the Jump List.

---

### Limitations and Risks of Misinterpretation

**OLE parsing complexity:** Jump List files require OLE Compound Document parsing to extract the internal LNK streams. Errors in this extraction can produce misleading path strings. Any path found in a Jump List should be confirmed against the corresponding LNK file where both exist.

**AppID attribution:** The AppID is derived from the application executable path. A renamed or moved executable may produce an unexpected AppID. AppID databases exist for common applications, but unusual or custom applications may not be resolvable.

**Capacity limits:** Jump Lists also have capacity limits and may overwrite older entries. The absence of a file access record does not indicate the file was not accessed.

---

### Validation Using Other Artifacts

Cross-reference Jump List entries against LNK files for the same file path. If both sources record the same file at the same path, this constitutes independent corroboration. Additionally, confirm that the drive letter in the path was assigned to a USB device at the relevant time using `MountedDevices` and USBSTOR data.

---

## 3. Recent Files — Shell MRU Lists

### What This Artifact Is

Windows maintains several Most Recently Used (MRU) lists in the registry that record recently accessed files and locations. These lists exist within the `NTUSER.DAT` hive of each user account and capture file access through different Windows interface mechanisms:

| Key path | What it records |
|---|---|
| `Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs` | Files recently opened through Windows Shell, organised by file extension |
| `Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU` | Locations recently used in Open/Save dialog boxes |
| `Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\LastVisitedPidlMRU` | Last folder location visited by each application in an Open/Save dialog |

Values within these keys are stored as binary Shell Item (PIDL) data, which encodes folder and file paths in a structured binary format.

---

### Why It Matters in USB Forensics

Shell MRU lists provide a registry-level record of file access that can survive deletion of the corresponding LNK files. Because they exist in the registry rather than as files on disk, they may persist in circumstances where a user has cleared the Recent folder but has not cleaned registry MRU data. They can therefore corroborate or extend LNK file evidence.

---

### What It May Reveal

- **File paths including removable drive letters:** Binary Shell Item data decoded from `RecentDocs` or `OpenSavePidlMRU` may contain paths beginning with drive letters associated with USB devices.
- **Application context:** `LastVisitedPidlMRU` records which application accessed a given location, analogous to Jump List attribution.
- **File extensions accessed:** `RecentDocs` is organised by extension, allowing an examiner to see the types of files (`.docx`, `.pdf`, `.xlsx`, etc.) recently accessed from any location including removable drives.

---

### How It Supports or Does Not Support Attribution

Shell MRU data **can support** an inference that a file or folder at a path corresponding to a USB-mounted drive letter was accessed through a Windows Shell interface by the user whose `NTUSER.DAT` hive contains the entry. This supplements and may outlast LNK file evidence.

This data **does not prove by itself** that data was copied or transferred. MRU lists record access events, not transfer events.

---

### Limitations and Risks of Misinterpretation

**Binary parsing requirement:** MRU values contain binary PIDL data. Incorrect decoding can produce misleading results. All path values decoded from binary should be cross-checked against LNK files where both exist.

**MRU list capacity:** MRU lists have a maximum number of entries. Older entries are removed as the list fills. An absence of an entry does not indicate a file was not accessed.

**Drive letter ambiguity:** As with LNK files, a drive letter in a MRU path must be correlated with `MountedDevices` data to confirm it corresponds to a USB device and not a fixed disk or network drive.

---

### Validation Using Other Artifacts

Corroborate MRU list path findings against LNK files for the same file. If `RecentDocs` contains a binary-encoded reference to a file at `E:\filename.docx` and a corresponding LNK file at `Recent\filename.lnk` encodes the same target path with a `DriveType` of `2` (removable), the two sources together constitute corroborated evidence that the file was opened from a removable drive.

---

## 4. ShellBags — Folder Navigation History

### What This Artifact Is

ShellBags are registry-based records created by Windows Explorer to persist the view settings (sort order, icon size, window position) of folders a user has opened. As a side effect of this persistence mechanism, ShellBags record the fact that a user's Explorer session opened and navigated into specific folders — including the root and subfolders of a USB-mounted drive.

**Key paths:**

| Hive | Key path |
|---|---|
| `NTUSER.DAT` | `Software\Microsoft\Windows\Shell\BagMRU` |
| `NTUSER.DAT` | `Software\Microsoft\Windows\Shell\Bags` |
| `UsrClass.dat` | `Local Settings\Software\Microsoft\Windows\Shell\BagMRU` |
| `UsrClass.dat` | `Local Settings\Software\Microsoft\Windows\Shell\Bags` |

The `BagMRU` key forms a tree structure that mirrors the hierarchy of folders the user has navigated. Each node in the tree contains binary Shell Item data encoding the folder or drive identifier. The `Bags` key stores the view settings for each node.

ShellBag entries are created when a folder is opened and persist until the user profile is deleted or the key is specifically cleared — they are not removed when the folder is closed, when the device is disconnected, or when the system is restarted.

---

### Why It Matters in USB Forensics

ShellBags can establish that a user's Explorer session navigated into a USB-mounted drive — including specific subfolders on that drive — at some point in the past. Because ShellBag entries persist long after the device is removed and are not automatically cleared, they can reveal USB drive interactions that predate the examination by a considerable period.

ShellBags also exist in `UsrClass.dat`, which stores entries for certain locations (notably network locations and removable drives in some Windows versions) separately from `NTUSER.DAT`. Both hives should be examined.

---

### What It May Reveal

- **That a user's Explorer session opened a drive corresponding to a USB device:** The BagMRU tree contains nodes for each volume root the user navigated to. A volume GUID or drive letter in the BagMRU tree, identified as a removable drive node (Shell Item type byte `0x2F`), may indicate the user opened a USB-mounted volume.
- **Subfolder navigation:** Beyond the drive root, ShellBags record which specific subfolders within the USB drive were browsed by the user. This can establish the folder structure the user saw and navigated, even if the device is no longer available.
- **Relative timing:** The LastWrite timestamp of each BagMRU subkey records the last time that folder's view settings were updated, which corresponds roughly to the last time the user navigated to or interacted with that folder through Explorer.

---

### How It Supports or Does Not Support Attribution

ShellBag evidence **can support** the inference that a user's Windows Explorer session navigated to a specific drive or folder. Because ShellBags are created through Explorer's Shell infrastructure, their presence indicates that the user (or a process running in the user's context) opened the folder through a Shell interface.

ShellBag evidence **does not prove by itself:**

- Which files within the folder were opened, accessed, or copied.
- That any data was transferred to or from the device.
- That the user was deliberately seeking specific content — folder browsing is not equivalent to data access.
- That the person physically present was the account holder, in shared-device or shared-account scenarios.

The ShellBag LastWrite timestamp reflects when the view settings for the folder were last saved. This is not the same as the last time the folder was opened, and it may be updated by background Explorer processes without active user navigation.

---

### Limitations and Risks of Misinterpretation

**Persistence beyond device removal:** ShellBag entries survive indefinitely after the USB device is removed. A ShellBag entry for a removable drive folder does not indicate the drive was connected at the time of examination — only that it was connected at some point in the past. The examiner must correlate the ShellBag entry's approximate timestamp against USBSTOR and event log data to establish a plausible connection window.

**Volume identifier ambiguity:** If a drive letter (e.g., `E:`) was used by multiple different USB devices at different times, a ShellBag entry referencing that drive letter cannot be attributed to a specific physical device without cross-referencing the timestamp against `MountedDevices` and USBSTOR data.

**Explorer-only scope:** ShellBags are created only by Windows Explorer. Files accessed through the command line, PowerShell, scripts, or non-Shell applications will not create ShellBag entries. Their absence does not rule out USB drive interaction through other interfaces.

**`UsrClass.dat` availability:** On some systems, `UsrClass.dat` may be in use and locked during a live examination. In offline examination of a disk image, both hives should be accessible. Failure to examine both hives results in an incomplete analysis.

---

### Validation Using Other Artifacts

| ShellBag finding | Corroborating artifact | What corroboration establishes |
|---|---|---|
| Drive root entry (e.g., `E:\`) in BagMRU | `MountedDevices` entry for drive letter `E:` | Confirms drive letter was assigned to a volume |
| Volume GUID in BagMRU | USBSTOR `Properties` GUID | Confirms volume belongs to a known USB storage device |
| Subfolder name within USB drive | LNK file with matching drive letter and folder in target path | Independent record that content within the folder was opened |
| BagMRU LastWrite timestamp | Event ID 20001 timestamp for the device | Confirms device was connected at approximately the same time |

---

## 5. $MFT Timestamps — NTFS File System Records

### What This Artifact Is

The Master File Table (`$MFT`) is a core component of any NTFS-formatted volume. It contains one record for every file and directory on the volume. Each MFT record includes two distinct sets of timestamps stored in different NTFS attributes:

- **`$STANDARD_INFORMATION` attribute:** Contains four timestamps — Created (SI_Created), Modified (SI_Modified), MFT Modified (SI_MFTModified), and Last Accessed (SI_Accessed). These timestamps are maintained by Windows and can be modified by applications and utilities with the appropriate access rights.
- **`$FILE_NAME` attribute:** Contains a second set of four timestamps for the same events. These timestamps are maintained by the NTFS kernel driver and are substantially harder for user-mode processes to modify without specialised tools.

**Applicability:** This artifact source is relevant only when a full disk image of the USB drive itself is available for examination. If only the host system's registry and logs are available — as is likely in a typical PP-36 examination — `$MFT` analysis of the USB drive cannot be performed, and this limitation should be explicitly documented.

---

### Why It Matters in USB Forensics

When the USB drive's image is available, `$MFT` timestamps provide the most direct record of what happened on the drive's file system — which files were created, modified, or accessed, and when. Unlike the host system artifacts in the preceding sections, which are all indirect records of USB activity, `$MFT` records are on the storage device itself.

The distinction between `$STANDARD_INFORMATION` and `$FILE_NAME` timestamps is particularly significant in investigations where timestamp manipulation is suspected.

---

### What It May Reveal

- **File creation events:** When a file was first created on the USB volume (SI_Created). If the creation time falls within a period when the USB device was connected to the host system (as evidenced by USBSTOR and event log data), this may suggest the file was created during that connection.
- **File modification events:** When the file's data was last changed. Modification of a file during a connection session may indicate active use or editing.
- **Access patterns:** SI_Accessed timestamps record when a file was last read. Note that Windows Vista and later versions often disable routine update of SI_Accessed timestamps for performance reasons; their absence does not indicate a file was not read.
- **MFT record modifications:** SI_MFTModified reflects changes to the MFT record itself (e.g., permissions changes, attribute updates) and is not the same as data modification.
- **Timestamp discrepancies:** If SI_Created or SI_Modified timestamps predate FN_Created or FN_Modified timestamps for the same file, this may indicate that `$STANDARD_INFORMATION` timestamps were manipulated after the file was created on the volume.

---

### How It Supports or Does Not Support Attribution

`$MFT` timestamps **can support** the inference that specific file system activity (file creation, modification, or access) occurred on the USB volume at a given time. When correlated with host system evidence placing a USB device on the system during overlapping time windows, `$MFT` data can strengthen the evidential picture by establishing what happened on the drive itself.

`$MFT` data **does not prove by itself:**

- Who performed the activity — the MFT records filesystem events, not user identities.
- Whether data was transferred to another location.
- Intent — a file being created or modified on a USB drive does not indicate why.

---

### Limitations and Risks of Misinterpretation

**`$STANDARD_INFORMATION` timestamp modification:** The four timestamps in the `$STANDARD_INFORMATION` attribute can be modified by any application with write access to the file. Tools commonly used for file management, compression, backup, and file copying often reset or modify these timestamps as a side effect of their operation. Treating `$STANDARD_INFORMATION` timestamps as unmodified ground truth is a risk of misinterpretation.

**`$FILE_NAME` timestamp reliability:** FN timestamps are maintained by the NTFS kernel driver and are more difficult to modify with standard user-mode tools. However, they can still be manipulated using low-level disk tools. They should be treated as more reliable than SI timestamps, but not absolutely tamper-proof.

**Timestamp interpretation context:** A discrepancy between SI and FN timestamps — where SI timestamps are earlier than FN timestamps for the same file — is a common indicator of timestamp manipulation (sometimes called "timestomping"). However, legitimate operations such as file extraction from archives or cross-platform file copying can also produce apparent discrepancies. The examiner should document the discrepancy and state that it "may indicate" rather than "proves" manipulation.

**USB drive image availability:** The PP-36 project scope is primarily the host system's registry and log files. If a full USB drive image is not available, `$MFT` analysis cannot be performed. This should be documented as a limitation of the examination, not as a negative finding about USB activity.

---

### Validation Using Other Artifacts

| $MFT finding | Corroborating artifact | What corroboration establishes |
|---|---|---|
| File creation time on USB volume | USBSTOR Properties\0066 / Event ID 20001 timestamp | Confirms USB device was connected to host at time of file creation |
| File modification time | LNK file timestamps for the same file | Cross-checks timestamps from two independent sources |
| SI vs FN timestamp discrepancy | None directly — requires specialist timestamp analysis | Documents potential manipulation; should be noted as a finding requiring further expert review |

---

## Evidence Strength Framework

When presenting file transfer artifact findings, the following framework guides the strength of interpretation:

| Evidence configuration | Appropriate interpretation |
|---|---|
| USBSTOR entry + Event ID 20001 + LNK file on matching drive letter + ShellBag for same drive | Multiple independent sources consistently indicate a USB device was connected and its contents were accessed via Explorer. File access from this device can be asserted with qualified confidence, subject to the limitations of each source. |
| USBSTOR entry + Event ID 20001 + LNK file on matching drive letter | Device connected and file access on a removable drive confirmed. Drive letter corroboration strengthens but does not complete attribution to a specific device. |
| USBSTOR entry + LNK file with matching drive letter (no event log) | Device connected. File opened from a removable drive at approximately the time range indicated by USBSTOR timestamps. Event log absence is a limitation; drive letter must be cross-referenced carefully. |
| USBSTOR entry only | A USB storage device was connected to this system. No file-level interaction can be inferred from this source alone. |
| LNK or ShellBag only, without USBSTOR corroboration | File or folder access on a removable drive letter noted. Linkage to a specific USB device cannot be established from this source alone and requires `MountedDevices` cross-reference. |

---

## File Transfer Artifact Recording Template

| Field | Description |
|---|---|
| Finding ID | Sequential identifier (e.g., FT-001) |
| Artifact type | LNK / Jump List / MRU / ShellBag / $MFT |
| Source file or key | Full path of the artifact source |
| User profile | Which user account's artifacts were examined |
| Target path or folder | The file or folder path found in the artifact |
| Drive letter | Drive letter referenced in the path |
| Drive type field | Value and meaning (for LNK files) |
| Timestamp | Relevant timestamp and its type (LNK created, MRU LastWrite, etc.) |
| Forensic interpretation | What this finding may indicate, using qualified language |
| Corroborating artifact | Which other source cross-validates this finding |
| Drive letter confirmed to USB? | Yes / No / Pending — based on MountedDevices analysis |
| Validation result | Confirmed / Partial / Unconfirmed / Contradicted |
| Limitations noted | Caveats specific to this finding |
