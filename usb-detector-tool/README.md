# usb_detector.py — USB Device Documentation Tool v2.0.0

**Project:** PP-36: USB Device Forensics | IST 455, Spring 2025

---

## Important Notice

**This tool is a supporting documentation utility only. It does not replace forensic acquisition or registry/log analysis.**

`usb_detector.py` does not enforce write-blocking, does not produce a cryptographic audit trail of its own actions, and has not been validated under NIST, ACPO, or Daubert standards. Output from this tool must not be used as primary forensic evidence in any legal, administrative, or investigative proceeding without independent validation using a certified forensic tool (Autopsy, EnCase, FTK, Registry Viewer, or RegRipper).

For offline analysis of acquired disk images or exported registry hives, use the DFIR Labs environment and dedicated forensic tools as described in [`docs/methodology.md`](../docs/methodology.md).

---

## Purpose

`usb_detector.py` is a cross-platform Python utility that detects currently connected USB devices and mounted removable drives, then exports that information to a structured JSON file. It is intended for:

- Documenting the test environment used during a forensic analysis exercise.
- Verifying that a known reference USB device is detected as expected before analysis begins.
- Providing context metadata (platform, Python version, detection timestamp) for the project record.

It is **not** a substitute for examining the USBSTOR registry key, Windows Event Logs, or setupapi.dev.log, which are the primary forensic artifact sources for this project.

---

## Platform Support

| Platform | Detection Method | Registry Access |
|---|---|---|
| Windows | `winreg` (HKLM Enum\USB + Enum\USBSTOR) | Yes — full device metadata including VID, PID, serial number |
| Linux | sysfs (`/sys/bus/usb/devices/`) | Not applicable |
| macOS | `system_profiler SPUSBDataType` | Not applicable |

On all platforms, removable drive detection uses `psutil` if installed, falling back to platform-specific methods (WMI/PowerShell on Windows, `/proc/mounts` on Linux, `/Volumes/` on macOS).

---

## Requirements

**Python:** 3.8 or later

**Optional dependency — improves detection accuracy on all platforms:**

```
pip install psutil
```

If `psutil` is not installed, the tool falls back to platform-specific drive detection methods. The tool runs without `psutil`; installing it is recommended but not required.

**Privileges:**

- Windows: Administrator recommended for full `HKLM` registry access. Standard user may see partial results.
- Linux/macOS: Standard user is sufficient for sysfs and `system_profiler` access.

---

## Installation

No installation is required. Place `usb_detector.py` in a directory and run it directly with Python 3.8+.

```
python usb_detector.py
```

---

## Usage

### Basic run

```
python usb_detector.py
```

Writes output to `usb_device_report.json` in the current directory.

### Specify output file

```
python usb_detector.py --output my_report.json
```

### Suppress console output (quiet mode)

```
python usb_detector.py --output my_report.json --quiet
```

In quiet mode, no output is printed to the terminal. The JSON file is still written.

### Help

```
python usb_detector.py --help
```

---

## Output Format

The tool writes a single JSON file with five top-level sections:

```json
{
  "tool_metadata": { ... },
  "detected_devices": [ ... ],
  "mounted_removable_drives": [ ... ],
  "errors": [ ... ],
  "summary": { ... }
}
```

### tool_metadata

| Field | Description |
|---|---|
| `name` | Tool name |
| `version` | Tool version string |
| `purpose` | One-line purpose statement |
| `disclaimer` | Full forensic-use disclaimer |
| `detection_timestamp_utc` | ISO-8601 UTC timestamp for this run |
| `platform` | Operating system as reported by `platform.system()` |
| `python_version` | Python version string |
| `psutil_available` | Boolean — whether psutil was available at runtime |
| `winreg_available` | Boolean — whether winreg was available (Windows only) |

### detected_devices

Each entry represents one USB device found in the system's device enumeration. Fields present depend on platform and available information:

| Field | Description |
|---|---|
| `device_name` | Human-readable device name (friendly name or product string) |
| `vendor_id` | USB Vendor ID, 4 hex digits (e.g. `"0781"`) |
| `product_id` | USB Product ID, 4 hex digits (e.g. `"5583"`) |
| `serial_number` | Device serial number string |
| `serial_number_type` | `"manufacturer-supplied"` or `"windows-generated"` (Windows only) |
| `device_description` | Device description from registry or sysfs |
| `manufacturer` | Manufacturer string where available |
| `hardware_id` | Hardware compatibility identifier (Windows only) |
| `source` | Which detection method produced this record |
| `detection_timestamp_utc` | ISO-8601 UTC timestamp for this run |
| `mount_point` | Drive letter or mount path if a removable drive was matched to this device |
| `drive_letter` | Drive letter only, e.g. `"E:"` (Windows only, where matched) |
| `filesystem` | Detected filesystem type, e.g. `"NTFS"`, `"FAT32"`, `"exFAT"` |
| `volume_label` | Volume label if available |
| `notes` | List of strings describing limitations or matching caveats for this record |

Fields that could not be determined are set to `null`.

### Serial Number Classification (Windows)

The `serial_number_type` field applies only on Windows and is derived from the second character of the device instance ID in `HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR`:

| Second character of instance ID | Classification |
|---|---|
| Not `&` | `manufacturer-supplied` — a unique serial number assigned by the device manufacturer |
| `&` | `windows-generated` — Windows created this identifier because the device did not supply one |

A `manufacturer-supplied` serial number can be used to track a specific physical device across multiple connections on the same or different systems. A `windows-generated` ID is not reliable for device tracking across systems.

### mounted_removable_drives

Each entry represents a removable drive mount point detected independently of the device enumeration. Fields:

| Field | Description |
|---|---|
| `mount_point` | Mount path (e.g. `"E:\\"` on Windows, `"/media/user/USBDISK"` on Linux) |
| `drive_letter` | Drive letter, Windows only |
| `filesystem` | Filesystem type |
| `volume_label` | Volume label if available |
| `device` | Underlying device node (e.g. `/dev/sdb1`) |
| `total_bytes` | Total capacity in bytes (requires psutil) |
| `source` | Detection method |

### errors

A list of strings. Each entry describes a non-fatal error or warning encountered during the run (e.g. a registry key that could not be opened due to permissions, or a sysfs attribute that was absent). The presence of errors does not indicate that the tool failed; it indicates that some information may be incomplete.

### summary

| Field | Description |
|---|---|
| `total_devices_detected` | Count of entries in `detected_devices` |
| `devices_with_vendor_id` | Count of devices where `vendor_id` is not null |
| `mounted_removable_drives` | Count of entries in `mounted_removable_drives` |
| `drives_with_filesystem_identified` | Count of removable drives where filesystem was determined |
| `errors_recorded` | Count of entries in `errors` |

---

## Sample Output

See [`sample_output.json`](sample_output.json) for a complete synthetic example.

This file is generated from fictional device data. It is clearly labelled as synthetic throughout and does not represent real forensic evidence.

---

## Limitations

| Limitation | Detail |
|---|---|
| Live system only | Reads currently connected devices and the live registry; cannot examine offline disk images or exported hive files |
| No write-blocking | The tool does not prevent modification of the system being examined; use a forensic workstation or live-boot environment where possible |
| No registry LastWrite timestamps | Python's `winreg` does not expose key LastWrite times; use Registry Viewer or RegRipper for timestamp recovery |
| Drive-to-device matching is heuristic | On Windows, the tool uses a heuristic to correlate drive letters with registry device entries; this may be incorrect when multiple removable drives are connected |
| No deleted entry recovery | Devices whose registry entries or sysfs nodes have been removed will not appear |
| No tool audit trail | The tool does not log its own actions; record the tool's use (date, time, system, Python version, script hash) in your chain of custody log |
| macOS metadata limited | `system_profiler` may not return all fields for all devices depending on macOS version and device type |

---

## Relationship to Primary Forensic Artifacts

This tool detects **currently connected** devices only. The primary forensic artifacts for PP-36 are derived from offline analysis of acquired evidence files:

| Artifact source | What it provides | Analysis method |
|---|---|---|
| `HKLM\SYSTEM\...\Enum\USBSTOR` | Historical USB connection records | Registry Viewer / RegRipper (offline hive) |
| `HKLM\SYSTEM\...\Enum\USB` | VID/PID for historical connections | Registry Viewer (offline hive) |
| `DriverFrameworks-UserMode.evtx` | Connection/disconnection event timestamps | EVTX viewer (online or offline) |
| `setupapi.dev.log` | First driver installation date | Text editor / grep |
| LNK files / Jump Lists | Files opened from USB drives | CyberChef, dedicated LNK parsers |
| ShellBags | Folders browsed on USB drives | Registry Viewer (UsrClass.dat) |

`usb_detector.py` does not access any of these sources. Its output is supplementary context, not a replacement for their examination.

---

## Chain of Custody Note

If you use this tool in an educational analysis exercise:

1. Record the date, time (UTC), and system on which you ran the tool.
2. Compute the MD5 and SHA-256 of `usb_detector.py` using CyberChef before running it.
3. Record the Python version and whether psutil was installed.
4. Save the output JSON immediately after the run and note the filename in your chain of custody log.
5. Do not rely on this output as the sole basis for any forensic finding.
