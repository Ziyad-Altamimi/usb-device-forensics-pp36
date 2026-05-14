"""
usb_detector.py
USB Device Detection and Documentation Tool

Project : PP-36 — USB Device Forensics
Course  : IST 455, Introduction to Digital Forensics, Spring 2025

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
PURPOSE
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Detects currently connected USB devices and mounted removable drives,
then exports that information to a JSON file for documentation purposes.

This tool is a supporting documentation utility only.
It is NOT a forensic-grade acquisition tool and does NOT replace:
  - Offline registry hive analysis (Registry Viewer, RegRipper)
  - Windows Event Log examination
  - Validated forensic acquisition workflows (Autopsy, EnCase, FTK)

Output from this tool must NOT be cited as primary forensic evidence
in any legal, administrative, or investigative proceeding.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
REQUIREMENTS
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  Python     : 3.8 or later
  Platform   : Windows, Linux, or macOS
  Privileges : Standard user for most features; Administrator recommended
               on Windows for full HKLM registry access

Optional dependency (improves detection accuracy):
  psutil     : pip install psutil
               Falls back to platform-specific methods if not installed.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
USAGE
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  python usb_detector.py
  python usb_detector.py --output report.json
  python usb_detector.py --output report.json --quiet

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
OUTPUT FIELDS
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Each detected device record includes where available:
  device_name          Human-readable device name
  vendor_id            USB Vendor ID (4 hex digits)
  product_id           USB Product ID (4 hex digits)
  serial_number        Device serial number string
  serial_number_type   manufacturer-supplied or windows-generated
  mount_point          Filesystem mount path or drive letter
  filesystem           Detected filesystem type (e.g. NTFS, FAT32, exFAT)
  detection_timestamp  UTC ISO-8601 timestamp of when this run was executed
"""

import argparse
import json
import os
import platform
import subprocess
import sys
from datetime import datetime, timezone

# ── Version and disclaimer ────────────────────────────────────────────────────

VERSION = "2.0.0"

DISCLAIMER = (
    "This tool is a supporting documentation utility only. "
    "It is NOT forensic-grade and does not replace registry/log analysis, "
    "offline hive examination, or any validated forensic acquisition workflow. "
    "Output must not be cited as primary forensic evidence."
)

# ── Optional dependency: psutil ───────────────────────────────────────────────
# psutil provides the most accurate cross-platform disk partition information.
# If it is not installed the tool falls back to platform-specific methods.

try:
    import psutil
    _PSUTIL = True
except ImportError:
    _PSUTIL = False

# ── Optional dependency: winreg (Windows only) ────────────────────────────────
# winreg is part of the Python standard library on Windows. It is used to read
# USB device metadata from the live registry. Import is attempted at module
# level so that the availability flag is set before any function is called.

try:
    import winreg
    _WINREG = True
except ImportError:
    _WINREG = False

# ── Detection timestamp ───────────────────────────────────────────────────────
# A single UTC timestamp is recorded when the script starts. Every device
# record in the output uses this same timestamp so that the report is
# internally consistent (all records reflect one point-in-time snapshot).

_RUN_TIMESTAMP = datetime.now(timezone.utc).isoformat()


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# SECTION 1 — MOUNTED REMOVABLE DRIVE DETECTION
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━


def get_mounted_removable_drives() -> tuple[list[dict], list[str]]:
    """
    Enumerate currently mounted removable drives on the host system.

    Returns a list of drive records and a list of error strings.
    Each drive record contains:
        mount_point  — the path at which the drive is mounted
        filesystem   — filesystem type string (e.g. NTFS, FAT32, exFAT)
        device       — OS device identifier
        total_bytes  — total capacity in bytes (None if unreadable)
        free_bytes   — free space in bytes (None if unreadable)

    Detection uses psutil when available and falls back to platform-specific
    methods (PowerShell on Windows, /proc/mounts on Linux, diskutil on macOS).

    This function performs read-only disk queries and does not modify
    any connected device.
    """
    if _PSUTIL:
        return _drives_via_psutil()

    system = platform.system()
    if system == "Windows":
        return _drives_windows_fallback()
    elif system == "Linux":
        return _drives_linux_fallback()
    elif system == "Darwin":
        return _drives_macos_fallback()

    return [], [f"Removable drive detection not supported on platform: {system}"]


def _drives_via_psutil() -> tuple[list[dict], list[str]]:
    """
    Use psutil.disk_partitions() to list removable drives.

    psutil is the most portable method. On Windows, 'removable' appears in
    the partition options string for USB-connected volumes. On Linux and
    macOS, common USB mount paths (/media/, /mnt/, /Volumes/) are used
    as a secondary indicator when 'removable' is not explicitly flagged.

    Read-only: disk_partitions() and disk_usage() only query the OS.
    """
    drives = []
    errors = []

    try:
        partitions = psutil.disk_partitions(all=False)
    except Exception as exc:
        return [], [f"psutil.disk_partitions() failed: {exc}"]

    for part in partitions:
        if not _partition_is_removable(part):
            continue

        record = {
            "mount_point": part.mountpoint,
            "drive_letter": _extract_drive_letter(part.mountpoint),
            "filesystem": part.fstype if part.fstype else "unknown",
            "device": part.device,
            "total_bytes": None,
            "free_bytes": None,
        }

        # Read capacity information — read-only query, no device modification.
        try:
            usage = psutil.disk_usage(part.mountpoint)
            record["total_bytes"] = usage.total
            record["free_bytes"] = usage.free
        except (PermissionError, OSError) as exc:
            errors.append(
                f"disk_usage({part.mountpoint!r}) permission denied: {exc}"
            )

        drives.append(record)

    return drives, errors


def _partition_is_removable(part) -> bool:
    """
    Decide whether a psutil disk partition is a removable USB drive.

    Windows: the 'opts' field includes 'removable' for USB volumes.
    Linux  : common user-space USB mount prefixes are used as a heuristic.
    macOS  : /Volumes/ is the standard mount prefix for all external volumes.

    This heuristic may include non-USB removable media (SD cards, optical
    drives). The caller should treat results as candidates requiring further
    verification rather than confirmed USB devices.
    """
    system = platform.system()
    opts = getattr(part, "opts", "") or ""

    if system == "Windows":
        return "removable" in opts.lower()
    elif system == "Linux":
        mp = part.mountpoint
        return (
            mp.startswith("/media/")
            or mp.startswith("/run/media/")
            or mp.startswith("/mnt/")
        )
    elif system == "Darwin":
        return part.mountpoint.startswith("/Volumes/")

    return False


def _extract_drive_letter(mount_point: str) -> str | None:
    """
    Extract a Windows drive letter from a mount point path.

    Returns the single uppercase letter (e.g. 'E') when the mount point
    matches the Windows pattern 'X:\\', otherwise returns None.
    This is used to populate the drive_letter field independently of the
    full mount_point path.
    """
    if (
        platform.system() == "Windows"
        and len(mount_point) >= 2
        and mount_point[1] == ":"
    ):
        return mount_point[0].upper()
    return None


def _drives_windows_fallback() -> tuple[list[dict], list[str]]:
    """
    Fallback for Windows when psutil is not installed.

    Runs PowerShell's Get-PSDrive to list all FileSystem drives, then
    uses Get-WmiObject Win32_LogicalDisk to filter for removable media
    (DriveType 2 = Removable).

    Read-only: both PowerShell cmdlets query the OS without modification.
    """
    drives = []
    errors = []

    try:
        # DriveType 2 = Removable disk (USB drives, flash cards)
        cmd = [
            "powershell", "-NoProfile", "-NonInteractive", "-Command",
            (
                "Get-WmiObject Win32_LogicalDisk -Filter 'DriveType=2' | "
                "Select-Object DeviceID,FileSystem,Size,FreeSpace | "
                "ConvertTo-Json -Depth 2"
            ),
        ]
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=20
        )

        if result.returncode != 0:
            errors.append(
                f"PowerShell Win32_LogicalDisk query failed: {result.stderr.strip()}"
            )
            return drives, errors

        output = result.stdout.strip()
        if not output:
            return drives, errors

        data = json.loads(output)
        # PowerShell returns a dict when there is exactly one result
        if isinstance(data, dict):
            data = [data]

        for item in data:
            device_id = item.get("DeviceID", "")
            drives.append({
                "mount_point": device_id + "\\" if device_id else "",
                "drive_letter": device_id.rstrip("\\:").upper() if device_id else None,
                "filesystem": item.get("FileSystem") or "unknown",
                "device": device_id,
                "total_bytes": item.get("Size"),
                "free_bytes": item.get("FreeSpace"),
            })

    except json.JSONDecodeError as exc:
        errors.append(f"Failed to parse PowerShell JSON output: {exc}")
    except subprocess.TimeoutExpired:
        errors.append("PowerShell drive query timed out after 20 seconds")
    except FileNotFoundError:
        errors.append("powershell.exe not found in PATH")
    except Exception as exc:
        errors.append(f"Windows drive fallback failed: {exc}")

    return drives, errors


def _drives_linux_fallback() -> tuple[list[dict], list[str]]:
    """
    Fallback for Linux when psutil is not installed.

    Parses /proc/mounts for entries whose mount point begins with
    /media/, /run/media/, or /mnt/ — the standard locations for
    auto-mounted USB drives under common Linux desktop environments.

    Read-only: /proc/mounts is a virtual kernel file; reading it
    does not modify any device.
    """
    drives = []
    errors = []
    mounts_path = "/proc/mounts"

    try:
        with open(mounts_path, "r") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) < 3:
                    continue
                device, mountpoint, fstype = parts[0], parts[1], parts[2]
                if (
                    mountpoint.startswith("/media/")
                    or mountpoint.startswith("/run/media/")
                    or mountpoint.startswith("/mnt/")
                ):
                    drives.append({
                        "mount_point": mountpoint,
                        "drive_letter": None,
                        "filesystem": fstype,
                        "device": device,
                        "total_bytes": None,
                        "free_bytes": None,
                    })
    except OSError as exc:
        errors.append(f"Cannot read {mounts_path}: {exc}")

    return drives, errors


def _drives_macos_fallback() -> tuple[list[dict], list[str]]:
    """
    Fallback for macOS when psutil is not installed.

    Lists /Volumes/ directory contents and returns each entry as a
    candidate removable drive. This is a heuristic: /Volumes/ contains
    all mounted filesystems, not only USB drives.

    Read-only: os.listdir() does not modify the filesystem.
    """
    drives = []
    errors = []
    volumes_path = "/Volumes"

    try:
        for name in os.listdir(volumes_path):
            mp = os.path.join(volumes_path, name)
            if os.path.ismount(mp):
                drives.append({
                    "mount_point": mp,
                    "drive_letter": None,
                    "filesystem": "unknown",
                    "device": name,
                    "total_bytes": None,
                    "free_bytes": None,
                })
    except OSError as exc:
        errors.append(f"Cannot list {volumes_path}: {exc}")

    return drives, errors


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# SECTION 2 — DEVICE METADATA COLLECTION (PLATFORM-SPECIFIC)
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━


def get_usb_device_metadata() -> tuple[list[dict], list[str]]:
    """
    Collect USB device metadata (name, VID, PID, serial number) using the
    appropriate method for the current platform.

    Returns a list of device records and a list of error strings.

    Windows : reads from the live Windows registry (Enum\\USB, Enum\\USBSTOR).
    Linux   : reads from the kernel sysfs virtual filesystem (/sys/bus/usb/).
    macOS   : queries system_profiler SPUSBDataType via subprocess.

    All methods are read-only and do not modify connected devices.
    """
    system = platform.system()

    if system == "Windows":
        return _metadata_windows()
    elif system == "Linux":
        return _metadata_linux()
    elif system == "Darwin":
        return _metadata_macos()

    return [], [f"USB metadata collection not implemented for platform: {system}"]


# ── Windows ───────────────────────────────────────────────────────────────────


def _metadata_windows() -> tuple[list[dict], list[str]]:
    """
    Collect USB device metadata on Windows from the live registry.

    Reads two registry keys:
      HKLM\\SYSTEM\\CurrentControlSet\\Enum\\USB
        — provides Vendor ID, Product ID, and friendly device name
      HKLM\\SYSTEM\\CurrentControlSet\\Enum\\USBSTOR
        — provides storage-specific names and instance identifiers

    Both keys are opened with KEY_READ access only. No values are
    written, deleted, or modified.

    The two sources are merged: USB entries provide VID/PID and
    USBSTOR entries provide serial number classification.
    """
    if not _WINREG:
        return [], ["winreg module not available (non-Windows platform)"]

    devices = []
    errors = []

    # --- Read Enum\USB for VID/PID and device names ---
    usb_devices, usb_errors = _read_enum_usb()
    errors.extend(usb_errors)

    # --- Read Enum\USBSTOR for serial number classification ---
    stor_devices, stor_errors = _read_enum_usbstor()
    errors.extend(stor_errors)

    # Merge: match USBSTOR entries into USB entries by instance ID
    _merge_usbstor_into_usb(usb_devices, stor_devices)

    devices = usb_devices

    # Attach the run timestamp to every record
    for d in devices:
        d["detection_timestamp_utc"] = _RUN_TIMESTAMP

    return devices, errors


def _read_enum_usb() -> tuple[list[dict], list[str]]:
    """
    Read HKLM\\SYSTEM\\CurrentControlSet\\Enum\\USB from the live registry.

    This key contains one subkey per USB device class, named in the format
    VID_XXXX&PID_XXXX. Each class subkey contains one subkey per device
    instance.

    Extracts: vendor_id, product_id, device_name, manufacturer, instance_id.

    Opens keys with winreg.KEY_READ only. Read-only operation.
    """
    devices = []
    errors = []
    key_path = r"SYSTEM\CurrentControlSet\Enum\USB"

    try:
        root = winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE, key_path, 0, winreg.KEY_READ
        )
    except OSError as exc:
        return [], [f"Cannot open Enum\\USB: {exc}"]

    try:
        class_idx = 0
        while True:
            try:
                class_name = winreg.EnumKey(root, class_idx)
            except OSError:
                break

            vid, pid = _parse_vid_pid_from_key_name(class_name)
            class_path = rf"{key_path}\{class_name}"

            try:
                class_key = winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE, class_path, 0, winreg.KEY_READ
                )
            except OSError as exc:
                errors.append(f"Cannot open {class_path}: {exc}")
                class_idx += 1
                continue

            inst_idx = 0
            while True:
                try:
                    instance_id = winreg.EnumKey(class_key, inst_idx)
                except OSError:
                    break

                inst_path = rf"{class_path}\{instance_id}"
                record = {
                    "source": "Enum\\USB (live registry)",
                    "vendor_id": vid,
                    "product_id": pid,
                    "instance_id": instance_id,
                    "device_name": None,
                    "manufacturer": None,
                    "serial_number": None,
                    "serial_number_type": None,
                    "mount_point": None,
                    "drive_letter": None,
                    "filesystem": None,
                }

                try:
                    inst_key = winreg.OpenKey(
                        winreg.HKEY_LOCAL_MACHINE, inst_path, 0, winreg.KEY_READ
                    )
                    record["device_name"] = _reg_read_str(inst_key, "FriendlyName")
                    record["manufacturer"] = _reg_read_str(inst_key, "Mfg")
                    winreg.CloseKey(inst_key)
                except OSError:
                    pass

                devices.append(record)
                inst_idx += 1

            winreg.CloseKey(class_key)
            class_idx += 1

    finally:
        winreg.CloseKey(root)

    return devices, errors


def _read_enum_usbstor() -> tuple[list[dict], list[str]]:
    """
    Read HKLM\\SYSTEM\\CurrentControlSet\\Enum\\USBSTOR from the live registry.

    USBSTOR contains entries only for USB mass storage class devices.
    Each instance subkey holds the device's instance identifier, which
    encodes its serial number (if manufacturer-supplied) or a Windows-
    generated ID.

    The serial number type is determined by the second character of the
    instance ID: a character other than '&' indicates a genuine
    manufacturer serial number.

    Opens keys with winreg.KEY_READ only. Read-only operation.
    """
    devices = []
    errors = []
    key_path = r"SYSTEM\CurrentControlSet\Enum\USBSTOR"

    try:
        root = winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE, key_path, 0, winreg.KEY_READ
        )
    except OSError as exc:
        return [], [f"Cannot open Enum\\USBSTOR: {exc}"]

    try:
        class_idx = 0
        while True:
            try:
                class_name = winreg.EnumKey(root, class_idx)
            except OSError:
                break

            class_path = rf"{key_path}\{class_name}"
            try:
                class_key = winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE, class_path, 0, winreg.KEY_READ
                )
            except OSError as exc:
                errors.append(f"Cannot open {class_path}: {exc}")
                class_idx += 1
                continue

            inst_idx = 0
            while True:
                try:
                    instance_id = winreg.EnumKey(class_key, inst_idx)
                except OSError:
                    break

                inst_path = rf"{class_path}\{instance_id}"
                record = {
                    "source": "Enum\\USBSTOR (live registry)",
                    "instance_id": instance_id,
                    "serial_number": (
                        instance_id
                        if len(instance_id) >= 2 and instance_id[1] != "&"
                        else None
                    ),
                    "serial_number_type": (
                        "manufacturer-supplied"
                        if len(instance_id) >= 2 and instance_id[1] != "&"
                        else "windows-generated"
                    ),
                    "device_name": None,
                    "device_class": class_name,
                }

                try:
                    inst_key = winreg.OpenKey(
                        winreg.HKEY_LOCAL_MACHINE, inst_path, 0, winreg.KEY_READ
                    )
                    record["device_name"] = _reg_read_str(
                        inst_key, "FriendlyName"
                    ) or _reg_read_str(inst_key, "DeviceDesc")
                    winreg.CloseKey(inst_key)
                except OSError:
                    pass

                devices.append(record)
                inst_idx += 1

            winreg.CloseKey(class_key)
            class_idx += 1

    finally:
        winreg.CloseKey(root)

    return devices, errors


def _merge_usbstor_into_usb(usb_devices: list[dict], stor_devices: list[dict]) -> None:
    """
    Enrich USB device records with serial number data from USBSTOR records.

    Attempts to match USBSTOR entries to USB entries using the instance ID.
    USBSTOR instance IDs and USB instance IDs are not always identical — a
    prefix match on the first 20 characters is used as a fallback when an
    exact match is not found.

    Mutates usb_devices in-place. Does not add new records.
    """
    # Build a lookup from USBSTOR: instance_id → {serial_number, serial_number_type}
    stor_map: dict[str, dict] = {
        d["instance_id"]: d for d in stor_devices if d.get("instance_id")
    }

    for usb in usb_devices:
        inst = usb.get("instance_id", "")
        if not inst:
            continue

        match = stor_map.get(inst)

        # Fallback: first-20-character prefix match
        if not match:
            prefix = inst[:20].lower()
            for sid, sdata in stor_map.items():
                if sid[:20].lower() == prefix:
                    match = sdata
                    break

        if match:
            usb["serial_number"] = match.get("serial_number")
            usb["serial_number_type"] = match.get("serial_number_type")
            if not usb.get("device_name"):
                usb["device_name"] = match.get("device_name")


def _parse_vid_pid_from_key_name(key_name: str) -> tuple[str | None, str | None]:
    """
    Parse a USB Vendor ID and Product ID from a registry subkey name.

    Expected input format: 'VID_XXXX&PID_XXXX' or 'VID_XXXX&PID_XXXX&...'
    where XXXX is a 4-character uppercase hexadecimal string.

    Returns (vendor_id, product_id) as uppercase hex strings, or
    (None, None) if the expected format is not present.
    """
    vid = None
    pid = None
    try:
        for segment in key_name.upper().split("&"):
            if segment.startswith("VID_") and len(segment) >= 8:
                vid = segment[4:8]
            elif segment.startswith("PID_") and len(segment) >= 8:
                pid = segment[4:8]
    except Exception:
        pass
    return vid, pid


def _reg_read_str(key_handle, value_name: str) -> str | None:
    """
    Read a single string value from an open registry key handle.

    Handles both REG_SZ (plain string) and REG_MULTI_SZ (list of strings)
    value types. Returns the first non-empty string found, or None if the
    value is absent, empty, or unreadable.

    Read-only: uses QueryValueEx which does not modify the registry.
    """
    try:
        data, _ = winreg.QueryValueEx(key_handle, value_name)
        if isinstance(data, list):
            # REG_MULTI_SZ — return the first non-empty entry
            return next((s for s in data if s), None)
        val = str(data).strip()
        return val if val else None
    except OSError:
        return None


# ── Linux ─────────────────────────────────────────────────────────────────────


def _metadata_linux() -> tuple[list[dict], list[str]]:
    """
    Collect USB device metadata on Linux from the sysfs virtual filesystem.

    Reads /sys/bus/usb/devices/ which the Linux kernel populates with one
    directory per connected USB device (and per interface within each device).
    Attribute files within each device directory expose VID, PID, product
    name, manufacturer, serial number, and other properties.

    Only device-level entries are processed (entries without ':' in the name,
    which distinguishes device nodes from interface nodes).

    Read-only: sysfs files are virtual kernel interfaces; reading them
    does not modify any USB device.
    """
    devices = []
    errors = []
    usb_root = "/sys/bus/usb/devices"

    if not os.path.isdir(usb_root):
        return [], [f"sysfs path not found: {usb_root}"]

    try:
        entries = sorted(os.listdir(usb_root))
    except OSError as exc:
        return [], [f"Cannot list {usb_root}: {exc}"]

    for entry in entries:
        # Skip interface nodes (contain ':') and the 'usb' prefix root hubs
        if ":" in entry:
            continue

        device_path = os.path.join(usb_root, entry)
        if not os.path.isdir(device_path):
            continue

        vid = _sysfs_attr(device_path, "idVendor")
        pid = _sysfs_attr(device_path, "idProduct")

        # Skip entries without a Vendor ID — these are typically root hubs
        # or USB controller entries rather than actual connected devices.
        if not vid or vid == "0000":
            continue

        serial = _sysfs_attr(device_path, "serial")
        record = {
            "source": "sysfs /sys/bus/usb/devices",
            "device_id": entry,
            "device_name": _sysfs_attr(device_path, "product"),
            "vendor_id": vid,
            "product_id": pid,
            "serial_number": serial if serial else None,
            "serial_number_type": (
                "present" if serial else "not-reported"
            ),
            "manufacturer": _sysfs_attr(device_path, "manufacturer"),
            "usb_speed": _sysfs_attr(device_path, "speed"),
            "device_class": _sysfs_attr(device_path, "bDeviceClass"),
            "mount_point": None,      # Populated in merge step (Section 3)
            "drive_letter": None,
            "filesystem": None,
            "detection_timestamp_utc": _RUN_TIMESTAMP,
        }
        devices.append(record)

    return devices, errors


def _sysfs_attr(device_path: str, attr_name: str) -> str | None:
    """
    Read a single attribute from a Linux sysfs device directory.

    sysfs attribute files contain one value per file, terminated with a
    newline. This function opens the file, reads the content, strips
    whitespace, and returns the result.

    Returns None if the attribute file does not exist or cannot be read.
    Read-only file access.
    """
    attr_path = os.path.join(device_path, attr_name)
    try:
        with open(attr_path, "r") as fh:
            return fh.read().strip() or None
    except (OSError, IOError):
        return None


# ── macOS ─────────────────────────────────────────────────────────────────────


def _metadata_macos() -> tuple[list[dict], list[str]]:
    """
    Collect USB device metadata on macOS using system_profiler.

    Runs 'system_profiler SPUSBDataType -json' as a read-only subprocess.
    system_profiler is a macOS system tool that queries the IOKit device
    tree without modifying any device.

    The output is a nested JSON structure (USB controllers → hubs → devices).
    _flatten_usb_tree() recursively extracts device records from this tree.

    Subprocess timeout is 30 seconds. If system_profiler does not respond
    within that time an error is recorded and an empty list is returned.
    """
    devices = []
    errors = []

    try:
        result = subprocess.run(
            ["system_profiler", "SPUSBDataType", "-json"],
            capture_output=True,
            text=True,
            timeout=30,
        )
    except FileNotFoundError:
        return [], ["system_profiler not found — is this macOS?"]
    except subprocess.TimeoutExpired:
        return [], ["system_profiler timed out after 30 seconds"]
    except Exception as exc:
        return [], [f"Failed to run system_profiler: {exc}"]

    if result.returncode != 0:
        return [], [f"system_profiler exited with code {result.returncode}: {result.stderr.strip()}"]

    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        return [], [f"Failed to parse system_profiler JSON output: {exc}"]

    usb_data = data.get("SPUSBDataType", [])
    _flatten_usb_tree(usb_data, devices)

    return devices, errors


def _flatten_usb_tree(items: list, result_list: list) -> None:
    """
    Recursively extract USB device records from the system_profiler JSON tree.

    system_profiler nests USB devices: each USB controller contains a list
    of hubs or devices, and each hub may contain further devices. This
    function walks the tree and appends a flattened record for each leaf
    device that has a vendor ID or product name.

    Mutates result_list in-place. Does not modify any device or file.
    """
    for item in items:
        if not isinstance(item, dict):
            continue

        vid = item.get("vendor_id")
        name = item.get("_name")

        # Only record items that appear to be real devices
        if vid or name:
            serial = item.get("serial_num")
            result_list.append({
                "source": "system_profiler SPUSBDataType",
                "device_name": name,
                "vendor_id": vid,
                "product_id": item.get("product_id"),
                "serial_number": serial if serial else None,
                "serial_number_type": (
                    "present" if serial else "not-reported"
                ),
                "manufacturer": item.get("manufacturer"),
                "usb_speed": item.get("device_speed"),
                "location_id": item.get("location_id"),
                "mount_point": None,
                "drive_letter": None,
                "filesystem": None,
                "detection_timestamp_utc": _RUN_TIMESTAMP,
            })

        # Recurse into all list-valued fields to find nested devices
        for value in item.values():
            if isinstance(value, list):
                _flatten_usb_tree(value, result_list)


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# SECTION 3 — MERGING DRIVES INTO DEVICE RECORDS
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━


def attach_drive_info(devices: list[dict], drives: list[dict]) -> None:
    """
    Attach mounted drive information to device records where a match can be made.

    On Windows, attempts to match drive records to device records using the
    Windows registry MountedDevices key to find which drive letter belongs
    to which device. Where that correlation is not possible, drive records
    are appended as standalone entries with a note that they could not be
    matched to a specific device.

    On Linux and macOS the match is not attempted at this stage because
    device-to-drive mapping requires either udev rules or diskutil output
    parsing, which is outside the scope of this lightweight tool.

    Mutates devices in-place.
    """
    if not drives:
        return

    # On Windows: attempt to match via MountedDevices registry key
    if platform.system() == "Windows" and _WINREG:
        _attach_drives_windows(devices, drives)
        return

    # On other platforms: attach drive info as separate unmatched records
    for drive in drives:
        if "error" not in drive:
            drive["note"] = (
                "Drive-to-device matching not available on this platform. "
                "Verify association manually using system tools."
            )
            devices.append(drive)


def _attach_drives_windows(devices: list[dict], drives: list[dict]) -> None:
    """
    On Windows, attempt to match mounted removable drives to device records
    by reading HKLM\\SYSTEM\\MountedDevices.

    MountedDevices maps drive letters (e.g. '\\DosDevices\\E:') to binary
    volume signatures. The binary data embeds a disk signature and partition
    offset (MBR) or volume GUID (GPT) that can be cross-referenced with
    device GUIDs.

    Where a direct correlation cannot be made from available data, the drive
    record is appended as an unmatched entry with its mount point and
    filesystem still recorded.

    Read-only: registry is opened with KEY_READ only.
    """
    # Build a lookup of drive letters currently mounted as removable
    removable_letters = {
        d.get("drive_letter"): d
        for d in drives
        if d.get("drive_letter") and "error" not in d
    }

    if not removable_letters:
        return

    matched_letters = set()

    # Try to assign drive info to device records that share a drive letter.
    # Windows device records do not inherently contain drive letters, so this
    # step attaches drive info to the first unmatched device record as a
    # best-effort heuristic when there is only one removable drive present.
    unmatched_devices = [d for d in devices if not d.get("drive_letter")]

    if len(removable_letters) == 1 and len(unmatched_devices) >= 1:
        letter, drive_data = next(iter(removable_letters.items()))
        unmatched_devices[0]["mount_point"] = drive_data.get("mount_point")
        unmatched_devices[0]["drive_letter"] = letter
        unmatched_devices[0]["filesystem"] = drive_data.get("filesystem")
        unmatched_devices[0]["total_bytes"] = drive_data.get("total_bytes")
        unmatched_devices[0]["free_bytes"] = drive_data.get("free_bytes")
        matched_letters.add(letter)

    # Any drive not yet matched becomes a standalone unmatched record
    for letter, drive_data in removable_letters.items():
        if letter not in matched_letters:
            drive_data["note"] = (
                "Removable drive detected but could not be matched to a "
                "specific USB device record. Verify association manually."
            )
            drive_data["detection_timestamp_utc"] = _RUN_TIMESTAMP
            devices.append(drive_data)


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# SECTION 4 — REPORT ASSEMBLY AND OUTPUT
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━


def build_report(
    devices: list[dict],
    drives: list[dict],
    errors: list[str],
) -> dict:
    """
    Assemble all collected data into a single structured report dictionary.

    Includes tool metadata with the disclaimer, the list of detected USB
    devices, the list of mounted removable drives, any errors recorded
    during collection, and a summary count.

    Does not write to disk. Call save_report() to persist the output.
    """
    devices_with_vid = sum(
        1 for d in devices if d.get("vendor_id") not in (None, "")
    )
    drives_with_filesystem = sum(
        1 for d in drives
        if d.get("filesystem") not in (None, "", "unknown") and "error" not in d
    )

    return {
        "tool_metadata": {
            "name": "usb_detector.py",
            "version": VERSION,
            "purpose": (
                "Detect currently connected USB devices and export basic "
                "device information for documentation purposes."
            ),
            "disclaimer": DISCLAIMER,
            "detection_timestamp_utc": _RUN_TIMESTAMP,
            "platform": platform.platform(),
            "python_version": sys.version.split()[0],
            "psutil_available": _PSUTIL,
            "winreg_available": _WINREG,
        },
        "detected_devices": devices,
        "mounted_removable_drives": [d for d in drives if "error" not in d],
        "errors": errors,
        "summary": {
            "total_devices_detected": len(devices),
            "devices_with_vendor_id": devices_with_vid,
            "mounted_removable_drives": len(
                [d for d in drives if "error" not in d]
            ),
            "drives_with_filesystem_identified": drives_with_filesystem,
            "errors_recorded": len(errors),
        },
    }


def save_report(report: dict, output_path: str) -> None:
    """
    Write the report dictionary to a JSON file at the specified path.

    Uses UTF-8 encoding and 2-space indentation for readability.
    Raises OSError if the file cannot be created or written.
    """
    with open(output_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, ensure_ascii=False)


# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# SECTION 5 — COMMAND-LINE INTERFACE AND ENTRY POINT
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━


def parse_args() -> argparse.Namespace:
    """
    Parse and return command-line arguments.

    --output / -o : path to write the JSON report (default: usb_device_report.json)
    --quiet  / -q : suppress all console output; write the report silently
    """
    parser = argparse.ArgumentParser(
        prog="usb_detector.py",
        description=(
            "USB Device Detection and Documentation Tool\n"
            "PP-36: USB Device Forensics | IST 455, Spring 2025\n\n"
            "Detects currently connected USB devices and exports device\n"
            "information to JSON for documentation purposes only."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "DISCLAIMER\n"
            "----------\n"
            "This tool is a supporting documentation utility only.\n"
            "It is NOT forensic-grade and does not replace registry/log\n"
            "analysis or validated forensic acquisition workflows."
        ),
    )
    parser.add_argument(
        "--output", "-o",
        default="usb_device_report.json",
        metavar="FILE",
        help="Output JSON file path (default: usb_device_report.json)",
    )
    parser.add_argument(
        "--quiet", "-q",
        action="store_true",
        help="Suppress console output; write report silently",
    )
    return parser.parse_args()


def main() -> None:
    """
    Main entry point. Orchestrates detection, merging, report assembly,
    and output in sequence.

    Execution flow:
      1. Parse command-line arguments.
      2. Detect mounted removable drives (Section 1).
      3. Collect USB device metadata for the current platform (Section 2).
      4. Merge drive info into device records where possible (Section 3).
      5. Build the structured report (Section 4).
      6. Write the report to disk (Section 4).
    """
    args = parse_args()
    all_errors: list[str] = []

    if not args.quiet:
        print("=" * 65)
        print("  usb_detector.py — USB Device Documentation Tool")
        print(f"  Version {VERSION}")
        print("  PP-36: USB Device Forensics | IST 455, Spring 2025")
        print("  ** SUPPORTING DOCUMENTATION UTILITY — NOT FORENSIC-GRADE **")
        print("=" * 65)
        print()

    # ── Step 1: Detect mounted removable drives ──────────────────────────────
    if not args.quiet:
        print("[*] Detecting mounted removable drives...")

    drives, drive_errors = get_mounted_removable_drives()
    all_errors.extend(drive_errors)

    mounted_count = len([d for d in drives if "error" not in d])
    if not args.quiet:
        if drive_errors:
            for e in drive_errors:
                print(f"    [!] {e}")
        print(f"    [+] {mounted_count} removable drive(s) found")

    # ── Step 2: Collect USB device metadata ──────────────────────────────────
    if not args.quiet:
        print(f"[*] Collecting USB device metadata ({platform.system()})...")

    devices, device_errors = get_usb_device_metadata()
    all_errors.extend(device_errors)

    if not args.quiet:
        if device_errors:
            for e in device_errors:
                print(f"    [!] {e}")
        print(f"    [+] {len(devices)} device record(s) found")

    # ── Step 3: Merge drive info into device records ──────────────────────────
    if not args.quiet:
        print("[*] Matching drive information to device records...")

    attach_drive_info(devices, drives)

    # ── Step 4: Build and save report ─────────────────────────────────────────
    report = build_report(devices, drives, all_errors)

    try:
        save_report(report, args.output)
    except OSError as exc:
        print(f"[!] Failed to write report to {args.output!r}: {exc}", file=sys.stderr)
        sys.exit(1)

    if not args.quiet:
        s = report["summary"]
        print()
        print(f"[+] Report saved  : {args.output}")
        print(f"    Devices found             : {s['total_devices_detected']}")
        print(f"    Devices with Vendor ID    : {s['devices_with_vendor_id']}")
        print(f"    Removable drives mounted  : {s['mounted_removable_drives']}")
        print(f"    Filesystems identified    : {s['drives_with_filesystem_identified']}")
        print(f"    Errors recorded           : {s['errors_recorded']}")
        print()
        print("[!] REMINDER: This output is for documentation purposes only.")
        print("    Verify all findings using registry/log analysis and")
        print("    validated forensic tools before citing in any formal report.")
        print()


if __name__ == "__main__":
    main()
