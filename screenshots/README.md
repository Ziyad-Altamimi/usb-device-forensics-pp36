# Screenshots

This folder holds annotated screenshots taken during the pilot testing phase (Weeks 5–6) of PP-36.

---

## Placeholder — Screenshots to Be Added During Pilot Testing

Screenshots should be captured during Phase 3 (Pilot Testing, Weeks 5–6) and added to this folder before the Week 7 documentation phase.

---

## Required Screenshots

Capture and save the following during pilot testing. Name each file using the format indicated.

| Filename | Content to Capture | Tool |
|---|---|---|
| `01_cyberchef_md5_sha256.png` | CyberChef showing MD5 and SHA-256 hash output for the source hive file before analysis | CyberChef |
| `02_usbstor_key_registry_viewer.png` | Registry Viewer displaying the USBSTOR key tree with device class and instance subkeys visible | Registry Viewer |
| `03_instance_id_detail.png` | Close-up of a single USBSTOR instance subkey showing FriendlyName, HardwareID, and other values | Registry Viewer |
| `04_mounteddevices_key.png` | MountedDevices key showing drive letter value names | Registry Viewer |
| `05_mountpoints2_key.png` | MountPoints2 key in NTUSER.DAT showing volume GUID subkeys | Registry Viewer |
| `06_evtx_viewer_event20001.png` | EVTX viewer showing filtered Event ID 20001 entries with timestamps and InstanceId fields | Online EVTX Viewer |
| `07_evtx_viewer_event20003.png` | EVTX viewer showing Event ID 20003 disconnection entries | Online EVTX Viewer |
| `08_lnk_parse_cyberchef.png` | CyberChef LNK parse output showing target path, drive type, and volume serial number | CyberChef |
| `09_unified_timeline.png` | Completed unified artifact timeline in spreadsheet view | Online spreadsheet tool |
| `10_hash_reverify.png` | CyberChef showing post-analysis hash values matching baseline (same as Screenshot 01) | CyberChef |

---

## Annotation Guidelines

Each screenshot must be annotated before inclusion in the final proposal:

- Draw a rectangle or arrow around the key value or finding being highlighted.
- Add a caption label (e.g., "Figure 1: USBSTOR key showing device instance subkeys").
- Redact any sensitive data that appears in the sample image (e.g., real usernames or paths unrelated to USB artifacts) using a solid fill box.
- Ensure the tool name and any visible URL are readable.

---

## Format Requirements

- File format: PNG preferred; JPEG acceptable if PNG is not available.
- Minimum width: 800 pixels.
- Captions: Add captions in the proposal document referencing each screenshot (e.g., "See Figure 1 in screenshots/").

---

> This folder will remain empty until pilot testing is completed in Week 5–6.  
> Do not add placeholder image files — only add real screenshots from actual tool usage on sample data.
