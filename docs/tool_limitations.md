# Tool Limitations — PP-36

**Document type:** Supporting reference (required by methodology Step 3)  
**Purpose:** Documents known limitations of each tool used in this project so that findings are interpreted with appropriate caveats and alternative tools can be substituted where needed.

---

## General Limitations of Browser-Based Tools

All browser-based tools in this project share common constraints:

- **No write-blocking enforcement:** Browser tools do not enforce hardware write-blocking. Analysis must be performed on working copies, never on original evidence files.
- **File size limits:** Most online tools impose upload size limits (typically 10–100 MB). Large forensic images must be carved or filtered before upload.
- **No chain-of-custody integration:** Browser tools do not automatically log access or produce audit trails. The examiner must maintain these records manually.
- **Session privacy:** Files uploaded to third-party web services may be processed on remote servers. Only publicly available sample data should be uploaded; never upload real-world evidence to external tools.
- **No validation certification:** Browser-based tools are not formally validated under NIST or Daubert standards. Findings must be cross-validated using a second method before use in evidentiary contexts.

---

## CyberChef

**Used for:** Hash computation (MD5, SHA-256), hex decoding, LNK file parsing, data transformation.

| Limitation | Impact | Workaround |
|---|---|---|
| Processes files client-side in the browser; very large files may be slow or fail to load | May not handle full disk images | Extract individual hive files and hash each separately |
| Hash operations confirm file integrity but do not validate forensic tool output | Cannot replace certified tool validation | Use as a cross-check alongside a second method |
| No native registry hive parsing | Cannot directly parse `.hive` files | Export registry values to text first, then use CyberChef for decoding |
| LNK parser recipe may not support all LNK structure versions | Some LNK files may not parse correctly | Fall back to manual hex inspection of known LNK fields |

---

## Registry Viewer (Free Edition)

**Used for:** Parsing SYSTEM, SOFTWARE, and NTUSER.DAT hive files.

| Limitation | Impact | Workaround |
|---|---|---|
| Free edition may not display deleted (unallocated) registry keys | Deleted device entries may be missed | Note this as a limitation in the report; recommend commercial tool for deleted key recovery |
| LastWrite timestamps are per-key, not per-value | Cannot determine exactly when a specific value was last changed | Use event log timestamps to supplement |
| May not parse hive files from all Windows versions equally | Older or newer hive formats may produce errors | Test with a known-good hive file before analysis; document version compatibility |
| Export functionality may be limited in free edition | Manual transcription may be required | Copy-paste and record outputs carefully in the artifact log |

---

## Online EVTX Viewer

**Used for:** Parsing Windows Event Log `.evtx` files.

| Limitation | Impact | Workaround |
|---|---|---|
| Requires upload of the `.evtx` file to an external service | Not suitable for real private evidence | Acceptable for publicly available sample data only; document the tool's privacy policy |
| May not support all EVTX format versions | Some log files from older Windows versions may not parse | Test with a reference file; note unsupported formats in the report |
| Filtering by Event ID may be limited or absent | Requires manual scanning for IDs 20001, 20003 | Export to CSV/JSON and filter in an online spreadsheet |
| Does not reconstruct deleted log entries | Cleared event logs produce no output | Document as a negative finding; note that log clearing itself is an anti-forensics indicator |

---

## DB Browser for SQLite

**Used for:** SQLite artifact analysis (if SQLite-based artifacts are encountered).

| Limitation | Impact | Workaround |
|---|---|---|
| Read-only mode must be used to preserve evidence integrity | Default open mode may allow writes | Always open in read-only mode; verify setting before loading any file |
| Cannot recover deleted SQLite records without additional tools | Deleted records (e.g., deleted LNK database entries) may be missed | Document limitation; note that a forensic SQLite carver would be required |
| No direct integration with registry or event log tools | Timeline correlation must be performed manually | Compile all outputs into a single spreadsheet for correlation |

---

## usb_detector.py (Supporting Documentation Tool)

**Used for:** Enumerating USB artifacts from the live Windows registry for documentation purposes.

| Limitation | Impact | Workaround |
|---|---|---|
| Reads from the live registry, not from offline hive files | Cannot be used for offline forensic image analysis | Use Registry Viewer for offline hive analysis; this tool is supplementary only |
| Not forensic-grade — no write-blocking, no hash logging, no certification | Output cannot be used as primary forensic evidence | Clearly labelled as a documentation tool in all outputs |
| Requires a Windows system to run | Not usable on macOS or Linux without a Windows VM | The sample_output.json demonstrates the output format without requiring execution |
| Does not recover deleted registry keys | Devices removed and keys deleted will not appear | Supplement with an offline registry parser that supports deleted key recovery |
| Requires Administrator privileges to read HKLM keys on some systems | May produce incomplete output without elevation | Run from an elevated (Administrator) command prompt if needed |

---

## General Recommendation

For any finding that will be cited in a formal forensic report or used in an evidentiary context, validate the finding using a certified forensic tool (e.g., Autopsy, EnCase, or FTK) in addition to the browser-based tools used here. The methodology in this project is designed for educational purposes and as a reproducible reference framework.
