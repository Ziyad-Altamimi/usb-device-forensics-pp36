# Final Submission Checklist — PP-36: USB Device Forensics
## IST 455: Introduction to Digital Forensics | University of Hail
**Student:** Ziyad Abdulqader Altamimi | **ID:** 202303781  
**Last verified:** 2026-05-13

---

## Status Summary

| Category | Status |
|---|---|
| Template compliance | PASS — all 9 sections present in required order |
| Word counts | PASS — all sections within individual limits |
| Total body word count | PASS — 1,812 words (limit 1,500–2,500) |
| PP-36 investigation targets | PASS — all 3 targets explicitly addressed |
| Browser-based/free tools | PASS — DFIR Labs and CyberChef named as primary |
| APA 7 references | PASS — 7 sources; format verified |
| Legal/ethical compliance | PASS — all 4 ACPO elements present |
| SMART objectives | PASS — minimums and week targets defined |
| Deliverables in Section III | PASS — 6 deliverables listed |
| Personal info filled in | COMPLETE — all fields filled |
| Fake findings | PASS — none; disclaimer present |
| USB tool safety | PASS — "supporting documentation utility only" |

**All personal info complete. Ready for PDF export pending reference verification (see Section 9).**

---

## 1. Word Count Verification

Measured by script on body prose, excluding tables, headings, and references.

| Section | Required | Actual | Status |
|---|---|---|---|
| II. Problem Statement | 200–300 | 272 | PASS |
| III. Objectives and Scope | 150–200 | 200 | PASS |
| IV. Methodology and Technical Approach | 500–700 | 626 | PASS |
| V. Resources and Requirements | 200–300 | 285 | PASS |
| VII. Expected Outcomes and Impact | 200–250 | 229 | PASS |
| VIII. Legal and Ethical Considerations | 150–200 | 200 | PASS |
| **Total body** | **1,500–2,500** | **1,812** | **PASS** |

---

## 2. Template Compliance

| Requirement | Status | Notes |
|---|---|---|
| I. Title Page with Brief Project Summary (≤50 words) | PASS | Summary is 45 words; contains all 6 required terms |
| II. Problem Statement | PASS | Three required elements: challenge, gaps, significance |
| III. Objectives and Scope with SMART objectives | PASS | All 5 objectives have measurable counts and week targets |
| III. Deliverables listed in Section III | PASS | 6 deliverables listed including USB tool with disclaimer |
| IV. Methodology — step-by-step, browser-based tools, validation, limitations | PASS | 6-step workflow; DFIR Labs as primary; 4.5 validation; 4.6 limitations |
| V. Resources — browser-based tools explicitly primary | PASS | Browser-based tier listed first; NIST/Digital Corpora datasets named |
| VI. Timeline — table format, milestones, risk mitigation | PASS | 5 phases covering all 8 weeks; milestone and risk columns |
| VII. Expected Outcomes and Impact | PASS | Methodology deliverable, tool evaluation, curriculum contribution |
| VIII. Legal/Ethical — ACPO, CoC, privacy, authorization | PASS | All 4 elements in 200 words |
| IX. References — APA 7, minimum 5 sources | PASS | 7 sources; APA 7 format verified |

---

## 3. Personal Information Status

| Field | Status | Value |
|---|---|---|
| Student Name | COMPLETE | Ziyad Abdulqader Altamimi |
| Student ID | COMPLETE | 202303781 |
| Institution | COMPLETE | University of Hail |
| Department | COMPLETE | Department of Information Science & Technology |
| Course | COMPLETE | IST 455: Introduction to Digital Forensics |
| Instructor | COMPLETE | Ehab AlNfrawy |
| Submission Date | COMPLETE | 14 May 2026 |

---

## 4. PP-36 Investigation Target Coverage

| PP-36 Target | Section(s) | Status |
|---|---|---|
| USB connection history (first/last timestamps) | III Obj 1; IV.2; IV.4 step 4 | PASS |
| Device serial numbers (extraction + classification) | III Obj 1; IV.2 (second-char rule); IV.4 step 3 | PASS |
| File transfer artifacts (LNK, Shellbags, Prefetch) | III Obj 2 (3 categories); IV.2; IV.4 step 5 | PASS |
| Registry files as primary data source | Table 1 (5 paths); IV.4 steps 2–3 | PASS |
| Log files as secondary source | IV.2 (DriverFrameworks EVTX + setupapi.dev.log); IV.4 step 4 | PASS |

---

## 5. Browser-Based and Free Tool Compliance

| Tool | Type | Named in proposal |
|---|---|---|
| DFIR Labs | Browser-based (primary) | IV.3, V.2 — listed first in both |
| CyberChef (gchq.github.io/CyberChef) | Browser-based (primary) | IV.3, V.2, IV.4 step 5 |
| JSONLint (jsonlint.com) | Browser-based (primary) | IV.3, V.2 |
| Registry Explorer / RECmd | Free locally installed (supplementary) | IV.3, V.2 |
| Autopsy 4.x | Free/open-source (supplementary) | IV.3, V.2 |
| FTK Imager Free Edition | Free locally installed (supplementary) | IV.3, V.2, IV.4 step 1 |
| FullEventLogView, WinPrefetchView | Free locally installed (supplementary) | IV.3, V.2 |

All tools are browser-accessible or free. No tool requires a commercial licence. Tool section opens with: *"All tools are browser-accessible or freely available without a commercial licence."*

---

## 6. Reference Status

| Reference | APA 7 Status | Action required |
|---|---|---|
| Association of Chief Police Officers (2012) | PASS — full name; URL present | None |
| Carvey (2014) | PASS | None |
| Casey (2011) | PASS | None |
| Garfinkel et al. (2009) | PASS | None |
| Kent et al. (2006) | PASS | None |
| Lohrum & James (2019) | Format PASS — **existence unverified** | Verify DOI `10.15394/jdfsl.2019.1569` at JDFSL archive before submission |
| Zimmermann (2023) | Format PASS — version is placeholder | Replace `2.0.0.0` with actual installed version |

---

## 7. USB Detector Tool Safety

The tool is referenced once in the proposal, in the Section III deliverables line:

> *"optional USB Device Information Collector tool (usb_detector.py — supporting documentation utility only, not a forensic analysis method)"*

The tool is:
- Marked **optional** — not required for the methodology
- Described as a **documentation utility only**
- Explicitly stated as **not a forensic analysis method**
- Not referenced in any methodology step as an evidence source

Status: PASS

---

## 8. Fake Findings Check

The following phrases were searched and confirmed absent from the proposal body:

- "analysis confirmed" — absent
- "we found" — absent
- "results show" — absent
- "investigation revealed" — absent
- "evidence proves" — absent

The following disclaimer is present at the end of the document:

> *"This document is a project proposal. No forensic investigation has been conducted and no artifacts have been recovered at the time of writing. All anticipated findings and outcomes described are projected results of the proposed research methodology."*

Status: PASS — no fabricated results present.

---

## 9. Pre-Export Actions (in order)

| # | Action | Urgency |
|---|---|---|
| 1 | ~~Fill in instructor name~~ | DONE — Ehab AlNfrawy |
| 2 | ~~Fill in submission date~~ | DONE — 14 May 2026 |
| 3 | Verify **Lohrum & James (2019)** DOI at JDFSL archive | Required before submission |
| 4 | Confirm **Zimmermann version** and update `2.0.0.0` | Required before submission |
| 5 | Verify **ACPO URL** (`library.college.police.uk/...`) resolves | Recommended |
| 6 | Export to **PDF** (Pandoc, Word, or browser print-to-PDF) | Required |
| 7 | **Test LMS upload** — confirm file size and format accepted | Required |

---

## 10. Git Repository Status

**No git repository is initialized in this project directory.**

Before pushing to GitHub, initialize and commit:

```powershell
cd "C:\Users\zyadd\Desktop\ClaZZ"
git init
git add proposal\PP36_USB_Device_Forensics_Proposal.md
git add docs\
git add analysis\
git add usb-detector-tool\
git add README.md .gitignore
git commit -m "PP-36 USB Device Forensics — final pre-submission state"
```

Do not commit evidence files (`.E01`, `.evtx`, `.hive`, `NTUSER.DAT`, `SYSTEM`, `*.reg`) — these are excluded by `.gitignore`.

The `screenshots/` folder should only contain actual screenshots from tool usage on sample data, not placeholder image files. Do not commit screenshot placeholders.
