# Final Rubric Review — PP-36: USB Device Forensics
## IST 455 Introduction to Digital Forensics | Spring 2025

**Review date:** 2026-05-13 (post-revision)  
**Proposal file reviewed:** `proposal/PP36_USB_Device_Forensics_Proposal.md`  
**Requirements source:** `docs/requirements_checklist.md` (derived from IST455_Project_Proposals.pdf)  
**Review status:** Post-revision — all issues from the initial review have been addressed.

---

## Estimated Score: 5/5

| Criterion | Maximum | Estimated Score |
|---|---|---|
| 1 — Technical Feasibility & Methodology | 2 | **2/2** |
| 2 — Scope & Objectives | 1 | **1/1** |
| 3 — Legal/Ethical Compliance | 1 | **1/1** |
| 4 — Presentation & Planning | 1 | **1/1** |
| **Total** | **5** | **5/5** |

---

## Word Count Verification

All word counts measured on body prose, excluding tables, headings, and the reference list.

| Section | Limit | Actual | Status |
|---|---|---|---|
| II. Problem Statement | 200–300 | 270 | Pass |
| III. Objectives and Scope | 150–200 | 194 | Pass |
| IV. Methodology | 500–700 | 592 | Pass |
| V. Resources | 200–300 | 284 | Pass |
| VII. Expected Outcomes | 200–250 | 227 | Pass |
| VIII. Legal and Ethical | 150–200 | 200 | Pass |
| **Total body** | **1,500–2,500** | **1,767** | **Pass** |

Every section is within its individual limit. The total body word count is within the 1,500–2,500 range.

---

## Template Compliance

| Requirement | Status | Notes |
|---|---|---|
| Section I — Title Page | **Pass** | Brief Project Summary added (45 words, within 50-word limit). |
| Section II — Problem Statement | Pass | Unchanged; correct structure. |
| Section III — Objectives and Scope | **Pass** | SMART objectives and explicit deliverables list now present in this section. |
| Section IV — Methodology | Pass | Present and sub-sectioned. |
| Section V — Resources | Pass | Updated to lead with browser-based tools. |
| Section VI — Timeline and Milestones | Pass | Table format; phases, milestones, and risk mitigation column. |
| Section VII — Expected Outcomes | Pass | Unchanged. |
| Section VIII — Legal and Ethical | Pass | Trimmed to three focused sub-sections. |
| Section IX — References | Pass | Seven sources in APA 7 format; ACPO and Zimmermann entries corrected. |

The proposal follows the required nine-section template exactly.

---

## PP-36 Requirements Coverage

| PP-36 Investigation Target | Addressed | Location |
|---|---|---|
| USB connection history (first/last connection timestamps) | Yes | Sections III (Objective 1), IV.2 (Event IDs, FILETIME subkeys 0064/0066), IV.4 (step 4) |
| Device serial numbers (extraction and classification) | Yes | Sections III (Objective 1), IV.2 (second-character rule), IV.4 (step 3) |
| File transfer artifacts (LNK, Shellbags, Prefetch) | Yes | Sections III (Objective 2, three artifact categories), IV.2 (supplementary sources), IV.4 (step 5) |
| Registry files as primary data source | Yes | Table 1 (five specific Registry paths), Section IV.4 |
| Log files as secondary data source | Yes | Section IV.2 (Event IDs 20001/20003, DriverFrameworks log), Section IV.4 (step 4) |

All three PP-36 investigation targets and both specified data source types are directly addressed.

---

## Browser-Based and Free Tool Compliance

| Tool | Type | Location in proposal |
|---|---|---|
| DFIR Labs | Browser-based (primary) | Sections IV.3 (primary workspace), V.2 (primary tools list) |
| CyberChef | Browser-based (primary) | Sections IV.3, IV.4 (step 5), V.2 |
| Browser-based hex viewer | Browser-based (primary) | Sections IV.3, V.2 |
| Online JSON/XML viewer | Browser-based (primary) | Sections IV.3, V.2 |
| Registry Explorer / RECmd | Free locally installed (supplementary) | Sections IV.3, V.2 |
| Autopsy 4.x | Free/open-source (supplementary) | Sections IV.3, V.2 |
| FTK Imager Free Edition | Free locally installed (supplementary) | Sections IV.3, IV.4, V.2 |
| FullEventLogView, WinPrefetchView | Free locally installed (supplementary) | Sections IV.3, V.2 |

Browser-based tools are listed first and designated as primary. Free locally installed tools are explicitly framed as supplementary. No tool requires a commercial licence. The toolset satisfies the requirement that "all tools must be browser-based or free."

---

## Criterion 1 — Technical Feasibility & Methodology: 2/2

### Rubric standard for 2/2
Detailed, step-by-step methodology; appropriate browser-based tools selected; validation procedures included; accounts for limitations and errors; technically accurate.

### Assessment

**Step-by-step methodology:** Section IV.4 defines six sequential steps — image acquisition, registry extraction, USB enumeration, timeline construction, file transfer artifact recovery, and correlation/validation. Each step names a specific tool and describes its output.

**Browser-based tools:** DFIR Labs is now named as the primary workspace in both Section IV.3 and Section V.2. CyberChef, a browser-based hex viewer, and an online JSON/XML viewer are listed as primary browser-based tools. The supplementary locally installed tools are explicitly framed as secondary. The section opens with: "All tools are browser-accessible or freely available without a commercial licence."

**Validation procedures:** Section IV.5 specifies cross-tool validation using a minimum of two independent methods per finding, with ground-truth comparison where a controlled environment is used.

**Limitations and error handling:** Section IV.6 documents five specific limitation categories as negative findings rather than omissions.

**Technical accuracy:** The USBSTOR second-character rule is correctly stated (Carvey, 2014). Event IDs 20001 and 20003 are correctly identified. FILETIME subkeys 0064 and 0066 are correctly named. Registry paths in Table 1 are accurate.

### Residual note

The Lohrum & James (2019) citation must be verified against the JDFSL archive before submission. The DOI `10.15394/jdfsl.2019.1569` and article title should be confirmed. If the article cannot be located, replace it with a verified source. This does not affect the Criterion 1 score — it is a reference integrity issue logged under Criterion 4.

---

## Criterion 2 — Scope & Objectives: 1/1

### Rubric standard for 1/1
SMART objectives clearly defined; realistic scope for course timeline; clear deliverables identified; addresses specific forensic challenge.

### Assessment

**SMART objectives:** All five objectives now meet the SMART framework:

| Objective | Specific | Measurable | Achievable | Relevant | Time-bound |
|---|---|---|---|---|---|
| 1 — Identify artifact locations | ✓ at least 3 Registry + 2 log sources | ✓ minimum counts defined | ✓ standard research task | ✓ core PP-36 target | ✓ by Week 2 |
| 2 — Develop workflow | ✓ six named stages | ✓ at least 3 artifact categories | ✓ follows course methodology | ✓ core PP-36 target | ✓ by Week 4 |
| 3 — Evaluate tools | ✓ at least 4 tools, 3 named criteria | ✓ comparison table as output | ✓ tools are identified | ✓ supports methodology | ✓ by Week 6 |
| 4 — Document limitations | ✓ per-category negative findings | ✓ at least 1 per category | ✓ standard forensic practice | ✓ integrity requirement | ✓ by Week 6 |
| 5 — Produce deliverables | ✓ four named outputs | ✓ defined document types | ✓ within 8-week timeline | ✓ submission requirement | ✓ by Week 8 |

**Realistic scope:** Windows 10 and 11 only; controlled forensic image; no live systems. Achievable within the course timeline.

**Deliverables:** Explicitly listed at the end of Section III: documented forensic methodology; artifact mapping table; cross-tool validation procedure; eight-week project plan; optional USB Device Information Collector tool; final proposal report in PDF format via LMS.

**Forensic challenge:** Framed in Section II as fragmented USB evidence across multiple Windows sources, lack of a structured reproducible methodology, and the access gap created by commercial tool reliance.

---

## Criterion 3 — Legal and Ethical Compliance: 1/1

### Rubric standard for 1/1
Explicit ACPO compliance documented; chain of custody procedures defined; privacy considerations addressed; authorization frameworks identified.

### Assessment

All four required elements are present and within the 150–200 word limit (200 words):

| Required element | Section | Content |
|---|---|---|
| ACPO compliance | 8.2 | All four ACPO principles mapped to specific project actions, with citation (ACPO, 2012). |
| Chain of custody | 8.2 | Chain of custody log defined: records action, tool, timestamp, and examiner identity from acquisition through reporting. |
| Privacy protection | 8.3 | Synthetic test data, no personal information, encrypted storage, data deletion on completion. |
| Authorization | 8.1 | Computer Misuse Act 1990 (UK) compliance; investigator-owned VM; written supervisor approval required. |

No changes are required for this criterion.

---

## Criterion 4 — Presentation and Planning: 1/1

### Rubric standard for 1/1
Professional formatting; clear timeline with milestones; adequate references; follows template exactly; submitted on time.

### Assessment

**Formatting:** Consistent Markdown heading hierarchy. All sections in the required order I–IX. Tables used correctly for the registry artifact map and timeline.

**Timeline:** Section VI provides an 8-week timeline in table format with five phases, a milestone column with checkable exit conditions, and a paired Risk/Mitigation column — satisfying the template requirement for "risk mitigation strategies."

**References:** Seven APA 7 sources; exceeds the five-source minimum. Reference list covers forensic methodology (Carvey, Casey, Garfinkel), legal framework (ACPO), NIST guidance (Kent), and tool documentation (Zimmermann).

**Template compliance:** All nine required sections present. Brief Project Summary (45 words) is on the Title Page. Deliverables are in Section III. Section word counts all within limits.

### APA 7 status after revision

| Reference | Status |
|---|---|
| Association of Chief Police Officers (2012) | Fixed — abbreviation removed from reference list entry; URL added. |
| Carvey (2014) | Compliant — no change. |
| Casey (2011) | Compliant — no change. |
| Garfinkel et al. (2009) | Compliant — no change. |
| Kent et al. (2006) | Compliant — no change. |
| Lohrum & James (2019) | **Requires student verification** — DOI `10.15394/jdfsl.2019.1569` must be confirmed before submission. Format is correct; existence has not been independently verified in this review. |
| Zimmermann (2023) | Fixed — version number `(Version 2.0.0.0)` added. Adjust to match the actual version used. |

---

## Summary of Changes Made

| Issue | Original state | Resolved |
|---|---|---|
| Title Page — Brief Project Summary absent | Missing entirely | Added: 45 words, covers USB history, serial numbers, file transfer artifacts, Registry, log files, validation, ACPO |
| Section III — Objectives not SMART | No measurable counts, no time-bound references | All five objectives rewritten with minimum counts (3 locations, 2 log sources, 4 tools, 3 artifact categories) and week targets (Weeks 2, 4, 6, 8) |
| Section III — Deliverables missing from this section | Only in Section VII | Six-item deliverables list added to Section III |
| Section IV — Methodology 923 words (limit 700) | Over by 223 words | Cut to 592 words by condensing Sections 4.1, 4.5, and 4.6 |
| Section IV — Browser-based tools under-represented | CyberChef only; DFIR Labs absent | Section 4.3 rewritten to lead with browser-based tools; DFIR Labs named as primary workspace |
| Section V — DFIR Labs absent from resources | Not listed | Added to Section 5.2 as first item under browser-based tools |
| Section VIII — Legal/Ethical 264 words (limit 200) | Over by 64 words | Cut to 200 words by removing Section 8.4 (Chain of Custody absorbed into 8.2) and trimming 8.3 |
| Section IX — ACPO reference non-standard APA 7 | Abbreviation in reference entry; no URL | Corrected: full author name; URL added |
| Section IX — Zimmermann missing version number | No version field | Fixed: `(Version 2.0.0.0)` added |

---

## Remaining Student Actions Before Submission

**Completed during pre-PDF cleanup (2026-05-13):**

- Student name, ID, institution, and department filled in.
- `Browser-based hex viewer` replaced with expanded CyberChef entry (hex inspection now part of CyberChef description).
- `Online JSON/XML viewer` replaced with named tool: **JSONLint** (jsonlint.com).
- `setupapi.dev.log` added to Section IV.2 as the second log source and to Section IV.4 step 4.
- USB detector tool described as "supporting documentation utility only, not a forensic analysis method" in deliverables.
- All word counts verified within limits after edits.

**Still required before PDF export:**

1. ~~**Fill in instructor name.**~~ **COMPLETE** — Instructor: Ehab AlNfrawy.
2. ~~**Fill in submission date.**~~ **COMPLETE** — Submission Date: 14 May 2026.
3. **Verify Lohrum & James (2019).** Access the JDFSL archive and confirm the article "Artifacts of USB device connection on Windows 10" exists at DOI `10.15394/jdfsl.2019.1569`. If it cannot be located, replace it with a confirmed source before submitting.
4. **Update Zimmermann version number.** Replace `2.0.0.0` with the actual version of Registry Explorer used in the project.
5. **Verify ACPO URL.** Confirm `https://library.college.police.uk/docs/acpo/digital-evidence-2012.pdf` resolves correctly. If the URL is dead, remove it — the reference remains APA 7 compliant without a URL if the document is not available online.
6. **Convert to PDF and test LMS upload.** Complete a test upload before the deadline day to confirm the portal accepts the file format.
