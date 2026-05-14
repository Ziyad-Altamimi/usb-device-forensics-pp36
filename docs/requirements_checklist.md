# Requirements Checklist
## IST 455: Introduction to Digital Forensics
## PP-36: USB Device Forensics
### Source: IST455_Project_Proposals.pdf — Spring 2025

---

## 1. Required Proposal Structure

The proposal must follow this exact nine-section template, in order:

- [ ] **I. Title Page**
  - Project Proposal Number and Title
  - Student Name, ID, Date
  - Brief Project Summary (50 words max)

- [ ] **II. Problem Statement**
  - Clear definition of the forensic challenge or investigation scenario
  - Current gaps or limitations in existing approaches
  - Significance and relevance to digital forensics field

- [ ] **III. Objectives and Scope**
  - Primary and secondary objectives (SMART criteria)
  - Project boundaries and limitations
  - Deliverables expected at completion

- [ ] **IV. Methodology and Technical Approach**
  - Detailed step-by-step forensic process
  - Tools to be used (must be browser-based or free)
  - Data acquisition, preservation, analysis, and reporting procedures
  - Validation and verification methods

- [ ] **V. Resources and Requirements**
  - Technical requirements (hardware, software, data sets)
  - Data sources or sample evidence files required
  - Browser-based platforms to be utilized (CyberChef, DFIR Labs, Autopsy Web, etc.)

- [ ] **VI. Timeline and Milestones**
  - Presented in table format
  - Week-by-week breakdown of activities
  - Key milestones and deliverable dates
  - Risk mitigation strategies

- [ ] **VII. Expected Outcomes and Impact**
  - Anticipated findings or tool capabilities
  - Contribution to forensic community
  - Potential for future expansion

- [ ] **VIII. Legal and Ethical Considerations**
  - Compliance with ACPO guidelines
  - Privacy and data protection measures
  - Authorization and chain of custody protocols

- [ ] **IX. References**
  - APA 7th Edition format
  - Minimum 5 sources

---

## 2. Required Word Counts per Section

| Section | Required Word Count |
|---|---|
| Title Page — Brief Project Summary | 50 words **maximum** |
| II. Problem Statement | 200–300 words |
| III. Objectives and Scope | 150–200 words |
| IV. Methodology and Technical Approach | 500–700 words |
| V. Resources and Requirements | 200–300 words |
| VI. Timeline and Milestones | Table format (no word count specified) |
| VII. Expected Outcomes and Impact | 200–250 words |
| VIII. Legal and Ethical Considerations | 150–200 words |
| IX. References | No word count — see reference requirements |
| **Total Proposal** | **1,500–2,500 words** (excluding references and tables) |

---

## 3. Rubric Criteria and Marks

**Total: 5 marks**

### Criterion 1 — Technical Feasibility & Methodology (2 marks)

| Grade | Mark | Standards |
|---|---|---|
| Excellent | 2 | Detailed, step-by-step methodology provided; appropriate browser-based tools selected; validation procedures included; accounts for limitations and errors; technically accurate |
| Satisfactory | 1 | General methodology outlined; some tools mentioned but lacking detail; minimal validation consideration; basic technical understanding shown |
| Unsatisfactory | 0 | Vague or impractical approach; inappropriate tools selected; missing critical steps; lacks technical understanding of forensic process |

### Criterion 2 — Scope & Objectives (1 mark)

| Grade | Mark | Standards |
|---|---|---|
| Excellent | 1 | SMART objectives clearly defined; realistic scope for course timeline; clear deliverables identified; addresses specific forensic challenge |
| Unsatisfactory | 0 | Unclear objectives; unrealistic scope; vague deliverables; does not address a specific challenge |

### Criterion 3 — Legal/Ethical Compliance (1 mark)

| Grade | Mark | Standards |
|---|---|---|
| Excellent | 1 | Explicit ACPO compliance documented; chain of custody procedures defined; privacy considerations addressed; authorization frameworks identified |
| Unsatisfactory | 0 | Missing legal considerations; no mention of chain of custody; ignores privacy/ethical issues |

### Criterion 4 — Presentation & Planning (1 mark)

| Grade | Mark | Standards |
|---|---|---|
| Excellent | 1 | Professional formatting; clear timeline with milestones; adequate references; follows template exactly; submitted on time |
| Unsatisfactory | 0 | Poor organization; missing timeline; inadequate references; deviates from template; late submission |

---

## 4. Tool Requirements

- [ ] All tools must be **browser-based or free**
- [ ] Tools must be compatible with the course lab environment (**Chrome/Firefox compatible**)
- [ ] All browser-based tools must be **explicitly named** in the proposal
- [ ] Tools must be **publicly accessible** (not requiring licensed installations)

### Recommended tool categories from the document:

| Category | Example Tools |
|---|---|
| Data Manipulation | CyberChef (gchq.github.io/CyberChef) |
| Disk Analysis | PancakeViewer, Autopsy Web Interface |
| Database Analysis | DB Browser for SQLite (sqlitebrowser.org) |
| Memory Analysis | Browser-based hex editors, online Volatility viewers |
| Network Analysis | CloudShark, browser-based PCAP analyzers |
| Timeline Analysis | Plaso Web Interface, online timeline generators |
| File Carving | Photorec online variants, browser-based carving tools |
| Platform | DFIR Labs environment (as used in course labs) |

---

## 5. Data Source Requirements

- [ ] Students may use **publicly available forensic images** only
- [ ] Approved sources:
  - NIST (National Institute of Standards and Technology)
  - Digital Corpora
  - DFIR Training resources
- [ ] Sample data must support pilot testing of each methodology step
- [ ] Hash integrity of all sample data must be validated and documented

---

## 6. Legal and Ethical Requirements

The Legal and Ethical Considerations section (Section VIII, 150–200 words) must address all of the following:

- [ ] **ACPO compliance** — explicitly documented (Association of Chief Police Officers guidelines)
- [ ] **Chain of custody** — procedures defined for all evidence handling
- [ ] **Privacy and data protection** — measures clearly stated
- [ ] **Authorization frameworks** — identified for the investigation scenario
- [ ] All four points above must be present to achieve full marks on Criterion 3

---

## 7. Reference Requirements

- [ ] Minimum **5 sources** cited
- [ ] Format: **APA 7th Edition** throughout
- [ ] Sources must cover relevant areas, which may include:
  - Tools documentation
  - Forensic methodologies
  - Legal frameworks
- [ ] All references must be verified in APA format before submission

---

## 8. Submission Requirements

- [ ] Submit as a **PDF file** via the **course LMS**
- [ ] Submission deadline: **Week 8** (Phase 5 of project development)
- [ ] Must follow the proposal template exactly
- [ ] Final review against rubric criteria required before submission

### Late Submission Penalty:
| Days Late | Penalty |
|---|---|
| 1 day | 10% deducted |
| 2 days | 20% deducted |
| 3 days | 30% deducted |
| More than 3 days | Zero mark |

### Additional notes:
- Top-scoring proposals (4–5/5) may be selected for implementation in the **Week 14 Capstone Project**
- Proposals are individual work; students may share sample data sources and tool recommendations only

---

## 9. Specific Requirements for PP-36: USB Device Forensics

### Official Description (verbatim from PDF):
> "Create a project to analyze USB connection history, device serial numbers, and file transfer artifacts from registry and log files."

### Category:
- Category D: Memory and Malware Analysis (Proposals 28–36)

### Three explicit investigation targets derived from the description:

- [ ] **USB connection history** — must be analyzed (e.g., first/last connection timestamps)
- [ ] **Device serial numbers** — must be extracted and documented
- [ ] **File transfer artifacts** — must be identified and analyzed

### Specified data sources (from the description):
- [ ] **Registry files** — primary artifact source for USB history and device identifiers
- [ ] **Log files** — secondary artifact source for connection and transfer events

### What this means for each section:

| Section | PP-36 Implication |
|---|---|
| Problem Statement | Frame the forensic challenge around USB-based insider threat, data exfiltration, or unauthorized device use scenarios |
| Objectives | Define SMART objectives targeting registry key extraction, serial number enumeration, and transfer artifact recovery |
| Methodology | Detail step-by-step process for parsing registry hives (e.g., SYSTEM, SOFTWARE) and Windows log files for USB artifacts using browser-based or free tools |
| Resources | Identify sample Windows registry hives or forensic disk images containing USB artefacts from approved public sources |
| Expected Outcomes | Describe anticipated output: device connection timelines, serial number lists, file transfer logs |
| Legal & Ethical | Address authorization for registry access, privacy of device owner data, ACPO compliance |

---

*Checklist compiled from IST455_Project_Proposals.pdf (Spring 2025, Department of Information Science & Technology). No results have been invented or assumed.*
