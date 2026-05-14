# Legal and Ethical Considerations — PP-36

**Document type:** Supporting reference for Proposal Section VIII  

---

## ACPO Principles of Digital Evidence

This project adheres to the four ACPO (Association of Chief Police Officers) Good Practice Guide for Digital Evidence principles. These are the foundation of digital forensics practice in the UK and widely adopted internationally as best-practice standards.

### Principle 1 — Data Integrity
> "No action taken by law enforcement agencies, persons employed within those agencies or their agents should change data which may subsequently be relied upon in court."

**Application to this project:**
- All forensic sample files are hashed (MD5 and SHA-256) using CyberChef before any examination begins.
- Analysis is performed exclusively on working copies; source files are never modified.
- Hash values are re-verified after analysis concludes. Any discrepancy is treated as a critical incident requiring investigation.

### Principle 2 — Competence
> "In circumstances where a person finds it necessary to access original data, that person must be competent to do so and able to give evidence explaining the relevance and implications of their actions."

**Application to this project:**
- Step-by-step procedures are fully documented so that each action is explainable.
- Tool selection rationale is recorded for every tool used.
- Limitations of each tool are documented in `docs/tool_limitations.md`.

### Principle 3 — Audit Trail
> "An audit trail or other record of all processes applied to digital evidence should be created and preserved. An independent third party should be able to examine those processes and achieve the same result."

**Application to this project:**
- A chain of custody log is maintained from initial data acquisition through final reporting.
- All tool names, versions, input files, and output files are recorded for each analysis step.
- The unified timeline (Step 7 of the methodology) constitutes a chronological audit of all findings.

### Principle 4 — Overall Responsibility
> "The person in charge of the investigation has overall responsibility for ensuring the law and these principles are adhered to."

**Application to this project:**
- The student examiner is responsible for compliance throughout. The project supervisor (course instructor) holds oversight responsibility.

---

## Privacy and Data Protection

### Data Used in This Project
- Only publicly available, legally accessible forensic sample datasets are used.
- Approved sources: NIST CFReDS, Digital Corpora, DFIR Training resources.
- These sources explicitly permit forensic training and educational use.

### What Is Not Used
- No private individual's data is collected, stored, or analysed.
- No live system acquisition is performed without explicit authorization.
- No network traffic from real users is captured.

### Data Minimisation
Only the artifact types directly relevant to PP-36 (USB connection history, device serial numbers, file transfer indicators) are extracted from sample images. No unrelated personal data present in sample images is examined or recorded.

---

## Authorization

In a real-world investigation context, USB forensic analysis of a system requires:
- Written authorization from the system owner or a valid legal instrument (e.g., search warrant, consent form).
- Documentation of the scope of authorization — what systems, what data types, what time period.
- A chain of custody beginning at the point of authorization.

For this academic project:
- All sample data is obtained from public repositories that authorize forensic training use.
- No real-world systems are accessed.
- Authorization documentation for the academic context is provided by the course assignment itself (IST 455, Spring 2025).

---

## Chain of Custody Protocol

| Step | Action | Document |
|---|---|---|
| 1 | Obtain sample data from approved public source | Record source URL, download date, examiner name |
| 2 | Compute MD5 and SHA-256 hashes of all source files | Record hash values in chain of custody log |
| 3 | Create working copies for analysis | Note that originals remain unmodified |
| 4 | Conduct all analysis steps | Record tool used, input, output, and timestamp for each step |
| 5 | Re-verify source file hashes after analysis | Compare against baseline; document result |
| 6 | Compile final report | Reference chain of custody log in report |

---

## Ethical Considerations

- This project is conducted for educational purposes only and presents no risk of harm to individuals.
- No findings from this project will be presented as real forensic evidence in any legal or administrative proceeding.
- The `usb_detector.py` tool documentation explicitly warns against use as forensic-grade evidence without validation by certified tools.
- Any synthetic or illustrative data used in documentation is clearly labelled as such.

---

## Relevant Legal Frameworks (Reference Context)

The following frameworks inform best practice for USB forensic investigations in real-world contexts. They are referenced here for educational completeness:

- **UK Computer Misuse Act 1990** — governs unauthorized access to computer systems.
- **UK Police and Criminal Evidence Act 1984 (PACE)** — governs evidence handling in criminal proceedings.
- **General Data Protection Regulation (GDPR) / UK GDPR** — governs processing of personal data.
- **ACPO Good Practice Guide for Digital Evidence (v5, 2012)** — the four principles applied throughout this project.
- **ISO/IEC 27037:2012** — international standard for identification, collection, acquisition, and preservation of digital evidence.
