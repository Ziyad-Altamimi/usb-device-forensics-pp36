# Timeline and Milestones — PP-36

**Document type:** Supporting reference for Proposal Section VI  

---

## Project Development Phases

This project follows the five-phase development structure defined in the IST 455 Project Proposals document.

| Week | Phase | Activities | Deliverable / Milestone | Status |
|---|---|---|---|---|
| 1 | Phase 1: Planning | Review PP-36 description; confirm technical feasibility; identify Windows USB registry keys and Event IDs; initial literature search | Scope confirmed | [ ] |
| 2 | Phase 1: Planning | Assess browser tool availability (CyberChef, Registry Viewer, EVTX viewer); identify NIST/Digital Corpora sample datasets; draft Problem Statement and Objectives | Draft Problem Statement submitted | [ ] |
| 3 | Phase 2: Methodology Design | Select and test tools: CyberChef for hashing and hex decode; Registry Viewer for hive parsing; online EVTX viewer for log analysis | Tool selection finalized | [ ] |
| 4 | Phase 2: Methodology Design | Document all registry key paths; record Event IDs and log locations; create data flow diagram; conduct ACPO compliance check; draft Resources and Requirements section | Methodology draft complete | [ ] |
| 5 | Phase 3: Pilot Testing | Download sample forensic image from NIST CFReDS or Digital Corpora; compute MD5 and SHA-256 baseline hashes using CyberChef; extract SYSTEM and NTUSER.DAT hives | Source data acquired and hashed | [ ] |
| 6 | Phase 3: Pilot Testing | Execute registry analysis steps (USBSTOR, MountedDevices, MountPoints2); parse event logs; extract LNK and Shellbag indicators from sample data; document tool limitations | Pilot analysis complete | [ ] |
| 7 | Phase 4: Documentation | Construct unified artifact timeline from pilot results; complete all nine proposal sections; develop risk assessment; write Legal and Ethical Considerations; optional peer review | Full draft proposal complete | [ ] |
| 8 | Phase 5: Final Submission | Final review against rubric criteria; verify APA 7th Edition format for all references; export proposal to PDF; submit via course LMS | **Final submission — Week 8** | [ ] |

---

## Key Milestones

| Milestone | Target Week | Description |
|---|---|---|
| Scope confirmed | Week 1 | PP-36 requirements understood; artifact sources identified |
| Draft Problem Statement submitted | Week 2 | First deliverable to instructor |
| Tool selection finalized | Week 3 | All browser-based tools tested and confirmed accessible |
| Sample data acquired | Week 5 | Source files downloaded and hashed |
| Pilot analysis complete | Week 6 | Methodology tested against real sample data |
| Full draft ready | Week 7 | All sections written; ready for peer review |
| Final PDF submitted | Week 8 | Submitted via LMS on or before deadline |

---

## Risk Register and Mitigation Strategies

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| Browser tool unavailable (e.g., site down) | Low | High | Identify two alternative tools for each function before starting; document alternatives in `tool_limitations.md` |
| Sample forensic image contains no USB artifacts | Medium | High | Pre-screen multiple NIST CFReDS and DFIR challenge images; select one confirmed to contain USBSTOR entries |
| Registry hive parsing errors in browser tool | Medium | Medium | Use two independent parsers; cross-validate outputs; document discrepancies |
| EVTX file format unsupported by online viewer | Low | Medium | Test EVTX viewer with a known-good file before using the sample image file |
| Time overrun during pilot testing | Low | Medium | Prioritize USBSTOR and Event Log steps; treat LNK/Shellbag/Prefetch as secondary if time is short |
| Late submission penalty | Low | High | Submit at least 24 hours before the Week 8 deadline to allow for LMS upload issues |

---

## Preparation for Capstone (Week 14)

Top-scoring proposals (4–5/5) may be selected for implementation during the Week 14 Capstone Project. To prepare:

- Ensure all methodology steps are precise enough to be directly executed, not just described.
- Keep tool selection limited to tools that remain accessible in the course lab environment at Week 14.
- Retain all pilot testing notes and sample data references so that the Capstone phase can begin without repeating early-stage research.
