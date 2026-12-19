# Reviewer Factory rulebook

This adapts the Agentic Software Factory's independent review and evidence gates for a read-only repository audit. The executable version is in `reviewer/protocol.py`, `reviewer/inventory.py`, and `reviewer/engine.py`.

| Rule | Requirement | Enforcement |
| --- | --- | --- |
| R-SCOPE | Pin one Git commit and enumerate every tree entry before review. | Inventory stores revision, path, object ID, byte count and explicit gaps in SQLite. |
| R-ENTRY | Assess each detected or declared entry point. Distinguish source declaration from tested reachability. | Both reviewers must cite and assess every marked line. |
| R-APPLIED | A setting only counts as effective when its application is visible in source or a real test. | Reviewer A charter; unsupported claims should become `uncertain` or `changes`. |
| R-NOFAKE | Mock or hardcoded evidence cannot prove a deployed control. | Reviewer B charter and arbiter. |
| R-BOUND | Describe a bound and overflow behavior for queues, caches, buffers and retries. | Reviewer B charter. |
| R-CLAIM | Tie security or performance claims to exact source or test evidence. | Exact line citation gate; qualitative assessment remains subject to human review. |
| R-SECRET | Do not transmit likely credentials to a model. | Sensitive paths and heuristic credential matches become inventory gaps. |
| R-INDEPENDENT | Reviewer B sees the source without Reviewer A's vote. | Orchestrator sends `prior_votes` only to the arbiter. |
| R-RECEIPT | A vote needs the pinned ticket, role, path, reachability summary, quality summary and source citations. | `verify()` rejects malformed or unanchored replies. |
| R-COMPLETE | Do not report full audit coverage when unreadable files, pending sections, blocked evidence or uncertainty remain. | Report status and exit codes expose those cases. The final deck requires every finding to pass presentation review. |
| R-PRESENT | One planner assigns every finding once; every finding gets classification, exploration and proposed patch pages. | The deck gate validates theme membership, page fields and source refs. |
| R-EDITORIAL | The presentation reviewer checks underclaim and overclaim before publication. | Only a `pass` with no issues approves a finding. A `fail` returns feedback to the designer. |
| R-CVE | A released identifier must come from a supplied official reference and remain labeled with its provenance. | The renderer never accepts a model-generated CVE ID as publication fact. |
| R-STE | Use ASD-STE100 wording in the final deck. | The designer skill and reviewer prompt require it. The deterministic gate checks sentence length and semicolons. Full dictionary compliance needs expert review. |

Reviewers are read-only. They cannot modify the target repository, run target code, trigger probes, accept their own output, or change this rulebook. The factory does not auto-apply fixes. A supported defect becomes a follow-up and remains visible even when its source section has been read.

Heuristic markers are an aid to inventory, not proof of exhaustive exposure discovery. Operators can declare known interfaces with `--interfaces`. Deployed behavior requires its own evidence.
