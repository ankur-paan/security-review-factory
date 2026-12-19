# Security Review Factory

Review an authorized Git snapshot with two independent reviewer roles and an evidence arbiter. Keep a durable queue and a local report that distinguishes completed reviews, recommended changes and unknowns. Then produce a reviewed HTML finding deck inside the same app.

The factory performs defensive source review. It does not run the target application or test a live deployment. Its output can identify source findings and review gaps. It cannot prove that deployed software is secure or that every reachable entry point was found.

## How it works

```text
Git repository at one commit
    ↓
Inventory and section planner
    ↓
Reviewer A ──┐
             ├── Evidence gate ── Arbiter, if needed ── Report
Reviewer B ──┘                                   ↓
                                          Theme planner
                                               ↓
                                    Designer → Deck reviewer
                                         ↑          │
                                         └── fail ──┘
                                               ↓ pass for every finding
                                      Offline HTML finding deck
```

The inventory records candidate files, exclusions, gaps, and likely interface lines. Every eligible nonblank section receives two independent source reviews. Each vote must cite exact lines from the pinned snapshot. The evidence gate rejects malformed votes before they can affect a decision. An arbiter resolves a change request or uncertainty when the two votes do not both accept the section. Valid work is saved in SQLite after each role.

After source review, the presentation planner groups supported follow-ups by theme. A designer drafts three pages for each finding. An independent reviewer checks source support, claim strength, classification, exploration, patches, CVE metadata, and language. The designer revises a failed draft. The final deck is written only when all findings pass the presentation gate.

## Start a review

Use Python 3.10+ and Git from this directory. No Python dependencies are required. Start with a private output directory on a local filesystem that supports hard links. You can also install this checkout with `python -m pip install .`. The package runs as `python -m reviewer`.

```powershell
python -m reviewer plan https://github.com/OWNER/REPO --out .factory/my-review
python -m reviewer run --out .factory/my-review --codex
python -m reviewer status --out .factory/my-review
```

Replace OWNER/REPO with a repository you can review. You can also pass `owner/repo` or a trusted local Git root. Local paths take precedence. For private GitHub repositories configure Git credentials in advance. The planner reads the default branch tip or local HEAD, ignoring uncommitted edits. It never checks out target files, initializes submodules or runs project code. Planning contacts GitHub for remote inputs. No model sees the plan until you run it.

Choose **one** provider for each run.

| Option | Setup |
| --- | --- |
| `--codex` | Sign into a Codex CLI that supports `exec --cyber-access-program daybreak_blue` with an approved account. Each role uses a fresh ephemeral read-only invocation. |
| `--daybreak` | Set `DAYBREAK_BLUE_API_KEY` or `OPENAI_API_KEY` in the process environment through your secret manager. Requires an approved API organization and a Blue-enabled project key. Individual Codex approval is separate. |
| `--agent C:\trusted\review.py` | Provide a trusted Python file or executable implementing the [JSON communication standard](docs/protocol.md). An arbitrary command-line chatbot needs an adapter. |

The API uses [OpenAI Responses with Daybreak Blue](https://developers.openai.com/api/docs/guides/daybreak), `store=false` and `gpt-5.6-sol` by default. Use `--model` to select another supported Blue model. An absent or mismatched access program pauses the API run. The Codex adapter requests Blue through the CLI and relies on its access enforcement. Never pass secrets as arguments. The planner reports a base estimate of two calls per section. Arbitration, retries, and the presentation loop add calls. `--max-calls` caps one invocation, not the total cost of a review.

To plan and run in one command with a limit on paid calls, use

```powershell
python -m reviewer run OWNER/REPO --daybreak --max-calls 10 --out .factory/release
python -m reviewer run --daybreak --out .factory/release
```

The second command resumes the same pinned revision until the queue drains. When supported follow-ups exist, it continues through the final deck loop. Omit the repository for every resume. Use a fresh directory to review a new commit. The CLI also accepts `--provider daybreak`, `--provider codex`, or `--provider agent --agent PATH`, and `report` aliases `status`.

## What gets reviewed

Each nonblank section of eligible UTF-8 text gets two votes, even if it contains no interface markers. Line rules flag likely HTTP declarations, listeners, RPC, events, CLI, deployment, authorization, outbound calls, storage and agent configuration. Every marked line needs an exact source citation and assessment from every voting role. Markers can include false positives and miss generated or dynamic registrations.

To include known declarations, save a UTF-8 JSON object such as `{"src/server.py":[12,47],"service.yml":[8]}` and add `--interfaces interfaces.json` when creating the plan. Use Git-relative paths and 1-based nonblank lines. Missing files, excluded files and invalid lines stop planning. Run this step before spending any review calls.

Files above 2 MiB, lines over 12,000 characters, binaries, symlinks, submodules, LFS pointers, non-UTF-8 data and suspected credentials are recorded as gaps. Empty files are counted separately. The snapshot budget is 256 MiB of candidate blobs, with a maximum of 100,000 tree entries. A clone can still use more disk. A section contains up to 120 lines, 12,000 text characters and 16 marked lines. Reviewers see one section at a time. Cross-file behavior, deployed configuration, dynamic interfaces and runtime reachability may require separate human verification.

## Read the outcome

Open `report.html` locally for evidence by section. Use `report.json` for automation, `exposures.json` for the candidate interface ledger, and `review.db` for checkpoints. Refresh with `status` during a run. The [role and gate specification](docs/protocol.md) describes the state machine.

| Run file | Purpose |
| --- | --- |
| `review.db` | Pinned scope, tickets, votes, decisions, and event checkpoints. |
| `report.html` / `report.json` | Source evidence and review status. |
| `exposures.json` | Candidate interface ledger. |
| `deck-state.json` | Theme plan, drafts, feedback, and presentation review status. |
| `deck.html` / `deck-manifest.json` | Approved presentation and finding order. |

| Exit | Meaning |
| --- | --- |
| 0 | Plan saved, or all reviewable sections resolved without outstanding actions or gaps |
| 1 | Scope reviewed with supported follow-ups; the final deck is ready unless `--no-deck` was used |
| 2 | Pending work, blocked evidence, uncertain decisions, missing files or no reviewable content |
| 3 | Configuration, Git, storage or provider error |
| 130 | Interrupted |

The scheduler retries temporary failures with backoff. Use `--attempts 1` through `5` (default 3) and `--timeout` in seconds (default 180). Malformed replies exhaust their role budget, park that unit and let other work continue. Correct the provider and resume with `--retry-blocked`. Persistent transport, access or provider failures pause the run. An interrupted in-flight call may be billed again. Validated votes survive restart. An uncertain arbitration requires human context and stays visible on that snapshot. Follow-ups count as reviewed work and still trigger exit 1 when coverage is complete, even if the deck passed. Exit codes are workflow states, not security certifications.

To resume after a call limit, run the same provider command with the same `--out` and no repository. To review a later commit, create a new output directory. Keep one run directory for one pinned snapshot. An exclusive SQLite writer lock stops two schedulers from using the same queue at once.

**Privacy.** The run directory contains private source text, paths, quotations and judgments. Keep it outside version control and restrict access. Secret heuristics can miss sensitive data. Review the plan and use only authorized providers. An external agent runs under your user account in a temporary directory with a limited environment. It is trusted code and is not OS-isolated by this program. Use a dedicated sandbox for third-party software.

This factory reports evidence of defensive controls and engineering quality in source. Its exposure inventory, exploration events, and presentation chain run inside this app. Source alone cannot certify deployed behavior or safety.

## Final finding deck

After source review completes, the same provider plans themes across supported follow-ups. A designer drafts three pages per finding: classification, animated exploration chain, and proposed patches. The deck uses a light, minimalist theme with subtle motion. An independent reviewer checks every page for overclaim, underclaim, missing context, source support, and ASD-STE100 wording. A failed review returns the finding to the designer. The final `deck.html` is written only when every finding passes. A review with no supported findings produces a clearly labeled result page. The loop checkpoints in `deck-state.json`; restart with `deck` if a provider stops. Use `--no-deck` on `run` for an audit-only pass.

```powershell
python -m reviewer run OWNER/REPO --daybreak --out .factory/release
python -m reviewer deck --provider daybreak --out .factory/release
```

The second command resumes or rebuilds the presentation from a completed source review. `deck-manifest.json` stores the approved finding order and themes. Pass `--max-rounds` to bound design retries; blocked findings can be resumed with `--retry-blocked`. Use `--cve-map PATH` only for an operator-supplied mapping such as `{"F-000001":{"id":"CVE-2026-12345","source_url":"https://nvd.nist.gov/vuln/detail/CVE-2026-12345"}}`. The deck labels that mapping as unverified publication metadata. It never invents a CVE ID or claims a proposed patch was applied. The app checks basic sentence length and punctuation rules from [ASD-STE100 Issue 9](https://www.asd-ste100.org/STE_faq.html). The model reviewer checks meaning and word choice. These checks do not certify full compliance with the standard.

## Verify locally

```powershell
python -W error -m unittest discover -v
```

Tests use real local Git repositories, SQLite and subprocesses. The test-only agent and simulated HTTP transport verify orchestration and message handling. They do not qualify a real provider or perform a security audit.

The workflow adapts [Agentic Software Factory](https://github.com/ankur-paan/agentic-software-factory). See the [role contracts](roles/README.md), [rulebook](rules/RULEBOOK.md), [message protocol](docs/protocol.md), [HTML design skill](reviewer/html_design_skill.md), and [upstream notices](THIRD_PARTY_NOTICES.md).
