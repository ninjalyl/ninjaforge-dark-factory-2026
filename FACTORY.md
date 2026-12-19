# NinjaForge v3.4.1 — Factory Architecture & Operations Guide

| Field | Value |
|---|---|
| **Factory / version** | NinjaForge v3.4.1 |
| **Track** | `exposure` |
| **Stage reached** | Stage 4 (`stage-1/` – `stage-4/`, each claiming its own stage under `harness run --mode isolated`) |
| **Dispatch** | One Band room (`fa087312-40eb-45e6-ba92-4d9d087321e7`), single dispatch: 1 human message, 0 permission prompts |
| **Room delivery wall-clock** | `157m56s` dispatch to final report (14:06:23 → 16:44:19 CST)[^time] |
| **Stage freeze commits** | `stage-1-frozen` `2f95b76` · `stage-2-frozen` `dcc0c53` · `stage-3-frozen` `2098946` · `stage-4-frozen` `4d2924a` |

[^time]: Two measurements from `room.json` (2026-12-18, CST = UTC+8). **`157m56s`**: the single human dispatch (`06:06:23Z`) to `@nf-lead`'s final report (`08:44:19Z`). **`158m47s`**: first to last event by any of the four seats (`06:05:45Z` → `08:44:33Z`); this window starts with the four join events, and excluding them it is `157m59s` (`06:06:34Z` → `08:44:33Z`).

All paths in this document are relative to the repository root.

---

## 1. Factory philosophy: scripts for invariants, mandates for judgment

NinjaForge separates **mechanical invariants** from **agent judgment**:

1. **Layer 1 — scripts and environment (`scripts/`).** Everything that must be identical every run lives outside prompts: full macOS `PATH` for GUI-launched seats; isolated provider config homes (`~/.claude-factory`, `~/.gemini/antigravity-factory`); a Claude request timeout (`API_TIMEOUT_MS=300000`) and stream watchdog (`CLAUDE_STREAM_IDLE_TIMEOUT_MS=180000`, `CLAUDE_STREAM_FIRST_BYTE_TIMEOUT_MS=120000`); `autoCompactWindow=400000`; per-seat Git author/committer identity (`scripts/seat_env_wrapper.sh`, `scripts/claude_seat_launcher.sh`); pre-dispatch seat connectivity and public-kit hygiene (`scripts/preflight_band_seats.sh`); lossless multi-part handoff splitting (`scripts/send_parts.py`); stage carry-forward without nested `.git` links (`scripts/carry_forward.sh`); mandate linting (`scripts/precheck_mandates.py`); state reset between runs (`scripts/reset_factory_state.sh`); and fresh-clone verification (`scripts/final_verify.sh`).
2. **Layer 2 — four generic mandates (`mandates/`, 41–42 lines each).** Each states track-agnostic ownership, engineering goals, full-text multi-part handoffs addressed to every target seat, stage-closeout sequencing (stop work, check Git, set the freeze tag once, only then open the next specification), a cap of three rejections per candidate, failover authority and autonomy rules. They name no endpoint, field or error code. All four pass the official `harness check` and `scripts/precheck_mandates.py` with 0 findings.

`scripts/` is a copy of the helper scripts added after the run, for readers. During the run the seats called identical copies under `/tmp/exposure-public-kit/helpers/` (see §7). For publication, the account-specific defaults in `scripts/preflight_band_seats.sh` and `scripts/switch_backend_runtime.sh` were replaced by the `BAND_OWNER` / `FACTORY_ROOT` environment variables. The two per-seat symlinks were replaced by a `--seat-role=<role>` argument to `scripts/claude_seat_launcher.sh`. Behaviour is otherwise unchanged.

---

## 2. Four-seat topology and ownership

| Seat | Mandate | Harness / transport | Model (effort) | Git identity | Owns |
|---|---|---|---|---|---|
| `@nf-lead` | `mandates/lead.md` (41 lines) | Claude Code (`claude-code-cli`) | `claude-fable-5-2` (`medium`) | `lead <lead@ninjaforge.local>` | Roster check; full-text stage kickoffs via `send_parts.py` addressed to all three working seats; non-overlapping file split; two-phase acceptance; one-round specification rulings; Git-checked freeze tags and `carry_forward.sh`; final report. Writes no product code and runs no acceptance containers. |
| `@nf-backend` | `mandates/backend.md` (42 lines) | Claude Code (`claude-code-cli`) | `claude-opus-5-5` (`high`) | `backend <backend@ninjaforge.local>` | The core service each stage: HTTP and state, identifier scoping and conflict checks, crash-safe persistence, bounded request cost at the stated maximum scale, unchanged state on rejected requests, offline-buildable `Dockerfile` / `RUN.md`. |
| `@nf-module` | `mandates/module.md` (41 lines) | Antigravity (`acp`) | `gemini-4-neon-high` (`high`) | `module <module@ninjaforge.local>` | Parallel, non-overlapping deliverables behind explicit contracts: the offline browser UI (checked on desktop and narrow viewports), separable decision logic, and measured improvement loops across sizes, shapes and seeds. |
| `@nf-examiner` | `mandates/examiner.md` (42 lines) | Antigravity (`acp`) | `gemini-4-neon-high` (`high`) | `examiner <examiner@ninjaforge.local>` | Independent black-box checks from the pasted specification alone: exports exact commits with `git archive`, writes out-of-tree acceptance, fault-injection and maximum-scale stress checks under container limits, audits the offline UI, runs the official harness serially, issues `PASS` / `FAIL` with the clause cited. |

`examiner-checks/` holds `@nf-examiner`'s acceptance suites — **the band's own tests, not the graded suite.**

---

## 3. What happened in this run

**Room setup.** The four join events (14:05:45–14:05:58 CST) come 25–38 seconds before the dispatch: the operator created the room and its roster before sending the one human message, and `@nf-lead` checked that all seats were present at 14:06:35.

**Handoffs.** At every stage boundary `@nf-lead` pasted the complete stage specification plus a task card as numbered parts — 19 parts in total (6 + 5 + 4 + 4) — each addressed by handle to `@nf-backend`, `@nf-module` and `@nf-examiner`; the room log shows every part processed by all three.

**Freezes.** Each next specification was opened only after `@nf-examiner` posted `PASS` on the exact freeze commit and `@nf-lead` confirmed in Git that the stage folder had no uncommitted edits and no later commit; each `stage-<N>-frozen` tag was set once (0 `git tag -f`), and every stage folder at `HEAD` is byte-identical to its tag.

**Stage 3 (`10eab1c` → `2098946`; `17cf3e2` reverted in `8d80eda`).** The base `313cdcd` passed phase-one acceptance at 15:22:01 CST with the maximum-volume stress test deferred to the freeze candidate. At 15:46:19 `@nf-examiner` rejected candidate `10eab1c` (cycle 1/3): at the specification's maximum data volume a 1,000-slot plan request exceeded the 1 s limit. A re-run at 15:50:34 showed the already-passed base had the same defect. At 15:46:45 `@nf-lead` extended the stage to 16:06 on time borrowed from Stage 4 and assigned one fix to each implementer. `@nf-backend` committed `2098946` at 15:49:20: an over-budget planner result was being discarded and the slow fallback ran on top of it. `@nf-lead` named it the freeze candidate at 15:49:51 and told `@nf-module` to stop; that message was still queued when `@nf-module` committed its assigned fix `17cf3e2` at 15:52:25. `@nf-lead` then switched the candidate to `17cf3e2` (15:53:15), but `@nf-examiner` was mid-run on `2098946` and posted `PASS` on it at 15:59:55 (11/11, worst plan 0.398 s) before seeing the switch. With six minutes left, `@nf-lead` froze the only verified commit: `git revert 17cf3e2` (`8d80eda`), tag `stage-3-frozen` on `2098946`, and only then opened Stage 4. `@nf-module` re-landed the change in `stage-4/` (`e8c5c96`). Cost: 54m53s against a 50m budget, and one lead ruling reversed.

**Stage 4 test-vs-spec ruling (`3bd6ca8`).** Review ran in both directions. After `@nf-backend` committed `f25aeb0` (16:19:02), it reported at 16:23:25 that one assertion in `@nf-examiner`'s Stage 3→4 upgrade probe expected a duplicate-advisory `409` error code that the specification does not use. At 16:23:40 `@nf-lead` quoted Stage 1 §7 and ruled that the service was right and the test was wrong. `@nf-examiner` changed one line of its test (`3bd6ca8`, 16:28:43), and the baseline passed at 16:29:36. No product code changed, and this is not counted as a product defect caught. Final acceptance `PASS` on `4d2924a` came at 16:43:46 (11/11, worst plan 0.284 s).

---

## 4. Cost and time

### 4.1 `usage.json` — the two Claude seats

Generated after the run with the official harness: `PYTHONPATH=<harness-dir> python -m harness usage --home ~/.claude-factory --out usage.json "$PWD"` (run from the repository root)

| Seat | Model | Sessions | Input | Cache write | Cache read | Output | List-price estimate |
|---|---|---:|---:|---:|---:|---:|---:|
| `lead` | `claude-fable-5-2` (`medium`) | 1 | 212 | 204,375 | 10,640,925 | 40,122 | $5.78 |
| `backend` | `claude-opus-5-5` (`high`) | 1 | 520 | 434,742 | 40,594,921 | 213,087 | $14.56 |
| **Total** | — | **2** | **732** | **639,117** | **51,235,846** | **253,209** | **$20.34** (two Claude seats only — Lead $5.78 + Backend $14.56) |

### 4.2 The two Gemini seats (not in `usage.json`)

`@nf-module` and `@nf-examiner` run in Antigravity under a Google AI Ultra flat monthly subscription, so they have no per-token bill. The table gives their active time in the room (first non-join event to last event, from `room.json`) and the change in the shared weekly Gemini quota. The quota was read from local Antigravity telemetry at 14:03 and 16:53 CST.

| Seat | Model | Active in room (CST) | Active time | Room texts / tool calls | Weekly Gemini quota |
|---|---|---|---:|---|---|
| `module` | `gemini-4-neon-high` | 14:08:20 → 16:44:19 | `155m59s` | 10 / 468 | shared pool: `82.42%` → `89.63%` (**`+7.21%`**) for both seats |
| `examiner` | `gemini-4-neon-high` | 14:08:16 → 16:44:33 | `156m17s` | 10 / 438 | (same shared pool) |

The Antigravity pool for other model families was not used (unchanged at both readings).

### 4.3 Per-stage time and results

| Stage | Freeze tag / commit | Wall-clock (budget) | Official isolated harness | Band's own checks |
|---|---|---:|---|---|
| `stage-1/` | `stage-1-frozen` `2f95b76` | `31m51s` (`30m`) | claims stage 1 | 16 black-box checks, SIGKILL persistence, 50-way concurrency |
| `stage-2/` | `stage-2-frozen` `dcc0c53` | `27m11s` (`30m`) | claims stage 2 | 14 black-box checks, offline Playwright desktop and mobile UI |
| `stage-3/` | `stage-3-frozen` `2098946` | `54m53s` (`50m`) | claims stage 3 | 11 black-box checks; one maximum-volume rejection caught and fixed (§3) |
| `stage-4/` | `stage-4-frozen` `4d2924a` | `43m48s` (`55m`) | claims stage 4 | 11 black-box checks; cold-start maximum-volume stress, worst plan `0.284s` |

Stage times run from one stage opening (dispatch, or the previous freeze) to its own freeze tag. The shipped sample checks cover only about 3% / 9% / 8% / 6% of each stage's graded suite.

### 4.4 Work distribution (27 non-setup commits)

| Seat | Commits | Lines added / removed |
|---|---:|---:|
| `examiner` | 9 | `+6,075 / −43` (acceptance suites in `examiner-checks/`) |
| `module` | 8 | `+7,183 / −852` |
| `backend` | 6 | `+2,643 / −516` |
| `lead` | 4 | three `carry_forward.sh` copies and one `git revert`; no hand-written product code |

---

## 5. Design choices and trade-offs

1. **Full-text handoffs, not pointers.** Each stage kickoff pastes the whole specification as numbered parts addressed to every working seat, so no seat depends on room history or on reading a file at the right moment. *Cost:* more tokens and room messages per stage (19 parts across the run), and the lead spends turns splitting and sending.
2. **Two-phase acceptance.** `@nf-examiner` gives a fast phase-one `PASS` on the base so parallel work can build on it, and the full maximum-volume stress test runs only on the freeze candidate. *Cost:* in Stage 3 the base `313cdcd` carried the 1,000-slot timeout until the candidate was stress-tested, which forced late rework and a stage overrun (§3).
3. **Freeze only what was verified.** The freeze tag goes only on a commit that has an examiner `PASS`; anything later in the stage folder is reverted, not tagged. *Cost:* `17cf3e2` was reverted in Stage 3 and re-landed in Stage 4 as `e8c5c96`, so its benefit arrived one stage late.

---

## 6. What we tried that failed

Lessons from earlier rehearsal runs of this factory that shaped v3.4.1:

1. **Handing off a path instead of the text.** Early kickoffs pointed seats at the specification file. Seats read it at different times and some leaned on room history, so the dispatch now requires the full text in numbered parts (`send_parts.py`).
2. **No request timeout.** A Claude seat on a half-open stream once sat silent for about 13 minutes and later for about 77 minutes, which stalled the whole room. Fix: `API_TIMEOUT_MS` and a stream idle / first-byte watchdog in `seat_env_wrapper.sh`.
3. **Closeout without a deadline.** Stop-work orders waited on replies while late commits kept arriving, and one rehearsal needed three reverts. Fix: the lead posts one stop-work order, waits no more than two minutes, then decides from Git alone.
4. **Default context window.** With the default compaction window, long stages forced mid-stage compactions that dropped working state. Raising it to `autoCompactWindow=400000` cut how often this happens, but not to zero: one compaction in Stage 4 of this run still cost a seat its kit path (§8, item 3).
5. **Unbounded early tuning.** A rehearsal spent extra time tuning the Stage 1 policy and overran that stage. The mandates now cap improvement loops at the stage deadline.

---

## 7. Standing up this factory

**Seats in Band Desktop** (one parked runtime template per seat; `scripts/switch_backend_runtime.sh` shows the exact `band runtime template set` calls):

| Seat | Transport | Spawn command | Permission mode |
|---|---|---|---|
| `nf-lead`, `nf-backend` | `claude-code-cli` | `scripts/claude_seat_launcher.sh --seat-role=<role>` (runs `claude` through `seat_env_wrapper.sh` with `CLAUDE_CONFIG_DIR=~/.claude-factory`), `--claude-context-mode local_config --claude-strict-mcp-config`, `--runtime-model <model> --runtime-effort <effort>` | `bypassPermissions` |
| `nf-module`, `nf-examiner` | `acp` | `scripts/seat_env_wrapper.sh --git-name=<role> --git-email=<role>@ninjaforge.local <agy> acp --stdio --dangerously-skip-permissions --include-default-customizations=false --app-data-dir=antigravity-factory --add-dir=<scripts> --add-dir=/tmp/exposure-public-kit`, `--acp-options '{"thought_level":"high"}'` | `--runtime-approval approve-all` |

- **Working directory:** every seat's `--spawn-cwd` is the directory that holds the result repository; the dispatch names the repository and tells seats to work only there and in the public kit.
- **Why bypass permissions:** the run is unattended. A single permission prompt would stop a seat until a human answered, and that would break the one-message rule. The boundary is set by the dispatch's directory rules, the isolated config homes and the explicit `--add-dir` list, not by prompts. This run had 0 permission prompts.
- **Isolated public kit (`/tmp/exposure-public-kit`).** Built before the run from the official kickoff manifest. It holds only the Exposure track: `challenges/exposure/spec/stage-1..4.md`, `challenges/exposure/test/` (simulators and sample tests), `scaffold/` and `harness/`. `harness/vocabulary` and every other track are removed so no seat can read graded vocabulary or another track. The kit has 0 symlinks. `helpers/` holds the copies of `carry_forward.sh` and `send_parts.py` the seats called, plus a `harness-python` wrapper. The seats never had access to the upstream challenge repository; `scripts/preflight_band_seats.sh --require-public-kit` enforces this before dispatch.
- **Clearing memory before a run:** `scripts/reset_factory_state.sh --run-root <empty-result-repo> --archive-existing` moves earlier results out of seat reach and clears isolated Claude project memory (`<claude-home>/projects/*/memory/`) and Antigravity working state (`~/.gemini/antigravity-factory`). It keeps auth files and refuses to touch the personal `~/.claude` or `~/.gemini/antigravity-cli`.
- **Preflight:** `BAND_OWNER=<band-owner> scripts/preflight_band_seats.sh --reclaim --require-public-kit /tmp/exposure-public-kit` must print `PREFLIGHT_BAND_SEATS=OK`; `python3 scripts/precheck_mandates.py mandates/` must report 0 findings.

**Single dispatch template** (the only human message; replace `<…>`; it states seats, paths, rules and budget, and chooses no design):

```text
@<lead-seat> You are the lead seat for our factory. Build all four stages of the `<track>` track in order,
coordinating the other seats and keeping every stage in its own complete, buildable folder.

Band roster (use only these four seats; verify presence before the first handoff):
- Lead: @<lead-seat> (read `<repo>/mandates/lead.md`)
- Backend: @<backend-seat> (read `<repo>/mandates/backend.md`)
- Module: @<module-seat> (read `<repo>/mandates/module.md`)
- Examiner: @<examiner-seat> (read `<repo>/mandates/examiner.md`)

Workspace: result repository `<repo>` with `stage-1/` .. `stage-4/`; public kit `<kit>` (specifications under
`<kit>/challenges/<track>/spec/`, tests under `<kit>/challenges/<track>/test/`, scaffold under `<kit>/scaffold/`).
Work only inside `<repo>` and `<kit>`. Helpers: `<kit>/helpers/carry_forward.sh`, `<kit>/helpers/send_parts.py`.
Official check (one at a time): `<kit>/helpers/harness-python -m harness run --track <track> --repo <repo> --stage <N> --mode isolated`.

Rules: build each stage from its own specification, carrying the previous folder forward; paste the complete stage
specification into each kickoff as numbered parts addressed to every target seat; open a later specification only
after the examiner's PASS on the exact final commit, a clean Git state and a freeze tag `stage-<N>-frozen` set once;
never change an earlier stage folder afterwards; every folder builds and runs offline with its own Dockerfile and RUN.md.

Budget: <total> minutes (Stage 1 <m>, Stage 2 <m>, Stage 3 <m>, Stage 4 <m>).
This is the only human input. Never ask the human anything or wait for a reply. When all stages are frozen (or if
blocked), post a final report: freeze commits and tags, official isolated results, per-stage time, known limits.
```

---

## 8. Known limits

1. Stage 1 (`31m51s / 30m`) and Stage 3 (`54m53s / 50m`) ran over their stage budgets (total run still finished inside 165m at `157m56s`).
2. Stage 3 phase-one baseline `PASS` deferred full-scale stress testing, so the base commit `313cdcd` carried the same 1,000-slot timeout defect until final-candidate verification caught it.
3. In Stage 4 after context compaction, `@nf-backend` lost the kit path, ran `find / -name "stage-4.md"` (timed out after 2m with no output) and grepped its own session log 9 times — violating the dispatch's directory boundary for ~5 minutes with zero external information inflow.
4. In Stage 3 `@nf-lead` reversed its freeze-candidate ruling once (`2098946` → `17cf3e2` → `2098946` after `@nf-examiner` completed verification on `2098946` before processing the switch).
5. Stage 4 planner improvements on the in-room `standard` / `staggered` samples were modest (~7% over the reference policy).
6. The 22-quarter held-out evaluation and browser UI checks (`evidence/held-out-eval/`) are post-run operator self-estimates, not the judges' hidden evaluation or score.

---

## 9. Reproducing and verifying

From a clone of this repository, with a checkout of the official harness at `<harness-dir>`:

```sh
# Structure, mandates and room export
PYTHONPATH=<harness-dir> python -m harness check --track exposure --repo .

# Every stage folder in isolated containers (each should claim its own stage)
PYTHONPATH=<harness-dir> python -m harness run --track exposure --repo . --all --mode isolated

# All of the above plus usage and tag checks on a fresh clone
scripts/final_verify.sh --repo . --harness-dir <harness-dir> --track exposure --claude-home ~/.claude-factory

# Mandate lint
python3 scripts/precheck_mandates.py mandates/
```

Each `stage-<N>/RUN.md` builds and runs that stage offline. `evidence/held-out-eval/README.md` explains how to re-run the self-estimated held-out evaluation.
