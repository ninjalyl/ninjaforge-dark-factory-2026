# NinjaForge v3.4.1 — Software Factory Architecture & Operations Guide

| Field | Value |
|---|---|
| **Factory Name / Version** | NinjaForge v3.4.1 |
| **Track** | `exposure` |
| **Highest Claimed Stage** | Stage 4 (`stage-1/` – `stage-4/`, all verified via `--mode isolated`) |
| **Dispatch Mode** | Single BAND Room (`fa087312-40eb-45e6-ba92-4d9d087321e7`), One-Shot Neutral Dispatch (`User/text = 1`, zero human steering) |
| **Room Delivery Wall-Clock** | `157m56s` dispatch-to-final-report (`2026-12-18T06:06:23Z` → `08:44:19Z`); `158m47s` first-to-last agent event (`06:05:45Z` → `08:44:33Z`) |
| **Stage Freeze Commits** | S1 `2f95b76` (`stage-1-frozen`), S2 `dcc0c53` (`stage-2-frozen`), S3 `2098946` (`stage-3-frozen`), S4 `4d2924a` (`stage-4-frozen`) |

---

## 1. Factory Philosophy: Dual-Layer Deterministic Base + Generic Mandates

NinjaForge separates **deterministic operational invariants** from **agent judgment**:

1. **Layer 1 — Deterministic Scripts & Environment Guardrails:**
   Mechanical operational invariants—full macOS `PATH`, isolated provider config homes (`~/.claude-factory`, `~/.gemini/antigravity-factory`), decoupled Claude request timeout (`API_TIMEOUT_MS=300000`) and SSE stream watchdog (`CLAUDE_STREAM_IDLE_TIMEOUT_MS=180000`, `CLAUDE_STREAM_FIRST_BYTE_TIMEOUT_MS=120000`), unified `autoCompactWindow=400000`, per-seat Git author/committer identity, pre-dispatch seat connectivity and isolated public-kit hygiene (`preflight_band_seats.sh`), lossless multi-part spec handoff splitting (`send_parts.py`), stage carry-forward without nested `.git` gitlinks (`carry_forward.sh`), local frozen-stage `pre-commit` guard, mandate static linting (`precheck_mandates.py`), and fresh-clone isolated final verification (`final_verify.sh`)—are enforced deterministically outside prompts.
2. **Layer 2 — Generic 41–42 Line Mandates (`lead.md` 41, `backend.md` 42, `module.md` 41, `examiner.md` 42):**
   Every mandate states track-agnostic ownership boundaries, engineering goals, verbatim multi-part handoff delivery addressed to all target seats, strict stage-closeout sequencing (stop-work, Git-verified clean state, single-set immutable freeze tag before opening the next stage's specification), rejection caps (`≤ 3`), bidirectional failover authority, and autonomy red lines. All four mandates pass both official `harness check` and `precheck_mandates.py` with **0 findings**.

---

## 2. Four-Seat Topology & Ownership Boundaries

| Seat (`@handle`) | Mandate File | Harness / Transport | Model & Effort | Provider | Distinct Git Identity | Core Ownership (Track-Agnostic) |
|---|---|---|---|---|---|---|
| **`lead`** (`@liu101662/nf-lead`) | [`mandates/lead.md`](./mandates/lead.md) (41 lines) | Claude Code (`claude-code-cli`, isolated `~/.claude-factory`) | `claude-fable-5-2` (`medium`) | Anthropic / Claude Code | `lead <lead@ninjaforge.local>` | Stage orchestration, roster verification, verbatim multi-part stage-spec kickoffs via `send_parts.py` addressed to all three seats, zero-overlap file partitioning, two-phase acceptance coordination, one-round spec dispute rulings, strict Git-verified stage freeze tagging & `carry_forward.sh`, and final summary report. Never writes product code or runs acceptance containers. |
| **`backend`** (`@liu101662/nf-backend`) | [`mandates/backend.md`](./mandates/backend.md) (42 lines) | Claude Code (`claude-code-cli`, isolated `~/.claude-factory`) | `claude-opus-5-5` (`high`) | Anthropic / Claude Code | `backend <backend@ninjaforge.local>` | Single-owner core service implementation per stage: HTTP/state machine, exact identifier scoping & conflict checks, crash-safe persistence, bounded online request cost at stated maximum scale, state preservation on rejected requests, silent verdict-wait discipline, and offline-buildable `Dockerfile` / `RUN.md`. |
| **`module`** (`@liu101662/nf-module`) | [`mandates/module.md`](./mandates/module.md) (41 lines) | Antigravity (`acp`) | `gemini-4-neon-high` (`high`) | Antigravity | `module <module@ninjaforge.local>` | Parallel zero-overlap deliverables integrated via explicit contracts: offline light-theme browser UI verified on desktop and narrow viewports, separable decision-logic modules, and measured quantitative improvement loops benchmarked across input sizes, shapes, and random seeds. |
| **`examiner`** (`@liu101662/nf-examiner`) | [`mandates/examiner.md`](./mandates/examiner.md) (42 lines) | Antigravity (`acp`) | `gemini-4-neon-high` (`high`) | Antigravity | `examiner <examiner@ninjaforge.local>` | Independent black-box QA from the pasted specification alone. Exports exact revisions via `git archive <commit>`, writes out-of-tree acceptance + fault-injection + cold-start max-scale stress checks under container resource limits, audits offline UI functionality and visual clarity, runs official `harness run --mode isolated` serially, and issues spec-cited `PASS`/`FAIL` verdicts. |

---

## 3. Two-Phase Pipeline Acceptance & Failure Recovery in This Run

1. **Verbatim Multi-Part Kickoffs Delivered to All Seats:** At every stage boundary (19 total parts across Stages 1–4: 6 + 5 + 4 + 4), `@nf-lead` pasted 100% of the stage specification verbatim with all three implementation/QA seats mentioned on every part (`19/19` delivered and `processed` by all three seats).
2. **Strict Stage-Gate Sequencing & Zero Tag Moves:** Every subsequent stage specification was opened strictly after `@nf-examiner` issued final `PASS` on the exact freeze commit and `@nf-lead` verified zero uncommitted edits and set `stage-<N>-frozen` once (0 `git tag -f` / tag moves; 0 bytes diff between `stage-{1..4}-frozen` and `HEAD`).
3. **Real Defect & Closeout Discipline Demonstrated in This Run:**
   - **Stage 3 (`10eab1c` → `2098946`, plus `8d80eda`):** `@nf-examiner` independently rejected `10eab1c` (cycle 1/3) because `POST /plans {"day":0,"slots":1000}` exceeded the 1.0 s budget at maximum data volume. `@nf-backend` shipped bounded plan-latency fix `2098946`, which passed full `@nf-examiner` verification. When a concurrent unverified module optimization commit (`17cf3e2`) landed near the Stage 3 deadline, `@nf-lead` strictly followed closeout discipline by reverting `17cf3e2` in `8d80eda` so `stage-3/` matched the verified `stage-3-frozen` (`2098946`) commit byte-for-byte, and `@nf-module` cleanly re-landed the optimization in `stage-4/` (`e8c5c96`).
   - **Stage 4 One-Round Spec Ruling:** When `@nf-backend` (`f25aeb0`) and `@nf-examiner`'s Stage 3→4 upgrade probe disagreed on the duplicate-advisory `409` error code, `@nf-lead` issued a single-round spec-cited ruling (`already_exists` per Stage 1 §7) in 15 seconds, and `@nf-examiner` updated the probe (`3bd6ca8`) cleanly.

---

## 4. Measured Time, Token Spend & Non-`usage.json` Seat Transparency

### 4.1 Automated `usage.json` Summary (Claude Code Seats: `lead` + `backend`)

Generated via `PYTHONPATH=upstream/starfield-buildathon-2026 .venv/bin/python -m harness usage --home ~/.claude-factory --out usage.json /Users/lyl/Developer/dark-factory-runs/exposure-c2-run-1`:

| Seat | Harness | Model (`mandates/*.md`) | Sessions | Input | Cache Write | Cache Read | Output | Catalog Est. USD (`usage.py`) | `model_flags` |
|---|---|---|---:|---:|---:|---:|---:|---:|---|
| `lead` | Claude Code | `claude-fable-5-2` (`medium`) | 1 | 212 | 204,375 | 10,640,925 | 40,122 | $5.78 | none |
| `backend` | Claude Code | `claude-opus-5-5` (`high`) | 1 | 520 | 434,742 | 40,594,921 | 213,087 | $14.56 | none |
| **Total in `usage.json`** | — | — | **2** | **732** | **639,117** | **51,235,846** | **253,209** | **$20.34** | **clean** |

*Provider rate-limit telemetry (`cchost.ai` headers, pre-run `14:03 CST` → post-run `16:53 CST`): 5h window `6% → 23%` (`+17%`), 7d window `9% → 12%` (`+3%`).*

### 4.2 Non-`usage.json` Seat Accounting (Antigravity ACP Seats: `module` + `examiner`)

Recorded from local Antigravity telemetry (`http://127.0.0.1:18672/usage`, Google AI Ultra) before dispatch (`14:03 CST`) and immediately after Stage 4 freeze (`16:53 CST`):

| Seat | Harness / Provider | Model (`mandates/*.md`) | Room Messages (`text` / `tool_call`) | Quota Pool | Pre-Run (`7d`) | Post-Run (`5h` / `7d`) | Run Delta (`7d`) | Billing Note |
|---|---|---|---|---|---:|---:|---:|---|
| `module` | Antigravity ACP | `gemini-4-neon-high` (`high`) | 10 / 468 | Gemini Models | `82.42%` | `31.47%` / `89.63%` | `+7.21%` | Shared Gemini pool with `examiner` (hosted subscription) |
| `examiner` | Antigravity ACP | `gemini-4-neon-high` (`high`) | 10 / 438 | Gemini Models | *(shared above)* | *(shared above)* | *(combined above)* | Shared Gemini pool with `module` (hosted subscription) |

*Antigravity `Claude and GPT models` hot-standby pool remained untouched (`5h: 0.0% → 0.0%`, `7d: 50.0% → 50.0%`).*

### 4.3 Per-Stage Delivery Time & Commit Traceability

| Stage | Freeze Tag & Commit | Stage Wall-Clock (Budget) | Official Isolated Harness | Black-Box & Verification Notes |
|---|---|---:|---|---|
| `stage-1/` | `stage-1-frozen` (`2f95b76`) | `31m51s` (`30m`) | `claims stage 1` (S1 8/8, probe S2 fail, 0 overshoot) | 16 black-box checks + SIGKILL persistence + 50-way concurrency + dual-priced planner |
| `stage-2/` | `stage-2-frozen` (`dcc0c53`) | `27m11s` (`30m`) | `claims stage 2` (S1 8/8 + S2 12/12 + S1→2 import, probe S3 fail) | 14 black-box checks + offline Playwright desktop/mobile UI + ecosystem shared-slot planner |
| `stage-3/` | `stage-3-frozen` (`2098946`) | `54m53s` (`50m`) | `claims stage 3` (S1–S3 pass + S2→3 import, probe S4 fail) | 11 black-box checks + 1 max-volume plan-latency rejection caught & fixed + clean revert of late `17cf3e2` |
| `stage-4/` | `stage-4-frozen` (`4d2924a`) | `43m48s` (`55m`) | `claims stage 4` (S1–S4 pass + S3→4 import, highest contiguous 4) | 11 black-box checks + cold-start max-volume stress (`0.28s` worst plan) + accepted-risk/late-exploit planner |

### 4.4 Per-Seat Git Contribution Balance (Non-Setup Commits: 27)

- `examiner <examiner@ninjaforge.local>`: 9 commits (`33.3%`, `+6,075 / -43`)
- `module <module@ninjaforge.local>`: 8 commits (`29.6%`, `+7,183 / -852`)
- `backend <backend@ninjaforge.local>`: 6 commits (`22.2%`, `+2,643 / -516`)
- `lead <lead@ninjaforge.local>`: 4 commits (`14.8%`, `carry_forward` copies & 1 strict closeout `git revert`; 0 direct product code)

---

## 5. Known Limits

- Public harness suites cover only sample behaviors and do not replace independent held-out evaluation across unseen seeds and long horizons.
- In Stage 4, `@nf-lead` noted that the planner's margin over the specification starting policy on the `standard` and `staggered` profiles was modest (~7%) in the examiner's in-run sample checks; full 22-seed offline blind evaluation is tracked externally.
- Examiner test suites are committed under `examiner-checks/` outside `stage-1..4/`.

---

## 6. Reproducing & Verifying This Submission

1. Run official structural, mandate, and isolated container verification on a fresh clone:
   ```sh
   scripts/final_verify.sh \
     --repo /Users/lyl/Developer/dark-factory-runs/exposure-c2-run-1 \
     --harness-dir upstream/starfield-buildathon-2026 \
     --track exposure \
     --claude-home "$HOME/.claude-factory"
   ```
2. Follow each `stage-<N>/RUN.md` to build and run each stage offline with zero network dependencies.
