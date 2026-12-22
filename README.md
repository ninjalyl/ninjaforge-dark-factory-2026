# NinjaForge — Dark Factory submission (Exposure track)

**Team:** NinjaForge · **Event:** Starfield Buildathon (Dark Factory Hackathon) · **Track:** `exposure` · **Stage reached:** 4 · **Wall-clock:** `157m56s` · **Human messages:** `1` · **Permission prompts:** `0`

▶ **[Watch the 4:38 demo video (1080p, YouTube)](https://youtu.be/O6GAAQr5ud4)** · [Architecture & run log (`FACTORY.md`)](FACTORY.md) · [Generic mandates (`mandates/`)](mandates/) · [Full room export (`room.json`)](room.json) · [Held-out self-estimate](evidence/held-out-eval/README.md)

Four AI seats across two providers (Claude + Gemini) delivered all four Exposure stages autonomously in one Band room from a single design-neutral human dispatch in `157m56s`, freezing each stage folder once with an immutable `stage-<N>-frozen` tag (0 tag moves). Every stage was frozen only after `@nf-examiner` posted an independent black-box `PASS` from a fresh `git archive` export. In Stage 3, freeze candidate `10eab1c` had already passed all 26/26 official sample checks, yet `@nf-examiner` rejected it at the specification's maximum data volume when a 1,000-slot plan request exceeded the 1 s limit; `@nf-backend` fixed it to `0.398 s` in ~3 minutes (`2098946`), and when messages crossed at closeout, `@nf-lead` actively ran `git revert` on the unverified commit (`17cf3e2` → `8d80eda`) so only the independently verified commit was frozen.

## For Judges: where to verify each rubric criterion

| Criterion | Key verifiable facts | Where to verify |
|---|---|---|
| **Factory** · 25% | 4 generic mandates (`41–42` lines each; zero endpoint, field, or error-code terms; `0` findings in `harness check` and `scripts/precheck_mandates.py`). Mechanical invariants live in [`scripts/`](scripts/); judgment lives in [`mandates/`](mandates/). Full cost accounting: `$20.34` Claude list-price (`nf-lead` `$5.78` + `nf-backend` `$14.56`) + `+7.21%` of the shared weekly Gemini quota (`82.42%` → `89.63%`). Design trade-offs, failed rehearsals, stand-up guide with design-neutral dispatch template, and 4 one-shot freeze tags. | [`mandates/`](mandates/) · [`scripts/`](scripts/) · [`usage.json`](usage.json) · [`FACTORY.md` §1](FACTORY.md#1-factory-philosophy-scripts-for-invariants-mandates-for-judgment), [§4](FACTORY.md#4-cost-and-time), [§5](FACTORY.md#5-design-choices-and-trade-offs), [§6](FACTORY.md#6-what-we-tried-that-failed), [§7](FACTORY.md#7-standing-up-this-factory) · [Stage freeze tags](#stage-freeze-tags) |
| **Exposure score** · 30% | `stage-1/`–`stage-4/` all pass `harness run --mode isolated` claiming their own stage (`highest_contiguous: 4`, `share: 1.0`, `overshoot: null`). Post-run operator self-estimate on 22 unseen quarters (seeds `7101–7408`, unmodified offline containers under `--cpus 2 --memory 3g --internal`, 1.0 s limit): **22/22 audit PASS**, **329,428 requests** with slowest **`0.2900 s`**, uncapped weighted average **`66.70`** (`54.27` / `54.40` / `75.05` / `69.70`). *Not the judges' score — run by the operator after the room closed.* | [`stage-1/`](stage-1/)–[`stage-4/`](stage-4/) · [`evidence/held-out-eval/README.md`](evidence/held-out-eval/README.md#result-summaryjson) · [Self-estimated held-out evaluation](#self-estimated-held-out-evaluation-post-run-run-by-the-operator-not-by-the-band) |
| **Agent Teamwork** · 25% | Unmodified Band export: `2,981` events, `1` human dispatch, `0` permission prompts. **19 full-text specification handoff parts** (`6 + 5 + 4 + 4`) across all four stages, each `@`-addressed to all three working seats and 100% processed. Stage 3 max-volume rejection and fix (`10eab1c` → `2098946`) plus proactive `git revert` (`17cf3e2` → `8d80eda`; run `git log --oneline --decorate 10eab1c..25a2fc5`), and Stage 4 two-way test-vs-spec ruling (`3bd6ca8`). Balanced 27 non-setup commits: `examiner` 9 (33.3%) / `module` 8 (29.6%) / `backend` 6 (22.2%) / `lead` 4 (14.8%). | [`room.json`](room.json) · [`examiner-checks/`](examiner-checks/) · [`FACTORY.md` §3](FACTORY.md#3-what-happened-in-this-run), [§4.4](FACTORY.md#44-work-distribution-27-non-setup-commits) |
| **App** · 20% | Pure Python stdlib offline services (`python:3.12-alpine`, `docker build --network=none`) with a zero-external-request responsive operations dashboard (`stage-2/`–`stage-4/`). Post-run offline Playwright checks on both Stage 2 and Stage 4: **11/11 PASS** each (zero data before sign-in, visible error and zero data on wrong token, 5/5 summary metrics and first 50 rows exact vs API, all 5 ecosystem filter options surviving Refresh, `0` outbound requests, `0` main-flow console/page errors, `0 px` horizontal overflow at `1440×900` and `390×844`). | [Offline dashboard previews](#offline-dashboard-previews) · [`stage-4/dashboard.html`](stage-4/dashboard.html) · [`evidence/held-out-eval/README.md`](evidence/held-out-eval/README.md#browser-checks-ui_stage2json-ui_stage4json-screenshots) |

## Offline dashboard previews

> **Post-run operator check on synthetic Day 19 `shared`-profile data** (captured by the operator after the room closed, not produced inside the Band room): **11/11 browser checks PASS**, **0 external requests**, **0 px overflow** on both desktop (`1440×900`) and mobile (`390×844`).

<table>
  <tr>
    <th align="left">Stage 4 — Desktop (<code>1440×900</code>, 0 px overflow)</th>
    <th align="left">Stage 4 — Mobile (<code>390×844</code>, 0 px overflow)</th>
  </tr>
  <tr>
    <td width="76%" valign="top" align="center">
      <a href="evidence/held-out-eval/ui-stage4.png">
        <img src="evidence/held-out-eval/ui-stage4.png" alt="Stage 4 offline operations dashboard on desktop (1440x900)" width="100%">
      </a>
    </td>
    <td width="24%" valign="top" align="center">
      <a href="evidence/held-out-eval/ui-stage4-mobile.png">
        <img src="evidence/held-out-eval/ui-stage4-mobile.png" alt="Stage 4 offline operations dashboard on mobile (390x844)" width="100%">
      </a>
    </td>
  </tr>
</table>

*Also captured:* [Stage 2 desktop screenshot (`1440×900`)](evidence/held-out-eval/ui-stage2.png) · Recorded Playwright outputs: [`ui_stage2.json`](evidence/held-out-eval/ui_stage2.json), [`ui_stage4.json`](evidence/held-out-eval/ui_stage4.json) · Browser-check details and re-run commands: [`evidence/held-out-eval/README.md`](evidence/held-out-eval/README.md#browser-checks-ui_stage2json-ui_stage4json-screenshots).

## Run summary

| | |
|---|---|
| Wall-clock (dispatch to final report) | `157m56s` (14:06:23 → 16:44:19 CST; budget 165m) |
| Human messages in the room | `1` (the single design-neutral dispatch) |
| Permission prompts | `0` |
| Seats | `nf-lead` (Claude Fable 5.2, `medium`) · `nf-backend` (Claude Opus 5.5, `high`) · `nf-module` and `nf-examiner` (Gemini 4 Neon in Antigravity, `high`) |
| Claude cost (`usage.json`) | `$20.34` at list prices (two Claude seats only — Lead `$5.78` + Backend `$14.56`) |
| Gemini seats | Google AI Ultra flat subscription; `+7.21%` of the weekly Gemini quota (`82.42%` → `89.63%`, shared across both seats) |

Full design, timeline, costs, and limits: **[`FACTORY.md`](FACTORY.md)**.

## How to read this repository

| Path | What it is |
|---|---|
| [`stage-1/`](stage-1/) … [`stage-4/`](stage-4/) | One complete, offline-buildable pure-stdlib service per stage (`Dockerfile`, `RUN.md`, source; dashboard in `stage-2/`–`stage-4/`). Each is byte-identical to its freeze tag. |
| [`mandates/`](mandates/) | The four generic seat mandates (`lead.md`, `backend.md`, `module.md`, `examiner.md`; 41–42 lines each). |
| [`FACTORY.md`](FACTORY.md) | Architecture, what happened in the run, cost and time, design choices, failed approaches, how to stand it up, known limits. |
| [`room.json`](room.json) | Unmodified export of the Band room (`2,981` events). |
| [`usage.json`](usage.json) | Official `harness usage` output for the two Claude Code seats. |
| [`examiner-checks/`](examiner-checks/) | `@nf-examiner`'s acceptance suites — the band's own tests, not the graded suite. |
| [`scripts/`](scripts/) | The factory's helper scripts (seat environment, handoff splitter, carry-forward, preflight, reset, verification), copied in after the run. |
| [`evidence/held-out-eval/`](evidence/held-out-eval/README.md) | Post-run self-estimate and offline Playwright dashboard checks by the operator (see below). |

## Stage freeze tags

| Tag | Commit | Stage time (budget) | `harness run --mode isolated` |
|---|---|---:|---|
| `stage-1-frozen` | `2f95b76` | 31m51s (30m) | `stage-1/` claims stage 1 |
| `stage-2-frozen` | `dcc0c53` | 27m11s (30m) | `stage-2/` claims stage 2 |
| `stage-3-frozen` | `2098946` | 54m53s (50m) | `stage-3/` claims stage 3 |
| `stage-4-frozen` | `4d2924a` | 43m48s (55m) | `stage-4/` claims stage 4 |

Each tag was set once and never moved. The shipped sample checks that these claims rest on cover only about
3% / 9% / 8% / 6% of each stage's graded suite, so passing them says little about the hidden evaluation.

## Self-estimated held-out evaluation (post-run, run by the operator, not by the band)

> **Not the judges' score — uncapped, unscaled, run by the operator after the room closed.**

After the room closed, the operator played 22 quarters the band never saw (seeds `7101–7408`) against the unmodified
stage containers. The simulators were the public kit's, run offline (`--internal` network, `--cpus 2 --memory 3g`, 1.0 s
limit per request).

| | Stage 1 | Stage 2 | Stage 3 | Stage 4 | Weighted (10/20/30/40) |
|---|---:|---:|---:|---:|---:|
| Average quarter score | 54.27 | 54.40 | 75.05 | 69.70 | **66.70** |

- **22/22** quarters passed the simulator's audit.
- **329,428** requests across the 22 quarters; the slowest took **0.2900 s**.
- Browser checks on the Stage 2 and Stage 4 dashboards: **11/11** each.

The method, raw results, and re-run commands are in [`evidence/held-out-eval/README.md`](evidence/held-out-eval/README.md).

## Known limits

Three of the six (the full list is in [`FACTORY.md` §8](FACTORY.md#8-known-limits)):

1. Stage 1 (`31m51s / 30m`) and Stage 3 (`54m53s / 50m`) ran over their stage budgets; the whole run still finished inside 165m.
2. Stage 3's phase-one `PASS` deferred the full-scale stress test, so the base commit carried a 1,000-slot timeout until the freeze candidate was checked. Catching it late pushed Stage 3 over budget; in the rush to close, the lead reversed one ruling and an unverified fix was reverted.
3. After a context compaction in Stage 4, `@nf-backend` lost the kit path and spent about 5 minutes searching outside the dispatch's directory boundary. No outside information came in.

## Quick self-check

With the official harness checked out at `<harness-dir>`, from the repository root:

```sh
PYTHONPATH=<harness-dir> python -m harness check --track exposure .
PYTHONPATH=<harness-dir> python -m harness run --track exposure --repo . --all --mode isolated
git show-ref --tags                                   # four stage-<N>-frozen tags
for n in 1 2 3 4; do git diff --quiet "stage-$n-frozen" HEAD -- "stage-$n" && echo "stage-$n unchanged"; done
git log --oneline --decorate 10eab1c..25a2fc5         # Stage 3 freeze, revert of unverified commit, carry-forward
python3 scripts/precheck_mandates.py mandates/
python3 evidence/held-out-eval/run_eval.py summary     # recomputes the self-estimate from the recorded results
```

To run one stage by hand, follow `stage-<N>/RUN.md`; each stage builds and runs with no network.
