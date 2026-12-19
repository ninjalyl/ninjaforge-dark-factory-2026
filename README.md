# NinjaForge — Dark Factory submission (Exposure track)

**Team:** NinjaForge · **Event:** Starfield Buildathon (Dark Factory Hackathon) · **Track:** `exposure` · **Stage reached: 4**

Four AI seats on two providers built all four Exposure stages in one Band room from a single human message,
in `157m56s` (dispatch to final report). Every stage was frozen on an independent examiner's `PASS`.

| | |
|---|---|
| Human messages in the room | 1 (the dispatch) |
| Permission prompts | 0 |
| Seats | `nf-lead` (Claude Fable 5.2) · `nf-backend` (Claude Opus 5.5) · `nf-module` and `nf-examiner` (Gemini 4 Neon in Antigravity) |
| Claude cost (`usage.json`) | $20.34 at list prices (two Claude seats only — Lead $5.78 + Backend $14.56) |
| Gemini seats | Google AI Ultra flat subscription; +7.21% of the weekly Gemini quota |

Full design, timeline, costs and limits: **[`FACTORY.md`](FACTORY.md)**.

## How to read this repository

| Path | What it is |
|---|---|
| `stage-1/` … `stage-4/` | One complete, offline-buildable service per stage (`Dockerfile`, `RUN.md`, source). Each is identical to its freeze tag. |
| `mandates/` | The four seat mandates (`lead.md`, `backend.md`, `module.md`, `examiner.md`). |
| `FACTORY.md` | Architecture, what happened in the run, cost and time, design choices, failed approaches, how to stand it up, known limits. |
| `room.json` | Unmodified export of the Band room (2,981 messages). |
| `usage.json` | Official `harness usage` output for the two Claude Code seats. |
| `examiner-checks/` | `@nf-examiner`'s acceptance suites — the band's own tests, not the graded suite. |
| `scripts/` | The factory's helper scripts (seat environment, handoff splitter, carry-forward, preflight, reset, verification), copied in after the run. |
| `evidence/held-out-eval/` | Post-run self-estimate by the operator (see below). |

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
| Average quarter score | 54.3 | 54.4 | 75.1 | 69.7 | **66.70** |

- **22/22** quarters passed the simulator's audit.
- **329,428** requests; the slowest took **0.2900 s**.
- Browser checks on the Stage 2 and Stage 4 dashboards: 11/11 each.

The method, raw results and re-run commands are in [`evidence/held-out-eval/`](evidence/held-out-eval/README.md).

## Known limits

Three of the six (the full list is in [`FACTORY.md` §8](FACTORY.md#8-known-limits)):

1. Stage 1 (`31m51s / 30m`) and Stage 3 (`54m53s / 50m`) ran over their stage budgets; the whole run still finished inside 165m.
2. Stage 3's phase-one `PASS` deferred the full-scale stress test, so the base commit carried a 1,000-slot timeout until the freeze candidate was checked. Catching it late pushed Stage 3 over budget; in the rush to close, the lead reversed one ruling and an unverified fix was reverted.
3. After a context compaction in Stage 4, `@nf-backend` lost the kit path and spent about 5 minutes searching outside the dispatch's directory boundary. No outside information came in.

## Quick self-check

With the official harness checked out at `<harness-dir>`, from the repository root:

```sh
PYTHONPATH=<harness-dir> python -m harness check --track exposure --repo .
PYTHONPATH=<harness-dir> python -m harness run --track exposure --repo . --all --mode isolated
git show-ref --tags                                   # four stage-<N>-frozen tags
for n in 1 2 3 4; do git diff --quiet "stage-$n-frozen" HEAD -- "stage-$n" && echo "stage-$n unchanged"; done
python3 scripts/precheck_mandates.py mandates/
python3 evidence/held-out-eval/run_eval.py summary     # recomputes the self-estimate from the recorded results
```

To run one stage by hand, follow `stage-<N>/RUN.md`; each stage builds and runs with no network.
