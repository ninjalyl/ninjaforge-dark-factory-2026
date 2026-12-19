# Self-estimated held-out evaluation (post-run, run by the operator, not by the band)

> **Not the judges' score — run by the operator after the room closed.** These numbers are uncapped,
> unscaled and use 22 quarters chosen by the operator (the judges' hidden evaluation uses its own quarters, per stage).
> They estimate how the frozen stage folders behave on quarters the band never saw; they are not a prediction of the official result.

Nothing in this directory was read or produced by any seat during the run. It was added in the
post-run documentation commit, after `stage-4-frozen` and after `room.json` / `usage.json` were recorded.

## Result (`summary.json`)

| Stage | Quarters | Audit pass | Average quarter score | Slowest request | Requests | Weight |
|---|---:|---:|---:|---:|---:|---:|
| 1 | 4 | 4/4 | 54.27 | 0.1702 s | 25,241 | 10% |
| 2 | 4 | 4/4 | 54.40 | 0.2900 s | 31,782 | 20% |
| 3 | 6 | 6/6 | 75.05 | 0.2574 s | 105,428 | 30% |
| 4 | 8 | 8/8 | 69.70 | 0.2864 s | 166,977 | 40% |
| **All** | **22** | **22/22** | **weighted 66.70** | **0.2900 s** | **329,428** | — |

Per-quarter rows (seed, profile, loss, calls, slowest request, wall time) are in `results.json`;
the denominators are in `baseline_inrepo.json`.

## Method

- **Simulators.** The public kit's `world_1.py` .. `world_4.py` (`challenges/exposure/test/`), driven exactly as the
  shipped tests drive them: `World(quarter, Http(base_url, limit=1.0), stage).play()` then `audit()`.
- **Quarters.** 22 seeds defined in `scenarios.py`: 4 for Stage 1 and 4 for Stage 2 (90-day compact/default/heavy and the
  180-day largest quarter), 6 for Stage 3 (every profile at 90 days and at the largest size), 8 for Stage 4 (every profile at
  90 days and at the largest size). Seeds `7101–7408` appear nowhere else in this repository.
- **Score per quarter.** `100 × clamp((start_loss − loss) / start_loss, 0, 1)`; a failed audit or any request over 1.0 s scores 0.
  Stage averages are weighted 10/20/30/40.
- **Denominator (`start_loss`).** Each stage's own starting policy: a temporary copy of `stage-N/` with `planner.py` removed,
  so the service falls back to its in-repo `reference_policy.py` (`compute_inrepo_baselines.py`). The denominator is pure
  integer arithmetic, so this step alone runs the service in-process with `fsync` disabled, which is much faster than the candidate runs.
- **Candidate runs.** Each **unmodified** `stage-N/Dockerfile` is built with `docker build --network=none` from a temporary copy,
  then started with `--cpus 2 --memory 3g` on a `docker network create --internal` network (no route out). The simulator runs in
  the official runner image `df-harness-runner:latest` on the same internal network, one quarter at a time, with real container
  storage and the 1.0 s client limit.
- **Hardware.** Apple Silicon laptop (arm64), Docker via OrbStack, one evaluation at a time.

### Browser checks (`ui_stage2.json`, `ui_stage4.json`, screenshots)

`verify_ui.py` starts the stage container offline, plays a 60-day quarter part-way (Stage 2 stopped at day 24; Stage 4 at day 19
with the `shared` profile), then uses Playwright Chromium inside the runner image to check 11 items: no data before sign-in, a
visible error and no data for a wrong token, five summary figures equal to the API, the first 50 rows in API order with matching
fields, five ecosystem options, the filter surviving Refresh, no horizontal overflow at 1440×900 and 390×844, zero requests to any
other origin, and no console or page errors in the main flow. Both stages: **11/11**.

| File | What it shows |
|---|---|
| `ui-stage2.png` | Stage 2 dashboard, 1440×900 @2x |
| `ui-stage4.png` | Stage 4 dashboard, 1440×900 @2x |
| `ui-stage4-mobile.png` | Stage 4 dashboard, 390×844 @2x |

## Re-run

Prerequisites: Docker, Python 3 on the host, the runner image `df-harness-runner:latest` (built automatically the first time the
official `python -m harness run --mode isolated` runs), and the public Exposure kit. From the repository root:

```sh
KIT_TESTS=<public-kit>/challenges/exposure/test

python3 evidence/held-out-eval/run_eval.py baseline --test-dir "$KIT_TESTS"   # baseline_inrepo.json (about 20 minutes)
python3 evidence/held-out-eval/run_eval.py run      --test-dir "$KIT_TESTS"   # results.json (about 4 hours, serial)
python3 evidence/held-out-eval/run_eval.py summary                            # summary.json

python3 evidence/held-out-eval/run_eval.py ui --test-dir "$KIT_TESTS" --stage 2 --seed <seed> --stop-day 24
python3 evidence/held-out-eval/run_eval.py ui --test-dir "$KIT_TESTS" --stage 4 --seed <seed> --stop-day 19 --profile shared --mobile
```

`summary` alone needs only Python and recomputes `summary.json` from the committed `results.json` and `baseline_inrepo.json`.
The UI seeds were not recorded at the time; any seed gives the same 11 checks on different data.

## Files

| File | Role |
|---|---|
| `scenarios.py` | The 22 quarters and the stage weights |
| `run_eval.py` | Host-side driver: `baseline`, `run`, `summary`, `ui` |
| `worker_inside_runner.py` | Plays one stage's quarters inside the runner image |
| `compute_inrepo_baselines.py` | Starting-policy denominator inside the runner image |
| `verify_ui.py` | Browser checks and screenshots inside the runner image |
| `baseline_inrepo.json`, `results.json`, `summary.json` | Recorded outputs |
| `ui_stage2.json`, `ui_stage4.json`, `ui-*.png` | Recorded browser-check outputs |
