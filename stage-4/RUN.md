# Exposure — Stage 4

Build and start (no manual setup, no network needed at run time):

```sh
docker build -t exposure-s4 stage-4 && docker run --rm -e PORT=8080 -p 8080:8080 exposure-s4
```

- State lives in `/app/data` inside the container (snapshot + fsync'd journal), so it survives
  a container restart, including `kill -9`.
- `GET /dashboard` serves `dashboard.html` from the image (no token, no external hosts).
- Plans use `planner.py` when present and its result is valid; otherwise the Stage 4 starting
  policy in `reference_policy.py`.
- Exposures are derived from an ordered, durable log of accepted requests (scans incl. late
  ones, advisory publications/amendments/withdrawals), so `as_of` and `known` reads replay it.
- `POST /_test/import` accepts this service's own export, a Stage 3 export (its history is
  kept for earlier days; scans before its highest day are `stale_time`), a Stage 2 export (releases require
  nothing; `as_of` reads start at the export's highest day) and a Stage 1 export (all `plain`).
- Release requirements and plan rule 3/4 checks use `depsolve.py`; `as_of` history (deployment
  states and exposure intervals) is part of the snapshot, journal replay and export.
