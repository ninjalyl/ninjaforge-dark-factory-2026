# Exposure — Stage 3

Build and start (no manual setup, no network needed at run time):

```sh
docker build -t exposure-s3 stage-3 && docker run --rm -e PORT=8080 -p 8080:8080 exposure-s3
```

- State lives in `/app/data` inside the container (snapshot + fsync'd journal), so it survives
  a container restart, including `kill -9`.
- `GET /dashboard` serves `dashboard.html` from the image (no token, no external hosts).
- Plans use `planner.py` when present and its result is valid; otherwise the Stage 2 starting
  policy in `reference_policy.py`.
- `POST /_test/import` accepts this service's own export, a Stage 2 export (releases require
  nothing; `as_of` reads start at the export's highest day) and a Stage 1 export (all `plain`).
- Release requirements and plan rule 3/4 checks use `depsolve.py`; `as_of` history (deployment
  states and exposure intervals) is part of the snapshot, journal replay and export.
