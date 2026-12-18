# Exposure — Stage 2

Build and start (no manual setup, no network needed at run time):

```sh
docker build -t exposure-s2 stage-2 && docker run --rm -e PORT=8080 -p 8080:8080 exposure-s2
```

- State lives in `/app/data` inside the container (snapshot + fsync'd journal), so it survives
  a container restart, including `kill -9`.
- `GET /dashboard` serves `dashboard.html` from the image (no token, no external hosts).
- Plans use `planner.py` when present and its result is valid; otherwise the Stage 2 starting
  policy in `reference_policy.py`.
- `POST /_test/import` accepts this service's own export and a Stage 1 export (all `plain`).
