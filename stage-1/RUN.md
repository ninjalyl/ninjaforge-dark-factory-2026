# Exposure — Stage 1

Build and start (no manual setup, no network needed at run time):

```sh
docker build -t exposure-s1 stage-1 && docker run --rm -e PORT=8080 -p 8080:8080 exposure-s1
```

State lives in `/app/data` inside the container (snapshot + fsync'd journal), so it survives
a container restart, including `kill -9`. Plans use `planner.py` when present and valid,
otherwise the §14 policy in `reference_policy.py`.
