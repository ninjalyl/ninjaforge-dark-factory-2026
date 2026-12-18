#!/usr/bin/env python3
"""Isolated black-box acceptance runner for Exposure Stage 4.

Exports the exact committed Stage 4 revision via `git archive <commit> stage-4`
and the frozen Stage 3 revision via `git archive stage-3-frozen stage-3` into
isolated temporary directories, launches both containers on an `--internal`
zero-outbound Docker network under Stage 4 resource limits (2 vCPU, 3 GiB), and
runs `test_stage4_blackbox.py` (including frozen Stage 3->4 upgrade, SIGKILL
crash-restart persistence, Playwright dashboard regression, multi-profile
`world_4.audit` + planner loss comparison, and max-volume latency) inside
`df-harness-runner:latest`.
"""
from __future__ import annotations

import argparse
import contextlib
import pathlib
import shlex
import shutil
import subprocess
import sys
import tempfile
import uuid

KIT_DEFAULT = pathlib.Path("/tmp/exposure-public-kit")
RUNNER_IMAGE = "df-harness-runner:latest"
CHECKS_DIR = pathlib.Path(__file__).resolve().parent


def _run(cmd: list[str], *, check: bool = True, capture: bool = False) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, check=check, capture_output=capture, text=True)


def archive_stage(repo: pathlib.Path, ref: str, stage_dir: str, dest: pathlib.Path) -> pathlib.Path:
    rev = _run(["git", "-C", str(repo), "rev-parse", "--verify", f"{ref}^{{commit}}"], capture=True)
    full_hash = rev.stdout.strip()
    tar_path = dest / f"{stage_dir}.tar"
    _run(["git", "-C", str(repo), "archive", "--format=tar", "-o", str(tar_path), full_hash, stage_dir])
    _run(["tar", "-xf", str(tar_path), "-C", str(dest)])
    tar_path.unlink()

    exported = dest / stage_dir
    for required in ("Dockerfile", "RUN.md"):
        if not (exported / required).is_file():
            raise RuntimeError(f"Missing required {stage_dir}/{required} in {ref} ({full_hash})")
    return exported


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Stage 4 black-box acceptance checks on a git commit.")
    parser.add_argument("--repo", required=True, type=pathlib.Path)
    parser.add_argument("--commit", required=True, help="Full git commit hash to verify")
    parser.add_argument("--stage-dir", default="stage-4")
    parser.add_argument("--prev-ref", default="stage-3-frozen", help="Git ref for Stage 3 upgrade export")
    parser.add_argument("--kit", default=KIT_DEFAULT, type=pathlib.Path)
    parser.add_argument("--stress", action="store_true", help="Run full max-volume stress")
    parser.add_argument("--expect-better", action="store_true", help="Assert planner beats Stage 4 starting policy")
    parser.add_argument("-k", dest="pytest_k", default=None, help="Optional pytest -k filter")
    args = parser.parse_args()

    sys.path.insert(0, str(args.kit))
    from harness import control  # noqa: E402
    from harness import docker_driver as dd  # noqa: E402

    tmp = pathlib.Path(tempfile.mkdtemp(prefix="examiner-s4-"))
    s4_dir = tmp / "s4"
    s3_dir = tmp / "s3"
    control_dir = tmp / "control"
    s4_dir.mkdir()
    s3_dir.mkdir()
    control_dir.mkdir()

    s4_tag = f"df-examiner-s4/{uuid.uuid4().hex[:10]}"
    s3_tag = f"df-examiner-s3prev/{uuid.uuid4().hex[:10]}"
    s4_name = f"df-examiner-s4-svc-{uuid.uuid4().hex[:10]}"
    s3_name = f"df-examiner-s3-prev-{uuid.uuid4().hex[:10]}"

    containers: list[str] = []
    images: list[str] = []
    try:
        s4_path = archive_stage(args.repo, args.commit, args.stage_dir, s4_dir)
        s3_path = archive_stage(args.repo, args.prev_ref, "stage-3", s3_dir)

        print(f"[runner] Building Stage 4 image {s4_tag} from archived {args.commit}:{args.stage_dir} ...")
        images.append(dd.build_image(s4_path, tag=s4_tag))
        print(f"[runner] Building frozen Stage 3 image {s3_tag} from {args.prev_ref}:stage-3 ...")
        images.append(dd.build_image(s3_path, tag=s3_tag))

        network = dd.ensure_internal_network()
        print(f"[runner] Starting Stage 4 ({s4_name}) and Stage 3 ({s3_name}) on {network} (2 vCPU, 3 GiB, no outbound) ...")
        s4_container, s4_url, _ = dd.start_service(s4_tag, mode=dd.ISOLATED, name=s4_name, network=network)
        containers.append(s4_container)
        s3_container, s3_url, _ = dd.start_service(s3_tag, mode=dd.ISOLATED, name=s3_name, network=network)
        containers.append(s3_container)

        wait_script = (
            "import time, sys, httpx\n"
            "for label, base in [('stage-4', sys.argv[1]), ('stage-3', sys.argv[2])]:\n"
            "    dl = time.monotonic() + 60.0\n"
            "    url = base + '/health'\n"
            "    last = 'none'\n"
            "    while time.monotonic() < dl:\n"
            "        try:\n"
            "            r = httpx.get(url, timeout=2.0)\n"
            "            if r.status_code == 200:\n"
            "                print(f'[runner] {label} /health 200 ready in {60-(dl-time.monotonic()):.2f}s')\n"
            "                break\n"
            "            last = str(r.status_code)\n"
            "        except Exception as e:\n"
            "            last = type(e).__name__\n"
            "        time.sleep(0.25)\n"
            "    else:\n"
            "        print(f'[runner] {label} /health failed within 60s (last={last})', file=sys.stderr)\n"
            "        sys.exit(1)\n"
        )
        pytest_args = ["pytest", "-v", "-s", "--tb=short", "-o", "cache_dir=/tmp/pytest_cache",
                       "/checks/test_stage4_blackbox.py"]
        if args.pytest_k:
            pytest_args += ["-k", args.pytest_k]
        pytest_cmd = (
            f"python -c {shlex.quote(wait_script)} \"$EXPOSURE_BASE_URL\" \"$EXPOSURE_PREV_URL\" && "
            + " ".join(shlex.quote(a) for a in pytest_args)
        )

        with contextlib.ExitStack() as stack:
            control.attach(stack, control_dir, s4_container, track="exposure", seen_as="/control")
            docker_cmd = [
                "docker", "run", "--rm",
                "--network", network,
                "-e", f"EXPOSURE_BASE_URL={s4_url}",
                "-e", f"EXPOSURE_PREV_URL={s3_url}",
                "-e", "EXPOSURE_CONTROL_DIR=/control",
                "-e", f"EXPOSURE_RUN_STRESS={'1' if args.stress else '0'}",
                "-e", f"EXPOSURE_EXPECT_BETTER={'1' if args.expect_better else '0'}",
                "-v", f"{CHECKS_DIR}:/checks:ro",
                "-v", f"{args.kit}:/kit:ro",
                "-v", f"{control_dir}:/control:rw",
                RUNNER_IMAGE,
                "sh", "-c", pytest_cmd,
            ]
            print(f"[runner] Running Stage 4 black-box suite inside {RUNNER_IMAGE} ...")
            proc = subprocess.run(docker_cmd, check=False)
            if proc.returncode != 0:
                print(dd.logs(s4_container, tail=120))
            return proc.returncode
    finally:
        for c in containers:
            dd.stop(c)
        for img in images:
            dd.remove_image(img)
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
