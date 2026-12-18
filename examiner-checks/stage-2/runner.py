#!/usr/bin/env python3
"""Isolated black-box acceptance runner for Exposure Stage 2.

Exports the exact committed Stage 2 revision via `git archive <commit> stage-2`
and the frozen Stage 1 revision via `git archive stage-1-frozen stage-1` into
isolated temporary directories, launches both containers on an `--internal`
zero-outbound Docker network under Stage 2 resource limits (2 vCPU, 3 GiB), and
runs `test_stage2_blackbox.py` (including Playwright Chromium dashboard checks
and SIGKILL crash-restart persistence) inside `df-harness-runner:latest`.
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
    parser = argparse.ArgumentParser(description="Run Stage 2 black-box acceptance checks on a git commit.")
    parser.add_argument("--repo", required=True, type=pathlib.Path)
    parser.add_argument("--commit", required=True, help="Full git commit hash to verify")
    parser.add_argument("--stage-dir", default="stage-2")
    parser.add_argument("--prev-ref", default="stage-1-frozen", help="Git ref for Stage 1 upgrade export")
    parser.add_argument("--kit", default=KIT_DEFAULT, type=pathlib.Path)
    parser.add_argument("--stress", action="store_true", help="Run full max-volume stress")
    parser.add_argument("--expect-better", action="store_true", help="Assert planner beats Stage 2 starting policy")
    parser.add_argument("-k", dest="pytest_k", default=None, help="Optional pytest -k filter")
    args = parser.parse_args()

    sys.path.insert(0, str(args.kit))
    from harness import control  # noqa: E402
    from harness import docker_driver as dd  # noqa: E402

    tmp = pathlib.Path(tempfile.mkdtemp(prefix="examiner-s2-"))
    s2_dir = tmp / "s2"
    s1_dir = tmp / "s1"
    control_dir = tmp / "control"
    s2_dir.mkdir()
    s1_dir.mkdir()
    control_dir.mkdir()

    s2_tag = f"df-examiner-s2/{uuid.uuid4().hex[:10]}"
    s1_tag = f"df-examiner-s1prev/{uuid.uuid4().hex[:10]}"
    s2_name = f"df-examiner-s2-svc-{uuid.uuid4().hex[:10]}"
    s1_name = f"df-examiner-s1-prev-{uuid.uuid4().hex[:10]}"

    containers: list[str] = []
    images: list[str] = []
    try:
        s2_path = archive_stage(args.repo, args.commit, args.stage_dir, s2_dir)
        s1_path = archive_stage(args.repo, args.prev_ref, "stage-1", s1_dir)

        print(f"[runner] Building Stage 2 image {s2_tag} from archived {args.commit}:{args.stage_dir} ...")
        images.append(dd.build_image(s2_path, tag=s2_tag))
        print(f"[runner] Building frozen Stage 1 image {s1_tag} from {args.prev_ref}:stage-1 ...")
        images.append(dd.build_image(s1_path, tag=s1_tag))

        network = dd.ensure_internal_network()
        print(f"[runner] Starting Stage 2 ({s2_name}) and Stage 1 ({s1_name}) on {network} (2 vCPU, 3 GiB, no outbound) ...")
        s2_container, s2_url, _ = dd.start_service(s2_tag, mode=dd.ISOLATED, name=s2_name, network=network)
        containers.append(s2_container)
        s1_container, s1_url, _ = dd.start_service(s1_tag, mode=dd.ISOLATED, name=s1_name, network=network)
        containers.append(s1_container)

        wait_script = (
            "import time, sys, httpx\n"
            "for label, base in [('stage-2', sys.argv[1]), ('stage-1', sys.argv[2])]:\n"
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
                       "/checks/test_stage2_blackbox.py"]
        if args.pytest_k:
            pytest_args += ["-k", args.pytest_k]
        pytest_cmd = (
            f"python -c {shlex.quote(wait_script)} \"$EXPOSURE_BASE_URL\" \"$EXPOSURE_PREV_URL\" && "
            + " ".join(shlex.quote(a) for a in pytest_args)
        )

        with contextlib.ExitStack() as stack:
            control.attach(stack, control_dir, s2_container, track="exposure", seen_as="/control")
            docker_cmd = [
                "docker", "run", "--rm",
                "--network", network,
                "-e", f"EXPOSURE_BASE_URL={s2_url}",
                "-e", f"EXPOSURE_PREV_URL={s1_url}",
                "-e", "EXPOSURE_CONTROL_DIR=/control",
                "-e", f"EXPOSURE_RUN_STRESS={'1' if args.stress else '0'}",
                "-e", f"EXPOSURE_EXPECT_BETTER={'1' if args.expect_better else '0'}",
                "-v", f"{CHECKS_DIR}:/checks:ro",
                "-v", f"{args.kit}:/kit:ro",
                "-v", f"{control_dir}:/control:rw",
                RUNNER_IMAGE,
                "sh", "-c", pytest_cmd,
            ]
            print(f"[runner] Running Stage 2 black-box + Playwright suite inside {RUNNER_IMAGE} ...")
            proc = subprocess.run(docker_cmd, check=False)
            if proc.returncode != 0:
                print(dd.logs(s2_container, tail=120))
            return proc.returncode
    finally:
        for c in containers:
            dd.stop(c)
        for img in images:
            dd.remove_image(img)
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
