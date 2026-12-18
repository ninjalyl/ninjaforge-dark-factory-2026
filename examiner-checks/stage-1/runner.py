#!/usr/bin/env python3
"""Isolated black-box acceptance runner for Exposure Stage 1.

Exports the exact committed revision via `git archive <commit>` into a temporary
directory, builds the stage's Dockerfile, launches the container under Stage 1
resource limits (2 vCPU, 3 GiB RAM, --internal no-outbound network), and runs
`test_stage1_blackbox.py` from inside `df-harness-runner:latest` with real
SIGKILL crash-restart support.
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


def archive_commit(repo: pathlib.Path, commit: str, stage_dir: str, dest: pathlib.Path) -> pathlib.Path:
    """Export only `stage_dir` from the exact committed revision `commit`."""
    # Resolve full hash and confirm commit exists
    rev = _run(["git", "-C", str(repo), "rev-parse", "--verify", f"{commit}^{{commit}}"], capture=True)
    full_hash = rev.stdout.strip()
    if full_hash != commit:
        print(f"[runner] Resolved {commit} -> {full_hash}")

    tar_path = dest / "stage.tar"
    _run(["git", "-C", str(repo), "archive", "--format=tar", "-o", str(tar_path), full_hash, stage_dir])
    _run(["tar", "-xf", str(tar_path), "-C", str(dest)])
    tar_path.unlink()

    exported = dest / stage_dir
    for required in ("Dockerfile", "RUN.md"):
        if not (exported / required).is_file():
            raise RuntimeError(f"Missing required {stage_dir}/{required} in commit {full_hash}")
    return exported


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Stage 1 black-box acceptance checks on a git commit.")
    parser.add_argument("--repo", required=True, type=pathlib.Path)
    parser.add_argument("--commit", required=True, help="Full git commit hash to verify")
    parser.add_argument("--stage-dir", default="stage-1")
    parser.add_argument("--kit", default=KIT_DEFAULT, type=pathlib.Path)
    parser.add_argument("--stress", action="store_true", help="Run full max-volume stress & 180-day quarter")
    parser.add_argument("--expect-better", action="store_true", help="Assert planner beats §14 reference policy")
    parser.add_argument("-k", dest="pytest_k", default=None, help="Optional pytest -k filter")
    args = parser.parse_args()

    sys.path.insert(0, str(args.kit))
    from harness import control  # noqa: E402
    from harness import docker_driver as dd  # noqa: E402

    tmp = pathlib.Path(tempfile.mkdtemp(prefix="examiner-s1-"))
    image_tag = f"df-examiner-s1/{uuid.uuid4().hex[:10]}"
    svc_name = f"df-examiner-svc-{uuid.uuid4().hex[:10]}"
    archive_dir = tmp / "archive"
    archive_dir.mkdir()
    control_dir = tmp / "control"
    control_dir.mkdir()

    container = None
    built_image = None
    try:
        stage_path = archive_commit(args.repo, args.commit, args.stage_dir, archive_dir)
        print(f"[runner] Building Docker image {image_tag} from archived {args.commit}:{args.stage_dir} ...")
        built_image = dd.build_image(stage_path, tag=image_tag)

        network = dd.ensure_internal_network()
        print(f"[runner] Starting {svc_name} on internal network {network} (2 vCPU, 3 GiB, no outbound) ...")
        container, base_url, _ = dd.start_service(built_image, mode=dd.ISOLATED, name=svc_name, network=network)

        wait_script = (
            "import time, sys, httpx\n"
            "dl = time.monotonic() + 60.0\n"
            "url = sys.argv[1] + '/health'\n"
            "last = 'none'\n"
            "while time.monotonic() < dl:\n"
            "    try:\n"
            "        r = httpx.get(url, timeout=2.0)\n"
            "        if r.status_code == 200:\n"
            "            print(f'[runner] /health 200 ready in {60-(dl-time.monotonic()):.2f}s')\n"
            "            sys.exit(0)\n"
            "        last = str(r.status_code)\n"
            "    except Exception as e:\n"
            "        last = type(e).__name__\n"
            "    time.sleep(0.25)\n"
            "print(f'[runner] /health failed within 60s (last={last})', file=sys.stderr)\n"
            "sys.exit(1)\n"
        )
        pytest_args = ["pytest", "-v", "-s", "--tb=short", "-o", "cache_dir=/tmp/pytest_cache",
                       "/checks/test_stage1_blackbox.py"]
        if args.pytest_k:
            pytest_args += ["-k", args.pytest_k]
        pytest_cmd = (
            f"python -c {shlex.quote(wait_script)} \"$EXPOSURE_BASE_URL\" && "
            + " ".join(shlex.quote(a) for a in pytest_args)
        )

        with contextlib.ExitStack() as stack:
            control.attach(stack, control_dir, container, track="exposure", seen_as="/control")
            docker_cmd = [
                "docker", "run", "--rm",
                "--network", network,
                "-e", f"EXPOSURE_BASE_URL={base_url}",
                "-e", "EXPOSURE_CONTROL_DIR=/control",
                "-e", f"EXPOSURE_RUN_STRESS={'1' if args.stress else '0'}",
                "-e", f"EXPOSURE_EXPECT_BETTER={'1' if args.expect_better else '0'}",
                "-v", f"{CHECKS_DIR}:/checks:ro",
                "-v", f"{args.kit}:/kit:ro",
                "-v", f"{control_dir}:/control:rw",
                RUNNER_IMAGE,
                "sh", "-c", pytest_cmd,
            ]
            print(f"[runner] Running black-box suite inside {RUNNER_IMAGE} ...")
            proc = subprocess.run(docker_cmd, check=False)
            if proc.returncode != 0:
                print(dd.logs(container, tail=120))
            return proc.returncode
    finally:
        if container:
            dd.stop(container)
        if built_image:
            dd.remove_image(built_image)
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
