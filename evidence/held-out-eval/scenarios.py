"""22 deterministic held-out evaluation scenarios (seeds 7101-7408) for the Exposure track.

Zero overlap with the public sample seeds (1..5) and with any seed used in this repository.
Uses the public kit's `world_1..world_4` simulators (`challenges/exposure/test/`).
"""
from __future__ import annotations

SCENARIOS: list[dict] = [
    # Stage 1 (4 scenarios, 10% weight)
    {"id": "s1_90d_compact", "stage": 1, "seed": 7101, "profile": "default", "days": 90, "deployments": 120,
     "kwargs": {"deployments": 120, "teams": 6, "packages": 45, "advisories": 280, "days": 90}},
    {"id": "s1_90d_default", "stage": 1, "seed": 7102, "profile": "default", "days": 90, "deployments": 200,
     "kwargs": {}},
    {"id": "s1_90d_heavy", "stage": 1, "seed": 7103, "profile": "default", "days": 90, "deployments": 260,
     "kwargs": {"deployments": 260, "teams": 12, "packages": 80, "advisories": 520, "days": 90}},
    {"id": "s1_180d_largest", "stage": 1, "seed": 7104, "profile": "default", "days": 180, "deployments": 300,
     "largest": True},

    # Stage 2 (4 scenarios, 20% weight)
    {"id": "s2_90d_compact", "stage": 2, "seed": 7201, "profile": "default", "days": 90, "deployments": 120,
     "kwargs": {"deployments": 120, "teams": 6, "packages": 45, "advisories": 280, "days": 90}},
    {"id": "s2_90d_default", "stage": 2, "seed": 7202, "profile": "default", "days": 90, "deployments": 200,
     "kwargs": {}},
    {"id": "s2_90d_heavy", "stage": 2, "seed": 7203, "profile": "default", "days": 90, "deployments": 260,
     "kwargs": {"deployments": 260, "teams": 12, "packages": 80, "advisories": 520, "days": 90}},
    {"id": "s2_180d_largest", "stage": 2, "seed": 7204, "profile": "default", "days": 180, "deployments": 300,
     "largest": True},

    # Stage 3 (6 scenarios: all 3 PROFILES x 90d & 180d largest, 30% weight)
    {"id": "s3_standard_90d", "stage": 3, "seed": 7301, "profile": "standard", "days": 90, "deployments": 200,
     "kwargs": {"profile": "standard"}},
    {"id": "s3_standard_180d", "stage": 3, "seed": 7302, "profile": "standard", "days": 180, "deployments": 300,
     "largest": True},
    {"id": "s3_shared_90d", "stage": 3, "seed": 7303, "profile": "shared", "days": 90, "deployments": 200,
     "kwargs": {"profile": "shared"}},
    {"id": "s3_shared_180d", "stage": 3, "seed": 7304, "profile": "shared", "days": 180, "deployments": 300,
     "largest": True},
    {"id": "s3_staggered_90d", "stage": 3, "seed": 7305, "profile": "staggered", "days": 90, "deployments": 200,
     "kwargs": {"profile": "staggered"}},
    {"id": "s3_staggered_180d", "stage": 3, "seed": 7306, "profile": "staggered", "days": 180, "deployments": 300,
     "largest": True},

    # Stage 4 (8 scenarios: all 4 PROFILES x 90d & 180d largest, 40% weight)
    {"id": "s4_standard_90d", "stage": 4, "seed": 7401, "profile": "standard", "days": 90, "deployments": 200,
     "kwargs": {"profile": "standard"}},
    {"id": "s4_standard_180d", "stage": 4, "seed": 7402, "profile": "standard", "days": 180, "deployments": 300,
     "largest": True},
    {"id": "s4_shared_90d", "stage": 4, "seed": 7403, "profile": "shared", "days": 90, "deployments": 200,
     "kwargs": {"profile": "shared"}},
    {"id": "s4_shared_180d", "stage": 4, "seed": 7404, "profile": "shared", "days": 180, "deployments": 300,
     "largest": True},
    {"id": "s4_staggered_90d", "stage": 4, "seed": 7405, "profile": "staggered", "days": 90, "deployments": 200,
     "kwargs": {"profile": "staggered"}},
    {"id": "s4_staggered_180d", "stage": 4, "seed": 7406, "profile": "staggered", "days": 180, "deployments": 300,
     "largest": True},
    {"id": "s4_interrupted_90d", "stage": 4, "seed": 7407, "profile": "interrupted", "days": 90, "deployments": 200,
     "kwargs": {"profile": "interrupted"}},
    {"id": "s4_interrupted_180d", "stage": 4, "seed": 7408, "profile": "interrupted", "days": 180, "deployments": 300,
     "largest": True},
]

STAGE_WEIGHTS = {1: 0.1, 2: 0.2, 3: 0.3, 4: 0.4}
