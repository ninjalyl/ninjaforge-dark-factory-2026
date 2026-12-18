"""Loss breakdown diagnostic for planner.py on world_1 quarters."""
from __future__ import annotations

import pathlib
import sys

REPO_STAGE1 = pathlib.Path(__file__).resolve().parents[1]
KIT_TEST = pathlib.Path("/tmp/exposure-public-kit/challenges/exposure/test")
sys.path.insert(0, str(REPO_STAGE1))
sys.path.insert(0, str(KIT_TEST))

import world_1 as sim  # noqa: E402
import planner as cand_mod  # noqa: E402
import reference_policy as ref_pol  # noqa: E402
from planner_eval.eval_planner import InProcessService, FastWorld, scale_slots  # noqa: E402


def diagnose(name: str, quarter: dict, plan_fn) -> None:
    svc = InProcessService(plan_fn)
    w = FastWorld(quarter, svc, stage=1)

    loss_unfixable = 0        # no released version > running closes it
    loss_unwindowed = 0       # fixable, but dep not windowed today
    loss_deferred = 0         # fixable AND windowed today, yet still open after plan
    loss_on_old_ver = 0       # open exposure where running < latest release of pkg
    loss_on_latest = 0        # open exposure where running == latest release of pkg
    loss_exploited = 0
    loss_overdue = 0
    total_slots = 0
    used_slots = 0
    proactive_count = 0
    active_count = 0

    while not w.finished():
        events = w.quarter["days"][w.day]
        w.publish(events)
        w.change(events.get("changes", ()))
        w.rotate(events.get("tokens", ()))
        for change in events["deploys"]:
            running = w.truth[change["deployment_id"]]
            for package, v in change["packages"].items():
                if v is None:
                    running.pop(package, None)
                else:
                    running[package] = v
        w.report()

        # Check open exposures BEFORE plan to classify active vs proactive upgrades
        pre_open_pairs = {(d, e["package"]) for d, held in w.open.items() for e in held.values()}
        slots = events["slots"]
        total_slots += slots

        # Run plan
        w.plan(slots)
        upgrades = w.last_answer[1]["plan"]["upgrades"]
        used_slots += len(upgrades)
        for u in upgrades:
            if (u["deployment_id"], u["package"]) in pre_open_pairs:
                active_count += 1
            else:
                proactive_count += 1

        # Compute loss breakdown
        held = [(d, a) for d, running in w.truth.items() for a in w.holding(d, running)]
        w.began = {pair: w.began.get(pair, w.day) for pair in held}
        for d, a in held:
            due = w.due(a, w.began[(d, a)], w.day)
            wt = sim.weight(w.criticality(d, w.day), w.advisories[a]["severity"],
                            w.exploited_day(a, truth=True), w.day, due)
            w.result.loss += wt
            if w.exploited_day(a, truth=True) is not None and w.exploited_day(a, truth=True) <= w.day:
                loss_exploited += wt
            if w.day > due:
                loss_overdue += wt
            pkg = w.advisories[a]["package"]
            cur = w.truth[d][pkg]
            rels = sorted(w.releases.get(pkg, ()), key=sim.version)
            if rels and cur == rels[-1]:
                loss_on_latest += wt
            else:
                loss_on_old_ver += wt
            closers = [v for v in rels if sim.version(cur) < sim.version(v)
                       and not sim.inside(v, w.advisories[a]["ranges"])]
            if not closers:
                loss_unfixable += wt
            elif not w.windowed(d):
                loss_unwindowed += wt
            else:
                loss_deferred += wt

        w.day += 1
        w.result.days = w.day

    tot = max(1, w.result.loss)
    print(f"=== {name} (total loss: {w.result.loss:,}) ===")
    print(f"  Slots: used {used_slots}/{total_slots} ({100*used_slots/max(1,total_slots):.1f}%), active={active_count}, proactive={proactive_count}")
    print(f"  By status:  unfixable={loss_unfixable:,} ({100*loss_unfixable/tot:.1f}%), "
          f"unwindowed={loss_unwindowed:,} ({100*loss_unwindowed/tot:.1f}%), "
          f"deferred_while_windowed={loss_deferred:,} ({100*loss_deferred/tot:.1f}%)")
    print(f"  By version: on_latest={loss_on_latest:,} ({100*loss_on_latest/tot:.1f}%), "
          f"on_old_ver={loss_on_old_ver:,} ({100*loss_on_old_ver/tot:.1f}%)")
    print(f"  Multipliers: exploited={loss_exploited:,} ({100*loss_exploited/tot:.1f}%), "
          f"overdue={loss_overdue:,} ({100*loss_overdue/tot:.1f}%)")


if __name__ == "__main__":
    diagnose("default_s1 (ref)", sim.make_quarter(1), ref_pol.make_plan)
    diagnose("default_s1 (cand)", sim.make_quarter(1), cand_mod.make_plan)
    q_tight = scale_slots(sim.make_quarter(201, deployments=200, teams=8, packages=50, advisories=500, days=90), 0.25)
    diagnose("tight_s201 (cand)", q_tight, cand_mod.make_plan)
    q_xtight = scale_slots(sim.make_quarter(301, deployments=200, teams=8, packages=40, advisories=500, days=90), 0.1)
    diagnose("xtight_s301 (cand)", q_xtight, cand_mod.make_plan)
