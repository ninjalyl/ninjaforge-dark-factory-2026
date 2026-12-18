"""Loss breakdown diagnostic for Stage 2 planner.py on world_2 quarters."""
from __future__ import annotations

import pathlib
import sys

REPO_STAGE2 = pathlib.Path(__file__).resolve().parents[1]
KIT_TEST = pathlib.Path("/tmp/exposure-public-kit/challenges/exposure/test")
sys.path.insert(0, str(REPO_STAGE2))
sys.path.insert(0, str(KIT_TEST))

import world_2 as sim  # noqa: E402
import planner as cand_mod  # noqa: E402
import reference_policy as ref_pol  # noqa: E402
from planner_eval.eval_planner_s2 import InProcessServiceS2, FastWorldS2, scale_slots  # noqa: E402


def diagnose(name: str, quarter: dict, plan_fn) -> None:
    svc = InProcessServiceS2(plan_fn)
    w = FastWorldS2(quarter, svc, stage=2)

    loss_by_eco = {"plain": 0, "wren": 0, "heron": 0, "crane": 0}
    loss_unfixable = 0
    loss_unwindowed = 0
    loss_deferred = 0
    loss_exploited = 0
    loss_overdue = 0
    total_slots = 0
    used_slots = 0
    plain_slots = 0
    shared_slots = 0
    total_upgrades = 0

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

        slots = events["slots"]
        total_slots += slots
        w.plan(slots)
        upgrades = w.last_answer[1]["plan"]["upgrades"]
        total_upgrades += len(upgrades)
        p_s = sum(u["ecosystem"] == "plain" for u in upgrades)
        sh_s = len({(u["ecosystem"], u["package"], sim.order(u["ecosystem"], u["version"]))
                    for u in upgrades if u["ecosystem"] != "plain"})
        plain_slots += p_s
        shared_slots += sh_s
        used_slots += p_s + sh_s

        held = [(d, a) for d, running in w.truth.items() for a in w.holding(d, running)]
        w.began = {pair: w.began.get(pair, w.day) for pair in held}
        for d, a in held:
            due = w.due(a, w.began[(d, a)], w.day)
            wt = sim.weight(w.criticality(d, w.day), w.advisories[a]["severity"],
                            w.exploited_day(a, truth=True), w.day, due)
            w.result.loss += wt
            key = w.key_of(w.advisories[a])
            eco = key.split("/")[0]
            loss_by_eco[eco] += wt
            if w.exploited_day(a, truth=True) is not None and w.exploited_day(a, truth=True) <= w.day:
                loss_exploited += wt
            if w.day > due:
                loss_overdue += wt
            cur = w.truth[d][key]
            closers = [v for v in w.targets(key)
                       if w.older(key, cur, v) and not w.covered(key, v, w.advisories[a]["ranges"])]
            if not closers:
                loss_unfixable += wt
            elif not w.windowed(d):
                loss_unwindowed += wt
            else:
                loss_deferred += wt

        w.day += 1
        w.result.days = w.day

    tot = max(1, w.result.loss)
    print(f"=== {name} (loss: {w.result.loss:,}) ===")
    print(f"  Slots: {used_slots}/{total_slots} ({100*used_slots/max(1,total_slots):.1f}%), "
          f"plain_slots={plain_slots}, shared_slots={shared_slots}, total_upgrades={total_upgrades}")
    print(f"  By eco:     " + ", ".join(f"{e}={v:,} ({100*v/tot:.1f}%)" for e, v in loss_by_eco.items()))
    print(f"  By status:  unfixable={loss_unfixable:,} ({100*loss_unfixable/tot:.1f}%), "
          f"unwindowed={loss_unwindowed:,} ({100*loss_unwindowed/tot:.1f}%), "
          f"deferred_while_windowed={loss_deferred:,} ({100*loss_deferred/tot:.1f}%)")
    print(f"  Multipliers: exploited={loss_exploited:,} ({100*loss_exploited/tot:.1f}%), "
          f"overdue={loss_overdue:,} ({100*loss_overdue/tot:.1f}%)")


if __name__ == "__main__":
    diagnose("default_s1 (ref)", sim.make_quarter(1), ref_pol.make_plan)
    diagnose("default_s1 (cand)", sim.make_quarter(1), cand_mod.make_plan)
    q_t = scale_slots(sim.make_quarter(201, deployments=200, teams=8, packages=50, advisories=500, days=90), 0.35)
    diagnose("tight_s201 (cand)", q_t, cand_mod.make_plan)
