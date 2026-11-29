
#!/usr/bin/env python3

import argparse
import json
from pathlib import Path


TASK_DIR = Path(__file__).resolve().parent
ROUNDS_DIR = TASK_DIR / "rounds"


def load_json(path, default=None):
    if not path.exists():
        return default

    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def get_taint_sources(flow):
    """
    Extract Hulk's recorded taint sources.

    Hulk stores sources inside the taint information
    associated with the value reaching the sink.
    """
    value = flow.get("taintedValue", {})

    if not isinstance(value, dict):
        return []

    info = value.get("taintInfo", {})

    if not isinstance(info, dict):
        return []

    sources = info.get("taintSource", info.get("taintSources", []))

    if isinstance(sources, dict):
        sources = [sources]

    return sources if isinstance(sources, list) else []


def source_properties(flow):
    """
    Recover source property names from getField
    operations recorded in Hulk's taint trace.
    """
    properties = set()

    for source in get_taint_sources(flow):
        if not isinstance(source, dict):
            continue

        operation = source.get("operation", {})

        if not isinstance(operation, dict):
            continue

        if operation.get("operation") != "getField":
            continue

        arguments = operation.get("arguments", [])

        if not isinstance(arguments, list) or not arguments:
            continue

        name = arguments[0]

        if isinstance(name, str):
            properties.add(name)

    return properties


def flow_signature(flow):
    """
    Create a stable comparison key for a recorded
    source-to-sink flow.

    Excludes runtime-generated taint IDs.
    """
    return (
        str(flow.get("sinkReason", "")),
        str(flow.get("sinkLoc", "")),
        str(flow.get("iid", "")),
        tuple(sorted(source_properties(flow)))
    )


def candidate_names(candidates):
    names = set()

    for candidate in candidates:
        if (
            isinstance(candidate, dict)
            and candidate.get("object") == "window"
            and isinstance(candidate.get("property"), str)
        ):
            names.add(candidate["property"])

    return names


def load_round(round_dir):
    candidates = load_json(round_dir / "candidates.json", [])
    summary = load_json(round_dir / "summary.json", {})
    flows = load_json(round_dir / "taintflows.json", None)
    conditions = load_json(round_dir / "conditions.json", [])
    branches = load_json(round_dir / "branches.json", [])

    if flows is not None and not isinstance(flows, list):
        raise ValueError(f"Expected array in {round_dir / 'taintflows.json'}")

    return {
        "round": int(round_dir.name.split("_")[-1]),
        "candidates": candidates,
        "summary": summary,
        "flows": flows,
        "conditions": conditions,
        "branches": branches
    }



def compare_branches(previous, current):
    """
    Compare branch outcomes between consecutive rounds.

    For the controlled test, identify branches using
    (object, property), rather than sourceFile or IID,
    which may vary across executions.
    """

    def index_branches(records):
        indexed = {}

        for record in records:
            if not isinstance(record, dict):
                continue
            obj = record.get("object")
            prop = record.get("property")
            outcome = record.get("outcome")

            if not isinstance(obj, str) or not isinstance(prop, str):
                continue
            if type(outcome) is not bool:
                continue

            key = (obj, prop)
            if key not in indexed:
                indexed[key] = set()
            indexed[key].add(outcome)
        return indexed

    old = index_branches(previous.get("branches", []))
    new = index_branches(current.get("branches", []))

    activated = []
    newly_reached = []
    ambiguous = []

    # Candidates added for the current round
    injected = current.get("summary", {}).get("injectedTargets", [])

    for (obj, prop), new_outcomes in new.items():
        key = (obj, prop)
        if key not in old:
            newly_reached.append({
                "object": obj,
                "property": prop,
                "outcomes": sorted(new_outcomes)
            })
            continue

        old_outcomes = old[key]
        if old_outcomes == {False} and new_outcomes == {True}:
            activated.append({
                "object": obj,
                "property": prop,
                "fromOutcome": False,
                "toOutcome": True,
                "injected": prop in injected
            })
        elif len(old_outcomes) > 1 or len(new_outcomes) > 1:
            ambiguous.append({
                "object": obj,
                "property": prop,
                "previousOutcomes": sorted(old_outcomes),
                "currentOutcomes": sorted(new_outcomes)
            })

    return {
        "activatedBranches": activated,
        "newlyReachedBranches": newly_reached,
        "ambiguousBranches": ambiguous
    }


def compare_rounds(previous, current):
    previous_candidates = candidate_names(previous["candidates"])
    current_candidates = candidate_names(current["candidates"])
    newly_reached = sorted(current_candidates - previous_candidates)
    previous_flows = previous["flows"] or []
    current_flows = current["flows"] or []
    previous_signatures = {flow_signature(flow) for flow in previous_flows}
    injected = set(current["summary"].get("injectedTargets", []))
    branch_results = compare_branches(previous, current)

    new_flows = []
    candidate_linked_flows = []

    for flow in current_flows:
        signature = flow_signature(flow)
        if signature in previous_signatures:
            continue

        properties = source_properties(flow)
        linked_names = sorted(properties & injected)

        record = {
            "sinkReason": flow.get("sinkReason"),
            "sinkLoc": flow.get("sinkLoc"),
            "sourceReason": flow.get("sourceReason"),
            "sourceProperties": sorted(properties),
            "linkedInjectedTargets": linked_names,
            "flow": flow
        }

        new_flows.append(record)
        if linked_names:
            candidate_linked_flows.append(record)

    return {
        "fromRound": previous["round"],
        "toRound": current["round"],
        "injectedTargets": sorted(injected),
        "newlyReachedProperties": newly_reached,
        "newFlowCount": len(new_flows),
        "newFlows": new_flows,
        "candidateLinkedFlowCount": len(
            candidate_linked_flows
        ),
        "candidateLinkedFlows": candidate_linked_flows,
        "flowDataAvailable": (
            previous["flows"] is not None
            and current["flows"] is not None
        ),
        "branchTransitions": branch_results
    }


def analyze_session(session_dir):
    round_dirs = sorted(
        [
            p for p in session_dir.iterdir()
            if p.is_dir()
            and p.name.startswith("round_")
            and p.name[6:].isdigit()
        ],
        key=lambda p: int(p.name[6:])
    )

    if len(round_dirs) < 2:
        raise RuntimeError("At least two rounds are required")

    rounds = [load_round(p) for p in round_dirs]
    comparisons = []

    for previous, current in zip(rounds, rounds[1:]):
        comparison = compare_rounds(previous, current)
        comparisons.append(comparison)

        print(f"\nRound {previous['round']} -> Round {current['round']}")
        print("Injected:", comparison["injectedTargets"])
        print("New property reads:", comparison["newlyReachedProperties"])
        print("New taint flows:", comparison["newFlowCount"])
        print("Candidate-linked flows:", comparison["candidateLinkedFlowCount"])

        branch_results = comparison["branchTransitions"]
        activated = branch_results["activatedBranches"]
        newly_reached = branch_results["newlyReachedBranches"]
        ambiguous = branch_results["ambiguousBranches"]

        print("Activated branches:", [b["property"] for b in activated])
        print("Newly reached branches:", [b["property"] for b in newly_reached])

        if ambiguous:
            print("Ambiguous branches:", [b["property"] for b in ambiguous])
        if not comparison["flowDataAvailable"]:
            print("WARNING: Missing taintflows.json")

    all_linked = [
        {
            "round": comparison["toRound"],
            **flow
        }
        for comparison in comparisons
        for flow in comparison["candidateLinkedFlows"]
    ]

    report = {
        "session": session_dir.name,
        "comparisons": comparisons,
        "candidateLinkedFlowCount": len(all_linked),
        "candidateLinkedFlows": all_linked,
        "confirmedChain": False,
        "note": (
            "Candidate-linked flows are preliminary evidence. "
            "Confirm branch changes and downstream reachability "
            "before reporting a control-flow gadget chain."
        )
    }

    output_path = session_dir / "trace_comparison.json"

    with output_path.open("w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print("\nSaved report:", output_path)
    return report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("session", type=Path,
        help="Path to an exploration session directory")
    args = parser.parse_args()

    if not args.session.is_dir():
        parser.error("Session directory does not exist")

    analyze_session(args.session)


if __name__ == "__main__":
    main()
