#!/usr/bin/env python3

import argparse
import json
import os
import re
import shutil
import subprocess

from datetime import datetime, timezone
from pathlib import Path

from candidate_generator import generate_markup


TASK_DIR = Path(__file__).resolve().parent
HULK_ROOT = TASK_DIR.parents[1]

RUN_SCRIPT = TASK_DIR / "run.sh"
MARKUP_FILE = TASK_DIR / "injected_markup.html"

HULK_OUTPUT_DIR = TASK_DIR / "output"
ROUNDS_DIR = TASK_DIR / "rounds"

VALID_NAME = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]*$")

# Avoid obvious built-in names in this initial prototype.
EXCLUDED_NAMES = {
    "__proto__",
    "constructor",
    "prototype",
    "location",
    "window",
    "document",
    "top",
    "parent",
    "self",
    "frames",
}


def candidate_key(candidate):
    return (candidate["object"], candidate["property"])


def is_supported_candidate(candidate):
    if not isinstance(candidate, dict):
        return False

    if candidate.get("object") != "window":
        return False

    name = candidate.get("property")

    return (
        isinstance(name, str)
        and VALID_NAME.fullmatch(name) is not None
        and name not in EXCLUDED_NAMES
    )


def save_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def snapshot_candidate_files():
    """
    Record existing candidate files so we can distinguish
    this execution's output from previous runs.
    """
    snapshot = {}

    for file in HULK_OUTPUT_DIR.rglob("candidates.json"):
        stat = file.stat()
        snapshot[file] = (stat.st_mtime_ns, stat.st_size)

    return snapshot


def find_updated_candidates(previous_snapshot):
    """
    Find the candidates.json written by the latest Hulk run.
    Supports Hulk reusing the same timestamped directory.
    """
    updated = []

    for file in HULK_OUTPUT_DIR.rglob("candidates.json"):
        stat = file.stat()
        signature = (stat.st_mtime_ns, stat.st_size)
        if previous_snapshot.get(file) != signature:
            updated.append(file)

    if not updated:
        raise RuntimeError(
            "Hulk did not write a new candidates.json. "
            "Check the collector callback and task output."
        )

    # The task uses MAX_URL=1, so expect one page.
    return max(updated, key=lambda p: p.stat().st_mtime_ns)


# --------------------------------------------------
# Run Hulk once
# --------------------------------------------------

def run_hulk(round_number, markup):
    print(f"\n========== ROUND {round_number} ==========")

    # Round 0 must have no injected markup.
    MARKUP_FILE.write_text(markup, encoding="utf-8")
    print(f"Markup: {markup if markup else '(none)'}")
    before = snapshot_candidate_files()

    # run.sh starts and stops the proxy and browser.
    env = os.environ.copy()
    env["HULK_CHAIN_MARKUP_FILE"] = str(MARKUP_FILE)

    subprocess.run(
        ["bash", str(RUN_SCRIPT)],
        cwd=str(HULK_ROOT),
        env=env,
        check=True
    )

    candidates_path = find_updated_candidates(before)

    with candidates_path.open("r", encoding="utf-8") as file:
        candidates = json.load(file)

    if not isinstance(candidates, list):
        raise ValueError("Expected candidates.json to contain an array")

    return candidates_path, candidates


# --------------------------------------------------
# Save each round
# --------------------------------------------------

def preserve_round(round_dir, candidates_path, candidates,
    markup, new_candidates):
    round_dir.mkdir(parents=True, exist_ok=True)

    # Preserve the exact candidate records.
    save_json(round_dir / "candidates.json", candidates)
    save_json(round_dir / "new_candidates.json", new_candidates)
    (round_dir / "injected_markup.html").write_text(markup, encoding="utf-8")

    # Hulk's existing output files.
    crawler_dir = candidates_path.parent

    for filename in ("conditions.json", "branches.json", "taintflows.json"):
        source = crawler_dir / filename
        if source.exists():
            shutil.copy2(source, round_dir / filename)


# --------------------------------------------------
# Iterative exploration
# --------------------------------------------------

def explore(max_rounds, max_candidates):
    HULK_OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    ROUNDS_DIR.mkdir(parents=True, exist_ok=True)

    # Unique session directory preserves older experiments.
    session_name = datetime.now(timezone.utc).strftime("session_%Y%m%d_%H%M%S_%f")

    session_dir = ROUNDS_DIR / session_name
    session_dir.mkdir(parents=True)

    # Ordered dictionary of accumulated candidates.
    accumulated = {}
    history = []

    # max_rounds counts additional runs after round 0.
    for round_number in range(max_rounds + 1):
        current_candidates = list(accumulated.values())

        # Empty for round 0, cumulative thereafter.
        markup = generate_markup(current_candidates)
        candidates_path, observed = run_hulk(round_number, markup)
        new_candidates = []

        for candidate in observed:
            if not is_supported_candidate(candidate):
                continue

            key = candidate_key(candidate)
            if key in accumulated:
                continue
            if len(accumulated) >= max_candidates:
                break

            accumulated[key] = candidate
            new_candidates.append(candidate)

        round_dir = session_dir / f"round_{round_number}"

        preserve_round(round_dir, candidates_path, observed,
            markup, new_candidates)

        summary = {
            "round": round_number,
            "injectedTargets": [
                candidate["property"]
                for candidate in current_candidates
            ],
            "observedCandidates": len(observed),
            "newTargets": [
                candidate["property"]
                for candidate in new_candidates
            ],
            "accumulatedTargets": [
                candidate["property"]
                for candidate in accumulated.values()
            ]
        }

        history.append(summary)

        save_json(round_dir / "summary.json", summary)

        print("[CHAIN DETECTOR] New targets:",
            summary["newTargets"])
        print("[CHAIN DETECTOR] Accumulated targets:",
            summary["accumulatedTargets"])

        # No newly discovered supported targets.
        if not new_candidates:
            print("[CHAIN DETECTOR] No new targets. Stopping.")
            break

        if round_number == max_rounds:
            print("[CHAIN DETECTOR] Round limit reached.")
            break

        if len(accumulated) >= max_candidates:
            print("[CHAIN DETECTOR] Candidate limit reached.")
            break

    save_json(session_dir / "exploration_summary.json", history)
    print("\nExploration complete.")
    print("Results saved to:", session_dir)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--max-rounds", type=int, default=3,
        help="Maximum additional executions after baseline")
    parser.add_argument("--max-candidates", type=int, default=50)
    args = parser.parse_args()

    if args.max_rounds < 0 or args.max_candidates < 1:
        parser.error("Invalid round or candidate limit")

    explore(max_rounds=args.max_rounds, max_candidates=args.max_candidates)


if __name__ == "__main__":
    main()