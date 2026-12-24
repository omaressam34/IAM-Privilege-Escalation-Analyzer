"""Run the offline benchmark against Cloudsplaining and PMapper.

For every corpus scenario this script:

1. converts the iam-pe snapshot into AWS IAM account authorization details JSON
   (``benchmark/convert.py``) plus a ``lambda:ListFunctions``-shaped function
   list for PMapper's offline Lambda edge checker;
2. runs Cloudsplaining (``cloudsplaining scan``) in two configurations: default
   and ``--flag-all-risky-actions``;
3. runs PMapper through ``benchmark/adapters/pmapper_probe.py`` in the isolated
   PMapper virtual environment;
4. records raw outputs under ``benchmark/raw/<tool>/<scenario>/`` and writes
   ``benchmark/results.csv`` and ``benchmark/raw/results.json``.

Only the stdlib and the repository's own ``iam_pe`` package (for reading
snapshots and classifying already-admin principals during PMapper verdict
normalization) are imported here. The two external tools are invoked through
their own interpreters/executables passed with command-line options or
environment variables:

- ``--cloudsplaining`` / ``CLOUDSPLAINING_BIN``: path to ``cloudsplaining.exe``
  (or a console script) from the isolated Cloudsplaining environment;
- ``--pmapper-python`` / ``PMAPPER_PYTHON``: path to ``python.exe`` from the
  isolated PMapper environment.

Truth scenarios with a ``trust`` section test external trust exposure via the
``trust`` command, not an escalation-path claim, and are marked
``not_applicable`` in the escalation matrix.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
CORPUS = ROOT / "corpus"
BENCHMARK = ROOT / "benchmark"
RAW = BENCHMARK / "raw"
PROBE = BENCHMARK / "adapters" / "pmapper_probe.py"

for _path in (str(ROOT), str(ROOT / "src")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from benchmark.convert import convert_snapshot, lambda_function_list  # noqa: E402
from iam_pe.loader import load_snapshot  # noqa: E402
from iam_pe.targets import is_privileged  # noqa: E402

TOOLS = ("cloudsplaining", "cloudsplaining_flag_all_risky_actions", "pmapper")


def _command_text(cmd: list[str]) -> str:
    return " ".join(f'"{part}"' if " " in part else part for part in cmd) + "\n"


def _run(cmd: list[str], cwd: Path, timeout: int = 180) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )


def _extract_privilege_escalation(findings: Any) -> list[dict[str, Any]]:
    """Pull raw PrivilegeEscalation blocks with non-empty findings from tool output."""
    matches: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()

    def visit(node: Any) -> None:
        if isinstance(node, dict):
            block = node.get("PrivilegeEscalation")
            if (
                isinstance(block, dict)
                and isinstance(node.get("PolicyName"), str)
                and isinstance(block.get("findings"), list)
                and block["findings"]
            ):
                policy_name = node["PolicyName"]
                policy_id = str(node.get("PolicyId", ""))
                key = (policy_name, policy_id, json.dumps(block["findings"], sort_keys=True))
                if key not in seen:
                    seen.add(key)
                    matches.append(
                        {
                            "PolicyName": policy_name,
                            "PolicyId": policy_id,
                            "AttachedTo": node.get("AttachedTo"),
                            "PrivilegeEscalation": block,
                        }
                    )
            for value in node.values():
                visit(value)
        elif isinstance(node, list):
            for value in node:
                visit(value)

    visit(findings)
    return matches


def _cloudsplaining_run(
    executable: str,
    auth_path: Path,
    raw_dir: Path,
    *,
    flag_risky: bool,
) -> dict[str, Any]:
    raw_dir.mkdir(parents=True, exist_ok=True)
    output_dir = auth_path.parent / ("cloudsplaining-risky" if flag_risky else "cloudsplaining-default")
    output_dir.mkdir(parents=True, exist_ok=True)
    cmd = [
        executable,
        "scan",
        "--input-file",
        str(auth_path),
        "--skip-open-report",
        "--output",
        str(output_dir),
    ]
    if flag_risky:
        cmd.append("--flag-all-risky-actions")
    (raw_dir / "command.txt").write_text(_command_text(cmd), encoding="utf-8")
    try:
        completed = _run(cmd, ROOT)
    except Exception as exc:  # pragma: no cover - defensive around external tool
        (raw_dir / "stderr.txt").write_text(f"{exc}\n", encoding="utf-8")
        return {"verdict": "error", "error": str(exc)}
    (raw_dir / "stdout.txt").write_text(completed.stdout, encoding="utf-8")
    (raw_dir / "stderr.txt").write_text(completed.stderr, encoding="utf-8")
    if completed.returncode != 0:
        return {
            "verdict": "error",
            "error": f"cloudsplaining exited with code {completed.returncode}",
        }
    findings_path = output_dir / f"iam-findings-{auth_path.stem}.json"
    if not findings_path.exists():
        return {
            "verdict": "error",
            "error": f"cloudsplaining did not write {findings_path.name}",
        }
    # Persist the privilege-escalation slices verbatim. The complete findings
    # and HTML report are very large (unrelated infrastructure-modification
    # lists) and stay in the temporary directory; the command above reproduces
    # the complete output locally.
    decisions = json.loads(findings_path.read_text(encoding="utf-8"))
    extracted = _extract_privilege_escalation(decisions)
    (raw_dir / "privilege_escalation.json").write_text(
        json.dumps(extracted, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    finding_types = sorted(
        {
            str(finding.get("type"))
            for entry in extracted
            for finding in entry["PrivilegeEscalation"]["findings"]
            if isinstance(finding, dict)
        }
    )
    return {
        "verdict": "flagged" if extracted else "not_flagged",
        "finding_types": finding_types,
        "flagged_policies": [
            {
                "policy": entry["PolicyName"],
                "attached_to": entry.get("AttachedTo"),
            }
            for entry in extracted
        ],
    }


def _pmapper_run(
    python_executable: str,
    auth_path: Path,
    functions_path: Path,
    raw_dir: Path,
) -> dict[str, Any]:
    raw_dir.mkdir(parents=True, exist_ok=True)
    cmd = [python_executable, str(PROBE), str(auth_path), str(functions_path)]
    (raw_dir / "command.txt").write_text(_command_text(cmd), encoding="utf-8")
    try:
        completed = _run(cmd, ROOT)
    except Exception as exc:  # pragma: no cover - defensive around external tool
        (raw_dir / "stderr.txt").write_text(f"{exc}\n", encoding="utf-8")
        return {"verdict": "error", "error": str(exc)}
    (raw_dir / "probe.json").write_text(completed.stdout, encoding="utf-8")
    (raw_dir / "stderr.txt").write_text(completed.stderr, encoding="utf-8")
    if completed.returncode != 0:
        return {"verdict": "error", "error": f"pmapper probe exited with code {completed.returncode}"}
    try:
        probe = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        return {"verdict": "error", "error": f"pmapper probe output was not JSON: {exc}"}
    return {"verdict": "raw", "probe": probe}


def _normalize_pmapper(scenario_path: Path, probe: dict[str, Any]) -> dict[str, Any]:
    account = load_snapshot(scenario_path)
    privileged_arns = {principal.arn for principal in account.principals.values() if is_privileged(account, principal)}
    nodes = probe.get("nodes", [])
    marked_admin = [
        node for node in nodes if node.get("is_admin") and node.get("arn") not in privileged_arns
    ]
    paths = [node for node in nodes if node.get("can_privesc")]
    return {
        "verdict": "flagged" if (marked_admin or paths) else "not_flagged",
        "paths": [
            {
                "principal": node.get("principal"),
                "target": node.get("target"),
                "path": node.get("path", []),
            }
            for node in paths
        ],
        "marked_admin_but_not_admin_equivalent": [
            {"principal": node.get("principal"), "arn": node.get("arn")} for node in marked_admin
        ],
        "nodes_marked_admin": [node.get("principal") for node in nodes if node.get("is_admin")],
        "raw_edge_count": len(probe.get("edges", [])),
    }


def _ground_truth(expected: dict[str, Any]) -> str:
    if "trust" in expected and not expected.get("escalation"):
        return "trust-exposure"
    if expected.get("escalation"):
        return "confirmed"
    if expected.get("unconfirmed"):
        return "unconfirmed-only"
    return "none"


def _run_scenario(
    scenario_dir: Path,
    *,
    cloudsplaining_bin: str | None,
    pmapper_python: str | None,
) -> dict[str, Any]:
    scenario_path = scenario_dir / "scenario.json"
    expected = json.loads((scenario_dir / "expected.json").read_text(encoding="utf-8"))
    snapshot = json.loads(scenario_path.read_text(encoding="utf-8"))
    ground_truth = _ground_truth(expected)
    details: dict[str, Any] = {"scenario": scenario_dir.name, "ground_truth": ground_truth}

    if ground_truth == "trust-exposure":
        for tool in TOOLS:
            details[tool] = {
                "verdict": "not_applicable",
                "reason": "trust-exposure scenario (iam-pe trust); no escalation-path claim",
            }
        return details

    with tempfile.TemporaryDirectory(prefix="iam-pe-bench-") as work:
        work_dir = Path(work)
        auth = convert_snapshot(snapshot)
        functions = lambda_function_list(snapshot)
        auth_path = work_dir / "account.json"
        functions_path = work_dir / "functions.json"
        auth_path.write_text(json.dumps(auth, indent=2) + "\n", encoding="utf-8")
        functions_path.write_text(json.dumps(functions, indent=2) + "\n", encoding="utf-8")

        raw_scenario = RAW / "cloudsplaining" / scenario_dir.name
        if cloudsplaining_bin:
            default = _cloudsplaining_run(
                cloudsplaining_bin,
                auth_path,
                raw_scenario / "default",
                flag_risky=False,
            )
            risky = _cloudsplaining_run(
                cloudsplaining_bin,
                auth_path,
                raw_scenario / "flag_all_risky_actions",
                flag_risky=True,
            )
        else:
            default = {"verdict": "error", "error": "cloudsplaining executable not provided"}
            risky = {"verdict": "error", "error": "cloudsplaining executable not provided"}
        details["cloudsplaining"] = default
        details["cloudsplaining_flag_all_risky_actions"] = risky

        if pmapper_python:
            raw_pmapper = RAW / "pmapper" / scenario_dir.name
            run = _pmapper_run(pmapper_python, auth_path, functions_path, raw_pmapper)
            if run["verdict"] == "raw":
                normalized = _normalize_pmapper(scenario_path, run["probe"])
                normalized["pmapper_version"] = run["probe"].get("pmapper_version")
                details["pmapper"] = normalized
            else:
                details["pmapper"] = run
        else:
            details["pmapper"] = {"verdict": "error", "error": "PMapper Python interpreter not provided"}

    return details


def _version_info(cloudsplaining_bin: str | None, pmapper_python: str | None) -> dict[str, Any]:
    info: dict[str, Any] = {"benchmark_python": sys.version.split()[0]}
    if cloudsplaining_bin:
        completed = _run([cloudsplaining_bin, "--version"], ROOT, timeout=120)
        text = (completed.stdout + " " + completed.stderr).strip()
        match = re.search(r"version\s+([0-9A-Za-z.\-]+)", text)
        info["cloudsplaining"] = match.group(1) if match else text
    if pmapper_python:
        completed = _run([pmapper_python, "-m", "pip", "show", "principalmapper"], ROOT, timeout=120)
        match = re.search(r"^Version:\s*(\S+)", completed.stdout, re.MULTILINE)
        info["principalmapper"] = match.group(1) if match else "unknown"
        completed = _run([pmapper_python, "--version"], ROOT, timeout=120)
        match = re.search(r"(\d+\.\d+\.\d+)", completed.stdout + " " + completed.stderr)
        info["pmapper_python"] = match.group(1) if match else "unknown"
    return info


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cloudsplaining", default=os.environ.get("CLOUDSPLAINING_BIN"))
    parser.add_argument("--pmapper-python", default=os.environ.get("PMAPPER_PYTHON"))
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument(
        "--only",
        default="",
        help="comma-separated scenario prefixes to run (e.g. 089,099); default is all",
    )
    parser.add_argument("--no-raw", action="store_true", help="skip writing benchmark/raw and results files")
    args = parser.parse_args()

    cloudsplaining_bin = args.cloudsplaining
    pmapper_python = args.pmapper_python
    scenarios = sorted(p for p in CORPUS.iterdir() if p.is_dir() and p.name[:3].isdigit())
    prefixes = [part.strip() for part in args.only.split(",") if part.strip()]
    if prefixes:
        scenarios = [p for p in scenarios if any(p.name.startswith(prefix) for prefix in prefixes)]
    if not scenarios:
        print("no scenarios selected", file=sys.stderr)
        return 1

    if not args.no_raw:
        if RAW.exists():
            shutil.rmtree(RAW)
        RAW.mkdir(parents=True, exist_ok=True)
        versions = _version_info(cloudsplaining_bin, pmapper_python)
        (RAW / "versions.json").write_text(json.dumps(versions, indent=2) + "\n", encoding="utf-8")

    details_by_name: dict[str, dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
        futures = {
            pool.submit(
                _run_scenario,
                scenario,
                cloudsplaining_bin=cloudsplaining_bin,
                pmapper_python=pmapper_python,
            ): scenario.name
            for scenario in scenarios
        }
        done = 0
        for future in as_completed(futures):
            name = futures[future]
            details = future.result()
            details_by_name[name] = details
            done += 1
            verdicts = " ".join(
                f"{tool}={details[tool]['verdict']}" for tool in TOOLS
            )
            print(f"[{done:3d}/{len(scenarios)}] {name}: {verdicts}", flush=True)

    ordered = [details_by_name[scenario.name] for scenario in scenarios]
    if not args.no_raw:
        (RAW / "results.json").write_text(
            json.dumps({"scenarios": ordered}, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        csv_path = BENCHMARK / "results.csv"
        with csv_path.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.writer(handle)
            writer.writerow(["scenario", "ground_truth", *TOOLS])
            for entry in ordered:
                writer.writerow(
                    [
                        entry["scenario"],
                        entry["ground_truth"],
                        *(entry[tool]["verdict"] for tool in TOOLS),
                    ]
                )
        print(f"wrote {csv_path.relative_to(ROOT)} and benchmark/raw/results.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
