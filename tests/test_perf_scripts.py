import importlib.util
import json
import os
from pathlib import Path

from iam_pe.analyzer import analyze_account
from iam_pe.loader import parse_snapshot

ROOT = Path(__file__).resolve().parent.parent


def _load_script(filename):
    path = ROOT / "scripts" / filename
    spec = importlib.util.spec_from_file_location(path.stem, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_generate_large_snapshot_is_configurable_deterministic_and_valid(tmp_path):
    module = _load_script("gen_large_snapshot.py")
    first = module.generate_snapshot(roles=4, users=2, policies=10, groups=1)
    second = module.generate_snapshot(roles=4, users=2, policies=10, groups=1)
    assert first == second
    assert len(first["roles"]) == 5  # base roles plus the seeded admin role
    assert len(first["users"]) == 3  # base users plus the seeded path user
    assert len(first["managed_policies"]) == 11  # 10 base plus SharedReadOnly
    parse_snapshot(first)
    report = analyze_account(parse_snapshot(first))
    assert [
        (finding["rule"], finding["source"], finding["target"])
        for finding in report["findings"]
    ] == [
        (
            "PE-PASSROLE-LAMBDA",
            "user:synthetic-path-user",
            "role:synthetic-admin-role",
        )
    ]

    output = tmp_path / "generated.json"
    code = module.main(
        [
            "-o",
            str(output),
            "--roles",
            "2",
            "--users",
            "1",
            "--policies",
            "3",
            "--groups",
            "0",
        ]
    )
    assert code == 0
    loaded = json.loads(output.read_text(encoding="utf-8"))
    assert loaded["schema"] == "iam-pe.snapshot/v1"
    parse_snapshot(loaded)


def test_measure_analyze_records_runtime_and_peak_memory(tmp_path):
    generator = _load_script("gen_large_snapshot.py")
    snapshot = generator.generate_snapshot(roles=20, users=2, policies=20, groups=1)
    path = tmp_path / "snapshot.json"
    path.write_text(json.dumps(snapshot), encoding="utf-8")

    module = _load_script("measure_analyze.py")
    result = module.measure(path, format_name="json", repeat=1)
    run = result["runs"][0]
    assert run["exit_code"] == 0
    assert run["seconds"] > 0
    assert result["seconds_median"] > 0
    assert result["snapshot_stats"] == {
        "users": 3,
        "groups": 1,
        "roles": 21,
        "managed_policies": 21,
    }
    if os.name == "nt" or Path("/proc").exists():
        assert run["peak_memory_mib"] is not None
        assert run["peak_memory_mib"] > 0
