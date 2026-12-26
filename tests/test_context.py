import json

import pytest

from iam_pe.context import (
    ContextError,
    build_context,
    load_context_file,
    parse_context_assignments,
)


def test_parse_context_assignments_single_and_multi_valued():
    assert parse_context_assignments(["aws:PrincipalOrgID=o-123"]) == {
        "aws:PrincipalOrgID": "o-123"
    }
    assert parse_context_assignments(
        ["aws:TagKeys=env", "aws:TagKeys=owner"]
    ) == {"aws:TagKeys": ["env", "owner"]}
    assert parse_context_assignments(["key="]) == {"key": ""}
    assert parse_context_assignments(["key=a=b"]) == {"key": "a=b"}
    assert parse_context_assignments([" key = value "]) == {"key": " value "}


def test_parse_context_assignments_rejects_malformed_values():
    with pytest.raises(ContextError, match="KEY=VALUE"):
        parse_context_assignments(["novalue"])
    with pytest.raises(ContextError, match="key must not be empty"):
        parse_context_assignments(["=value"])


def test_load_context_file_accepts_scalars_and_arrays(tmp_path):
    path = tmp_path / "context.json"
    path.write_text(
        json.dumps(
            {
                "aws:MultiFactorAuthPresent": True,
                "aws:PrincipalTag/level": 3,
                "aws:PrincipalOrgID": "o-123",
                "aws:TagKeys": ["env", "owner"],
            }
        ),
        encoding="utf-8",
    )
    assert load_context_file(path) == {
        "aws:MultiFactorAuthPresent": True,
        "aws:PrincipalTag/level": 3,
        "aws:PrincipalOrgID": "o-123",
        "aws:TagKeys": ["env", "owner"],
    }


def test_load_context_file_rejects_bad_shapes(tmp_path):
    missing = tmp_path / "missing.json"
    with pytest.raises(ContextError, match="cannot read context file"):
        load_context_file(missing)

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not json", encoding="utf-8")
    with pytest.raises(ContextError, match="invalid JSON"):
        load_context_file(bad_json)

    array_root = tmp_path / "array.json"
    array_root.write_text("[]", encoding="utf-8")
    with pytest.raises(ContextError, match="JSON object"):
        load_context_file(array_root)

    for bad_value in (None, {"nested": "x"}, [], [["nested"]], [None]):
        path = tmp_path / "value.json"
        path.write_text(json.dumps({"key": bad_value}), encoding="utf-8")
        with pytest.raises(ContextError):
            load_context_file(path)

    bad_key = tmp_path / "bad-key.json"
    bad_key.write_text(json.dumps({"": "x"}), encoding="utf-8")
    with pytest.raises(ContextError, match="non-empty strings"):
        load_context_file(bad_key)


def test_build_context_merges_file_and_cli_with_cli_override(tmp_path):
    path = tmp_path / "context.json"
    path.write_text(
        json.dumps(
            {
                "aws:MultiFactorAuthPresent": True,
                "aws:PrincipalOrgID": "o-file",
            }
        ),
        encoding="utf-8",
    )
    context = build_context(
        ["aws:PrincipalOrgID=o-cli", "aws:TagKeys=env", "aws:TagKeys=owner"],
        str(path),
    )
    assert context == {
        "aws:MultiFactorAuthPresent": True,
        "aws:PrincipalOrgID": "o-cli",
        "aws:TagKeys": ["env", "owner"],
    }
    assert build_context([], None) == {}
