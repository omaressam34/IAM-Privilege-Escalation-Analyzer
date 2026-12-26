import json
import tomllib
from pathlib import Path

import iam_pe
from iam_pe.cli import main

ROOT = Path(__file__).resolve().parent.parent
CORPUS_TRUE_POSITIVE = ROOT / "corpus" / "001-passrole-lambda-admin" / "scenario.json"


def _pyproject():
    return tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def test_pyproject_metadata_version_license_and_console_script():
    project = _pyproject()["project"]
    assert project["name"] == "iam-pe"
    assert project["version"] == "0.2.0"
    assert iam_pe.__version__ == project["version"]
    assert project["description"]
    assert project["readme"] == "README.md"
    assert project["license"] == "MIT"
    assert project["license-files"] == ["LICENSE"]
    assert "setuptools>=77" in _pyproject()["build-system"]["requires"]
    assert project["requires-python"] == ">=3.11"
    assert project["dependencies"] == []
    assert project["scripts"]["iam-pe"] == "iam_pe.cli:main"

    classifiers = set(project["classifiers"])
    assert "Operating System :: OS Independent" in classifiers
    assert "Programming Language :: Python :: 3.11" in classifiers
    assert "Programming Language :: Python :: 3.12" in classifiers
    assert "Programming Language :: Python :: 3.13" in classifiers
    assert "Operating System :: OS Independent" in classifiers
    assert "Environment :: Console" in classifiers

    urls = project["urls"]
    assert urls["Homepage"].startswith("https://github.com/omaressam34/")
    assert urls["Repository"].endswith(".git")
    assert urls["Issues"].endswith("/issues")
    assert urls["Changelog"].endswith("CHANGELOG.md")

    license_text = (ROOT / "LICENSE").read_text(encoding="utf-8")
    assert license_text.startswith("MIT License")
    assert "Copyright (c) 2026 Omar Esam" in license_text

    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## [0.2.0]" in changelog


def test_report_tool_version_and_console_entrypoint(capsys):
    assert main(["analyze", str(CORPUS_TRUE_POSITIVE), "--format", "json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["tool_version"] == iam_pe.__version__ == "0.2.0"


def test_release_workflow_builds_and_checks_without_publishing():
    workflow = (ROOT / ".github" / "workflows" / "release.yml").read_text(
        encoding="utf-8"
    )
    assert "tags:" in workflow
    assert '"v*"' in workflow
    assert "python -m build" in workflow
    assert "python -m twine check dist/*" in workflow
    assert "iam-pe --help" in workflow
    assert "iam-pe analyze corpus/001-passrole-lambda-admin/scenario.json" in workflow
    assert "pypa/gh-action-pypi-publish@release/v1" in workflow

    lines = workflow.splitlines()
    uncommented_publish = [
        line
        for line in lines
        if "pypa/gh-action-pypi-publish" in line
        and not line.lstrip().startswith("#")
    ]
    assert uncommented_publish == []
    uncommented_upload = [
        line
        for line in lines
        if "twine upload" in line and not line.lstrip().startswith("#")
    ]
    assert uncommented_upload == []
