"""upgradelens tests: version tuples, maintainer drift, typosquat, exit gate."""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from upgradelens import (audit_data, audit_files, edit_distance, passes,  # noqa: E402
                         render_json, render_text, version_tuple)


def test_version_tuple_all_int():
    assert version_tuple("1.2.3rc1") == (1, 2, 3)
    assert all(isinstance(x, int) for x in version_tuple("2.0"))


def test_edit_distance():
    assert edit_distance("requests", "requestss") == 1
    assert edit_distance("abc", "xyz") == 3


def test_unchanged_clean():
    report = audit_data({"a": "1.0.0"}, {"a": "1.0.0"})
    assert not report.findings and report.changed == 0


def test_major_bump():
    report = audit_data({"a": "1.2.3"}, {"a": "2.0.0"})
    assert "UL001" in {f.rule for f in report.findings}


def test_downgrade():
    report = audit_data({"a": "2.1.0"}, {"a": "1.9.0"})
    assert "UL005" in {f.rule for f in report.findings}


def test_maintainer_change():
    meta = {"maintainers": {"a": ["alice"], "a@2.0.0": ["bob"]}}
    report = audit_data({"a": "1.0.0"}, {"a": "2.0.0"}, meta)
    assert "UL002" in {f.rule for f in report.findings}


def test_license_change():
    meta = {"licenses": {"a": "MIT", "a@1.1.0": "GPL-3.0"}}
    report = audit_data({"a": "1.0.0"}, {"a": "1.1.0"}, meta)
    assert "UL003" in {f.rule for f in report.findings}


def test_typosquat():
    report = audit_data({"requests": "2.0.0"}, {"requests": "2.0.0", "requestss": "2.0.0"},
                        {"popular": ["requests"]})
    assert "UL004" in {f.rule for f in report.findings}


def test_audit_files(tmp_path):
    a = tmp_path / "before.json"
    b = tmp_path / "after.json"
    a.write_text(json.dumps({"a": "1.0.0"}), encoding="utf-8")
    b.write_text(json.dumps({"a": "2.0.0"}), encoding="utf-8")
    report = audit_files(str(a), str(b))
    assert "UL001" in {f.rule for f in report.findings}


def test_text_json_and_gate():
    report = audit_data({"requests": "2.0.0"}, {"requests": "2.0.0", "requestss": "2.0.0"},
                        {"popular": ["requests"]})
    payload = json.loads(render_json(report))
    assert [f["rule"] for f in payload["findings"]] == [f.rule for f in report.sorted()]
    assert all(f.rule in render_text(report) for f in report.findings)
    assert not passes(report, "critical")

def test_missing_input_exits_two(tmp_path):
    import importlib
    cli = importlib.import_module("upgradelens.__main__")
    assert cli.main(['--before', str(tmp_path / "missing-input"), '--after', str(tmp_path / "missing-input")]) == 2
