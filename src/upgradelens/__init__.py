"""upgradelens - dependency upgrade risk decomposition.

Zero dependency. Compares two lockfiles and optional package metadata, detecting
major bumps, maintainer changes, license changes, downgrades and typosquat-like
new names. Every finding names the package and both versions.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEV_ORDER = {s: i for i, s in enumerate(SEVERITIES)}
NUM_RE = re.compile(r"\d+")


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    why: str


RULES: tuple[Rule, ...] = (
    Rule("UL001", "major version bump", "high", "major bumps may break callers silently"),
    Rule("UL002", "maintainer set changed", "critical", "ownership transfer is a supply-chain signal"),
    Rule("UL003", "license changed", "high", "license drift can break distribution compliance"),
    Rule("UL004", "possible typosquat", "critical", "new package name is one edit from a popular package"),
    Rule("UL005", "version downgrade", "medium", "downgrade may reintroduce patched vulnerabilities"),
)
RULE_BY_ID = {r.id: r for r in RULES}


@dataclass(frozen=True)
class Finding:
    source: str
    line: int
    rule: str
    title: str
    severity: str
    why: str
    evidence: str

    def as_dict(self) -> dict:
        return {"source": self.source, "line": self.line, "rule": self.rule,
                "title": self.title, "severity": self.severity, "why": self.why,
                "evidence": self.evidence}


@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    before: int = 0
    after: int = 0
    changed: int = 0

    def sorted(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (SEV_ORDER[f.severity], f.source, f.line, f.rule))

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for f in self.findings:
            out[f.severity] = out.get(f.severity, 0) + 1
        return out

    def as_dict(self) -> dict:
        return {"findings": [f.as_dict() for f in self.sorted()],
                "finding_count": len(self.findings), "counts": self.counts(),
                "before": self.before, "after": self.after, "changed": self.changed,
                "notes": self.notes, "errors": self.errors}


def version_tuple(value: str) -> tuple[int, ...]:
    return tuple(int(x) for x in NUM_RE.findall(str(value))[:3])


def edit_distance(a: str, b: str) -> int:
    """Levenshtein distance in O(len(a)*len(b)) with two rows."""
    if abs(len(a) - len(b)) > 1:
        return 2
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def audit_data(before: dict, after: dict, meta: dict | None = None) -> Report:
    report = Report()
    meta = meta or {}
    maintainers = meta.get("maintainers") or {}
    licenses = meta.get("licenses") or {}
    popular = [str(x) for x in (meta.get("popular") or [])]
    report.before, report.after = len(before), len(after)

    def add(rule_id: str, evidence: str) -> None:
        r = RULE_BY_ID[rule_id]
        report.findings.append(Finding("lockfile", 0, r.id, r.title, r.severity, r.why, evidence[:200]))

    for name in sorted(set(before) & set(after)):
        old, new = str(before[name]), str(after[name])
        if old == new:
            continue
        report.changed += 1
        ov, nv = version_tuple(old), version_tuple(new)
        if ov and nv and nv[0] > ov[0]:
            add("UL001", f"{name}: {old} -> {new} (major)")
        if ov and nv and nv < ov:
            add("UL005", f"{name}: {old} -> {new} (downgrade)")
        old_m = set(maintainers.get(name, []) or [])
        new_m = set(maintainers.get(f"{name}@{new}", []) or [])
        if old_m and new_m and old_m != new_m:
            add("UL002", f"{name}: maintainers {sorted(old_m)} -> {sorted(new_m)}")
        old_l, new_l = licenses.get(name), licenses.get(f"{name}@{new}")
        if old_l and new_l and old_l != new_l:
            add("UL003", f"{name}: license {old_l} -> {new_l}")

    for name in sorted(set(after) - set(before)):
        report.changed += 1
        for popular_name in popular:
            if name != popular_name and edit_distance(name.lower(), popular_name.lower()) == 1:
                add("UL004", f"new package {name} is one edit from {popular_name}")
                break

    if not report.findings:
        report.notes.append("upgrade appears structurally clean; absence of findings is not proof of safety")
    report.notes.append("metadata is optional; maintainer and license checks require it to be supplied")
    return report


def audit_files(before_path: str, after_path: str, meta_path: str | None = None) -> Report:
    report = Report()
    try:
        with open(before_path, encoding="utf-8") as fh:
            before = json.load(fh)
        with open(after_path, encoding="utf-8") as fh:
            after = json.load(fh)
        meta = {}
        if meta_path:
            with open(meta_path, encoding="utf-8") as fh:
                meta = json.load(fh) or {}
    except (OSError, ValueError) as exc:
        report.errors.append(str(exc))
        return report
    if not isinstance(before, dict) or not isinstance(after, dict):
        report.errors.append("lockfiles must be JSON objects")
        return report
    return audit_data(before, after, meta)


def render_text(report: Report) -> str:
    lines = ["upgradelens report",
             f"  packages    : {report.before} -> {report.after}",
             f"  changed     : {report.changed}",
             f"  findings    : {len(report.findings)}"]
    for f in report.sorted():
        lines.append(f"  [{f.severity:<8}] {f.rule} {f.title}")
        lines.append(f"             evidence: {f.evidence}")
    lines += [f"  note: {n}" for n in report.notes]
    lines += [f"  error: {e}" for e in report.errors]
    return "\n".join(lines)


def render_json(report: Report) -> str:
    return json.dumps(report.as_dict(), indent=2, ensure_ascii=False)


def passes(report: Report, fail_on: str | None) -> bool:
    if not fail_on or fail_on == "none":
        return True
    limit = SEV_ORDER.get(fail_on, len(SEVERITIES))
    return all(SEV_ORDER[f.severity] > limit for f in report.findings)
