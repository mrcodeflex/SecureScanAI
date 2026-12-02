#!/usr/bin/env python3
"""Regenerates mobile/lib/engine/knowledge.dart from the backend rule tables.

Run from the repository root after changing app/scanners/knowledge.py or the RULES list in
app/scanners/source_scan.py, so the Android standalone scanner stays identical to the server:
    python scripts/generate_dart_knowledge.py
"""
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("SSAI_DATA_DIR", tempfile.mkdtemp())

from app.scanners.knowledge import CONFIDENCE_WEIGHT, SCORE_DEDUCTION, SCORE_METHODOLOGY, WEB_RULES  # noqa: E402
from app.scanners.source_scan import RULES  # noqa: E402


def q(s):
    if s is None:
        return "null"
    return "'" + s.replace("\\", "\\\\").replace("'", "\\'").replace("$", "\\$").replace("\n", "\\n") + "'"


def main() -> None:
    out = ["// GENERATED from the backend rule knowledge base (app/scanners/knowledge.py and source_scan.py).",
           "// Do not edit by hand: change the Python source and run scripts/generate_dart_knowledge.py.", "",
           "class WebRule {",
           "  const WebRule(this.title, this.severity, this.category, this.type, this.cwe, this.simple, this.why, this.fix);",
           "  final String title;", "  final String severity;", "  final String category;", "  final String type;",
           "  final String? cwe;", "  final String simple;", "  final String why;", "  final String fix;", "}", "",
           "const Map<String, WebRule> webRules = {"]
    for rid, (title, sev, cat, ftype, cwe, simple, why, fix) in WEB_RULES.items():
        out.append(f"  {q(rid)}: WebRule({q(title)}, {q(sev)}, {q(cat)}, {q(ftype)}, {q(cwe)}, {q(simple)}, {q(why)}, {q(fix)}),")
    out.append("};\n")
    out += ["class SourceRule {",
            "  const SourceRule(this.id, this.title, this.severity, this.category, this.cwe, this.patterns, this.simple, this.why, this.fix, this.confidence, this.mask, this.caseInsensitive, this.ext);",
            "  final String id;", "  final String title;", "  final String severity;", "  final String category;", "  final String cwe;",
            "  final List<String> patterns;", "  final String simple;", "  final String why;", "  final String fix;", "  final String confidence;",
            "  final bool mask;", "  final List<bool> caseInsensitive;", "  final Set<String>? ext;", "}", "", "const List<SourceRule> sourceRules = ["]
    for r in RULES:
        pats, ci = [], []
        for p in r.patterns:
            flag = p.startswith("(?i)")
            body = p[4:] if flag else p
            assert "(?i)" not in body and "'''" not in body, (r.id, p)
            pats.append("r'''" + body + "'''")
            ci.append("true" if flag else "false")
        ext = "null" if not r.ext else "{" + ", ".join(q(e) for e in sorted(r.ext)) + "}"
        out.append(f"  SourceRule({q(r.id)}, {q(r.title)}, {q(r.severity)}, {q(r.category)}, {q(r.cwe)}, [{', '.join(pats)}], "
                   f"{q(r.simple)}, {q(r.why)}, {q(r.fix)}, {q(r.confidence)}, {'true' if r.mask else 'false'}, [{', '.join(ci)}], {ext}),")
    out.append("];\n")
    out.append("const Map<String, int> scoreDeduction = {" + ", ".join(f"{q(k)}: {v}" for k, v in SCORE_DEDUCTION.items()) + "};")
    out.append("const Map<String, double> confidenceWeight = {" + ", ".join(f"{q(k)}: {v}" for k, v in CONFIDENCE_WEIGHT.items()) + "};")
    out.append("const String scoreMethodology = " + q(SCORE_METHODOLOGY) + ";")
    (ROOT / "mobile/lib/engine/knowledge.dart").write_text("\n".join(out) + "\n")
    print(f"{len(WEB_RULES)} web rules, {len(RULES)} source rules written")


if __name__ == "__main__":
    main()
