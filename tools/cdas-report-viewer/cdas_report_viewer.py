#!/usr/bin/env python3
"""
CDAS Report Viewer
- Opens CDAS text reports (cdas-report-*.txt) as top-level tabs in a Tkinter GUI,
  or emits a deterministic JSON summary when invoked with --summary-json.
- Puts the highest-priority caveats, Stage 15 container build/test outcomes,
  and language-specific findings (C#, TypeScript/Node, Python, C/C++) at the top of each tab.
- Uses only Python's standard library (Tkinter).
- Canonical location: tools/cdas-report-viewer/cdas_report_viewer.py (invocable via MCP tool cdas_view_reports).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path

try:
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk
    from tkinter.scrolledtext import ScrolledText
except Exception:  # pragma: no cover - allows --summary-json on headless Python builds
    tk = None  # type: ignore[assignment]
    filedialog = None  # type: ignore[assignment]
    messagebox = None  # type: ignore[assignment]
    ttk = None  # type: ignore[assignment]
    ScrolledText = None  # type: ignore[assignment]

DEFAULT_FILES = [
    "cdas-report-litex.txt",
    "cdas-report-saas.txt",
    "cdas-report-seo-mcp.txt",
    "cdas-report-tomd.txt",
    "cdas-report-resumes.txt",
]

APP_BG = "#f3f5f8"
CARD_BG = "#ffffff"
INK = "#17212f"
MUTED = "#596579"
RED = "#b42318"
AMBER = "#9a6700"
GREEN = "#137547"
BLUE = "#2458a6"
BORDER = "#d8dee8"


def read_report(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def first_match(pattern: str, text: str, default: str = "Not stated") -> str:
    m = re.search(pattern, text, re.MULTILINE | re.IGNORECASE)
    return m.group(1).strip() if m else default


def section(text: str, number: int) -> str:
    pattern = rf"^SECTION {number}\..*?(?=^SECTION \d+\.|\Z)"
    m = re.search(pattern, text, re.MULTILINE | re.DOTALL)
    return m.group(0) if m else ""


def format_languages(files_json_str: str) -> str:
    try:
        data = json.loads(files_json_str)
        if isinstance(data, dict) and data:
            parts = [f"{k}: {v}" for k, v in sorted(data.items(), key=lambda kv: (-kv[1], kv[0]))]
            return ", ".join(parts)
    except Exception:
        pass
    return files_json_str or "Not stated"


def parse_tool_line(s1: str, tool_name: str) -> str:
    m = re.search(rf"^\s*{re.escape(tool_name)}\s+(.+?)\s*\(\d+(?:\.\d+)?s\)\s*$", s1, re.M)
    if m:
        return m.group(1).strip()
    return first_match(rf"^\s*{re.escape(tool_name)}\s+(.+)$", s1)


def parse_section6_tools(s6: str) -> dict[str, str]:
    """Extract per-tool blocks from SECTION 6 so users can inspect any tool without freezing Tkinter."""
    tools: dict[str, str] = {}
    if not s6:
        return tools
    pattern = re.compile(
        r"^#{20,}\r?\n(cdas_[a-zA-Z0-9_]+)\s+args=.*?\r?\n#{20,}\r?\n(.*?)(?=^#{20,}\r?\ncdas_[a-zA-Z0-9_]+\s+args=|\Z)",
        re.M | re.S,
    )
    for m in pattern.finditer(s6):
        tools[m.group(1)] = m.group(0).strip()
    return tools


SIDECAR_MAX_BYTES = 1024 * 1024  # a sidecar larger than this is not loaded into the text box
DEDE_EVIDENCE_MAX_BYTES = 64 * 1024 * 1024


def read_dede_evidence(report_path: Path, text: str) -> tuple[dict, str]:
    """Load the report-bound full DEDE payload; refuse paths outside this report's details folder."""
    match = re.search(r"^DEDE Discovery Evidence: (\S+) \(SHA-256 ([a-f0-9]{64})\)\.$", text, re.M)
    if not match:
        return {"status": "NOT_RECORDED", "path": None, "sha256": None}, "No full DEDE discovery payload is attached to this report."
    rel, expected = match.groups()
    try:
        details = report_path.with_name(report_path.stem + ".details").resolve()
        parts = re.split(r"[\\/]+", rel)
        if len(parts) != 2 or parts[0] != details.name or parts[1] != "dede-discovery.json" or os.path.isabs(rel):
            raise ValueError("the path is not the DEDE artifact for this report")
        target = (details / parts[1]).resolve()
        if details not in target.parents:
            raise ValueError("the path leaves this report's details folder")
        size = target.stat().st_size
        if size > DEDE_EVIDENCE_MAX_BYTES:
            return {"status": "TOO_LARGE", "path": rel, "sha256": expected, "bytes": size}, f"DEDE payload is {size} bytes, above the {DEDE_EVIDENCE_MAX_BYTES}-byte viewer limit. Open {target} directly."
        data = target.read_bytes()
        actual = hashlib.sha256(data).hexdigest()
        if actual != expected:
            return {"status": "DIGEST_MISMATCH", "path": rel, "sha256": expected, "observed_sha256": actual, "bytes": size}, "DEDE payload digest does not match the report."
        decoded = data.decode("utf-8")
        parsed = json.loads(decoded)
        if not isinstance(parsed, dict) or parsed.get("schema") not in ("cdas.cdas_report_dede_evidence.v1", "das.cdas_report_dede_evidence.v1"):
            raise ValueError("unsupported DEDE report payload schema")
        return {"status": "AVAILABLE", "path": rel, "sha256": expected, "bytes": size}, json.dumps(parsed, indent=2, ensure_ascii=False)
    except FileNotFoundError:
        return {"status": "MISSING", "path": rel, "sha256": expected}, f"DEDE payload sidecar is missing: {rel}"
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return {"status": "INVALID", "path": rel, "sha256": expected}, f"DEDE payload could not be loaded: {exc}"


def read_sidecar(report_path: Path, block: str) -> str:
    """A tool block in the full-results section may name a sidecar file ("sidecar: <report>.details/<tool>.txt") that holds the
    tool's whole result. Return the block followed by that file's text. The named path must be exactly <report>.details/<file>;
    anything else (".." or an absolute path or another folder) is refused and the block is returned with a note saying why."""
    m = re.search(r"^sidecar:[ \t]*(\S+)[ \t]*$", block, re.M)
    if not m:
        return block
    rel = m.group(1)
    try:
        details = report_path.with_name(report_path.stem + ".details")
        parts = [p for p in re.split(r"[\\/]+", rel) if p]
        if len(parts) != 2 or parts[0] != details.name or parts[1] in (".", "..") or os.path.isabs(rel):
            raise ValueError("the path is not inside the report's details folder")
        target = (details / parts[1]).resolve()
        if details.resolve() not in target.parents:
            raise ValueError("the path leaves the report's details folder")
        size = target.stat().st_size
        if size > SIDECAR_MAX_BYTES:
            # Too big to put in the text box without freezing the window: nothing is read, and the file is named so it can be opened directly.
            return (block + f"\n\n[Payload size ({size / 1048576:.2f} MiB) exceeds the {SIDECAR_MAX_BYTES // 1048576} MiB display limit. "
                    f"Open the file directly to inspect it: {rel}  (full path: {target})]")
        with open(target, "rb") as fh:
            data = fh.read(SIDECAR_MAX_BYTES)
        return block + "\n\n" + data.decode("utf-8", errors="replace")
    except FileNotFoundError:
        return block + "\n\n[sidecar not found: " + rel + "]"
    except (OSError, ValueError) as e:
        return block + "\n\n[sidecar could not be shown: " + str(e) + "]"


def status_token(line: str) -> str:
    if line == "Not stated" or not line.strip():
        return "Not stated"
    cleaned = re.sub(r"^TOOL ERROR:\s*", "", line.strip(), flags=re.I)
    words = cleaned.split()
    token = words[1] if len(words) > 1 and words[0].startswith("[") and words[0].endswith("]") else (words[0] if words else "Not stated")
    return token.rstrip(":,;") if token else "Not stated"


def parse_report(path: Path, text: str) -> dict:
    # Keep original artifact paths and source text when reading earlier reports.
    text = re.sub(r"^(\s*(?:-\s+)?)das_(?=[a-zA-Z0-9_]+\b)", r"\1cdas_", text, flags=re.M)
    text = re.sub(r"^DAS CODE REVIEW REPORT:", "CDAS CODE REVIEW REPORT:", text, flags=re.M | re.I)
    title = first_match(r"^CDAS CODE REVIEW REPORT:\s*(.+)$", text, path.stem)
    root = first_match(r"^Codebase root:\s*(.+)$", text)
    generated = first_match(r"^Generated:\s*(.+)$", text)
    # The report's section numbers have changed between versions, so sections are found by TITLE.
    # Current layout: 1 tool list, 2 source-located results, 3 key results, 4 not run, 5 full results.
    # Older layout:   0 scope, 1 tool list, 2 environment, 3 results, 4 key results, 5 not run, 6 full results.
    def by_title(*words: str) -> str:
        for n in range(0, 10):
            body = section(text, n)
            head = body.splitlines()[0].upper() if body else ""
            if body and all(w in head for w in words):
                return body
        return ""
    first_sec = re.search(r"^SECTION \d+\.", text, re.M)
    s0 = (text[:first_sec.start()] if first_sec else "") + by_title("SCOPE")
    s1 = by_title("TOOLS")
    s3 = by_title("SOURCE-LOCATED")
    s4 = by_title("KEY RESULTS")
    s5 = by_title("NOT RUN")
    s6 = by_title("FULL RESULTS")
    dede_evidence, dede_evidence_text = read_dede_evidence(path, text)
    s2 = by_title("ENVIRONMENT") or s4

    source_count = first_match(r"SECTION \d+\. SOURCE-LOCATED RESULTS \(([^)]*)\)", text, "count unavailable")
    inventory = parse_tool_line(s1, "cdas_inventory")
    python_analysis = parse_tool_line(s1, "cdas_analyze_python")
    env_plan = parse_tool_line(s1, "cdas_environment_plan")
    supply = first_match(r"cdas_supply_chain_review\s+([A-Z_]+)", s1)
    design = first_match(r"cdas_evaluate_design\s+([A-Z_]+)", s1)
    sandbox = first_match(r"cdas_sandbox_status\s+([A-Z_]+)", s1)
    build_line = parse_tool_line(s1, "cdas_build")
    test_line = parse_tool_line(s1, "cdas_test")
    build = status_token(build_line)
    tests = status_token(test_line)

    unique_match = re.search(r"SECTION \d+\. SOURCE-LOCATED RESULTS \((\d+) unique", text, re.I)
    unique_findings = unique_match.group(1) if unique_match else "0/unknown"

    # Parse language breakdown, endpoints, and C++/Python/dataflow metrics from Section 4
    files_by_lang_raw = first_match(r"^\s*files:\s*(\{[^\n]+\})\s+total=(\d+)", s4, "{}")
    total_files = first_match(r"^\s*files:\s*\{[^\n]+\}\s+total=(\d+)", s4, "?")
    lang_summary = format_languages(files_by_lang_raw)
    endpoints_discovered = first_match(r"endpoints discovered:\s*(\d+)", s4, "0")
    value_candidates = first_match(r"§34\.9 value candidates:\s*(\d+)", s4, "0")
    dataflow_flows = first_match(r"cdas_trace_dataflow\s+COMPLETED:\s*(\d+)\s+flows", s1, "0")
    py_files_count = first_match(r"cdas_analyze_python\s+COMPLETED:\s*(\d+)\s+Python files", s1, "0")
    py_structures_count = first_match(r"cdas_analyze_python\s+COMPLETED:\s*\d+\s+Python files,\s*(\d+)\s+structures", s1, "0")
    py_risky_calls = first_match(r"cdas_analyze_python\s+COMPLETED:.*?(\d+)\s+risky-call observations", s1, "0")
    cpp_findings_count = first_match(r"cdas\.source\.cpp-structure\s+\[[^\]]+\].*?findings=(\d+)", s4, "0")
    cpp_risky_obs = first_match(r"cdas\.source\.cpp-structure.*?(\d+)\s+risky-API observation", s4, "0")
    if cpp_findings_count == "0" and cpp_risky_obs not in ("0", "Not stated"):
        cpp_findings_count = cpp_risky_obs

    # Stage 15 container & command details from Section 2 / Section 4
    image_digest = first_match(r"image=(sha256:[0-9a-f]{64})", s2, "")
    if not image_digest:
        image_digest = first_match(r"image_digest:\s*(sha256:[0-9a-f]{64})", s4, "")
    recipe_hash = first_match(r"recipe=([0-9a-f]{64})", s2, "")
    stage15e_note = first_match(r"\[Stage 15e / container verification\]\s*(.+)$", s2, "")
    harness_note = first_match(r"\[CDAS test harness\]\s*(.+)$", s2, "")
    executed_cmds = re.findall(r"^\s*-\s*\[(build|test)\]\s*(.+)$", s2, re.M)
    follow_up_dirs = re.findall(r"^\s*-\s*\[reviewer follow_up_direction\]\s*(.+)$", s2, re.M)
    interpretation_text = first_match(r"^\s*CDAS interpreted test results:\s*(\{[^\r\n]*\})\s*$", s2, "")
    test_interpretation_status = "MISSING_MANIFEST_REFERENCE"
    test_execution_complete = None
    interpreted_test_results = []
    if interpretation_text:
        try:
            interpretation = json.loads(interpretation_text)
            test_interpretation_status = interpretation.get("status", "UNAVAILABLE")
            test_execution_complete = interpretation.get("execution_complete") if isinstance(interpretation.get("execution_complete"), bool) else None
            interpreted_test_results = interpretation.get("results", []) if isinstance(interpretation.get("results", []), list) else []
        except (ValueError, TypeError):
            test_interpretation_status = "UNAVAILABLE"

    inventory_blockers = first_match(
        r"cdas_inventory\s+COMPLETED:.*?inventory gate clean=false\s+\((\d+) blockers\)", s1
    )
    if inventory_blockers == "Not stated":
        inventory_blockers = first_match(
            r"inventory gate clean=false\s*\((\d+) blockers\)", s1
        )

    excluded = []
    if "Excluded:" in s0:
        after = s0.split("Excluded:", 1)[1]
        for line in after.splitlines():
            if line.startswith("  - "):
                excluded.append(line[4:].strip())
            elif excluded and line.strip() and not line.startswith(" "):
                break

    missing_configs = []
    for config in (".cdas/sandbox.json", ".cdas/adversary.json"):
        if re.search(re.escape(config) + r".{0,35}(?:MISSING|not found)", s1 + "\n" + s2, re.I):
            missing_configs.append(config)
    if not missing_configs and re.search(r"\.cdas/adversary\.json:\s*MISSING", s2, re.I):
        missing_configs.append(".cdas/adversary.json")

    # Count tool statuses from the compact per-tool summary, not the full raw evidence.
    tool_counts = {}
    for line in s1.splitlines():
        m = re.match(r"^\s*(cdas_[a-zA-Z0-9_]+)\s+(.+?)\s*$", line)
        if not m:
            continue
        _tool, result = m.groups()
        status = result.split()[0].rstrip(":,;")
        tool_counts[status] = tool_counts.get(status, 0) + 1

    # Pull finding IDs and counts from Section 3.
    finding_counts = []
    in_counts = False
    for line in s3.splitlines():
        if line.strip() == "Counts by id:":
            in_counts = True
            continue
        if in_counts:
            if not line.strip():
                if finding_counts:
                    break
                continue
            m = re.match(r"\s{2}([A-Za-z0-9_.-]+)\s+(\d+)\s+(.*)$", line)
            if m:
                finding_counts.append((m.group(1), int(m.group(2)), m.group(3).strip()))
            elif finding_counts:
                break

    # Top-priority items are deliberately caveats/gaps first, plus Stage 15 container build/test results
    # and language-specific observations across C#, TS/Node, Python, and C/C++.
    priorities = []
    if executed_cmds or stage15e_note:
        cmd_summary = "; ".join(f"[{kind}] {desc}" for kind, desc in executed_cmds[:6])
        if stage15e_note:
            cmd_summary = (cmd_summary + " | " if cmd_summary else "") + stage15e_note
        if build == "EXECUTED":
            priorities.append(("INFO", "Successful build", build_line))
        elif build == "EXECUTION_FAILED":
            priorities.append(("HIGH", "Build process failed", build_line))
        verdicts = []
        missing_verdict = False
        for item in interpreted_test_results:
            host = item.get("hostResults", {}) if isinstance(item, dict) else {}
            value = host.get("value", {}) if isinstance(host, dict) else {}
            if isinstance(host, dict) and host.get("status") == "available" and isinstance(value, dict) and isinstance(value.get("verdict"), str):
                verdicts.append(value["verdict"])
            else:
                missing_verdict = True
        if "assertion-failure" in verdicts:
            priorities.append(("HIGH", "Failed tests", "CDAS interpreted test results: " + ", ".join(verdicts) + "."))
        if "process-failure" in verdicts:
            priorities.append(("HIGH", "Test process failure", "CDAS interpreted test results: " + ", ".join(verdicts) + "."))
        if "execution-incomplete" in verdicts:
            priorities.append(("MEDIUM", "Test execution was incomplete", "CDAS interpreted test results: " + ", ".join(verdicts) + "."))
        if any(v not in ("passing-tests", "passing-checks", "assertion-failure", "process-failure", "execution-incomplete") for v in verdicts):
            priorities.append(("MEDIUM", "Incomplete test verification", "CDAS interpreted test results: " + ", ".join(verdicts) + "."))
        elif verdicts and all(v in ("passing-tests", "passing-checks") for v in verdicts):
            priorities.append(("INFO", "Successful test execution", "CDAS interpreted test results: " + ", ".join(verdicts) + "."))
        if not verdicts or missing_verdict:
            priorities.append(("MEDIUM", "Test verdict verification is incomplete",
                               f"Interpreted verdict unavailable ({test_interpretation_status}); separately recorded execution status is {tests}."))
        if test_execution_complete is False:
            priorities.append(("MEDIUM", "Test execution was incomplete", "The interpreted test verdicts above are preserved; the run manifest separately records incomplete execution."))
    elif tests not in ("Not stated", "NOT", "COMPLETED", "PASS", "EXECUTED"):
        priorities.append(("HIGH", f"Build/test: {test_line}",
                           "The build/test run did not pass; open Key tool results (cdas_test) for the failing command and its error output."))
    elif build == "NOT_PERFORMED" or tests == "NOT_PERFORMED":
        priorities.append(("HIGH", "Build/test execution was not performed",
                           "The report cites unavailable verified containment; do not interpret this as a passing build or test suite."))

    if harness_note or follow_up_dirs:
        detail = f"Harness: {harness_note}. " if harness_note else ""
        if follow_up_dirs:
            detail += "Reviewer direction: " + follow_up_dirs[0]
        priorities.append(("MEDIUM", "Missing/placeholder scripts.test handled via CDAS test harness", detail.strip()))

    if "UNVERIFIED" in text[:1800] or "UNVERIFIED" in s1:
        priorities.append(("HIGH", "Stage 11 scanner catalog verification is incomplete",
                           "Stage 11 scanner results are UNVERIFIED pending the approved pinned scanner image and Docker end-to-end validation."))
    if supply == "NOT_READY":
        priorities.append(("HIGH", "Supply-chain review: NOT_READY",
                           "Open the supply-chain section in Key tool results or Full report for the toolchain advisory finding and gate evidence."))
    if unique_findings not in ("0", "0/unknown"):
        rule_preview = ", ".join(f"{rid} ({cnt})" for rid, cnt, _ in finding_counts[:5])
        priorities.append(("HIGH", f"{unique_findings} unique source-located results",
                           f"Rules: {rule_preview}. Inspect the Findings view and original evidence."))
    if cpp_findings_count not in ("0", "Not stated"):
        priorities.append(("HIGH", f"C/C++ structure & risky-API analysis: {cpp_findings_count} observations (INCONCLUSIVE)",
                           f"cdas.source.cpp-structure recorded {cpp_findings_count} C/C++ observations in key results and full tool results, plus {inventory_blockers} inventory blockers (header language / compile_commands.json)."))
    if int(py_files_count) > 0 and py_files_count.isdigit():
        priorities.append(("MEDIUM", f"Python AST analysis (cdas_analyze_python): {py_files_count} files, {py_structures_count} structures, {py_risky_calls} risky-call observations",
                           "Tree-sitter Python 0.25.0 syntax/structure extraction completed; see Key tool results and Full tool results."))
    if sandbox == "UNAVAILABLE" or missing_configs:
        details = "Active HTTP service adversary tools require .cdas/sandbox.json and .cdas/adversary.json."
        if missing_configs:
            details += " Missing: " + ", ".join(missing_configs) + "."
        priorities.append(("MEDIUM", "Active HTTP service adversary coverage is NOT_PERFORMED", details))
    if excluded:
        priorities.append(("MEDIUM", f"{len(excluded)} exclusion(s) from reviewed snapshot",
                           "All report digests describe the reduced tree, not the original repository. Excluded artifacts are not covered by this report."))
    if design == "FAIL":
        priorities.append(("HIGH", "Design evaluation: FAIL",
                           "The report identifies unhandled critical failure paths; review Key tool results (cdas_evaluate_design)."))
    elif design == "NEEDS_SPECIFICATION":
        priorities.append(("MEDIUM", "Design evaluation: NEEDS_SPECIFICATION",
                           "Expected outcomes and/or entry-module information are missing, so some design checks were not performed."))

    if not priorities:
        priorities.append(("INFO", "No priority flags parsed",
                           "Open the full report and verify the summary manually."))

    return {
        "path": path, "text": text, "title": title, "root": root, "generated": generated,
        "source_count": source_count, "unique_findings": unique_findings,
        "lang_summary": lang_summary, "total_files": total_files,
        "endpoints_discovered": endpoints_discovered, "value_candidates": value_candidates,
        "dataflow_flows": dataflow_flows,
        "py_files_count": py_files_count, "py_structures_count": py_structures_count, "py_risky_calls": py_risky_calls,
        "cpp_findings_count": cpp_findings_count,
        "env_plan": env_plan, "image_digest": image_digest, "recipe_hash": recipe_hash,
        "stage15e_note": stage15e_note, "harness_note": harness_note,
        "executed_cmds": executed_cmds, "follow_up_dirs": follow_up_dirs,
        "inventory": inventory, "python_analysis": python_analysis, "inventory_blockers": inventory_blockers,
        "supply": supply, "design": design, "sandbox": sandbox,
        "build": build, "tests": tests, "build_line": build_line, "test_line": test_line,
        "test_interpretation_status": test_interpretation_status, "test_execution_complete": test_execution_complete,
        "interpreted_test_results": interpreted_test_results,
        "excluded": excluded, "missing_configs": missing_configs,
        "tool_counts": tool_counts, "finding_counts": finding_counts, "priorities": priorities,
        "section0": s0, "section1": s1, "section2": s2, "section3": s3,
        "section4": s4, "section5": s5, "section6": s6,
        "sec6_tools": parse_section6_tools(s6),
        "dede_discovery_evidence": dede_evidence,
        "dede_discovery_evidence_text": dede_evidence_text,
    }


def to_summary_dict(d: dict) -> dict:
    """Convert parsed report dict to a JSON-serializable summary for MCP tool consumption."""
    return {
        "path": str(d["path"].resolve()),
        "title": d["title"],
        "codebase_root": d["root"],
        "generated": d["generated"],
        "total_files": d["total_files"],
        "language_breakdown": d["lang_summary"],
        "unique_findings": d["unique_findings"],
        "cpp_structure_observations": d["cpp_findings_count"],
        "python_analysis": {
            "files": d["py_files_count"],
            "structures": d["py_structures_count"],
            "risky_call_observations": d["py_risky_calls"],
        },
        "endpoints_discovered": d["endpoints_discovered"],
        "dataflow_flows": d["dataflow_flows"],
        "value_candidates": d["value_candidates"],
        "inventory_blockers": d["inventory_blockers"],
        "stage15": {
            "environment_plan": d["env_plan"],
            "build_status": d["build"],
            "build_summary": d["build_line"],
            "test_status": d["tests"],
            "test_summary": d["test_line"],
            "test_interpretation_status": d["test_interpretation_status"],
            "test_execution_complete": d["test_execution_complete"],
            "interpreted_test_results": d["interpreted_test_results"],
            "image_digest": d["image_digest"] or None,
            "recipe_hash": d["recipe_hash"] or None,
            "executed_commands": [{"phase": k, "detail": v} for k, v in d["executed_cmds"]],
            "test_harness": d["harness_note"] or None,
            "stage15e_verification": d["stage15e_note"] or None,
            "follow_up_directions": d["follow_up_dirs"],
        },
        "supply_chain_status": d["supply"],
        "design_evaluation_status": d["design"],
        "sandbox_status": d["sandbox"],
        "excluded_artifacts": d["excluded"],
        "missing_configs": d["missing_configs"],
        "tool_status_counts": d["tool_counts"],
        "finding_counts_by_rule": [
            {"rule_id": rid, "count": cnt, "sample_message": msg}
            for rid, cnt, msg in d["finding_counts"]
        ],
        "priorities": [
            {"level": lvl, "title": ttl, "detail": dtl}
            for lvl, ttl, dtl in d["priorities"]
        ],
        "section6_tools": list(d["sec6_tools"].keys()),
        "dede_discovery_evidence": d["dede_discovery_evidence"],
    }


def rag_level(block: str, page_name: str) -> str:
    """Conservative presentation grouping; preserves the report's own statuses."""
    upper = block.upper()
    if any(token in upper for token in (
        "TOOL ERROR", "NOT_READY", "STATUS FAIL", " FAIL ", "GATE FAILED",
        "TOOLCHAIN_VULNERABLE", "UNTRUSTED", "INTEGRITY_FAILURE",
        "STATICALLY_CONFIRMED", "EXECUTION_FAILED", "EXIT_CODE=1",
    )):
        return "RED"
    if any(token in upper for token in (
        "NOT_PERFORMED", "NEEDS_SPECIFICATION", "UNVERIFIED", "INCONCLUSIVE",
        "UNRESOLVED", "UNAVAILABLE", "MISSING", "LIMIT_EXCEEDED",
        "CONTAINMENT_UNAVAILABLE", "WINDOWS_CONTAINMENT_UNAVAILABLE",
        "REFUSED", "EXCLUDED", "OBSERVATION", "NOT INVOKED", "NOT_APPLICABLE",
    )):
        return "AMBER"
    if any(token in upper for token in (
        "EXECUTED", "EXIT_CODE=0", "PASS", "COMPLETED", "CLEAN=TRUE", "READY_FOR_REVIEW",
    )):
        return "GREEN"
    return "AMBER" if page_name in ("Scope & exclusions", "Runtime & sandbox") else "AMBER"


def rag_blocks(text: str, page_name: str = "") -> list[str]:
    """Split report sections into meaningful tool/finding records with their continuation evidence."""
    if not text.strip():
        return []

    # Section 4 ("Key tool results"): split by top-level tool headers so sub-bullets stay grouped with their tool.
    if page_name == "Key tool results":
        lines = text.splitlines()
        blocks = []
        current: list[str] = []
        current_tool = ""
        tool_hdr_re = re.compile(r"^(cdas_[a-zA-Z0-9_]+)(?:\b|:)")
        sub_hdr_re = re.compile(
            r"^  (files:|endpoints discovered:|§34\.9 value candidates:|inventory gate:|analyses:|"
            r"readiness criteria:|gates:|scanners:|vulnerabilities |secrets |workflow alerts |"
            r"toolchain advisory findings|analysis inventory:|analysis findings|evaluation blockers:|"
            r"evaluation gaps:|limitations:|hard gates:|failure paths:|"
            r"\* unit |\* command:|\* test_harness:|\* follow_up_direction:|structures by kind:)"
        )
        for line in lines:
            if line.startswith("====") or line.startswith("SECTION "):
                continue
            tm = tool_hdr_re.match(line)
            if tm:
                if current:
                    blocks.append("\n".join(current).strip())
                current_tool = tm.group(1)
                current = [line]
            elif sub_hdr_re.match(line) and len(current) > 6:
                blocks.append("\n".join(current).strip())
                current = [f"[{current_tool}] {line.strip()}"]
            else:
                current.append(line)
        if current:
            blocks.append("\n".join(current).strip())
        return [b for b in blocks if b]

    # Section 3 ("Findings"): support both CDAS-* rule IDs and lowercase language rule IDs (e.g. python.file-access).
    lines = text.splitlines()
    blocks = []
    current = []
    start_re = re.compile(
        r"^(?:\s*cdas_[A-Za-z0-9_]+\s{2,}|\s*\*\s+|"
        r"\s*[A-Za-z0-9_.-]+\s+\(\d+\)\s*$|"
        r"\s*Excluded:|\s*-\s+\[(?:build|test|Stage 15e|CDAS test harness|reviewer|build reason|test reason)|"
        r"\s*SECTION\s+\d+\.)"
    )
    for line in lines:
        if re.match(r"^[-=]{20,}$", line.strip()):
            continue
        if start_re.match(line) and current:
            block = "\n".join(current).strip()
            if block:
                blocks.append(block)
            current = [line]
        else:
            current.append(line)
    if current:
        block = "\n".join(current).strip()
        if block:
            blocks.append(block)
    return [b for b in blocks if b.strip()]


def build_test_card_status(d: dict) -> tuple[str, str, str]:
    """Return (value_text, color, subtitle) for the Build / Test card."""
    verdicts = []
    for item in d.get("interpreted_test_results", []):
        host = item.get("hostResults", {}) if isinstance(item, dict) else {}
        value = host.get("value", {}) if isinstance(host, dict) else {}
        if isinstance(host, dict) and host.get("status") == "available" and isinstance(value, dict) and isinstance(value.get("verdict"), str):
            verdicts.append(value["verdict"])
    if "assertion-failure" in verdicts:
        return (f'{d["build"]} / {d["tests"]}', RED, "CDAS interpreted the test summary as failed tests.")
    if "process-failure" in verdicts:
        return (f'{d["build"]} / {d["tests"]}', RED, "CDAS interpreted the test action as a process failure.")
    if d["build"] == "EXECUTION_FAILED" or d["tests"] == "EXECUTION_FAILED":
        return (f'{d["build"]} / {d["tests"]}', RED, "CDAS recorded an execution failure; the test verdict is shown separately when available.")
    if verdicts and all(v in ("passing-tests", "passing-checks") for v in verdicts) and d["build"] in ("EXECUTED", "Not stated"):
        return (f'{d["build"]} / {d["tests"]}', GREEN, "Tests passed according to the recorded CDAS interpretation.")
    if "NOT_PERFORMED" in (d["build"], d["tests"]):
        return (f'{d["build"]} / {d["tests"]}', AMBER, "Build/test execution was not performed; this is not a passing build or test suite.")
    return (f'{d["build"]} / {d["tests"]}', AMBER, f'Test verdict verification is incomplete ({d["test_interpretation_status"]}); execution status is preserved.')


if ttk is not None and tk is not None:
    class ReportTab(ttk.Frame):
        def __init__(self, master, data):
            super().__init__(master, padding=12)
            self.data = data
            self._build()

        def _card(self, parent, label, value, color=INK, sub=None):
            frame = tk.Frame(parent, bg=CARD_BG, highlightbackground=BORDER, highlightthickness=1)
            tk.Label(frame, text=label.upper(), bg=CARD_BG, fg=MUTED,
                     font=("Segoe UI", 8, "bold")).pack(anchor="w", padx=12, pady=(10, 2))
            tk.Label(frame, text=str(value), bg=CARD_BG, fg=color,
                     font=("Segoe UI", 12, "bold"), wraplength=240,
                     justify="left", anchor="w").pack(anchor="w", padx=12, fill="x")
            if sub:
                tk.Label(frame, text=sub, bg=CARD_BG, fg=MUTED,
                         font=("Segoe UI", 8), wraplength=230, justify="left").pack(anchor="w", padx=12, pady=(2, 10))
            else:
                tk.Frame(frame, bg=CARD_BG, height=10).pack()
            return frame

        def _build(self):
            d = self.data
            self.configure(style="Main.TFrame")

            top = tk.Frame(self, bg=APP_BG)
            top.pack(fill="x", pady=(0, 8))
            tk.Label(top, text=d["title"], bg=APP_BG, fg=INK,
                     font=("Segoe UI", 18, "bold")).pack(anchor="w")
            tk.Label(top, text=f'{d["root"]}   •   Files ({d["total_files"]}): {d["lang_summary"]}',
                     bg=APP_BG, fg=MUTED, font=("Consolas", 9), anchor="w").pack(anchor="w", pady=(2, 0))
            tk.Label(top, text="Generated: " + d["generated"], bg=APP_BG, fg=MUTED,
                     font=("Segoe UI", 8), anchor="w").pack(anchor="w", pady=(2, 0))

            self.page_bar = tk.Frame(self, bg="#e8edf4", highlightbackground=BORDER,
                                     highlightthickness=1)
            self.page_bar.pack(fill="x", pady=(0, 8))

            self.page_names = [
                "Overview", "Scope & exclusions", "Tool results",
                "Runtime & sandbox", "Findings", "Key tool results",
                "Tools not run", "Full tool results", "DEDE Discovery Evidence", "Full report"
            ]
            self.page_buttons = {}
            for name in self.page_names:
                b = tk.Button(
                    self.page_bar, text=name, relief="flat", bd=0, padx=11, pady=9,
                    bg="#e8edf4", fg=INK, activebackground="#cbdcf5",
                    font=("Segoe UI", 9), cursor="hand2",
                    command=lambda n=name: self.show_page(n)
                )
                b.pack(side="left", padx=2, pady=2)
                self.page_buttons[name] = b

            self.page_host = tk.Frame(self, bg=CARD_BG, highlightbackground=BORDER,
                                      highlightthickness=1)
            self.page_host.pack(fill="both", expand=True)

            self.page_content = None
            self.query = tk.StringVar()
            self._last_search_end = 0
            self.show_page("Overview")

        def _render_overview(self):
            d = self.data
            page = tk.Frame(self.page_host, bg=APP_BG, padx=14, pady=12)
            page.pack(fill="both", expand=True)

            cards = tk.Frame(page, bg=APP_BG)
            cards.pack(fill="x", pady=(0, 10))

            bt_val, bt_col, bt_sub = build_test_card_status(d)

            sec3_cnt = d["unique_findings"]
            cpp_cnt = d["cpp_findings_count"]
            if sec3_cnt == "0" and cpp_cnt not in ("0", "Not stated"):
                findings_val = f"0 source / {cpp_cnt} C++"
                findings_col = AMBER
                findings_sub = f"{cpp_cnt} C++ structure obs, {d['inventory_blockers']} inv blockers"
            else:
                findings_val = sec3_cnt
                findings_col = RED if sec3_cnt not in ("0", "0/unknown") else GREEN
                findings_sub = f"source-located unique ({d['inventory_blockers']} inv blockers)"

            lang_sub_parts = [f"Endpoints: {d['endpoints_discovered']}"]
            if d["dataflow_flows"] not in ("0", "Not stated"):
                lang_sub_parts.append(f"Flows: {d['dataflow_flows']}")
            if d["py_structures_count"] not in ("0", "Not stated"):
                lang_sub_parts.append(f"Py AST: {d['py_structures_count']}")
            if d["value_candidates"] not in ("0", "Not stated"):
                lang_sub_parts.append(f"§34.9: {d['value_candidates']}")

            card_data = [
                ("Languages & files", f"{d['total_files']} files",
                 BLUE, f"{d['lang_summary']} ({', '.join(lang_sub_parts)})"),
                ("Source results", findings_val, findings_col, findings_sub),
                ("Build / test (Stage 15)", bt_val, bt_col, bt_sub),
                ("Design / Supply chain", f'{d["design"]} / {d["supply"]}',
                 RED if "FAIL" in d["design"] or d["supply"] == "NOT_READY" else AMBER,
                 "Stage 13 design / Stage 11 supply chain"),
                ("HTTP adversary sandbox", d["sandbox"],
                 AMBER if d["sandbox"] == "UNAVAILABLE" else GREEN,
                 "Requires .cdas/sandbox.json + adversary.json"),
            ]
            for i, item in enumerate(card_data):
                card = self._card(cards, *item)
                card.grid(row=0, column=i, sticky="nsew", padx=(0 if i == 0 else 7, 0))
                cards.grid_columnconfigure(i, weight=1, uniform="cards")

            priority_box = tk.LabelFrame(page, text=" PRIORITY SUMMARY — READ FIRST ",
                                         bg=APP_BG, fg=INK, font=("Segoe UI", 10, "bold"),
                                         padx=10, pady=8)
            priority_box.pack(fill="both", expand=True, anchor="n")
            for level, title, detail in d["priorities"]:
                color = RED if level == "HIGH" else AMBER if level == "MEDIUM" else BLUE
                row = tk.Frame(priority_box, bg=APP_BG)
                row.pack(fill="x", pady=4)
                tk.Label(row, text=level, bg=color, fg="white", width=8,
                         font=("Segoe UI", 8, "bold"), padx=4, pady=4).pack(side="left", anchor="n")
                textcol = tk.Frame(row, bg=APP_BG)
                textcol.pack(side="left", fill="x", expand=True, padx=(9, 0))
                tk.Label(textcol, text=title, bg=APP_BG, fg=INK,
                         font=("Segoe UI", 10, "bold"), anchor="w").pack(fill="x")
                tk.Label(textcol, text=detail, bg=APP_BG, fg=MUTED,
                         font=("Segoe UI", 9), anchor="w", justify="left",
                         wraplength=1250).pack(fill="x")

            if d["excluded"]:
                ex = tk.LabelFrame(page, text=" EXCLUDED FROM THIS REVIEWED SNAPSHOT ",
                                   bg=APP_BG, fg=AMBER, font=("Segoe UI", 9, "bold"),
                                   padx=8, pady=5)
                ex.pack(fill="x", pady=(8, 0))
                for item in d["excluded"]:
                    tk.Label(ex, text="• " + item, bg=APP_BG, fg=INK,
                             font=("Segoe UI", 8), anchor="w", justify="left",
                             wraplength=1300).pack(fill="x", anchor="w")

        def _render_sec6_viewer(self, page: tk.Frame):
            d = self.data
            sec6_tools = d["sec6_tools"]
            bar = tk.Frame(page, bg=APP_BG, padx=12, pady=6)
            bar.pack(fill="x")
            tk.Label(bar, text="Select tool output:", bg=APP_BG, fg=INK,
                     font=("Segoe UI", 9, "bold")).pack(side="left")
            tool_names = list(sec6_tools.keys()) or ["(none)"]
            selected = tk.StringVar(value=tool_names[0])
            combo = ttk.Combobox(bar, textvariable=selected, values=tool_names, state="readonly", width=34)
            combo.pack(side="left", padx=8)

            text_widget = ScrolledText(
                page, wrap="word", font=("Consolas", 9), bg=CARD_BG, fg=INK,
                relief="flat", borderwidth=0, padx=12, pady=10
            )
            text_widget.pack(fill="both", expand=True, padx=10, pady=(0, 10))
            text_widget.tag_configure("match", background="#ffe066", foreground=INK)
            self.page_content = text_widget

            def load_selected(*_args):
                tname = selected.get()
                raw = sec6_tools.get(tname, d["section6"] or "The full-results section was not found in this report.")
                raw = read_sidecar(d["path"], raw)
                text_widget.configure(state="normal")
                text_widget.delete("1.0", "end")
                text_widget.insert("1.0", raw)
                text_widget.configure(state="disabled")

            combo.bind("<<ComboboxSelected>>", load_selected)
            load_selected()

        def _render_full_report(self, page: tk.Frame, content: str):
            text_widget = ScrolledText(
                page, wrap="word", font=("Consolas", 9), bg=CARD_BG, fg=INK,
                relief="flat", borderwidth=0, padx=12, pady=10
            )
            text_widget.pack(fill="both", expand=True, padx=10, pady=(0, 10))
            text_widget.tag_configure("match", background="#ffe066", foreground=INK)
            text_widget.insert("1.0", content)
            text_widget.configure(state="disabled")
            self.page_content = text_widget

        def show_page(self, name):
            d = self.data
            self.page_content = None
            for child in self.page_host.winfo_children():
                child.destroy()
            for page_name, button in self.page_buttons.items():
                button.configure(
                    bg="#cbdcf5" if page_name == name else "#e8edf4",
                    font=("Segoe UI", 9, "bold" if page_name == name else "normal")
                )

            if name == "Overview":
                self._render_overview()
                return

            pages = {
                "Scope & exclusions": self._scope_text(),
                "Tool results": d["section1"] or "Tool results section was not found.",
                "Runtime & sandbox": d["section2"] or "Runtime section was not found.",
                "Findings": self._findings_text(),
                "Key tool results": d["section4"] or "Key tool results section was not found.",
                "Tools not run": d["section5"] or "The tools-not-run section was not found in this report.",
                "Full tool results": d["section6"] or "The full-results section was not found in this report.",
                "DEDE Discovery Evidence": d["dede_discovery_evidence_text"],
                "Full report": d["text"],
            }
            content = pages[name]
            page = tk.Frame(self.page_host, bg=APP_BG)
            page.pack(fill="both", expand=True)

            toolbar = tk.Frame(page, bg=APP_BG, padx=12, pady=9)
            toolbar.pack(fill="x")
            tk.Label(toolbar, text=name, bg=APP_BG, fg=INK,
                     font=("Segoe UI", 13, "bold")).pack(side="left")
            tk.Label(toolbar, text="Search full report:", bg=APP_BG, fg=MUTED,
                     font=("Segoe UI", 9)).pack(side="left", padx=(22, 5))
            entry = ttk.Entry(toolbar, textvariable=self.query, width=32)
            entry.pack(side="left")
            ttk.Button(toolbar, text="Find next", command=self.find_next).pack(side="left", padx=5)
            ttk.Button(toolbar, text="Clear", command=self.clear_search).pack(side="left")
            self.hit_label = tk.Label(toolbar, text="", bg=APP_BG, fg=MUTED)
            self.hit_label.pack(side="left", padx=8)
            entry.bind("<Return>", lambda _event: self.find_next())

            if name == "Full tool results":
                self._render_sec6_viewer(page)
                return

            if name in ("Full report", "Tools not run"):
                self._render_full_report(page, content)
                return

            # Each section is triaged into red/amber/green lanes.
            buckets = {"RED": [], "AMBER": [], "GREEN": []}
            for block in rag_blocks(content, name):
                buckets[rag_level(block, name)].append(block)

            palette = {
                "RED": (RED, "#fff1f0", "RED — failures / blockers / confirmed patterns"),
                "AMBER": (AMBER, "#fff8e6", "AMBER — incomplete / unresolved / observations"),
                "GREEN": (GREEN, "#edf9f1", "GREEN — completed / passed / exit 0"),
            }
            lane_container = tk.Frame(page, bg=APP_BG)
            lane_container.pack(fill="both", expand=True, padx=10, pady=(0, 10))
            lane_container.grid_rowconfigure(0, weight=1)
            for col in range(3):
                lane_container.grid_columnconfigure(col, weight=1, uniform="rag")

            for col, level in enumerate(("RED", "AMBER", "GREEN")):
                color, tint, heading = palette[level]
                lane = tk.Frame(lane_container, bg=CARD_BG,
                                highlightbackground=color, highlightthickness=1)
                lane.grid(row=0, column=col, sticky="nsew", padx=(0 if col == 0 else 7, 0))
                banner = tk.Frame(lane, bg=color, padx=10, pady=9)
                banner.pack(fill="x")
                tk.Label(banner, text=heading, bg=color, fg="white",
                         font=("Segoe UI", 9, "bold"), anchor="w",
                         wraplength=400, justify="left").pack(fill="x")
                tk.Label(lane, text=f'{len(buckets[level])} items', bg=tint, fg=color,
                         font=("Segoe UI", 9, "bold"), anchor="w", padx=10, pady=5).pack(fill="x")
                body = ScrolledText(
                    lane, wrap="word", font=("Consolas", 9), bg=CARD_BG, fg=INK,
                    relief="flat", borderwidth=0, padx=9, pady=8
                )
                body.pack(fill="both", expand=True)
                if buckets[level]:
                    for block in buckets[level]:
                        body.insert("end", block + "\n\n" + ("─" * 28) + "\n\n")
                else:
                    body.insert("1.0", "No items classified in this category.")
                body.configure(state="disabled")

        def find_next(self):
            term = self.query.get().strip()
            if not term:
                self.hit_label.configure(text="Enter a search term")
                return
            full = self.data["text"]
            current = getattr(self, "_last_search_end", 0)
            idx = full.lower().find(term.lower(), current)
            if idx < 0:
                idx = full.lower().find(term.lower())
            if idx < 0:
                self.hit_label.configure(text="No match in full report")
                return
            self._last_search_end = idx + len(term)
            if self.page_content is None:
                self.show_page("Full report")
            if self.page_content and self.page_content.winfo_exists():
                start = f"1.0+{idx}c"
                end = f"{start}+{len(term)}c"
                self.page_content.configure(state="normal")
                self.page_content.tag_remove("match", "1.0", "end")
                self.page_content.tag_add("match", start, end)
                self.page_content.mark_set("insert", end)
                self.page_content.see(start)
                self.page_content.configure(state="disabled")
            line = full[:idx].count("\n") + 1
            self.hit_label.configure(text=f"Found at line {line}")

        def clear_search(self):
            self.query.set("")
            self._last_search_end = 0
            if hasattr(self, "hit_label") and self.hit_label.winfo_exists():
                self.hit_label.configure(text="")
            if self.page_content and self.page_content.winfo_exists():
                self.page_content.configure(state="normal")
                self.page_content.tag_remove("match", "1.0", "end")
                self.page_content.configure(state="disabled")

        def _scope_text(self):
            d = self.data
            parts = [d["section0"] or "Scope section was not found."]
            if d["excluded"]:
                parts.append("\nEXCLUDED ARTIFACTS\n" + "\n".join("• " + item for item in d["excluded"]))
            return "\n\n".join(parts)

        def _findings_text(self):
            d = self.data
            base = d["section3"] or "Source-located findings section was not found."
            extra = []
            if d["cpp_findings_count"] not in ("0", "Not stated"):
                extra.append(
                    f"C/C++ STRUCTURE & RISKY-API OBSERVATIONS (from key results and full tool results cdas.source.cpp-structure)\n"
                    f"  cdas.source.cpp-structure [INCONCLUSIVE] findings={d['cpp_findings_count']} "
                    f"(see 'Key tool results' and 'Full tool results' -> cdas_supply_chain_review / cdas_inventory for full itemization)"
                )
            if d["executed_cmds"]:
                stage15 = [f"* {title}: {detail}" for level, title, detail in d["priorities"]
                           if title in ("Failed tests", "Test process failure", "Build process failed", "Incomplete test verification", "Test verdict verification is incomplete")]
                if stage15:
                    extra.append("STAGE 15 BUILD / TEST INTERPRETATION\n" + "\n".join(stage15))
            if extra:
                return base + "\n\n" + "\n\n".join(extra)
            return base

    class App(tk.Tk):
        def __init__(self, files):
            super().__init__()
            self.title("CDAS Code Review Reports")
            self.geometry("1450x950")
            self.minsize(1050, 720)
            self.configure(bg=APP_BG)

            style = ttk.Style(self)
            try:
                style.theme_use("clam")
            except tk.TclError:
                pass
            style.configure("TNotebook", background=APP_BG, borderwidth=0)
            style.configure("TNotebook.Tab", padding=(15, 8), font=("Segoe UI", 10, "bold"))
            style.configure("Main.TFrame", background=APP_BG)
            style.configure("TButton", padding=(8, 4))

            top = tk.Frame(self, bg=INK, padx=16, pady=10)
            top.pack(fill="x")
            tk.Label(top, text="CDAS REVIEW DASHBOARD", bg=INK, fg="white",
                     font=("Segoe UI", 16, "bold")).pack(side="left")
            tk.Label(top, text="Priority caveats & Stage 15 execution • C# / TS / Python / C++ • full evidence searchable",
                     bg=INK, fg="#d7dfec", font=("Segoe UI", 9)).pack(side="left", padx=18)
            ttk.Button(top, text="Add report…", command=self.add_report).pack(side="right")

            self.notebook = ttk.Notebook(self)
            self.notebook.pack(fill="both", expand=True, padx=8, pady=8)
            self.tabs = {}
            self.load_files(files)

        def load_files(self, files):
            loaded = 0
            for path in files:
                path = Path(path)
                if not path.exists() or path.suffix.lower() != ".txt":
                    continue
                try:
                    data = parse_report(path, read_report(path))
                except Exception as exc:
                    messagebox.showerror("Could not read report", f"{path}\n\n{exc}")
                    continue
                tab = ReportTab(self.notebook, data)
                self.notebook.add(tab, text=data["title"])
                self.tabs[str(path.resolve())] = tab
                loaded += 1
            if loaded == 0:
                messagebox.showwarning(
                    "No reports loaded",
                    "Pass report paths as arguments, place cdas-report-*.txt in the report directory, or use Add report…"
                )

        def add_report(self):
            names = filedialog.askopenfilenames(
                title="Select CDAS text reports",
                filetypes=[("Text reports", "*.txt"), ("All files", "*.*")]
            )
            if names:
                self.load_files(names)


class ConfigError(Exception):
    pass


def load_config(config_arg: str | None = None, env: dict[str, str] | None = None) -> dict | None:
    if env is None:
        env = os.environ  # type: ignore[assignment]
    path: str | None = None
    if config_arg is not None:
        if config_arg.startswith("--") or not config_arg.strip():
            raise ConfigError("--config requires a file path")
        path = config_arg
    elif env and "CDAS_CONFIG" in env:
        path = env["CDAS_CONFIG"]

    if path is None:
        return None

    if not os.path.isabs(path):
        raise ConfigError(f"config path must be absolute, got '{path}'")

    if not os.path.exists(path) or not os.path.isfile(path):
        raise ConfigError(f"cannot read config '{path}': file does not exist")

    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)

    if not isinstance(data, dict):
        raise ConfigError(f"config '{path}' is invalid: must be an object")

    return data


def resolve_reports_dir(
    report_dir: Path | str | None = None,
    config: dict | None = None,
    root: Path | str | None = None,
) -> Path:
    """Decision D7: resolve reports_dir key from config or default to <cache root>/reports.
    --report-dir if given, else reports_dir from cdas-config.json if set, else <cache root>/reports.
    Invalid values fail closed with CONFIG_INVALID_REPORTS_DIR when:
    empty string, not a string, contains NUL, or relative value that resolves outside <root>.
    An absolute path is allowed.
    """
    if report_dir is not None:
        if isinstance(report_dir, str) and not report_dir.strip():
            raise ConfigError("CONFIG_INVALID_REPORTS_DIR: report_dir cannot be empty")
        return Path(report_dir).resolve()

    root_path = Path(root).resolve() if root is not None else _default_temp_root()

    if config is not None and "reports_dir" in config and config["reports_dir"] is not None:
        rdir = config["reports_dir"]
        if not isinstance(rdir, str):
            raise ConfigError("CONFIG_INVALID_REPORTS_DIR: reports_dir must be a string")
        if rdir.strip() == "":
            raise ConfigError("CONFIG_INVALID_REPORTS_DIR: reports_dir cannot be empty")
        if "\0" in rdir:
            raise ConfigError("CONFIG_INVALID_REPORTS_DIR: reports_dir cannot contain NUL byte")
        p = Path(rdir)
        if p.is_absolute():
            return p.resolve()
        resolved = (root_path / p).resolve()
        rel = os.path.relpath(resolved, root_path)
        if rel.startswith("..") or os.path.isabs(rel):
            raise ConfigError("CONFIG_INVALID_REPORTS_DIR: relative reports_dir resolves outside root")
        return resolved

    # CDAS_REPORTS_DIR (absolute) moves the default, as in the MCP server.
    env_dir = os.environ.get("CDAS_REPORTS_DIR", "")
    if env_dir and Path(env_dir).is_absolute():
        return Path(env_dir).resolve()
    # Default: the CDAS cache folder, never the reviewed project (same rule as the MCP server).
    cache = os.environ.get("CDAS_CACHE_ROOT", "")
    if cache:
        if not Path(cache).is_absolute() or "\0" in cache:
            raise ConfigError("CDAS_CACHE_ROOT must be an absolute path without NUL bytes")
        cache_path = Path(cache)
    else:
        cache_path = Path(os.environ["CDAS_TEMP_DIR"]).resolve() / "cache" if os.environ.get("CDAS_TEMP_DIR") else _default_temp_root() / "cache"
    return (cache_path / "reports").resolve()


def _default_temp_root() -> Path:
    """Return the per-user CDAS temp directory without consulting the launch directory."""
    selected = os.environ.get("CDAS_TEMP_DIR", "")
    if selected:
        if not Path(selected).is_absolute() or "\0" in selected:
            raise ConfigError("CDAS_TEMP_DIR must be an absolute path without NUL bytes")
        return Path(selected).resolve()
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return (Path(base) / "CDAS" / "temp").resolve()
    if sys.platform == "darwin":
        return (Path.home() / "Library" / "Application Support" / "CDAS" / "temp").resolve()
    base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return (Path(base) / "cdas" / "temp").resolve()


def discover_default_files(
    script_dir: Path | None = None,
    report_dir: Path | None = None,
    config: dict | None = None,
    root: Path | None = None,
) -> list[Path]:
    target_dir = resolve_reports_dir(report_dir=report_dir, config=config, root=root)
    if not target_dir.exists() or not target_dir.is_dir():
        return []

    found: list[Path] = [
        p for p in target_dir.iterdir()
        if p.is_file() and p.name.lower().startswith("cdas-report-") and p.name.lower().endswith(".txt")
    ]
    # Decision D7: Plain string sorting by file name (< / >)
    found.sort(key=lambda p: p.name)
    return found


def main():
    parser = argparse.ArgumentParser(description="CDAS Code Review Report Viewer")
    parser.add_argument("files", nargs="*", help="Paths to cdas-report-*.txt files")
    parser.add_argument("--report-dir", help="Directory containing cdas-report-*.txt files")
    parser.add_argument("--config", help="Path to cdas-config.json")
    parser.add_argument("--root", help="Root directory of repository")
    parser.add_argument("--summary-json", action="store_true", help="Emit parsed report summaries as JSON and exit")
    parser.add_argument("--print-reports-dir", action="store_true", help="Print resolved reports directory and exit")
    args = parser.parse_args()

    report_dir = Path(args.report_dir).resolve() if args.report_dir else None
    root = Path(args.root).resolve() if args.root else None

    try:
        cfg = load_config(args.config)
        target_dir = resolve_reports_dir(report_dir=report_dir, config=cfg, root=root)
    except ConfigError as err:
        sys.stderr.write(f"CONFIG ERROR: {err}\n")
        sys.exit(2)

    if args.print_reports_dir:
        sys.stdout.write(str(target_dir) + "\n")
        return

    if args.files:
        files = [Path(arg).resolve() for arg in args.files if Path(arg).exists()]
    else:
        if not target_dir.exists() or not target_dir.is_dir():
            files = []
        else:
            files = [
                p for p in target_dir.iterdir()
                if p.is_file() and p.name.lower().startswith("cdas-report-") and p.name.lower().endswith(".txt")
            ]
            files.sort(key=lambda p: p.name)

    if args.summary_json:
        summaries = []
        for path in files:
            if path.exists() and path.suffix.lower() == ".txt":
                summaries.append(to_summary_dict(parse_report(path, read_report(path))))
        sys.stdout.write(json.dumps({"reports": summaries}, indent=2) + "\n")
        return

    if tk is None:
        sys.stderr.write("Tkinter is unavailable in this Python environment.\n")
        sys.exit(1)

    app = App(files)
    app.mainloop()


if __name__ == "__main__":
    main()
