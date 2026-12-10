#!/usr/bin/env python3
"""Evaluate whether a PR diff touches any path matching GitHub Actions glob rules.

Stdlib-only helper used by path-filtered CI workflows so each workflow can expose
an always-running merge gate job (go-gate, web-gate, detections-gate, isolation-gate)
for GitHub Rulesets without blocking unrelated PRs.

Usage:
  python3 scripts/ci/check-paths-changed.py --base-ref main --from-workflow .github/workflows/ci-go.yml --trigger push
  python3 scripts/ci/check-paths-changed.py --base-ref main --pattern "web/**" --pattern ".github/workflows/ci-web.yml"
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import subprocess
import sys


def parse_workflow_paths(workflow_text: str, trigger: str) -> list[str]:
    """Extract ordered `paths:` entries from `on.<trigger>.paths` in a workflow YAML."""
    lines = workflow_text.splitlines()
    t_indent = None
    start = None
    for idx, line in enumerate(lines):
        if re.match(rf"^\s{{2,}}{re.escape(trigger)}:\s*$", line):
            t_indent = len(line) - len(line.lstrip())
            start = idx + 1
            break
    if start is None or t_indent is None:
        raise ValueError(f"trigger {trigger!r} not found in workflow")

    patterns: list[str] = []
    i = start
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            indent = len(line) - len(line.lstrip())
            if indent <= t_indent:
                break
            if re.match(r"^\s*paths:\s*$", line):
                p_indent = indent
                j = i + 1
                while j < len(lines):
                    pl = lines[j]
                    pstripped = pl.strip()
                    if pstripped and not pstripped.startswith("#"):
                        pind = len(pl) - len(pl.lstrip())
                        if pind <= p_indent:
                            break
                        m = re.match(r"""^\s*-\s*['"]?([^'"\s]+)['"]?\s*$""", pl)
                        if m:
                            patterns.append(m.group(1))
                    j += 1
                return patterns
        i += 1
    raise ValueError(f"paths: block not found under trigger {trigger!r}")


def glob_to_regex(pattern: str) -> re.Pattern[str]:
    """Convert a GitHub Actions path glob (`**`, `*`, `?`) to an anchored regex."""
    i = 0
    n = len(pattern)
    out = ["^"]
    while i < n:
        ch = pattern[i]
        if ch == "*":
            if i + 1 < n and pattern[i + 1] == "*":
                if i + 2 < n and pattern[i + 2] == "/":
                    # `**/` matches zero or more leading directories.
                    out.append("(?:.*/)?")
                    i += 3
                else:
                    out.append(".*")
                    i += 2
            else:
                out.append("[^/]*")
                i += 1
        elif ch == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(ch))
            i += 1
    out.append("$")
    return re.compile("".join(out))


def matches_any(changed_files: list[str], patterns: list[str]) -> bool:
    """Apply ordered include / `!exclude` GitHub Actions path filter rules."""
    compiled = []
    for raw in patterns:
        neg = raw.startswith("!")
        pat = raw[1:] if neg else raw
        compiled.append((neg, glob_to_regex(pat)))

    for path in changed_files:
        norm = path.replace("\\", "/")
        while norm.startswith("./"):
            norm = norm[2:]
        norm = norm.lstrip("/")
        included = False
        for neg, rx in compiled:
            if rx.match(norm):
                included = not neg
        if included:
            return True
    return False


def git_changed_files(base_ref: str) -> list[str]:
    """Return paths changed between origin/<base_ref> and HEAD (3-dot merge-base diff)."""
    subprocess.run(
        ["git", "fetch", "--no-tags", "origin", base_ref],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    out = subprocess.check_output(
        ["git", "diff", "--name-only", "FETCH_HEAD...HEAD"],
        text=True,
    )
    return [ln.strip() for ln in out.splitlines() if ln.strip()]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base-ref", default=os.environ.get("GITHUB_BASE_REF", "main"))
    ap.add_argument("--from-workflow", help="Workflow YAML file whose paths list to reuse")
    ap.add_argument("--trigger", default="push", help="Trigger key under on: to read paths from")
    ap.add_argument("--pattern", action="append", default=[], help="Explicit glob pattern (repeatable)")
    ap.add_argument("--always", action="store_true", help="Force run=true (for non-PR events)")
    args = ap.parse_args(argv)

    if args.always:
        should_run = True
    else:
        patterns = list(args.pattern)
        if args.from_workflow:
            wf_text = Path(args.from_workflow).read_text(encoding="utf-8")
            patterns.extend(parse_workflow_paths(wf_text, args.trigger))
        if not patterns:
            raise SystemExit("No path patterns specified")
        changed = git_changed_files(args.base_ref)
        should_run = matches_any(changed, patterns)

    val = "true" if should_run else "false"
    print(f"run={val}")
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a", encoding="utf-8") as f:
            f.write(f"run={val}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
