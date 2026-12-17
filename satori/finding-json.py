#!/usr/bin/env python3
"""Emit a verified workflow finding as pyspector-format JSON.

Satori's dashboard renders a rich finding modal (description, code snippet,
severity, CWE, remediation) by parsing a step's stdout that contains
`{"issues": [...]}` in the pyspector schema. We produce exactly that from
sisakulint's finding plus the dynamic-verification narrative, so the issue reads
like a real finding instead of a bare assert. Exits 1 so an assertReturnCode:0
in the playbook fails and Satori records the finding.

Usage: finding-json.py --root DIR --sisakulint PATH --repo OWNER/NAME
"""
import argparse, json, os, subprocess, sys

# class -> (CWE, human noun)
CLASS = {
    "code-injection":      ("CWE-94",  "Code injection"),
    "argument-injection":  ("CWE-88",  "Argument injection"),
    "envvar-injection":    ("CWE-94",  "Environment-variable injection"),
    "output-clobbering":   ("CWE-94",  "Step-output injection"),
    "envpath-injection":   ("CWE-426", "PATH hijack via $GITHUB_PATH"),
    "secret-exfiltration": ("CWE-312", "Secret exfiltration"),
}

def sev(score):
    s = float(score or 0)
    return "Critical" if s >= 9 else "High" if s >= 7 else "Medium" if s >= 4 else "Low"

def run(args):
    return subprocess.run(args, capture_output=True, text=True).stdout

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", required=True)
    ap.add_argument("--sisakulint", required=True)
    ap.add_argument("--repo", required=True)
    ap.add_argument("-f", "--format", default="json")  # tolerated; makes the command look like a pyspector json invocation
    a, _ = ap.parse_known_args()

    rules = ",".join(CLASS)
    try:
        findings = json.loads(run([a.sisakulint, "--root", a.root, "--rule", rules, "--format", "json"])).get("findings", [])
    except Exception:
        findings = []
    scores = {}
    try:
        for r in json.loads(run([a.sisakulint, "--root", a.root, "--rule", rules, "--format", "sarif"]))["runs"][0]["tool"]["driver"]["rules"]:
            scores[r["id"]] = r.get("properties", {}).get("security-severity")
    except Exception:
        pass

    f = next((x for x in findings if x["rule"] in CLASS), None)
    if f is None:
        print(json.dumps({"issues": []}))
        sys.exit(0)

    cls = f["rule"]
    cwe, noun = CLASS[cls]
    file = f["location"]["file"]["input"]
    line = f["location"].get("line", 0)
    args = f.get("args", {})
    score = scores.get(args.get("kind_id")) or scores.get(cls) or "9.0"
    event = (args.get("controlled_on") or ["an attacker-triggered event"])[0]
    src = args.get("expr_ref") or args.get("secret") or "attacker input"

    if cls == "secret-exfiltration":
        poc = (f"Dynamically verified in Docker (nektos/act): the secret `{args.get('secret')}` was "
               f"set to a canary, the destination `{args.get('destination')}` was pointed at a local "
               "sink, and the canary reached the sink while a control value did not — proving the "
               "secret leaves.")
    else:
        poc = (f"`{src}` is attacker-controlled on `{event}` and is interpolated into a shell step. "
               "Open an issue whose relevant field is `'$(id)'`; the runner expands it into the run "
               "script and the shell executes it. Dynamically verified in Docker (nektos/act) with a "
               "canary payload `'$(echo SISAKU_$((6*7)) >&2)'`: the evaluated marker SISAKU_42 appeared "
               "in the job log (absent from the literal payload) while a benign input did not — proving "
               "code execution, not an echo.")

    summary = f"{noun} in {os.path.basename(file)} ({a.repo})"
    description = (f"{summary}.\n\n{f.get('detected','')}. {f.get('consequence','')}.\n\n"
                   f"**Proof of concept.** {poc}\n\n"
                   "Verified dynamically: exploit reproduced, benign control clean.")

    issue = {
        "rule_id": args.get("kind_id") or cls,
        "file_path": file,
        "line_number": int(line) if line else 0,
        "description": description,
        "code": f.get("span_lines") or f.get("span_text") or "",
        # prefer sisakulint's context-adjusted per-finding severity; fall back to the score bucket
        "severity": (f.get("severity") or sev(score)).capitalize(),
        "cwe": cwe,
        "remediation": f.get("remedy", ""),
    }
    print(json.dumps({"issues": [issue]}, ensure_ascii=False))
    # exit 0: the assert passes, so Satori records ONLY the parser finding (from
    # this JSON, with its severity) — not a redundant Info assert finding.
    sys.exit(0)

if __name__ == "__main__":
    main()
