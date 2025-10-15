import json
import sys
import csv
from pathlib import Path

def load_json(path):
    return json.loads(Path(path).read_text())

def normalize_bandit(j):
    rows = []
    for r in j.get('results', []):
        rows.append({
            "tool": "bandit",
            "path": r.get('filename'),
            "line": r.get('line_number'),
            "issue": r.get('issue_text'),
            "severity": r.get('issue_severity') or r.get('issue_confidence')
        })
    return rows

def normalize_semgrep(j):
    rows = []
    for res in j.get('results', []):
        path = res.get('path')
        for m in res.get('matches', []):
            rows.append({
                "tool": "semgrep",
                "path": path,
                "line": m.get('start', {}).get('line'),
                "issue": res.get('extra', {}).get('message') or res.get('check_id'),
                "severity": res.get('extra', {}).get('severity')
            })
    return rows

def normalize_pip_audit(j):
    rows = []
    for pkg in j.get('vulnerabilities', []):
        rows.append({
            "tool": "pip-audit",
            "path": pkg.get('package'),
            "line": "",
            "issue": pkg.get('id') + ": " + pkg.get('description', '')[:200],
            "severity": pkg.get('severity') or ''
        })
    return rows

def normalize_safety(j):
    rows = []
    for item in j:
        rows.append({
            "tool": "safety",
            "path": item.get('package_name'),
            "line": "",
            "issue": item.get('advisory')[:200],
            "severity": item.get('severity', '')
        })
    return rows

def main():
    if len(sys.argv) < 3:
        print("Usage: compare_results.py output.csv <scanner_json> [<scanner_json> ...]")
        sys.exit(2)
    out = sys.argv[1]
    inputs = sys.argv[2:]
    rows = []
    for p in inputs:
        j = load_json(p)
        # crude detection by keys
        if isinstance(j, dict) and 'results' in j and 'errors' in j:
            rows.extend(normalize_bandit(j))
        elif isinstance(j, dict) and 'results' in j and 'errors' not in j:
            rows.extend(normalize_semgrep(j))
        elif isinstance(j, dict) and 'vulnerabilities' in j:
            rows.extend(normalize_pip_audit(j))
        elif isinstance(j, list):
            rows.extend(normalize_safety(j))
        else:
            print(f"Unknown format for {p}, skipping")
    # write CSV
    with open(out, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=["tool","path","line","issue","severity"])
        writer.writeheader()
        writer.writerows(rows)
    print(f"Wrote consolidated output to {out}")

if __name__ == "__main__":
    main()
