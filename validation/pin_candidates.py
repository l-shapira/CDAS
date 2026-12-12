"""Resolve candidate HEADs; this does not assert support or ground truth."""
import concurrent.futures
import datetime
import json
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent

def resolve(line):
    family, name = line.split()
    url = f"https://github.com/{name}.git"
    try:
        result = subprocess.run(["git", "ls-remote", url, "HEAD"], capture_output=True, text=True, timeout=45)
        fields = result.stdout.split()
        sha = fields[0] if result.returncode == 0 and len(fields) >= 2 and fields[1] == "HEAD" else None
        return {"family": family, "repository": name, "url": url, "commit": sha, "exit_code": result.returncode, "error": result.stderr.strip(), "ground_truth": "not established", "eligibility": "unverified"}
    except subprocess.TimeoutExpired:
        return {"family": family, "repository": name, "url": url, "commit": None, "error": "timeout", "ground_truth": "not established", "eligibility": "unverified"}

def main():
    lines = [line.strip() for line in (HERE / "candidates.txt").read_text().splitlines() if line.strip()]
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        repos = list(pool.map(resolve, lines))
    data = {"status": "candidate_only", "resolved_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(), "repositories": repos}
    (HERE / "candidate_pins.json").write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    print(f"Resolved {sum(bool(r['commit']) for r in repos)}/{len(repos)} candidate HEADs")

if __name__ == "__main__":
    main()
