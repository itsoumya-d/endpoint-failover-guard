"""Daily source watcher for official rules cited in sources.lock.json."""

from __future__ import annotations

import datetime as dt
import hashlib
import html
import json
import os
from pathlib import Path
import re
import sys
import urllib.request


def strip_markup(raw: str) -> str:
    text = re.sub(r"<script[^>]*>.*?</script>|<style[^>]*>.*?</style>", " ", raw, flags=re.S | re.I)
    text = re.sub(r"<[^>]+>", " ", text)
    text = html.unescape(text)
    return "\n".join(ln.strip() for ln in text.splitlines() if ln.strip())


def run_watch(root: Path, fetcher=None) -> int:
    lock_path = root / "sources.lock.json"
    if not lock_path.is_file():
        return 0
    lock = json.loads(lock_path.read_text(encoding="utf-8"))
    watch_dir = root / "watch"
    latest_path = watch_dir / "latest.json"
    latest = json.loads(latest_path.read_text(encoding="utf-8")) if latest_path.is_file() else {}
    today = dt.date.today().isoformat()
    changed = False
    skipped: list[str] = []

    for src in lock.get("sources", []):
        url = src["source_url"]
        country = src.get("country", "default")
        sid = src["id"]
        try:
            if fetcher is not None:
                raw = fetcher(url)
            else:
                req = urllib.request.Request(url, headers={"User-Agent": "endpoint-failover-guard-watch/1.0"})
                with urllib.request.urlopen(req, timeout=15) as resp:
                    raw = resp.read().decode("utf-8", "replace")
            norm = strip_markup(raw)
            digest = hashlib.sha256(norm.encode("utf-8")).hexdigest()
            prev = latest.get(sid, {})
            if prev.get("hash") != digest:
                changed = True
                out_dir = watch_dir / country
                out_dir.mkdir(parents=True, exist_ok=True)
                old_lines = prev.get("preview", [])
                new_lines = [ln for ln in norm.splitlines()[:25]]
                diff_lines = [ln for ln in new_lines if ln not in old_lines]
                (out_dir / f"{today}.json").write_text(
                    json.dumps({"id": sid, "country": country, "url": url, "old_hash": prev.get("hash", ""), "new_hash": digest, "changed_lines": diff_lines}, indent=2),
                    encoding="utf-8",
                )
                latest[sid] = {
                    "country": country,
                    "url": url,
                    "hash": digest,
                    "checked_on": today,
                    "changed_on": today,
                    "preview": new_lines,
                }
        except Exception as exc:
            msg = f"warn: watch skipped {url}: {exc}"
            skipped.append(msg)
            sys.stderr.write(msg + "\n")

    if changed:
        watch_dir.mkdir(parents=True, exist_ok=True)
        latest_path.write_text(json.dumps(latest, indent=2), encoding="utf-8")
    summary_file = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if summary_file and skipped:
        with Path(summary_file).open("a", encoding="utf-8") as handle:
            handle.write("### Skipped Watch Sources\n" + "\n".join(f"- {s}" for s in skipped) + "\n")
    return 0


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Daily official source watch runner")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent, help="Repository root")
    parser.add_argument("--json", action="store_true", help="Print structured run summary as JSON")
    args = parser.parse_args()
    rc = run_watch(args.root)
    if args.json:
        latest_file = args.root / "watch" / "latest.json"
        count = len(json.loads(latest_file.read_text(encoding="utf-8"))) if latest_file.is_file() else 0
        print(json.dumps({"exit_code": rc, "tracked_sources": count}))
    raise SystemExit(rc)
