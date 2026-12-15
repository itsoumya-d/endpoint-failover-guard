import json
from pathlib import Path
import tempfile
import unittest

from scripts.watch import run_watch


class WatchTests(unittest.TestCase):
    def test_watch_writes_once_on_change_and_nothing_on_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "sources.lock.json").write_text(
                json.dumps({"sources": [{"id": "s1", "country": "sg", "source_url": "https://www.pdpc.gov.sg/data-protection-obligations"}]}),
                encoding="utf-8",
            )
            page = ["<html><body><p>Rule v1</p></body></html>"]
            self.assertEqual(run_watch(root, fetcher=lambda _u: page[0]), 0)
            dated = list((root / "watch" / "sg").glob("*.json"))
            self.assertEqual(len(dated), 1)
            # Unchanged -> no second write and exit 0
            before = dated[0].read_text(encoding="utf-8")
            self.assertEqual(run_watch(root, fetcher=lambda _u: page[0]), 0)
            self.assertEqual(dated[0].read_text(encoding="utf-8"), before)
            # Upstream outage never returns non-zero
            def down(_u: str) -> str:
                raise TimeoutError("upstream down")
            self.assertEqual(run_watch(root, fetcher=down), 0)

    def test_watch_populates_country_and_changed_on_fields(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "sources.lock.json").write_text(
                json.dumps(
                    {
                        "sources": [
                            {"id": "sg1", "country": "sg", "source_url": "https://www.pdpc.gov.sg/data-protection-obligations"},
                            {"id": "de1", "country": "de", "source_url": "https://www.gesetze-im-internet.de/bdsg_2018/__38.html"},
                        ]
                    }
                ),
                encoding="utf-8",
            )
            pages = {
                "https://www.pdpc.gov.sg/data-protection-obligations": "<p>PDPA v1</p>",
                "https://www.gesetze-im-internet.de/bdsg_2018/__38.html": "<p>BDSG v1</p>",
            }
            self.assertEqual(run_watch(root, fetcher=lambda u: pages[u]), 0)
            latest = json.loads((root / "watch" / "latest.json").read_text(encoding="utf-8"))
            self.assertEqual(latest["sg1"]["country"], "sg")
            self.assertEqual(latest["de1"]["country"], "de")
            self.assertTrue(latest["sg1"]["changed_on"])
            self.assertEqual(latest["sg1"]["changed_on"], latest["sg1"]["checked_on"])

    def test_watch_cli_json_flag_exits_zero(self) -> None:
        import subprocess
        import sys

        root = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as tmp:
            proc = subprocess.run(
                [sys.executable, str(root / "scripts" / "watch.py"), "--root", tmp, "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["exit_code"], 0)
            self.assertEqual(payload["tracked_sources"], 0)
