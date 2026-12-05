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
