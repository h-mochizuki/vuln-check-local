"""python3 -m unittest discover -s tests"""
import json
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import vuln_check as v  # noqa: E402

FIXTURE_APP = ROOT / "tests" / "fixtures" / "app"


def ghsa(id_, eco, name, rng, patched=None):
    return {"id": id_, "source": "ghsa", "title": id_, "products": [], "url": "u",
            "summary": {"priority": "高"},
            "extra": {"packages": [{"ecosystem": eco, "name": name, "vulnerable": rng, "patched": patched}]}}


ITEMS = [
    ghsa("GHSA-npm", "npm", "@waline/client", "<= 3.16.2"),
    ghsa("GHSA-pip", "pip", "Django", ">= 4.2, < 4.2.5", "4.2.5"),
    ghsa("GHSA-pip-safe", "pip", "requests", "< 2.31.0", "2.31.0"),
    ghsa("GHSA-go", "go", "github.com/gin-gonic/gin", "< 1.9.1", "1.9.1"),
    ghsa("GHSA-composer", "composer", "foo/bar", "< 9"),
    {"id": "JVNDB-ffmpeg", "source": "jvn", "title": "t", "products": ["FFmpeg FFmpeg"], "url": "u", "summary": {}},
    {"id": "JVNDB-win", "source": "jvn", "title": "t", "products": ["マイクロソフト Microsoft Windows 10 1809", "アップル Container"], "url": "u", "summary": {}},
]


class VersionTest(unittest.TestCase):
    def test_in_range(self):
        cases = [
            ("1.2.3", "< 1.2.4", True), ("1.2.4", "< 1.2.4", False),
            ("1.0.0-beta", "< 1.0.0", True), ("1.0rc1", ">= 1.0", False),
            ("v0.20.0", "< 0.23.0", True), ("2.0", "= 2.0.0", True),
            ("1:2.3-1ubuntu1", "< 2.4", True), ("1.10.0", "< 1.9.1", False),
            ("1.0.0", None, False),
        ]
        for ver, spec, expected in cases:
            with self.subTest(ver=ver, spec=spec):
                self.assertEqual(v.in_range(ver, spec), expected)


class MatchTest(unittest.TestCase):
    def test_lockfiles(self):
        pkgs, files = v.scan_lockfiles([FIXTURE_APP])
        self.assertEqual(len(files), 4)
        hits = {(h.item["id"], Path(h.pkg.where).name) for h in v.match_packages(ITEMS, pkgs)}
        self.assertEqual(hits, {
            ("GHSA-npm", "package-lock.json"), ("GHSA-npm", "yarn.lock"),
            ("GHSA-pip", "requirements.txt"), ("GHSA-go", "go.mod"),
        })

    def test_products(self):
        pkgs = [v.Pkg("apt", n, "1", "apt") for n in ("ffmpeg", "apache2", "container", "windows-tools")]
        hits = {(h.item["id"], h.pkg.name) for h in v.match_products(ITEMS, pkgs)}
        self.assertEqual(hits, {("JVNDB-ffmpeg", "ffmpeg")})

    def test_fetch_from_data_dir(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, f"{date.today().isoformat()}.json").write_text(json.dumps({"items": ITEMS}), encoding="utf-8")
            self.assertEqual(len(v.fetch_data(3, Path(d))), len(ITEMS))


if __name__ == "__main__":
    unittest.main()
