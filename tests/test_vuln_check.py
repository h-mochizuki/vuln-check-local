"""python3 -m unittest discover -s tests"""
import json
import sys
import tempfile
import unittest
from datetime import date, timedelta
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

    def test_products_ignore_qualifier_words(self):
        items = [{"id": f"JVNDB-{i}", "source": "jvn", "title": "t", "products": [prod], "url": "u", "summary": {}}
                 for i, prod in enumerate([
                     "オラクル MySQL Connector/Python", "Azure SDK for Python", "Foo Python bindings",
                     "Python Software Foundation Python"])]
        pkgs = [v.Pkg("apt", "python3", "3.12.3", "apt")]
        hits = {h.item["id"] for h in v.match_products(items, pkgs)}
        self.assertEqual(hits, {"JVNDB-3"})

    def test_products_ignore_generic_words_and_drivers(self):
        items = [{"id": f"JVNDB-{i}", "source": "jvn", "title": "t", "products": [prod], "url": "u", "summary": {}}
                 for i, prod in enumerate([
                     "Rejetto Http File Server", "日立 HiRDB/Run Time", "MongoDB Inc. Python Driver (PyMongo)",
                     "file", "GNU time"])]
        pkgs = [v.Pkg("apt", n, "1", "apt") for n in ("file", "time", "python3")]
        hits = {(h.item["id"], h.pkg.name) for h in v.match_products(items, pkgs)}
        self.assertEqual(hits, {("JVNDB-3", "file"), ("JVNDB-4", "time")})

    def test_split_backported(self):
        item = {"id": "JVNDB-py", "source": "jvn", "title": "t", "products": [], "url": "u", "summary": {},
                "cves": ["CVE-2026-6100"]}
        multi = {**item, "id": "JVNDB-multi", "cves": ["CVE-2026-6100", "CVE-2026-9999"]}
        kev = {"id": "CVE-2026-610", "source": "kev", "title": "t", "products": [], "url": "u", "summary": {}}
        py3, py312, other = (v.Pkg("apt", n, "1", "apt") for n in ("python3", "python3.12", "file"))
        logs = {"python3.12": "python3.12 (3.12.3-1ubuntu0.15)\n  - CVE-2026-6100\n"}
        deps = {"python3": ["python3.12", "libpython3-stdlib"]}
        hits = [v.Hit(item, py312, "r", False), v.Hit(item, py3, "r", False), v.Hit(multi, py312, "r", False),
                v.Hit(kev, py312, "r", False), v.Hit(item, other, "r", False)]
        remaining, fixed = v.split_backported(hits, [py3, py312, other],
                                              changelog=lambda p: logs.get(p.name, ""),
                                              depends=lambda n: deps.get(n, []))
        self.assertEqual({(h.item["id"], h.pkg.name) for h in fixed}, {("JVNDB-py", "python3.12"), ("JVNDB-py", "python3")})
        self.assertIn("依存先 python3.12", fixed[1].extra["backport"])
        # CVE の一部だけが修正済み・番号の前方一致（CVE-2026-610 と CVE-2026-6100）・変更履歴なしは要確認のまま
        self.assertEqual({(h.item["id"], h.pkg.name) for h in remaining},
                         {("JVNDB-multi", "python3.12"), ("CVE-2026-610", "python3.12"), ("JVNDB-py", "file")})

    def load(self, items=(), overflow=()):
        with tempfile.TemporaryDirectory() as d:
            Path(d, f"{date.today().isoformat()}.json").write_text(
                json.dumps({"items": list(items), "overflow_items": list(overflow)}), encoding="utf-8")
            return {i["id"]: i for i in v.fetch_data(1, Path(d))}

    def test_uses_priority_decided_by_digest(self):
        base = {"source": "jvn", "title": "x", "products": [], "url": "u", "severity": "medium"}
        items = self.load(
            items=[{**base, "id": "A", "summary": {"priority": "中"}, "priority": "緊急", "epss_raised": True}],
            overflow=[{**base, "id": "B", "priority": "高", "extra": {"kev": {"cve": "CVE-1"}}}])
        self.assertEqual(items["A"]["summary"]["priority"], "緊急")
        self.assertTrue(items["A"]["_epss_raised"])
        self.assertEqual(items["B"]["summary"]["priority"], "高")
        self.assertNotIn("_epss_raised", items["B"])

    def test_old_data_without_priority(self):
        base = {"source": "jvn", "title": "x", "products": [], "url": "u"}
        items = self.load(items=[{**base, "id": "A", "severity": "high", "summary": {"priority": "中"}}],
                          overflow=[{**base, "id": "B", "severity": "critical"}, {**base, "id": "C"}])
        self.assertEqual([items[k]["summary"]["priority"] for k in "ABC"], ["中", "緊急", "低"])

    def test_overflow_items_are_matched(self):
        over = ghsa("GHSA-over", "npm", "lodash", "< 4.17.22", "4.17.22")
        del over["summary"]
        over["severity"] = "high"
        over["priority"] = "高"
        kev_over = {"id": "CVE-2026-1", "source": "kev", "title": "x", "products": [], "url": "u", "extra": {},
                    "priority": "高"}
        with tempfile.TemporaryDirectory() as d:
            Path(d, f"{date.today().isoformat()}.json").write_text(
                json.dumps({"items": [], "overflow_items": [over, kev_over]}), encoding="utf-8")
            items = {i["id"]: i for i in v.fetch_data(1, Path(d))}
        self.assertEqual(items["GHSA-over"]["summary"]["priority"], "高")
        self.assertEqual(items["CVE-2026-1"]["summary"]["priority"], "高")  # まとめが決めた優先度
        pkgs, _ = v.scan_lockfiles([FIXTURE_APP])
        hits = v.match_packages(list(items.values()), pkgs)
        self.assertEqual([(h.item["id"], h.pkg.name) for h in hits], [("GHSA-over", "lodash")])
        self.assertIn("（まとめでは要約なし）", v.fmt_hit(hits[0]))

    def test_fetch_from_data_dir(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, f"{date.today().isoformat()}.json").write_text(json.dumps({"items": ITEMS}), encoding="utf-8")
            self.assertEqual(len(v.fetch_data(3, Path(d))), len(ITEMS))


FIXTURE_LEGACY = ROOT / "tests" / "fixtures" / "legacy"


class FollowupTest(unittest.TestCase):
    """載せたあとで悪用の確認などの続報が出た項目。"""

    def fetch(self, followups, days=7, entries=(("OLD", 20), ("RECENT", 3))):
        today = date.today()

        def day(n):
            return (today - timedelta(days=n)).isoformat()
        docs = {}
        for ident, n in entries:
            it = {**ghsa(f"GHSA-{ident}", "npm", ident.lower(), "< 2.0.0", "2.0.0"), "_entry": f"CVE-{ident}",
                  "priority": "中"}
            docs.setdefault(day(n), {"items": [], "overflow_items": []})["items"].append(it)
        docs.setdefault(day(20), {"items": []})["items"].append(
            {**ghsa("GHSA-OTHER", "npm", "other", "< 2.0.0"), "_entry": "CVE-OTHER", "priority": "中"})
        for source, ident, n, on, exploitation in followups:
            docs.setdefault(day(on), {"items": []})["items"].append({
                "id": f"{source}:{ident}", "source": source, "title": f"{source} の続報", "products": [],
                "extra": {"ssvc": {"exploitation": exploitation}} if exploitation else {}, "priority": "緊急",
                "_followup": {"date": day(n), "key": f"CVE-{ident}", "cve": f"CVE-{ident}"}})
        with tempfile.TemporaryDirectory() as d:
            for name, doc in docs.items():
                (Path(d) / f"{name}.json").write_text(json.dumps(doc), encoding="utf-8")
            return {i["id"]: i for i in v.fetch_data(days, Path(d))}

    def test_original_before_window_is_matched(self):
        items = self.fetch([("kev", "OLD", 20, 1, None)])
        self.assertTrue(items["GHSA-OLD"]["_earlier"])
        self.assertNotIn("GHSA-OTHER", items)  # 続報が出ていない項目は足さない
        (hit,) = v.match_packages(list(items.values()), [v.Pkg("npm", "old", "1.0.0", "package-lock.json")])
        text = v.fmt_hit(hit)
        self.assertIn("🚨悪用を確認", text)
        self.assertIn("CISA KEV に追加（悪用確認済み）", text)

    def test_without_followup_old_item_is_not_included(self):
        self.assertEqual(set(self.fetch([])), {"GHSA-RECENT"})
        self.assertNotIn("GHSA-OLD", self.fetch([("kev", "OLD", 20, 10, None)]))   # 続報も期間より前
        self.assertNotIn("GHSA-OLD", self.fetch([("jvn", "OLD", 20, 1, None)]))    # 引き上げない続報

    def test_followup_marks_recent_item(self):
        items = self.fetch([("ssvc", "RECENT", 3, 1, "poc")])
        self.assertNotIn("_earlier", items["GHSA-RECENT"])
        self.assertEqual(v.item_flags(items["GHSA-RECENT"])["exploitation"], "poc")
        items = self.fetch([("ssvc", "RECENT", 3, 2, "poc"), ("ssvc", "RECENT", 3, 1, "active")])
        self.assertEqual(v.item_flags(items["GHSA-RECENT"])["exploitation"], "active")

    def test_missing_original_day_is_ignored(self):
        self.assertIn("kev:GONE", self.fetch([("kev", "GONE", 40, 1, None)]))

    def test_critical_mark(self):
        for kw, want in (({"cvss": 9.0}, True), ({"cvss": None, "severity": "critical"}, True), ({"cvss": 8.9}, False)):
            it = {**ghsa("G", "npm", "a", "< 2"), "severity": "high", **kw}
            self.assertEqual(v.item_flags(it)["critical"], want)


def product(name, releases, purls=()):
    return {"name": name, "label": name, "aliases": [],
            "identifiers": [{"type": "purl", "id": p} for p in purls], "releases": releases}


def release(name, eol=None, is_eol=False, latest=None, eoas=False):
    return {"name": name, "eolFrom": eol, "isEol": is_eol, "isEoas": eoas,
            "latest": {"name": latest} if latest else None}


class ParserTest(unittest.TestCase):
    def test_legacy_fixtures(self):
        pkgs, _ = v.scan_lockfiles([FIXTURE_LEGACY])
        got = {(p.ecosystem, p.name, p.version) for p in pkgs}
        for expected in [
            ("composer", "laravel/framework", "8.83.27"),
            ("maven", "org.springframework.boot:spring-boot-starter-parent", "2.7.18"),
            ("maven", "com.fasterxml.jackson.core:jackson-databind", "2.13.0"),  # ${property} を解決
            ("maven", "org.springframework.boot:spring-boot", "3.0.13"),        # Gradle プラグイン
            ("maven", "org.apache.commons:commons-lang3", "3.12.0"),
            ("docker", "library/node", "16-alpine"),
            ("docker", "library/postgres", "12.17"),
            ("docker", "library/redis", "6.2"),
            ("npm", "@angular/core", "12.2.17"),
        ]:
            self.assertIn(expected, got)
        names = {p.name for p in pkgs if p.ecosystem == "docker"}
        self.assertNotIn("library/nginx", names)  # タグなしは判定しない
        self.assertFalse(any("$" in n for n in names))  # ${BASE_IMAGE} は判定しない
        self.assertFalse(any(p.name == "x:y" for p in pkgs))  # コメント内の依存は無視

    def test_osv_lockfile_args(self):
        args = v.osv_lockfile_args([Path("C:/dev/app/package-lock.json"), Path("/a/requirements-dev.txt"),
                                    Path("/a/Dockerfile"), Path("/a/build.gradle"), Path("/a/gradle.lockfile")])
        self.assertEqual(args, ["-L", f"package-lock.json:{Path('C:/dev/app/package-lock.json')}",
                                "-L", f"requirements.txt:{Path('/a/requirements-dev.txt')}",
                                "-L", f"gradle.lockfile:{Path('/a/gradle.lockfile')}"])

    def test_gradle_lockfile(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d, "gradle.lockfile")
            f.write_text("# comment\norg.springframework.boot:spring-boot:2.7.18=compileClasspath\nempty=annotationProcessor\n", encoding="utf-8")
            self.assertEqual([(p.name, p.version) for p in v.parse_gradle_lockfile(f)],
                             [("org.springframework.boot:spring-boot", "2.7.18")])

    def test_runtime_declarations(self):
        pkgs, _ = v.scan_lockfiles([ROOT / "tests" / "fixtures" / "runtime"])
        got = {(p.name, p.version, "範囲指定の下限" in p.where) for p in pkgs if p.ecosystem == "runtime"}
        self.assertEqual(got, {
            ("node", "16.20.2", False),           # .nvmrc（lts/hydrogen は無視）
            ("node", "18.0.0", True),             # package.json engines（範囲指定）
            ("python", "3.8.18", False),          # .python-version
            ("python", "3.9", True),              # pyproject.toml requires-python
            ("go", "1.21.5", False),              # go.mod の toolchain を優先
            ("nodejs", "20.10.0", False),         # .tool-versions
            ("eclipse-temurin", "11.0.21", False),
            ("ruby", "2.7.8", False),             # terraform は対象外
            ("java", "8", False),                 # pom.xml の 1.8 → 8
            ("java", "21", False),                # build.gradle.kts
            ("node", "20.11.1", False),           # gradle-node-plugin（Groovy）
            ("node", "22.12.0", False),           # gradle-node-plugin（Kotlin DSL）
        })

    def test_docker_ref(self):
        self.assertEqual(v._docker_pkg("docker.io/library/python:3.11", Path("x")).name, "library/python")
        self.assertEqual(v._docker_pkg("bitnami/laravel:10.1", Path("x")).name, "bitnami/laravel")
        self.assertEqual(v._docker_pkg("mcr.microsoft.com/dotnet/aspnet:8.0", Path("x")).name, "mcr.microsoft.com/dotnet/aspnet")
        self.assertIsNone(v._docker_pkg("localhost:5000/app", Path("x")))


class EolTest(unittest.TestCase):
    def test_find_release(self):
        p = product("python", [release("3.12"), release("3.1"), release("3")])
        self.assertEqual(v.find_release(p, "3.12.4")["name"], "3.12")  # 最長一致
        self.assertEqual(v.find_release(p, "3.10.1")["name"], "3")    # 3.1 に誤って一致しない
        self.assertEqual(v.find_release(product("ubuntu", [release("24.04")]), "24.04.5")["name"], "24.04")
        self.assertIsNone(v.find_release(product("x", [release("2")]), "1.0"))

    def test_judge(self):
        p = product("x", [
            release("1", eol="2020-01-01", is_eol=True),
            release("2", eol=(date.today() + timedelta(days=30)).isoformat()),
            release("3", eol="2099-01-01", latest="3.5"),
            release("4", eoas=True),
            release("5", eol="2099-01-01", latest="5.0"),
        ])
        self.assertEqual([v.judge(p, ver, 180)[0] for ver in ("1.2", "2.0", "3.1", "4.0", "5.0")],
                         ["eol", "soon", "outdated", "outdated", "ok"])

    def test_scoped_purl_and_maven_group(self):
        prods = [product("angular", [], ["pkg:npm/%40angular/core@12"]),
                 product("spring-boot", [], ["pkg:maven/org.springframework.boot/spring-boot"])]
        index, groups = v.build_purl_index(prods)
        self.assertIn("pkg:npm/@angular/core", index)
        self.assertEqual(groups["org.springframework.boot"]["name"], "spring-boot")
        self.assertEqual(v.pkg_purl(v.Pkg("maven", "g.h:a", "1", "x")), "pkg:maven/g.h/a")

    def test_os_provided(self):
        r = lambda where: v.EolResult("perl", "Perl", "5.38.2", "5.38", "eol", None, None, "", where)
        self.assertTrue(r(["apt"]).os_provided)
        self.assertTrue(r(["python3 --version（/usr/bin/python3）", "apt"]).os_provided)
        self.assertFalse(r(["apt", "/srv/app/Dockerfile"]).os_provided)  # アプリ側でも使っていれば対象
        self.assertFalse(r(["node --version（/home/u/.nvm/versions/node/v16/bin/node）"]).os_provided)
        self.assertTrue(r(["rpm"]).os_provided)
        self.assertEqual(len(v.os_notes("rpm")), 2)  # OS のパッケージ＋AppStream の注意
        self.assertEqual(v.os_notes("/srv/app/pom.xml"), [])

    def test_cycle_only_version_is_not_outdated(self):
        p = product("java", [release("21", eol="2099-01-01", latest="21.0.13")])
        self.assertEqual(v.judge(p, "21", 180)[0], "ok")
        self.assertEqual(v.judge(p, "21.0.1", 180)[0], "outdated")

    def test_range_only_is_exit_exempt(self):
        r = lambda where: v.EolResult("python", "Python", "3.9", "3.9", "eol", None, None, "", where)
        self.assertTrue(r(["/a/pyproject.toml（requires-python: >=3.9、範囲指定の下限で判定）"]).exit_exempt)
        self.assertEqual(r(["/a/.python-version（.python-version: 3.9）"]).exit_exempt, "")

    def test_upstream_version(self):
        self.assertEqual(v.upstream_version("1:2.3.4-1ubuntu1"), "2.3.4")
        self.assertEqual(v.upstream_version("16+257build1"), "16")


if __name__ == "__main__":
    unittest.main()
