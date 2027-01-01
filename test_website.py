"""Check local reports against the scoring engine."""

import csv
import io
import json
import unittest
from unittest.mock import patch

import detector
import explain
import test_suite
import website


class WebTests(unittest.TestCase):
    """Check the presentation layer against the frozen fixture."""

    @classmethod
    def setUpClass(cls) -> None:
        """Use the same sourced records as the original benchmark."""
        cls.urls = {r["id"]: r["url"] for r in test_suite.load_rows()}

    def test_all_results(self) -> None:
        """Every highlighted span belongs to a scored rule, in bounds."""
        with patch("socket.socket", side_effect=AssertionError):
            for key, url in self.urls.items():
                with self.subTest(key=key):
                    result = website.report({"url": url})
                    verdict = detector.analyze(url)
                    self.assertEqual(result["score"], verdict.score)
                    self.assertEqual(result["label"], verdict.label)
                    self.assertEqual(
                        {s["rule"]: s["points"] for s in result["signals"]},
                        verdict.reasons,
                    )
                    for entry in result["signals"]:
                        part = result["parts"][entry["field"]]
                        self.assertTrue(
                            0 <= entry["start"] < entry["end"] <= len(part)
                        )
                        self.assertTrue(entry["why"] and entry["source"])

    def test_audit(self) -> None:
        """Audit output should reproduce scores without including URLs."""
        with io.StringIO() as output, patch("sys.stdout", output):
            test_suite.audit_report()
            output.seek(0)
            records = list(csv.DictReader(output))
        self.assertEqual(len(self.urls), len(records))
        for row in records:
            verdict = detector.analyze(self.urls[row["id"]])
            self.assertEqual(row["final_label"], verdict.label)
            self.assertEqual(int(row["final_score"]), verdict.score)
            self.assertNotIn("://", "".join(row.values()))

    def test_copy_coverage(self) -> None:
        """All rule names have matching explanations."""
        rules = detector.RULES + detector.BRAND_RULES
        self.assertEqual(set(explain.COPY), {r.__name__ for r in rules})

    def test_samples(self) -> None:
        """Examples are clearly distinguished from scans."""
        for label, record in website.SAMPLES.items():
            result = website.report({"sample": label})
            self.assertEqual(result["sample"], record)
            self.assertEqual(result["label"].lower(), label)
        self.assertNotIn("sample", website.report({"url": self.urls["S001"]}))

    def test_fragments(self) -> None:
        """Confirm that the UI points at the actionable substrings."""
        for key, rule, fragment in (
            ("P003", "brand_host", "allegrolokalnie"),
            ("P003", "risky_tld", ".top"),
            ("P036", "brand_path", "ledger"),
            ("P001", "altered_brand", "trzor"),
            ("P022", "lure", "sapologin"),
            ("P071", "challenge", "captcha"),
            ("P016", "tenant", "vercel.app"),
        ):
            result = explain.inspect_link(self.urls[key])
            item = next(s for s in result["signals"] if s["rule"] == rule)
            text = result["parts"][item["field"]]
            self.assertEqual(text[item["start"] : item["end"]], fragment)

    def test_private_fields(self) -> None:
        """Keep credentials and query values out of the report."""
        result = explain.inspect_link(self.urls["P069"])
        self.assertEqual(result["parts"]["userinfo"], "\u2022\u2022\u2022@")
        result = explain.inspect_link(self.urls["S066"])
        self.assertNotIn("builderId", json.dumps(result))
        result = explain.inspect_link(self.urls["P090"])
        self.assertNotIn("selectedbank", json.dumps(result))

    def test_input(self) -> None:
        """Normalize bare domains and reject unsupported inputs."""
        result = website.report({"url": "wordpress.org"})
        self.assertTrue(result["inferred"])
        self.assertEqual(result["parts"]["host"], "wordpress.org")
        for body in (
            [],
            None,
            {},
            {"url": 1},
            {"sample": "P001"},
            {"url": self.urls["S001"], "sample": "safe"},
            {"url": "\n".join([self.urls["P001"], self.urls["P002"]])},
            {"url": " "},
            {"url": "text"},
            {"url": "x" * 9000},
        ):
            with self.assertRaises(ValueError):
                website.report(body)

    def test_local_assets(self) -> None:
        """Only the bundled interface should be available to a browser."""
        for name, _ in website.FILES.values():
            asset = (website.ROOT / name).resolve()
            self.assertEqual(asset.parent, website.ROOT.resolve())
            self.assertTrue(asset.is_file())
        self.assertNotIn("/benchmark.json", website.FILES)
        self.assertNotIn("/detector.py", website.FILES)


if __name__ == "__main__":
    unittest.main()
