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

    def checked_report(self, url: str) -> dict:
        """Check every span against the actual displayed string."""
        result = website.report({"url": url})
        for item in result["signals"]:
            text = result["parts"][item["field"]]
            self.assertTrue(0 <= item["start"] < item["end"] <= len(text))
        return result

    def test_new_evidence_spans(self) -> None:
        """Highlight the token, path, or port responsible for the finding."""
        for url, rule, field, expected in (
            (
                "https://rnicrosoft.com/",
                "brand_lookalike",
                "host",
                "rnicrosoft",
            ),
            (
                "vvallet-connect.com",
                "brand_lookalike",
                "host",
                "vvallet-connect",
            ),
            ("amaz0nlogin.example", "brand_lookalike", "host", "amaz0nlogin"),
            ("1edger.com", "brand_lookalike", "host", "1edger"),
            (
                "id.pay-1edger-test.example",
                "brand_lookalike",
                "host",
                "1edger",
            ),
            ("5fr.weebly.com", "brand_lookalike", "host", "5fr"),
            (
                "id.docs-xk9q2m7p4w1z.example",
                "entropy",
                "host",
                "xk9q2m7p4w1z",
            ),
            ("docs.google.com/forms/d/", "tenant", "path", "/forms/"),
            ("s3.amazonaws.com/bucket/key", "tenant", "path", "/bucket"),
            (
                "http://evil.example:8443/login",
                "nonstandard_port",
                "port",
                ":8443",
            ),
            (
                "https://[2001:db8::1]:8080/",
                "nonstandard_port",
                "port",
                ":8080",
            ),
        ):
            with self.subTest(url=url):
                result = self.checked_report(url)
                item = next(s for s in result["signals"] if s["rule"] == rule)
                self.assertEqual(item["field"], field)
                text = result["parts"][field]
                self.assertEqual(text[item["start"] : item["end"]], expected)
        for domain in (
            "trycloudflare.com",
            "ngrok-free.app",
            "s3.amazonaws.com",
            "blob.core.windows.net",
            "r2.dev",
            "notion.site",
            "duckdns.org",
        ):
            result = self.checked_report("project." + domain)
            tenant = next(
                s for s in result["signals"] if s["rule"] == "tenant"
            )
            host = result["parts"]["host"]
            self.assertEqual(domain, host[tenant["start"] : tenant["end"]])

    def test_masked_claim_and_redirect(self) -> None:
        """A report may identify the host but must hide the credentials."""
        result = self.checked_report(
            "https://www.google.com:private-pass@evil.example/"
        )
        self.assertEqual(result["label"], "Phishing")
        self.assertEqual(result["parts"]["host"], "evil.example")
        self.assertNotIn("private-pass", json.dumps(result))
        self.assertNotIn("google", json.dumps(result))
        for signal in result["signals"]:
            self.assertEqual(signal["field"], "userinfo")
            self.assertEqual(signal["detail"], "•••@")
        for key in (
            "url",
            "redirect_to",
            "return_to",
            "redir",
            "callback",
            "to",
            "u",
            "r",
        ):
            with self.subTest(key=key):
                result = self.checked_report(
                    f"https://site.example/?id=private&to=/local&{key}="
                    "https%25253A%25252F%25252Fother.example%25252F"
                )
                self.assertNotIn("private", json.dumps(result))
                item = next(
                    s for s in result["signals"] if s["rule"] == "redirect"
                )
                self.assertEqual(item["field"], "query")
                query = result["parts"]["query"]
                self.assertEqual(
                    query[item["start"] : item["end"]], key + "=•••"
                )
                self.assertEqual(item["detail"], key + " → other.example")

    def test_no_spurious_highlights(self) -> None:
        """Do not display evidence suppressed by the detector."""
        for url in (
            "www.amazon.co.jp",
            "www.amazon.ca",
            "www.amazon.com.br/gp/css/order-history",
            "www.google.de",
            "www.paypal.co.uk",
            "www.dhl.co.uk",
            "www.binance.us",
            "my.account.shop.co.uk/login",
            "developer-documentation.dev",
            "digital-marketing-agency.com",
            "the-new-york-times.example",
            "https://site.example:443/",
            "http://site.example:80/",
        ):
            with self.subTest(url=url):
                result = self.checked_report(url)
                self.assertEqual("Safe", result["label"])
                self.assertFalse(
                    {"entropy", "brand_host", "depth", "nonstandard_port"}
                    & {s["rule"] for s in result["signals"]}
                )
        result = self.checked_report("dhl-tracking.xyz")
        self.assertNotIn("entropy", {s["rule"] for s in result["signals"]})
        self.assertEqual(result["label"], "Phishing")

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
