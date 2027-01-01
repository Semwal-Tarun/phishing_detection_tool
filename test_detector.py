"""Regression checks use the frozen links and isolated lexical components."""

import io
import json
import unittest
from contextlib import redirect_stdout
from dataclasses import replace
from unittest.mock import patch

import config
import detector
import test_suite


class DetectionTests(unittest.TestCase):
    """Exercise real decisions plus parser and policy boundaries."""

    @classmethod
    def setUpClass(cls) -> None:
        """Use record IDs to avoid publishing clickable threats in source."""
        cls.urls = {r["id"]: r["url"] for r in test_suite.load_rows()}

    def test_snapshot(self) -> None:
        """Preserve all labels, provenance IDs and disjoint samples."""
        rows = test_suite.load_rows()
        self.assertEqual(200, len(self.urls))
        self.assertEqual(100, len({r["record"] for r in rows[:100]}))
        for label in ("Phishing", "Safe"):
            group = [r for r in rows if r["label"] == label]
            self.assertEqual(100, len(group))
            self.assertEqual(20, sum(r["split"] == "holdout" for r in group))

    def test_offline_metrics(self) -> None:
        """Refuse network access and check both policies for all iterations."""
        with (
            patch("socket.socket", side_effect=AssertionError),
            patch("socket.getaddrinfo", side_effect=AssertionError),
            patch("socket.gethostbyname", side_effect=AssertionError),
            patch("socket.create_connection", side_effect=AssertionError),
        ):
            for policy, expected, strict in (
                (config.BASELINE, (11, 1, 99, 89), 103),
                (config.REGIONAL, (61, 0, 100, 39), 141),
                (config.DEFAULT, (72, 0, 100, 28), 141),
            ):
                results = test_suite.evaluate("all", policy)
                metrics = test_suite.metrics(results)
                self.assertEqual(
                    expected,
                    tuple(metrics[k] for k in ("tp", "fp", "tn", "fn")),
                )
                self.assertEqual(
                    strict, test_suite.metrics(results, strict=True)["correct"]
                )
                for _, verdict in results:
                    self.assertEqual(
                        verdict.score, min(100, sum(verdict.reasons.values()))
                    )

    def test_split(self) -> None:
        """Guard the original held-out comparison."""
        for split, count in (("development", 141), ("holdout", 31)):
            rows = test_suite.evaluate(split, config.DEFAULT)
            self.assertEqual(count, test_suite.metrics(rows)["correct"])

    def test_userinfo(self) -> None:
        """Read the actual hostname after the last authority delimiter."""
        fields = detector.extract(self.urls["P069"])
        self.assertTrue(detector.userinfo(fields))
        self.assertTrue(fields.host.endswith(".run.app"))
        self.assertFalse(detector.brand_host(fields))

    def test_redirect(self) -> None:
        """An allowed root redirect does not disable other target checks."""
        fields = detector.extract(self.urls["S081"])
        self.assertFalse(detector.redirect(fields))
        self.assertTrue(detector.redirect(replace(fields, expanded=False)))
        self.assertTrue(
            detector.redirect(
                replace(
                    fields, query=fields.query + (("next", self.urls["P003"]),)
                )
            )
        )

    def test_boundaries(self) -> None:
        """Check inclusive thresholds and capping of combined evidence."""
        for key, label, score in (
            ("S066", "Safe", 20),
            ("P036", "Suspicious", 30),
            ("P004", "Phishing", 65),
            ("P013", "Phishing", 100),
        ):
            verdict = detector.analyze(self.urls[key])
            self.assertEqual((label, score), (verdict.label, verdict.score))
        with self.assertRaises(ValueError):
            replace(config.DEFAULT, suspicious=65)
        with self.assertRaises(ValueError):
            replace(config.DEFAULT, weights={"lure": -1})

    def test_suffix_boundary(self) -> None:
        """A token or partial string is insufficient for a family match."""
        host = detector.extract(self.urls["S066"]).host
        self.assertTrue(detector.within(host, ("amazon.com",)))
        self.assertFalse(detector.within(host, ("mazon.com",)))
        self.assertFalse(detector.within(host, ("aws",)))

    def test_idn_components(self) -> None:
        """Check the UTS #39 PayPal example as a label, never as a URL."""
        label = "p\u0430yp\u0430l"
        encoded, numeric = detector.normalize(label)
        self.assertFalse(numeric)
        self.assertTrue(encoded.startswith("xn--"))
        self.assertEqual(encoded, detector.normalize(encoded)[0])
        fields = replace(
            detector.extract(self.urls["S001"]),
            unicode_labels=(encoded.encode("ascii").decode("idna"),),
        )
        self.assertTrue(detector.mixed_script(fields))
        self.assertTrue(detector.brand_lookalike(fields))
        self.assertFalse(
            detector.mixed_script(
                replace(fields, unicode_labels=("paypal", "\u0430"))
            )
        )

    def test_numeric_components(self) -> None:
        """Use published host literals from Mohammad et al. and RFC 3849."""
        for literal in ("125.98.3.123", "0x58.0xCC.0xCA.0x62", "2001:db8::1"):
            self.assertTrue(detector.normalize(literal)[1])
        for invalid in ("", ".", "0xFFFFFFFFF", "999.999", "a" * 64):
            with self.assertRaises(ValueError):
                detector.normalize(invalid)

    def test_entropy_and_typos(self) -> None:
        """Use small character distributions and observed brand tokens."""
        self.assertEqual(detector.shannon("aaaa"), 0)
        self.assertEqual(detector.shannon("abcd"), 2)
        self.assertTrue(detector.single_edit("trzor", "trezor"))
        self.assertTrue(detector.single_edit("ledgers", "ledger"))
        self.assertFalse(detector.single_edit("ledger", "ledger"))
        self.assertFalse(detector.single_edit("ledger", "trezor"))

    def test_official_domains(self) -> None:
        """Regional brand domains must match on a DNS label boundary."""
        for site in (
            "www.amazon.co.jp/",
            "www.amazon.ca/",
            "www.amazon.com.br/gp/css/order-history",
            "www.google.de/",
            "www.paypal.co.uk/",
            "www.dhl.co.uk/",
            "www.binance.us/",
            "www.vinted.sk/",
            "www.amazon.com.au/",
            "WWW.GOOGLE.DE./",
        ):
            with self.subTest(site=site):
                result = detector.analyze("https://" + site)
                self.assertNotIn("brand_host", result.reasons)
                self.assertEqual("Safe", result.label)
        for host in (
            "amazon.ca.other.example",
            "paypal.co.uk.example",
            "google.fakegoogle.de",
            "amazon.co.example",
            "google.amazon.ca",
        ):
            with self.subTest(host=host):
                self.assertIn(
                    "brand_host", detector.analyze("https://" + host).reasons
                )

    def test_regional_brand_boundaries(self) -> None:
        """Each verified regional host scores zero only in its own family."""
        domains = (
            "apple.co.jp",
            "apple.co.uk",
            "apple.ca",
            "apple.de",
            "apple.fr",
            "apple.in",
            "apple.com.br",
            "apple.com.au",
            "netflix.co.uk",
            "netflix.ca",
            "netflix.de",
            "netflix.fr",
            "netflix.in",
            "netflix.com.br",
            "netflix.com.au",
            "microsoft.co.uk",
            "microsoft.co.jp",
            "microsoft.ca",
            "microsoft.de",
            "microsoft.fr",
            "microsoft.in",
            "microsoft.com.br",
            "microsoft.com.au",
            "paypal.in",
            "paypal.com.br",
            "amazon.com.be",
            "amazon.eg",
            "google.be",
            "google.com.ar",
            "google.com.hk",
            "google.com.tw",
            "google.com.tr",
            "google.co.id",
            "google.com.my",
            "google.com.ph",
            "google.co.th",
            "google.com.vn",
            "google.se",
            "google.dk",
            "google.no",
            "google.fi",
            "google.pt",
            "dhl.com.br",
            "facebook.de",
            "facebook.fr",
            "outlook.jp",
            "outlook.de",
            "outlook.fr",
            "adobe.de",
            "dropbox.de",
            "dropbox.co.uk",
            "icloud.com.cn",
        )
        for domain in domains:
            with self.subTest(domain=domain):
                official = detector.analyze(f"https://www.{domain}/")
                self.assertEqual(("Safe", 0), (official.label, official.score))
                lookalike = detector.analyze(f"https://{domain}.evil.example/")
                self.assertIn("brand_host", lookalike.reasons)
                self.assertEqual("Phishing", lookalike.label)

    def test_public_suffix_depth(self) -> None:
        """Collapse only a terminal multi-part suffix, not an interior pair."""
        for suffix in (
            "co.uk",
            "org.uk",
            "com.br",
            "co.jp",
            "co.in",
            "com.au",
            "co.za",
            "com.mx",
            "com",
        ):
            with self.subTest(suffix=suffix):
                host = "my.account.shop." + suffix
                self.assertNotIn(
                    "depth", detector.analyze(f"https://{host}/login").reasons
                )
                self.assertIn(
                    "depth",
                    detector.analyze(f"https://www.{host}/login").reasons,
                )
        self.assertIn(
            "depth", detector.analyze("https://a.b.co.uk.example/").reasons
        )

    def test_hyphenated_entropy(self) -> None:
        """Separating readable words should not pool their alphabets."""
        for host in (
            "developer-documentation.dev",
            "digital-marketing-agency.com",
            "the-new-york-times.example",
            "dhl-tracking.xyz",
        ):
            with self.subTest(host=host):
                result = detector.analyze("https://" + host)
                self.assertNotIn("entropy", result.reasons)
                self.assertIn("hyphen", result.reasons)
        for host in (
            "xk9q2m7p4w1z.example",
            "docs-xk9q2m7p4w1z.example",
            "xk9q2m-7p4w1z.example",
        ):
            with self.subTest(host=host):
                self.assertIn(
                    "entropy", detector.analyze("https://" + host).reasons
                )

    def test_visual_substitutions(self) -> None:
        """Recognize changed brands without matching arbitrary prefixes."""
        for host in (
            "rnicrosoft.com",
            "vvallet-connect.com",
            "amaz0nlogin.example",
            "1edger.com",
            "5fr.weebly.com",
        ):
            with self.subTest(host=host):
                result = detector.analyze("https://" + host + "/")
                self.assertIn("brand_lookalike", result.reasons)
                self.assertEqual("Phishing", result.label)
        for host in (
            "5fr.example",
            "amaz0nforest.example",
            "rnicrosoft.microsoft.com",
            "walletconnect.com",
        ):
            self.assertNotIn(
                "brand_lookalike", detector.analyze("https://" + host).reasons
            )

    def test_userinfo_claims(self) -> None:
        """Unrelated domain and brand claims escalate generic userinfo."""
        for name in (
            "www.google.com",
            "paypal",
            "accounts.other.example",
            "google%2Ecom",
        ):
            with self.subTest(name=name):
                result = detector.analyze(f"https://{name}@evil.example/")
                self.assertEqual("Phishing", result.label)
                self.assertIn("userinfo_mismatch", result.reasons)
        for name in ("person", "person:google.com", "google", "google.com"):
            result = detector.analyze(f"https://{name}@www.google.com/")
            self.assertEqual({"userinfo": 45}, result.reasons)

    def test_hosted_platforms(self) -> None:
        """Check tenant suffixes and specific publishing paths."""
        for domain in (
            "trycloudflare.com",
            "ngrok-free.app",
            "s3.amazonaws.com",
            "blob.core.windows.net",
            "r2.dev",
            "notion.site",
            "duckdns.org",
        ):
            with self.subTest(domain=domain):
                self.assertIn(
                    "tenant",
                    detector.analyze(f"https://project.{domain}/").reasons,
                )
                self.assertNotIn(
                    "tenant",
                    detector.analyze(
                        f"https://project.{domain}.example/"
                    ).reasons,
                )
        for site in (
            "docs.google.com/forms/",
            "sites.google.com/view/page",
            "s3.amazonaws.com/bucket/key",
        ):
            self.assertIn(
                "tenant", detector.analyze("https://" + site).reasons
            )
        for site in (
            "docs.google.com/forms-help/",
            "docs.google.com/document/",
            "docs.google.com.example/forms/",
            "s3.amazonaws.com/",
        ):
            self.assertNotIn(
                "tenant", detector.analyze("https://" + site).reasons
            )

    def test_encoded_redirects(self) -> None:
        """Decode bounded layers and continue past unusable parameters."""
        triple = "https%25253A%25252F%25252Fother.example%25252F"
        for key in (
            "url",
            "redirect_to",
            "return_to",
            "redir",
            "callback",
            "to",
            "u",
            "r",
            "REDIR",
        ):
            with self.subTest(key=key):
                result = detector.analyze(
                    f"https://site.example/?{key}={triple}"
                )
                self.assertIn("redirect", result.reasons)
        for target in (
            "/login",
            "//site.example/",
            "https://site.example/",
            triple.replace("%", "%25252525"),
        ):
            result = detector.analyze("https://site.example/?to=" + target)
            self.assertNotIn("redirect", result.reasons)
        result = detector.analyze(
            "https://site.example/?u=%5B&r=//other.example"
        )
        self.assertIn("redirect", result.reasons)

    def test_port_signal(self) -> None:
        """The explicit port adds only weak evidence."""
        for scheme in ("http", "https"):
            for suffix in ("", ":80", ":443"):
                result = detector.analyze(f"{scheme}://site.example{suffix}/")
                self.assertNotIn("nonstandard_port", result.reasons)
        result = detector.analyze("http://evil.example:8443/login")
        self.assertEqual({"nonstandard_port": 10, "lure": 20}, result.reasons)
        self.assertEqual("Suspicious", result.label)
        self.assertEqual(
            "Safe", detector.analyze("https://site.example:8080/").label
        )

    def test_invalid_input(self) -> None:
        """Reject unsupported input without repeating it to the caller."""
        for value in (
            "",
            "[",
            "%",
            "\t",
            "\\",
            "\u202e",
            "\x00",
            "\ud800",
            "x" * (config.MAX_LENGTH + 1),
        ):
            with self.assertRaisesRegex(ValueError, "invalid or unsupported"):
                detector.analyze(value)

    def test_stream(self) -> None:
        """Consume an oversized line once and recover at the next record."""
        data = "a" * (config.MAX_LENGTH * 4) + "\n" + self.urls["S001"]
        self.assertEqual(
            ["", self.urls["S001"]],
            list(detector.read_urls(io.StringIO(data))),
        )

    def test_command_line(self) -> None:
        """JSON output is ordered, keeps going and never echoes input."""
        buffer = io.StringIO()
        values = [self.urls["P069"], "", self.urls["S001"]]
        with (
            patch("sys.argv", ["detector.py"]),
            patch("sys.stdin", io.StringIO("\n".join(values))),
            redirect_stdout(buffer),
        ):
            self.assertEqual(2, detector.main())
        first, error, last = map(json.loads, buffer.getvalue().splitlines())
        self.assertEqual("Phishing", first["label"])
        self.assertIn("error", error)
        self.assertEqual("Safe", last["label"])
        self.assertNotIn("://", buffer.getvalue())
        self.assertNotIn("run.app", buffer.getvalue())


if __name__ == "__main__":
    unittest.main()
