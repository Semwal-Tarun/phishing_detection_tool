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
                (config.DEFAULT, (75, 0, 100, 25), 141),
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
        for split, count in (("development", 144), ("holdout", 31)):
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
