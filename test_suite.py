"""Offline benchmark runner. Never fetch, open or follow a sample URL."""

import argparse
import csv
import hashlib
import json
import sys
from pathlib import Path

import config
from detector import Verdict, analyze

DATA = Path(__file__).with_name("benchmark.json")
SHA256 = "3a2eb990b24db5d0ebdc8f2514d4965bf55137efcdfcd646e1e5d332c3ba6bab"
Row = dict[str, str]
Results = list[tuple[Row, Verdict]]


def load_rows() -> list[Row]:
    """Detect accidental dataset drift before reporting results."""
    data = DATA.read_bytes().replace(b"\r\n", b"\n")
    if hashlib.sha256(data).hexdigest() != SHA256:
        raise ValueError("benchmark changed; verify its provenance")
    rows = json.loads(data)["rows"]
    if len(rows) != 200 or len({r["url"] for r in rows}) != 200:
        raise ValueError("expected 200 distinct records")
    return rows


def evaluate(split: str, policy: config.Policy) -> Results:
    """Reject unsupported samples to keep the denominator fixed."""
    results = []
    for row in load_rows():
        if split != "all" and split != row["split"]:
            continue
        try:
            results.append((row, analyze(row["url"], policy)))
        except ValueError as error:
            raise ValueError(f"unsupported record {row['id']}") from error
    return results


def metrics(results: Results, strict: bool = False) -> dict[str, int | float]:
    """Report confusion counts for review or phishing-only decisions."""
    counts = dict(tp=0, fp=0, tn=0, fn=0)
    for row, verdict in results:
        actual = row["label"] == "Phishing"
        alert = (
            verdict.label == "Phishing" if strict else verdict.label != "Safe"
        )
        counts[
            ("t" if actual == alert else "f") + ("p" if alert else "n")
        ] += 1
    correct = counts["tp"] + counts["tn"]
    return dict(
        total=len(results),
        correct=correct,
        **counts,
        accuracy=100 * correct / len(results),
    )


def defang(url: str) -> str:
    """Make destinations inert and escape terminal control characters."""
    return ascii(url.replace("://", "[:]//").replace(".", "[.]"))[1:-1]


def audit_report() -> None:
    """Export a reproducible decision ledger with no clickable links."""
    writer = csv.writer(sys.stdout, lineterminator="\n")
    names = ("baseline", "regional", "final")
    writer.writerow(
        ["id", "split", "actual"]
        + [
            f"{name}_{key}"
            for name in names
            for key in ("label", "score", "rules")
        ]
    )
    for row in load_rows():
        record = [row["id"], row["split"], row["label"]]
        for policy in (config.BASELINE, config.REGIONAL, config.DEFAULT):
            result = analyze(row["url"], policy)
            record.extend(
                [result.label, str(result.score), " ".join(result.reasons)]
            )
        writer.writerow(record)


def main() -> None:
    """Print metrics and optionally all decisions or just review errors."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--audit",
        action="store_true",
        help="CSV of all records and policies without URLs",
    )
    versions = parser.add_mutually_exclusive_group()
    versions.add_argument("--baseline", action="store_true")
    versions.add_argument("--regional", action="store_true")
    parser.add_argument(
        "--split", default="all", choices=("development", "holdout", "all")
    )
    parser.add_argument("--show", choices=("errors", "strict-errors", "all"))
    args = parser.parse_args()
    if args.audit:
        if args.split != "all" or args.show or args.baseline or args.regional:
            parser.error("--audit requires the complete comparison")
        audit_report()
        return
    policy = config.DEFAULT
    if args.baseline:
        policy = config.BASELINE
    if args.regional:
        policy = config.REGIONAL
    results = evaluate(args.split, policy)
    for strict in (False, True):
        print(
            "strict" if strict else "review",
            json.dumps(metrics(results, strict)),
        )
    if args.show:
        for row, result in results:
            alert = (
                result.label == "Phishing"
                if args.show == "strict-errors"
                else result.label != "Safe"
            )
            correct = (row["label"] == "Phishing") == alert
            if args.show == "all" or not correct:
                print(
                    row["id"],
                    row["label"],
                    result.label,
                    result.score,
                    ",".join(result.reasons) or "-",
                    defang(row["url"]),
                )


if __name__ == "__main__":
    main()
