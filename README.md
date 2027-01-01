# Linkscope

**Check a URL for phishing signals without opening it.** Linkscope highlights the parts of a link that look suspicious, explains why they matter, and shows how many points each one added.

Use the local website, the command line, or the Python API. All three use the same **18 rules** and run offline with **Python 3.10+** and its standard library. No API keys, machine learning models, or package installation are required.

[Quick start](#quick-start) · [Reading a scan](#reading-a-scan) · [CLI and Python](#cli-and-python) · [Benchmark](#benchmark) · [Research](REFERENCES.md)

![Linkscope showing a Suspicious example with a score of 45 out of 100 and three highlighted signals](docs/linkscope.png)

> [!WARNING]
> **Safe means the URL scored below the review threshold.** Linkscope cannot see the page behind a link. In the held-out test, 9 of 20 phishing links received a Safe verdict.

## Quick start

Clone the repository or download and extract the ZIP from GitHub.

```bash
git clone https://github.com/Semwal-Tarun/phishing_detection_tool.git
cd phishing_detection_tool
python --version
python website.py --open
```

On macOS or Linux, use `python3` if that is your Python 3 command. On Windows, you can also double-click **[Start Linkscope.cmd](Start%20Linkscope.cmd)** in the downloaded folder.

The Python command opens [http://127.0.0.1:8765/](http://127.0.0.1:8765/). The Windows launcher picks a free port. Keep the terminal open while scanning and press **Ctrl+C** to stop the server.

1. Paste a link, type a domain, or drop a UTF-8 `.txt` file containing one link, up to 32 KiB. The website assumes HTTPS for bare domains.
2. Select **Scan link**. The opening report is an example. You can also try the **Safe**, **Suspicious**, and **Phishing** examples without visiting their destinations.
3. Expand a finding to see which URL component triggered it and the research behind the rule. **Copy report** copies the findings without the original URL.

If the port is busy, run `python website.py --port 0 --open`. If the browser does not open, use the address printed in the terminal. Opening `web/index.html` directly skips the Python server.

## Reading a scan

The **Confidence score** measures the strength of phishing signals on a 0–100 scale. Higher scores indicate greater concern. A score of 45 does **not** mean a 45% probability of fraud.

| Score | Verdict | Suggested action |
|---:|---|---|
| 0–29 | Safe | Check the domain before sharing sensitive information. |
| 30–64 | Suspicious | Verify the link with the sender through a separate channel. |
| 65–100 | Phishing | Avoid opening it. Go directly to the official app or website. |

### Why the example scored 45

The screenshot shows benchmark record `P016`. Three clues contributed to the verdict.

| Highlight | Rule | Reason | Points |
|---|---|---|---:|
| `account` | `lure` | Account prompts can encourage people to share credentials. Genuine sign-in pages also use this language. | 20 |
| `vercel.app` | `tenant` | Customers can publish their own pages under this hosting domain. The provider's name does not identify the author. | 15 |
| `-` | `hyphen` | Dashes can join convincing words in a hostname. This is weak evidence on its own. | 10 |
| | | **Suspicious** | **45** |

Each rule scores at most once. Only the first matching brand rule contributes, so repeating the same brand in the hostname and path cannot multiply those points. The total is capped at 100. [REFERENCES.md](REFERENCES.md) maps the rules to research and explains the weight choices.

## CLI and Python

The CLI and `analyze()` require absolute HTTP or HTTPS URLs. Run these examples from the repository root.

```bash
python detector.py "https://wordpress.org/"
```

```json
{"label": "Safe", "score": 0, "reasons": {}}
```

Pass multiple quoted URLs or pipe one URL per line. The CLI writes one JSON object per input, in order.

```powershell
'https://wordpress.org/', 'https://nextcloud.com/' | python detector.py
```

Invalid input produces an `error` object and processing continues. Exit code `2` indicates an input or invocation error. All valid verdicts exit with `0`, including Phishing. Read the JSON label when automating decisions.

### Reproduce the screenshot in Python

```python
from detector import analyze
from test_suite import load_rows

sample = next(row for row in load_rows() if row["id"] == "P016")
result = analyze(sample["url"])

print(result.label, result.score)  # Suspicious 45
print(result.reasons)  # {'lure': 20, 'tenant': 15, 'hyphen': 10}
```

<details>
<summary>Scan a UTF-8 file or try a custom threshold</summary>

Create `links.txt` with one absolute URL per line. This example raises the review threshold to 40 for this run only.

```python
from dataclasses import replace
from pathlib import Path

from config import DEFAULT
from detector import analyze

policy = replace(DEFAULT, suspicious=40)
with Path("links.txt").open(encoding="utf-8") as stream:
    for number, line in enumerate(stream, 1):
        try:
            result = analyze(line.rstrip("\r\n"), policy)
        except ValueError:
            print(number, "Unsupported input — review manually")
            continue
        print(number, result.label, result.score, result.reasons)
```

To adjust weights, pass a merged mapping such as `weights={**DEFAULT.weights, "lure": 15}` to `replace`. Retain every rule key and evaluate changes on fresh data. The published metrics below use the default policy.

</details>

## Benchmark

The frozen [benchmark](benchmark.json) contains 200 distinct URLs collected on January 1, 2027. [PhishTank](https://phishtank.org/developer_info.php) marked 100 as verified and online at collection time. The 100 **presumed benign** links include 65 published project links and 35 cloud or marketing links from domains ranked by [Tranco](https://tranco-list.eu/methodology). Popularity alone cannot establish safety.

The rules were tuned on 160 records. The other 40 were held out for evaluation. The table counts a link as positive at two different thresholds.

| Dataset | Positive verdicts | Correct | False positives | False negatives | Accuracy |
|---|---|---:|---:|---:|---:|
| Holdout | Suspicious or Phishing | 31/40 | 0 | 9 | 77.5% |
| Holdout | Phishing only | 24/40 | 0 | 16 | 60.0% |
| Full snapshot | Suspicious or Phishing | 175/200 | 0 | 25 | 87.5% |
| Full snapshot | Phishing only | 141/200 | 0 | 59 | 70.5% |

**The review threshold caught 11 of 20 held-out phishing links.** Four received Phishing and seven received Suspicious. All 20 presumed benign holdout links received Safe. The small sample shares some campaigns and vendors with the development set. These figures cannot predict performance on everyday traffic.

Read the [engineering log](ENGINEERING_LOG.md) for the baseline, revisions, and remaining misses. The [decision ledger](decisions.csv) compares all three policies without displaying raw links.

### Run the tests

```bash
python -S -m unittest -v
python test_suite.py --split holdout
python test_suite.py
```

<details>
<summary>Compare earlier policies and inspect individual decisions</summary>

```bash
python test_suite.py --baseline
python test_suite.py --regional
python test_suite.py --split development
python test_suite.py --show errors
python test_suite.py --show strict-errors
python test_suite.py --show all
python test_suite.py --audit
```

The `--show` options display defanged URLs. Use a private terminal because paths and query strings may contain sensitive information. `--audit` prints a CSV comparison without URLs.

> [!CAUTION]
> The fixture contains real phishing URLs. JSON escaping reduces accidental clicks, but parsing restores the original strings. Never open the samples. All tests use the committed snapshot offline.

</details>

## Privacy and limitations

- **Local processing.** The website sends the submitted text to Python over loopback on `127.0.0.1`. It loads bundled assets, disables caching, and writes no scan history. Keep this server local.
- **No destination requests.** Scoring performs no DNS, WHOIS, RDAP, TLS, HTTP, redirect, or live reputation checks. It cannot inspect page content, resolve a short link, or identify every compromised site.
- **Sensitive links.** The breakdown masks credentials, query values, and fragments. Hostnames and paths may still identify people or services. The original input remains visible until cleared. Avoid pasting secrets or passing them through shell history.
- **Parsing limits.** Inputs over 8,192 characters, queries over 256 fields, malformed hosts, and ambiguous characters can be rejected. Treat errors as unclassified. Brand coverage, Unicode lookalike checks, and hosting lists are incomplete.

## Project map

| Files | Purpose |
|---|---|
| [detector.py](detector.py) · [config.py](config.py) | URL parsing, rule functions, scoring policies, thresholds, and dictionaries |
| [website.py](website.py) · [web/](web/) · [explain.py](explain.py) | Local server, browser interface, highlighted evidence, and explanations |
| [test_detector.py](test_detector.py) · [test_website.py](test_website.py) | Regression checks for scoring, offline behavior, input handling, and website parity |
| [test_suite.py](test_suite.py) · [decisions.csv](decisions.csv) | Reproducible evaluation and per-record results |
| [build_benchmark.py](build_benchmark.py) | Optional reconstruction from the original seven raw files and response dates. See the [source manifest](REFERENCES.md#snapshot-manifest-and-reproducibility). |

For the evidence behind each rule, see [REFERENCES.md](REFERENCES.md). For design decisions, failure analysis, and testing history, see [ENGINEERING_LOG.md](ENGINEERING_LOG.md).
