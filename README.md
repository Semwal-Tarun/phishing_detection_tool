# Linkscope

**Inspect a URL for phishing signals without opening it.** Linkscope highlights suspicious parts of the address, explains each finding, and shows how much it contributed to the risk score.

![Linkscope showing a 45/100 Suspicious verdict with three highlighted signals](docs/linkscope.png)

The local website, CLI, and Python API use the same 18 rules. All three work offline with **Python 3.10+** and the standard library. There are no external dependencies, API keys, or trained models.

## Quick start

```bash
git clone https://github.com/Semwal-Tarun/phishing_detection_tool.git
cd phishing_detection_tool
python website.py --open
```

On Windows, you can also double-click **Start Linkscope.cmd**. On macOS or Linux, use `python3` if needed.

The Python command opens [127.0.0.1:8765](http://127.0.0.1:8765/). If the port is busy, run `python website.py --port 0 --open`. Keep the terminal open while scanning and press **Ctrl+C** to stop.

Paste a URL, enter a domain, or drop a UTF-8 `.txt` file containing one link (up to 32 KiB). Choose **Scan link**, then expand a finding to see its source. The three built-in examples use benchmark records.

## Reading a scan

The **Confidence score** measures the strength of phishing signals. It adds rule points up to 100. An 80/100 score does **not** mean an 80% chance of fraud.

| Score | Verdict | Suggested action |
|---|---|---|
| 0–29 | Safe | Few signals detected. Check the domain before sharing sensitive information. |
| 30–64 | Suspicious | Verify the link with the sender through a separate channel. |
| 65–100 | Phishing | Avoid opening it. Go directly to the official app or website. |

In the screenshot, account-related language adds **20** points, a user-controlled hosting service adds **15**, and a hyphenated hostname adds **10**. The result is **45/100**, enough to warrant review. Each rule counts once, and overlapping brand matches contribute only one brand score.

[detector.py](detector.py) checks URL structure, brand placement, Unicode lookalikes, redirect parameters, and random-looking host labels. [config.py](config.py) contains the dictionaries, weights, and thresholds. [explain.py](explain.py) maps each finding to the matching text.

The rules draw on [Mohammad et al.](https://eprints.hud.ac.uk/id/eprint/24330/6/MohammadPhishing14July2015.pdf), [Unicode security guidance](https://www.unicode.org/reports/tr39/), [OWASP's redirect guidance](https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html), and [Interisle's Phishing Landscape](https://domainnamewire.com/wp-content/Interisle_Phishing-Landscape-2025.pdf). The point values are project-specific choices.

## CLI and Python API

The website accepts bare domains. The CLI and API expect absolute HTTP or HTTPS URLs.

```bash
python detector.py "https://wordpress.org/"
```

```json
{"label": "Safe", "score": 0, "reasons": {}}
```

For batch checks, pipe one URL per line to `python detector.py`. The CLI emits one JSON object per input. Invalid input produces an `error` object and exit code 2. All valid verdicts exit with code 0.

```python
from detector import analyze

result = analyze("https://wordpress.org/")
print(result.label, result.score, result.reasons)
```

## Evaluation

```bash
python -m unittest -v
python test_suite.py --split holdout
python test_suite.py
```

The benchmark contains 100 links marked verified and online by [PhishTank](https://phishtank.org/developer_info.php) at collection time and 100 presumed benign project and vendor links matched to [Tranco](https://tranco-list.eu/methodology). The development split contains 160 records. The remaining 40 were held out during tuning.

| Dataset | Alert threshold | Correct | False positives | False negatives | Accuracy |
|---|---|---:|---:|---:|---:|
| Holdout | Suspicious or higher | 31/40 | 0 | 9 | 77.5% |
| Holdout | Phishing only | 24/40 | 0 | 16 | 60.0% |
| Full snapshot | Suspicious or higher | 175/200 | 0 | 25 | 87.5% |
| Full snapshot | Phishing only | 141/200 | 0 | 59 | 70.5% |

> [!WARNING]
> The review threshold caught **11 of 20** held-out phishing links. The other nine received a Safe verdict. The sample is small and some campaigns appear in both splits. A low score cannot guarantee safety.

Run `python test_suite.py --audit` for a CSV comparison of three rule configurations without raw URLs. The public fixture removes selected tracking values, user information, and opaque identifiers. All 200 records retain the original verdicts, scores, and triggered rules. Treat the fixture as untrusted data and never visit its destinations.

## Privacy and limits

The browser sends text only to a local Python server on `127.0.0.1`. Linkscope keeps no scan history. Reports mask credentials, query values, and fragments, but hostnames and paths may still contain private information. Review reports before sharing them.

The engine never resolves DNS, queries WHOIS, checks certificates, follows redirects, or loads a destination. It cannot see a credential form, inspect a compromised page, or discover where a short link leads. Use it for initial review and keep normal browser protections enabled.
