"""Explainable lexical screening of absolute web URLs. No network I/O."""

import argparse
import json
import math
import re
import sys
import unicodedata
from collections import Counter
from collections.abc import Iterator
from dataclasses import asdict, dataclass
from ipaddress import ip_address
from typing import TextIO
from urllib.parse import parse_qsl, unquote, urlsplit

import config


@dataclass(frozen=True)
class Features:
    """Normalized URL fields shared by independent rules."""

    expanded: bool
    contextual: bool
    host: str
    labels: tuple[str, ...]
    unicode_labels: tuple[str, ...]
    numeric: bool
    credentials: bool
    host_words: frozenset[str]
    path: str
    path_words: frozenset[str]
    query: tuple[tuple[str, str], ...]
    port: int | None = None
    misleading_userinfo: bool = False


@dataclass(frozen=True)
class Verdict:
    """Public result, deliberately excluding raw URLs and query values."""

    label: str
    score: int
    reasons: dict[str, int]


def words(value: str) -> frozenset[str]:
    """Extract ASCII tokens for the configured dictionaries."""
    return frozenset(re.findall(r"[a-z0-9]+", value.lower()))


def normalize(host: str) -> tuple[str, bool]:
    """Canonicalize a host or reject ambiguous and malformed addresses."""
    host = host.translate(
        str.maketrans("\u3002\uff0e\uff61", "...")
    ).removesuffix(".")
    if not host or "%" in host or len(host) > 253:
        raise ValueError("invalid host")
    try:
        return str(ip_address(host)), True
    except ValueError:
        pass
    if any(len(part) > 63 for part in host.split(".")):
        raise ValueError("oversize host label")
    ascii_host = host.encode("idna").decode("ascii").lower()
    labels = ascii_host.split(".")
    if len(ascii_host) > 253 or any(
        not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in labels
    ):
        raise ValueError("invalid host labels")
    if re.fullmatch(r"0x[0-9a-f]+|[0-9]+", labels[-1]):
        if len(labels) > 4:
            raise ValueError("invalid numeric host")
        for i, label in enumerate(labels):
            base = (
                16
                if label.startswith("0x")
                else 8
                if label.startswith("0")
                else 10
            )
            limit = 256 if i < len(labels) - 1 else 256 ** (5 - len(labels))
            if int(label, base) >= limit:
                raise ValueError("numeric host out of range")
        return ascii_host, True
    return ascii_host, False


def extract(url: str, policy: config.Policy = config.DEFAULT) -> Features:
    """Parse before decoding. Reject input we cannot safely interpret."""
    if not isinstance(url, str) or not 0 < len(url) <= config.MAX_LENGTH:
        raise ValueError("empty or oversized URL")
    if "\\" in url or re.search(r"[\s\x00-\x1f\x7f]", url):
        raise ValueError("ambiguous characters")
    if any(unicodedata.category(c) in {"Cf", "Cs", "Cc"} for c in url):
        raise ValueError("unsupported control or formatting character")
    if re.search(r"%(?![0-9a-fA-F]{2})", url):
        raise ValueError("invalid percent escape")
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise ValueError("absolute HTTP(S) URL required")
    authority = parts.netloc.rsplit("@", 1)[-1]
    if "[" in authority and not re.fullmatch(
        r"\[[^\]]+\](?::[0-9]+)?", authority
    ):
        raise ValueError("invalid bracketed host")
    if "]" in authority and "[" not in authority:
        raise ValueError("invalid bracketed host")
    if ":" in authority and not authority.endswith("]"):
        if not re.fullmatch(r"[0-9]{1,5}", authority.rsplit(":", 1)[1]):
            raise ValueError("invalid port syntax")
    if parts.port == 0:
        raise ValueError("invalid port")
    host, numeric = normalize(parts.hostname)
    if "[" in authority and ":" not in host:
        raise ValueError("expected an IPv6 address")
    labels = tuple(host.split("."))
    decoded = tuple(label.encode("ascii").decode("idna") for label in labels)
    return Features(
        policy.expanded,
        policy.contextual,
        host,
        labels,
        decoded,
        numeric,
        "@" in parts.netloc,
        words(host),
        parts.path,
        words(unquote(parts.path)),
        tuple(parse_qsl(parts.query, max_num_fields=256)),
        port=parts.port,
        misleading_userinfo=policy.contextual
        and identity_mismatch(parts.netloc.rpartition("@")[0], host),
    )


def within(host: str, domains: tuple[str, ...]) -> bool:
    """Match a complete DNS suffix, including its label boundary."""
    return any(host == d or host.endswith("." + d) for d in domains)


def userinfo(f: Features) -> bool:
    """A visible identity may precede the actual host."""
    return f.credentials


def identity_mismatch(userinfo: str, host: str) -> bool:
    """Retain only a mismatch flag. Never inspect the password as a brand."""
    if not userinfo:
        return False
    name = unquote(userinfo.partition(":")[0]).lower().rstrip(".")
    if foreign_brand(words(name), host, config.LOOKALIKE_BRANDS):
        return True
    if "." not in name:
        return False
    try:
        claimed, _ = normalize(name)
    except ValueError:
        return False
    return not within(host, (claimed.removeprefix("www."),))


def userinfo_mismatch(f: Features) -> bool:
    """Add evidence when a username impersonates a different host."""
    return f.misleading_userinfo


def nonstandard_port(f: Features) -> bool:
    """Unusual web ports are a weak cue, including on numeric hosts."""
    return f.contextual and f.port not in (None, 80, 443)


def numeric_host(f: Features) -> bool:
    """Recognize literal and legacy numeric addresses."""
    return f.numeric


def mixed_script(f: Features) -> bool:
    """Look for mixed Latin and Greek/Cyrillic letters per label."""
    for label in f.unicode_labels:
        scripts = {
            unicodedata.name(c, "").split(" ")[0] for c in label if c.isalpha()
        }
        if "LATIN" in scripts and scripts & {"CYRILLIC", "GREEK"}:
            return True
    return False


def foreign_brand(
    tokens: frozenset[str], host: str, brands: dict[str, tuple[str, ...]]
) -> bool:
    """Check brand claims against a small domain-family dictionary."""
    return any(
        token in tokens and not within(host, domains)
        for token, domains in brands.items()
    )


def brand_host(f: Features) -> bool:
    """Find a separate brand token on an unrelated host."""
    return foreign_brand(f.host_words, f.host, config.BRANDS) or (
        f.expanded and foreign_brand(f.host_words, f.host, config.MORE_BRANDS)
    )


def ambiguous_brand(f: Features) -> bool:
    """Short and dictionary-word brands have a lower confidence ceiling."""
    if not f.expanded:
        return False
    if foreign_brand(f.host_words, f.host, config.AMBIGUOUS_BRANDS):
        return True
    return (
        f.contextual
        and tenant(f)
        and foreign_brand(
            frozenset(t.rstrip("0123456789") for t in f.host_words),
            f.host,
            config.HOSTED_BRANDS,
        )
    )


def brand_path(f: Features) -> bool:
    """Avoid counting a host claim twice."""
    return foreign_brand(f.path_words, f.host, config.BRANDS) or (
        f.expanded
        and foreign_brand(
            f.path_words, f.host, config.MORE_BRANDS | config.AMBIGUOUS_BRANDS
        )
    )


def lure(f: Features) -> bool:
    """Find credential, payment or delivery terms outside query data."""
    tokens = f.host_words | f.path_words
    if tokens & config.LURES:
        return True
    return f.contextual and any(
        token.rstrip("0123456789") in config.EXTRA_LURES
        or token.startswith(config.JOINED_LURES)
        or token.endswith(config.JOINED_LURES)
        for token in tokens
    )


def challenge(f: Features) -> bool:
    """A CAPTCHA gate is weak evidence and only adds context."""
    return f.contextual and "captcha" in f.path_words


def single_edit(word: str, brand: str) -> bool:
    """Test one substitution, deletion or insertion in a short brand."""
    if abs(len(word) - len(brand)) > 1:
        return False
    if len(word) == len(brand):
        return sum(a != b for a, b in zip(word, brand, strict=True)) == 1
    short, long = sorted((word, brand), key=len)
    return any(long[:i] + long[i + 1 :] == short for i in range(len(long)))


def visual_skeleton(token: str) -> str:
    """Fold common visual substitutions, including pairs of letters."""
    folded = token.translate(config.LOOKALIKES)
    for pair, letter in config.MULTI_LOOKALIKES.items():
        folded = folded.replace(pair, letter)
    return folded


def lookalike_match(f: Features) -> tuple[int, int, str, str] | None:
    """Find the changed brand token and its offsets in the ASCII host."""
    if not f.contextual:
        return None
    offset = 0
    for label, decoded in zip(f.labels, f.unicode_labels, strict=True):
        for match in re.finditer(r"[^-]+", decoded):
            token = match.group()
            skeleton = visual_skeleton(token)
            if skeleton == token:
                continue
            # A compound name such as WalletConnect can span two tokens.
            end = match.end()
            following = decoded[end + 1 :].partition("-")[0]
            if following and skeleton + following in config.LOOKALIKE_BRANDS:
                skeleton += following
                token += "-" + following
                end += 1 + len(following)
            # Accept a complete brand or a brand joined to a known action.
            # The changed characters must be in the brand itself.
            for brand, domains in config.LOOKALIKE_BRANDS.items():
                if not skeleton.startswith(brand) or token.startswith(brand):
                    continue
                suffix = skeleton[len(brand) :]
                if suffix and suffix not in config.LOOKALIKE_SUFFIXES:
                    continue
                if len(brand) < 5 and not (tenant(f) or lure(f) or suffix):
                    continue
                if within(f.host, domains):
                    continue
                if decoded != label:
                    return offset, offset + len(label), decoded, brand
                return offset + match.start(), offset + end, token, brand
        offset += len(label) + 1
    return None


def brand_lookalike(f: Features) -> bool:
    """Check known brands for common visual substitutions."""
    return lookalike_match(f) is not None


def altered_match(f: Features) -> tuple[str, str] | None:
    """Return the first token and brand supported by full URL context."""
    if not f.contextual:
        return None
    corroborated = tenant(f) or lure(f) or risky_tld(f)
    brands = config.BRANDS | config.MORE_BRANDS | config.AMBIGUOUS_BRANDS
    for brand, domains in brands.items():
        if within(f.host, domains):
            continue
        for token in sorted(f.host_words):
            if (
                token.removeprefix(brand) in config.BRAND_MODIFIERS
                and token.startswith(brand)
                and len(brand) >= 4
            ):
                return token, brand
            if (
                corroborated
                and len(brand) >= config.BRAND_MIN_LENGTH
                and single_edit(token, brand)
            ):
                return token, brand
    return None


def altered_brand(f: Features) -> bool:
    """Catch compound lures and corroborated near-matches."""
    return altered_match(f) is not None


def shortener(f: Features) -> bool:
    """The destination behind a short link is opaque offline."""
    return within(f.host, config.SHORTENERS) or (
        f.expanded and within(f.host, config.EXTRA_SHORTENERS)
    )


def opaque_link(f: Features) -> bool:
    """A dynamic QR destination can change behind a stable short code."""
    return (
        f.expanded
        and f.host == "flowcode.com"
        and bool(re.fullmatch(r"/p/[A-Za-z0-9_-]+/?", f.path))
    )


def redirect_host(f: Features, key: str, value: str) -> str | None:
    """Return only the off-host destination, shared with the evidence view."""
    if key.lower() not in config.REDIRECT_KEYS:
        return None
    # parse_qsl already removed one layer. Bound further decoding even if
    # an input is still escaped after the limit.
    for _ in range(3):
        decoded = unquote(value)
        if decoded == value:
            break
        value = decoded
    try:
        target = urlsplit(value)
        if not target.hostname or target.scheme not in {"", "http", "https"}:
            return None
        host = normalize(target.hostname)[0]
        if (
            f.expanded
            and (f.host, host) in config.FIRST_PARTY_REDIRECTS
            and "@" not in target.netloc
            and target.scheme == "https"
            and target.path in ("", "/")
            and not target.fragment
            and target.port in (None, 443)
            and not target.query
        ):
            return None
        return host if host != f.host else None
    except ValueError:
        return None


def redirect(f: Features) -> bool:
    """Detect off-host web targets in common redirect parameters."""
    return any(redirect_host(f, key, value) for key, value in f.query)


def risky_tld(f: Features) -> bool:
    """Use repeated high abuse rates as a weak prior."""
    return f.labels[-1] in config.RISKY_TLDS or (
        f.expanded and f.labels[-1] in config.EXTRA_TLDS
    )


def tenant_path(f: Features) -> str | None:
    """Identify exact hosting routes without matching the provider's site."""
    prefix = config.TENANT_PATHS.get(f.host)
    if not f.contextual or not prefix or not f.path.startswith(prefix):
        return None
    if prefix == "/":
        bucket = unquote(f.path)[1:].partition("/")[0]
        return "/" + bucket if bucket else None
    return prefix


def tenant(f: Features) -> bool:
    """Identify hosts under selected multi-tenant services."""
    if tenant_path(f):
        return True
    domains = config.TENANTS + (config.EXTRA_TENANTS if f.expanded else ())
    return f.host not in domains and within(f.host, domains)


def shannon(label: str) -> float:
    """Return empirical bits per character."""
    probabilities = (n / len(label) for n in Counter(label).values())
    return -sum(p * math.log2(p) for p in probabilities)


def entropy_match(f: Features) -> tuple[int, str] | None:
    """Return the offset and text used to compute the entropy signal."""
    if f.numeric:
        return None
    offset = 0
    for label in f.labels[:-1]:
        start = offset
        offset += len(label) + 1
        if label.startswith("xn--") or len(label) < config.MIN_ENTROPY_LENGTH:
            continue
        # Historical policies measured the entire label. In the current
        # policy, test individual tokens before considering a segmented ID.
        if f.contextual and "-" in label:
            for token in re.finditer(r"[^-]+", label):
                text = token.group()
                if (
                    len(text) >= config.MIN_ENTROPY_LENGTH
                    and shannon(text) >= config.MIN_ENTROPY
                ):
                    return start + token.start(), text
            digits = sum(c.isdigit() for c in label)
            if digits / len(label) < config.MIN_SEGMENTED_DIGIT_FRACTION:
                continue
        if shannon(label) >= config.MIN_ENTROPY:
            return start, label
    return None


def entropy(f: Features) -> bool:
    """Score random-looking host tokens, excluding Punycode."""
    return entropy_match(f) is not None


def depth(f: Features) -> bool:
    """Count a known two-part public suffix as one hostname unit."""
    suffix = ".".join(f.labels[-2:])
    count = len(f.labels) - int(suffix in config.MULTIPART_SUFFIXES)
    return not f.numeric and count >= config.MIN_LABELS


def hyphen(f: Features) -> bool:
    """Ignore the mandatory A-label prefix."""
    return any("-" in label for label in f.unicode_labels)


RULES = (
    userinfo,
    userinfo_mismatch,
    nonstandard_port,
    numeric_host,
    mixed_script,
    lure,
    shortener,
    redirect,
    risky_tld,
    tenant,
    entropy,
    depth,
    hyphen,
    opaque_link,
    challenge,
)


# Select one identity signal, so a repeated claim cannot stack points.
BRAND_RULES = (
    brand_host,
    brand_lookalike,
    ambiguous_brand,
    altered_brand,
    brand_path,
)


def analyze(url: str, policy: config.Policy = config.DEFAULT) -> Verdict:
    """Score one absolute HTTP(S) URL. Raise ValueError on invalid input."""
    try:
        fields = extract(url, policy)
    except ValueError:
        raise ValueError("invalid or unsupported HTTP(S) URL") from None
    reasons = {
        rule.__name__: policy.weights[rule.__name__]
        for rule in RULES
        if rule(fields)
    }
    for rule in BRAND_RULES:
        if rule(fields):
            reasons[rule.__name__] = policy.weights[rule.__name__]
            break
    score = min(100, sum(reasons.values()))
    label = "Safe"
    if score >= policy.phishing:
        label = "Phishing"
    elif score >= policy.suspicious:
        label = "Suspicious"
    return Verdict(label, score, reasons)


def read_urls(stream: TextIO) -> Iterator[str]:
    """Drain oversized lines without holding the whole line in memory."""
    limit = config.MAX_LENGTH + 2
    while line := stream.readline(limit):
        if len(line) == limit and not line.endswith("\n"):
            while line and not line.endswith("\n"):
                line = stream.readline(limit)
            yield ""
        else:
            yield line.removesuffix("\n").removesuffix("\r")


def main() -> int:
    """Print one JSON verdict per argument or stdin line."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("urls", nargs="*", help="absolute web URLs")
    args = parser.parse_args()
    status = 0
    for url in args.urls or read_urls(sys.stdin):
        try:
            print(json.dumps(asdict(analyze(url))))
        except ValueError as error:
            print(json.dumps({"error": str(error)}))
            status = 2
    return status


if __name__ == "__main__":
    sys.exit(main())
