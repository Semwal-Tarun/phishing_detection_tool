"""Translate detector evidence into annotated, non-clickable URL parts."""

import re
from dataclasses import replace
from urllib.parse import unquote, urlsplit

import config
import detector as engine

# Finding title, interpretation and supporting source.
COPY = {
    "userinfo": (
        "Misleading text before @",
        "Everything before @ is user information. It can look like a trusted "
        "site, but the actual host comes after it.",
        "RFC 3986 §7.6",
    ),
    "userinfo_mismatch": (
        "Identity before @ does not match",
        "The username looks like a different domain or brand. "
        "Only the host after @ determines the destination.",
        "RFC 3986 §7.6",
    ),
    "nonstandard_port": (
        "Unusual web port",
        "This address specifies a port other than 80 or 443. "
        "Development and administration tools also use these ports.",
        "Mohammad et al. · Port usage",
    ),
    "numeric_host": (
        "Numeric address",
        "An IP address hides the usual organization name. Devices and "
        "internal dashboards also use these addresses.",
        "Mohammad et al.",
    ),
    "mixed_script": (
        "Mixed alphabets",
        "Latin and Greek or Cyrillic letters appear together in one label. "
        "Similar-looking characters can disguise a different domain.",
        "Unicode UTS #39",
    ),
    "brand_host": (
        "Possible brand impersonation",
        "A familiar name appears outside its recognized domain family. "
        "Anyone controlling the parent domain can add a convincing name.",
        "Interisle · Phishing Landscape",
    ),
    "ambiguous_brand": (
        "Unverified brand reference",
        "A short brand name appears on an unrelated host. Initials and "
        "common words can also match by coincidence.",
        "Interisle · Phishing Landscape",
    ),
    "brand_lookalike": (
        "Brand lookalike",
        "Some characters resemble letters in a known brand. The spelling "
        "in this host is different from the brand's usual spelling.",
        "Unicode UTS #39",
    ),
    "altered_brand": (
        "Altered brand name",
        "A small spelling change or an extra word makes this host resemble "
        "a known service. Check the address through the official app.",
        "Unit 42 · Cybersquatting",
    ),
    "brand_path": (
        "Brand in the page address",
        "A name after the hostname can suggest an affiliation. It does "
        "not identify who controls the website.",
        "Interisle · Phishing Landscape",
    ),
    "lure": (
        "Action prompt",
        "Account, payment or delivery language can pressure people into "
        "sharing information. Genuine sign-in pages use it too.",
        "Learning to Detect Phishing Webpages",
    ),
    "challenge": (
        "Verification challenge",
        "A CAPTCHA may conceal a credential prompt behind an extra step. "
        "This is only a clue in the address.",
        "Microsoft · Open redirect campaigns",
    ),
    "shortener": (
        "Hidden destination",
        "This shortening service can forward you to another site. "
        "The final destination cannot be checked offline.",
        "Mohammad et al.",
    ),
    "opaque_link": (
        "Changeable QR destination",
        "This short code can point to a different destination later. "
        "The address alone does not reveal the final page.",
        "Flowcode · Dynamic QR codes",
    ),
    "redirect": (
        "Redirect to another host",
        "This parameter names another host. A legitimate-looking page "
        "could forward you elsewhere. No redirect was followed.",
        "OWASP · Unvalidated redirects",
    ),
    "risky_tld": (
        "Frequently abused domain ending",
        "Phishing reports have flagged this domain ending for elevated "
        "abuse. Legitimate sites also use it.",
        "Interisle · Phishing Landscape",
    ),
    "tenant": (
        "User-published site",
        "A customer can publish pages here. A familiar hosting provider "
        "does not verify the author of this page.",
        "Interisle · Phishing Landscape",
    ),
    "entropy": (
        "Random-looking host label",
        "The character mix looks unusually varied, which can indicate "
        "automatically generated names. Cloud systems also generate IDs.",
        "FANCI · Shannon entropy",
    ),
    "depth": (
        "Many hostname levels",
        "Several nested names can bury the controlling domain toward "
        "the right. Large organizations also use nested names.",
        "Mohammad et al.",
    ),
    "hyphen": (
        "Hyphenated host",
        "Dashes can join a brand to convincing extra words. A hyphen "
        "on its own is a weak signal.",
        "Mohammad et al.",
    ),
}

BRANDS = (
    config.BRANDS
    | config.MORE_BRANDS
    | config.AMBIGUOUS_BRANDS
    | config.HOSTED_BRANDS
)


def web_url(raw: str) -> tuple[str, bool]:
    """Accept a web URL or an unambiguous bare domain, without visiting it."""
    value = raw.strip()
    if not value or len(value) > config.MAX_LENGTH:
        raise ValueError("Enter one web link of up to 8,192 characters.")
    if re.match(r"(?i)^https?://", value):
        return value, False
    host = re.split(r"[/?#]", value)[0]
    if (
        not host
        or "@" in host
        or "://" in value.split("?")[0]
        or ("." not in host and not host.startswith("["))
        or (
            ":" in host
            and not host.startswith("[")
            and not re.fullmatch(r"[^:]+:\d+", host)
        )
    ):
        raise ValueError("Enter a domain or a full HTTP or HTTPS link.")
    return "https://" + value, True


def token_span(
    f: engine.Features, key: str, path: str
) -> tuple[str, int, int, str]:
    """Reapply the same predicate to one component at a time."""
    rule = getattr(engine, key)
    for field, text in (("host", f.host), ("path", path)):
        if key == "brand_path" and field != "path":
            continue
        if field == "path" and key not in {"lure", "challenge", "brand_path"}:
            continue
        for match in re.finditer(r"[a-z0-9]+", text, re.ASCII | re.I):
            word = match.group().lower()
            sample = replace(
                f,
                host_words=frozenset({word} if field == "host" else ()),
                path_words=frozenset({word} if field == "path" else ()),
            )
            if rule(sample):
                return field, match.start(), match.end(), word
    return "host", 0, len(f.host), f.host


def evidence(
    f: engine.Features, key: str, parts: dict[str, str]
) -> tuple[str, int, int, str]:
    """Locate a representative match in the normalized, masked display."""
    host = f.host
    if key == "altered_brand":
        match = engine.altered_match(f)
        if match:
            token, _ = match
            offset = next(
                m.start()
                for m in re.finditer(r"[a-z0-9]+", host)
                if m.group() == token
            )
            return "host", offset, offset + len(token), token
    if key in {
        "brand_host",
        "ambiguous_brand",
        "brand_path",
        "lure",
        "challenge",
    }:
        return token_span(f, key, parts["path"])
    if key == "risky_tld":
        start = host.rfind(".")
        start = max(0, start)
        return "host", start, len(host), host[start:]
    if key == "nonstandard_port":
        return "port", 0, len(parts["port"]), parts["port"]
    if key in {"userinfo", "userinfo_mismatch"}:
        return "userinfo", 0, len(parts["userinfo"]), "•••@"
    if key == "redirect":
        offset = 1
        for name, value in f.query:
            masked = mask_key(name) + "=•••"
            destination = engine.redirect_host(f, name, value)
            if destination:
                return (
                    "query",
                    offset,
                    offset + len(masked),
                    mask_key(name) + " → " + destination,
                )
            offset += len(masked) + 1
    if key == "brand_lookalike":
        visual = engine.lookalike_match(f)
        if visual:
            start, end, token, _ = visual
            return "host", start, end, token
    if key == "entropy":
        random_token = engine.entropy_match(f)
        if random_token:
            start, token = random_token
            return "host", start, start + len(token), token
    if key in {"mixed_script", "hyphen"}:
        pos = 0
        for label, decoded in zip(f.labels, f.unicode_labels, strict=True):
            sample = replace(f, labels=(label, ""), unicode_labels=(decoded,))
            if getattr(engine, key)(sample):
                if key == "hyphen" and label == decoded:
                    start = pos + label.index("-")
                    return "host", start, start + 1, label
                return "host", pos, pos + len(label), decoded
            pos += len(label) + 1
    if key == "tenant" and (prefix := engine.tenant_path(f)):
        return "path", 0, len(prefix), prefix
    if key in {"shortener", "tenant"}:
        domains = (
            config.TENANTS + config.EXTRA_TENANTS
            if key == "tenant"
            else config.SHORTENERS + config.EXTRA_SHORTENERS
        )
        for name in domains:
            if engine.within(host, (name,)):
                return "host", len(host) - len(name), len(host), name
    if key == "opaque_link":
        return "path", 0, len(f.path), f.path
    return "host", 0, len(host), host


def mask_key(name: str) -> str:
    """Keep recognized redirect keys and hide arbitrary query data."""
    return name if name.lower() in config.REDIRECT_KEYS else "param"


def inspect_link(raw: str) -> dict:
    """Produce a browser-safe data model using the unchanged scoring policy."""
    url, inferred = web_url(raw)
    verdict = engine.analyze(url)
    fields = engine.extract(url)
    parsed = urlsplit(url)
    query = "&".join(mask_key(k) + "=•••" for k, _ in fields.query)
    parts = {
        "scheme": parsed.scheme + "://",
        "userinfo": "•••@" if fields.credentials else "",
        "left": "[" if ":" in fields.host else "",
        "host": fields.host,
        "right": "]" if ":" in fields.host else "",
        "port": f":{fields.port}" if fields.port else "",
        "path": unquote(fields.path),
        "query": "?" + (query or "•••") if parsed.query else "",
        "fragment": "#•••" if parsed.fragment else "",
    }
    signals = []
    for key, weight in sorted(
        verdict.reasons.items(), key=lambda item: -item[1]
    ):
        title, description, source = COPY[key]
        field, start, end, detail = evidence(fields, key, parts)
        if key == "brand_lookalike":
            visual = engine.lookalike_match(fields)
            if visual:
                description = (
                    f"“{detail}” uses characters that resemble “{visual[3]}”. "
                    "This host is outside that brand's known domains."
                )
        if key == "altered_brand":
            match = engine.altered_match(fields)
            if match:
                description = (
                    f"“{detail}” resembles “{match[1]}” with a spelling "
                    "change or an extra word. This site is outside the "
                    "brand's known domain family."
                )
        if key == "userinfo":
            description = (
                f"The actual host is {fields.host}. Text before @ can "
                "look like a trusted site, but it is user information."
            )
        if key == "entropy":
            description = (
                f"This label scores {engine.shannon(detail):.2f} bits per "
                "character. The varied mix can indicate an automatically "
                "generated name. Cloud systems also generate IDs."
            )
        if key in {"brand_host", "ambiguous_brand"}:
            brand = (
                detail.rstrip("0123456789") if detail not in BRANDS else detail
            )
            if brand in BRANDS:
                description = (
                    f"This host uses “{detail}” but falls outside the known "
                    f"domains for that brand, such as {BRANDS[brand][0]}. "
                    "A name in a web address does not prove ownership."
                )
        signals.append(
            dict(
                rule=key,
                points=weight,
                title=title,
                why=description,
                source=source,
                field=field,
                start=start,
                end=end,
                detail=detail,
            )
        )
    return dict(
        label=verdict.label,
        score=verdict.score,
        parts=parts,
        inferred=inferred,
        signals=signals,
    )
