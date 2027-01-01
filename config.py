"""Editable offline scoring policy for URL triage."""

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType

MAX_LENGTH = 8192
MIN_ENTROPY_LENGTH = 12
MIN_ENTROPY = 3.5
MIN_LABELS = 5
RISKY_TLDS = frozenset({"best", "top", "buzz"})
SHORTENERS = ("bit.ly", "tinyurl.com", "t.co", "is.gd", "ow.ly", "cutt.ly")
TENANTS = (
    "pages.dev",
    "workers.dev",
    "vercel.app",
    "netlify.app",
    "github.io",
    "blogspot.com",
    "web.app",
    "firebaseapp.com",
    "weebly.com",
    "wixsite.com",
)
LURES = frozenset(
    {
        "login",
        "signin",
        "logon",
        "verify",
        "verification",
        "account",
        "password",
        "secure",
        "update",
        "billing",
        "payment",
        "wallet",
        "recover",
        "confirm",
        "unlock",
        "authenticate",
        "delivery",
        "tracking",
    }
)
REDIRECT_KEYS = frozenset(
    {
        "url",
        "redirect",
        "redirect_uri",
        "redirect_url",
        "return",
        "returnurl",
        "next",
        "continue",
        "target",
        "destination",
        "dest",
        "goto",
    }
)
BRANDS = {
    "microsoft": ("microsoft.com", "microsoftonline.com", "live.com"),
    "office365": ("office.com", "office365.com", "microsoft.com"),
    "outlook": ("live.com", "outlook.com", "office.com", "microsoft.com"),
    "paypal": ("paypal.com", "paypal.me"),
    "facebook": ("facebook.com", "fb.com", "meta.com"),
    "instagram": ("instagram.com", "facebook.com", "meta.com"),
    "whatsapp": ("whatsapp.com", "whatsapp.net"),
    "telegram": ("telegram.org", "t.me"),
    "apple": ("apple.com", "icloud.com"),
    "icloud": ("apple.com", "icloud.com"),
    "netflix": ("netflix.com",),
    "usps": ("usps.com", "usps.gov"),
    "dhl": ("dhl.com", "dhl.de"),
    "google": ("google.com", "google.co.uk", "google.co.in", "googleapis.com"),
    "amazon": ("amazon.com", "amazon.co.uk", "amazon.in", "amazonaws.com"),
    "coinbase": ("coinbase.com",),
    "metamask": ("metamask.io",),
    "binance": ("binance.com",),
    "dropbox": ("dropbox.com",),
    "adobe": ("adobe.com",),
}


@dataclass(frozen=True)
class Policy:
    """Risk points and inclusive verdict boundaries."""

    weights: Mapping[str, int]
    suspicious: int = 30
    phishing: int = 65
    expanded: bool = False
    contextual: bool = False

    def __post_init__(self) -> None:
        """Check the boundaries and freeze the active weight table."""
        if not 0 < self.suspicious < self.phishing <= 100:
            raise ValueError("invalid score thresholds")
        if any(
            type(w) is not int or not 0 <= w <= 100
            for w in self.weights.values()
        ):
            raise ValueError("weights must be integers from 0 through 100")
        if self.contextual and not self.expanded:
            raise ValueError("contextual rules require expanded dictionaries")
        object.__setattr__(
            self, "weights", MappingProxyType(dict(self.weights))
        )


BASELINE = Policy(
    {
        "userinfo": 45,
        "numeric_host": 30,
        "mixed_script": 45,
        "brand_host": 65,
        "brand_path": 15,
        "lure": 20,
        "shortener": 30,
        "redirect": 30,
        "risky_tld": 15,
        "tenant": 15,
        "entropy": 15,
        "depth": 10,
        "hyphen": 10,
    }
)
# Regional marketplaces, couriers, finance, wallets and tax services.
# This is a partial family map, never a global allowlist.
MORE_BRANDS = {
    "allegro": (
        "allegro.pl",
        "allegrolokalnie.pl",
        "allegro.cz",
        "allegro.sk",
        "allegro.hu",
    ),
    "allegrolokalnie": ("allegrolokalnie.pl", "allegro.pl"),
    "bradesco": ("bradesco.com.br", "bradesco", "bradesco.com"),
    "vinted": tuple(
        "vinted." + t
        for t in (
            "com",
            "pl",
            "co.uk",
            "fr",
            "de",
            "it",
            "es",
            "nl",
            "be",
            "lt",
            "cz",
            "pt",
        )
    ),
    "mondialrelay": (
        "mondialrelay.fr",
        "mondialrelay.be",
        "mondialrelay.nl",
        "mondialrelay.com",
    ),
    "trustwallet": ("trustwallet.com",),
    "trezor": ("trezor.io",),
    "fiverr": ("fiverr.com",),
    "elster": ("elster.de",),
}
AMBIGUOUS_BRANDS = {
    "brt": ("brt.it",),
    "dpd": ("dpd.com", "dpd.de", "dpd.co.uk", "dpd.fr", "dpd.pl"),
    "itau": ("itau.com.br", "itau.com", "itau.cl"),
    "ledger": ("ledger.com",),
}
EXTRA_TLDS = frozenset({"cfd", "sbs", "cyou", "icu", "bond"})
EXTRA_TENANTS = (
    "gitbook.io",
    "weeblysite.com",
    "run.app",
    "wasmer.app",
    "web.core.windows.net",
    "ipfs.inbrowser.link",
)
EXTRA_SHORTENERS = ("ln.run",)
FIRST_PARTY_REDIRECTS = {
    ("accounts.google.com", "cloud.google.com"),
    ("accounts.google.com", "console.cloud.google.com"),
    ("accounts.google.com", "mail.google.com"),
    ("accounts.google.com", "drive.google.com"),
}
REGIONAL = Policy(
    {
        **BASELINE.weights,
        "ambiguous_brand": 35,
        "opaque_link": 30,
    },
    expanded=True,
)

# Language variants and joined forms of authentication and delivery prompts.
EXTRA_LURES = frozenset(
    {
        "ingresa",
        "ingresar",
        "acesso",
        "connexion",
        "dostawa",
        "expiration",
        "atendimento",
        "pagamento",
        "security",
        "identite",
    }
)
JOINED_LURES = ("login", "signin", "verify", "connexion", "atendimento")
BRAND_MODIFIERS = frozenset(
    {
        "empresa",
        "empresas",
        "online",
        "login",
        "support",
        "secure",
        "pay",
        "account",
        "verify",
        "wallet",
        "app",
        "security",
        "service",
        "help",
    }
)
BRAND_MIN_LENGTH = 6
HOSTED_BRANDS = {
    "bci": ("bci.cl",),
    "sfr": ("sfr.fr",),
}
# Small visual equivalents, not a full Unicode skeleton implementation.
LOOKALIKES = str.maketrans(
    {
        "\u0430": "a",
        "\u0435": "e",
        "\u043e": "o",
        "\u0440": "p",
        "\u0441": "c",
        "\u0443": "y",
        "\u0445": "x",
        "\u0456": "i",
        "\u04cf": "l",
        "\u0455": "s",
        "\u03bf": "o",
        "\u03c1": "p",
        "0": "o",
        "1": "l",
        "3": "e",
        "5": "s",
    }
)
DEFAULT = Policy(
    {
        **REGIONAL.weights,
        "altered_brand": 35,
        "challenge": 10,
        "brand_lookalike": 65,
    },
    expanded=True,
    contextual=True,
)
