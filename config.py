"""Editable offline scoring policy for URL triage."""

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType

MAX_LENGTH = 8192
MIN_ENTROPY_LENGTH = 12
MIN_ENTROPY = 3.5
MIN_SEGMENTED_DIGIT_FRACTION = 0.25
MIN_LABELS = 5
# Two-label suffixes used only for depth, never to establish brand ownership.
MULTIPART_SUFFIXES = frozenset(
    {
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "net.uk",
        "me.uk",
        "com.br",
        "org.br",
        "com.mx",
        "com.ar",
        "com.tr",
        "com.cn",
        "co.jp",
        "ne.jp",
        "co.in",
        "net.in",
        "org.in",
        "co.kr",
        "com.au",
        "net.au",
        "org.au",
        "edu.au",
        "co.nz",
        "co.za",
        "com.sg",
        "com.hk",
        "com.tw",
        "com.my",
        "co.id",
        "co.th",
    }
)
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
        "redirect_to",
        "return_to",
        "redir",
        "callback",
        "to",
        "u",
        "r",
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
    "microsoft": (
        "microsoft.com",
        "microsoftonline.com",
        "live.com",
        "microsoft.co.uk",
        "microsoft.co.jp",
        "microsoft.ca",
        "microsoft.de",
        "microsoft.fr",
        "microsoft.in",
        "microsoft.com.br",
        "microsoft.com.au",
    ),
    "office365": ("office.com", "office365.com", "microsoft.com"),
    "outlook": (
        "live.com",
        "outlook.com",
        "office.com",
        "microsoft.com",
        "outlook.jp",
        "outlook.de",
        "outlook.fr",
    ),
    "paypal": (
        "paypal.com",
        "paypal.me",
        "paypal.co.uk",
        "paypal.de",
        "paypal.fr",
        "paypal.ca",
        "paypal.com.au",
        "paypal.it",
        "paypal.es",
        "paypal.jp",
        "paypal.in",
        "paypal.com.br",
    ),
    "facebook": (
        "facebook.com",
        "fb.com",
        "meta.com",
        "facebook.de",
        "facebook.fr",
    ),
    "instagram": ("instagram.com", "facebook.com", "meta.com"),
    "whatsapp": ("whatsapp.com", "whatsapp.net"),
    "telegram": ("telegram.org", "t.me"),
    "apple": (
        "apple.com",
        "icloud.com",
        "apple.co.jp",
        "apple.co.uk",
        "apple.ca",
        "apple.de",
        "apple.fr",
        "apple.in",
        "apple.com.br",
        "apple.com.au",
    ),
    "icloud": ("apple.com", "icloud.com", "icloud.com.cn"),
    "netflix": (
        "netflix.com",
        "netflix.co.uk",
        "netflix.ca",
        "netflix.de",
        "netflix.fr",
        "netflix.in",
        "netflix.com.br",
        "netflix.com.au",
    ),
    "usps": ("usps.com", "usps.gov"),
    "dhl": (
        "dhl.com",
        "dhl.de",
        "dhl.co.uk",
        "dhl.fr",
        "dhl.nl",
        "dhl.it",
        "dhl.es",
        "dhl.ca",
        "dhl.com.au",
        "dhl.co.jp",
        "dhl.com.br",
    ),
    "google": (
        "google.com",
        "googleapis.com",
        "google.co.uk",
        "google.co.in",
        "google.de",
        "google.fr",
        "google.ca",
        "google.com.au",
        "google.it",
        "google.es",
        "google.co.jp",
        "google.com.br",
        "google.com.mx",
        "google.co.za",
        "google.co.nz",
        "google.nl",
        "google.pl",
        "google.ch",
        "google.at",
        "google.ie",
        "google.com.sg",
        "google.co.kr",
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
    ),
    "amazon": (
        "amazon.com",
        "amazon.co.uk",
        "amazon.in",
        "amazonaws.com",
        "amazon.co.jp",
        "amazon.ca",
        "amazon.com.br",
        "amazon.com.mx",
        "amazon.com.au",
        "amazon.de",
        "amazon.fr",
        "amazon.it",
        "amazon.es",
        "amazon.nl",
        "amazon.pl",
        "amazon.se",
        "amazon.com.tr",
        "amazon.ae",
        "amazon.sa",
        "amazon.sg",
        "amazon.co.za",
        "amazon.ie",
        "amazon.com.be",
        "amazon.eg",
    ),
    "coinbase": ("coinbase.com",),
    "metamask": ("metamask.io",),
    "binance": ("binance.com", "binance.us"),
    "dropbox": ("dropbox.com", "dropbox.de", "dropbox.co.uk"),
    "adobe": ("adobe.com", "adobe.de"),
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
            "sk",
            "hu",
            "ro",
            "se",
            "dk",
            "fi",
            "at",
            "ie",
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
    "trycloudflare.com",
    "ngrok-free.app",
    "s3.amazonaws.com",
    "blob.core.windows.net",
    "r2.dev",
    "notion.site",
    "duckdns.org",
)
TENANT_PATHS = {
    "sites.google.com": "/view/",
    "docs.google.com": "/forms/",
    "s3.amazonaws.com": "/",  # Path-style bucket URLs.
}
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
LOOKALIKE_SUFFIXES = BRAND_MODIFIERS | LURES
HOSTED_BRANDS = {
    "bci": ("bci.cl",),
    "sfr": ("sfr.fr",),
}
# Small visual equivalents, not a full Unicode skeleton implementation.
MULTI_LOOKALIKES = {"rn": "m", "vv": "w"}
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
LOOKALIKE_BRANDS = (
    BRANDS
    | MORE_BRANDS
    | AMBIGUOUS_BRANDS
    | HOSTED_BRANDS
    | {"walletconnect": ("walletconnect.com", "walletconnect.network")}
)

DEFAULT = Policy(
    {
        **REGIONAL.weights,
        "altered_brand": 35,
        "challenge": 10,
        "brand_lookalike": 65,
        "userinfo_mismatch": 20,
        "nonstandard_port": 10,
    },
    expanded=True,
    contextual=True,
)
