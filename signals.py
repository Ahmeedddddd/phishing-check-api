"""Lokale controles op een bericht, zonder AI.

Deze regels zijn snel, gratis en altijd hetzelfde. Ze vinden typische
phishing-kenmerken (links, urgentie, vragen naar codes of geld) en geven
die als extra context aan de AI. De API bezoekt de links nooit.
"""

import ipaddress
import re
from urllib.parse import urlsplit

import belgium

# Links met http(s) of www, en ook losse domeinen zoals in een sms: "bpost-be.top/pakje".
URL_PATTERN = re.compile(
    r"(?:https?://|www\.)[^\s<>\"')\]]+"
    r"|(?<![\w@.-])(?:[a-z0-9-]+\.)+(?:[a-z]{2,}/[^\s<>\"')\]]*"
    r"|(?:be|com|nl|fr|eu|net|org|info|top|xyz|click|icu|online|site|shop)\b(?!@))",
    re.IGNORECASE,
)

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.ly", "cutt.ly", "is.gd", "goo.gl", "ow.ly",
    "rebrand.ly", "shorturl.at", "s.id", "rb.gy", "t.co", "buff.ly", "tiny.cc",
}

RISKY_TLDS = {"zip", "mov", "top", "xyz", "click", "icu", "buzz", "rest", "cfd", "sbs", "lol"}

# Woorden in het Nederlands, Frans en Engels. Kleine letters.
URGENCY_WORDS = [
    "dringend", "onmiddellijk", "binnen 24 uur", "laatste kans", "laatste herinnering",
    "geblokkeerd", "opgeschort", "vandaag nog",
    "urgent", "immédiatement", "dans les 24 heures", "dernier rappel", "bloqué", "suspendu",
    "immediately", "within 24 hours", "final notice", "last chance", "suspended", "locked",
    "act now",
]
CREDENTIAL_WORDS = [
    "wachtwoord", "pincode", "pin-code", "verificatiecode", "inloggegevens", "kaartnummer",
    "mot de passe", "code pin", "code de vérification", "identifiants", "numéro de carte",
    "password", "verification code", "login details", "card number", "cvv", "itsme",
]
PAYMENT_PATTERN = re.compile(
    r"(?:€\s?\d+(?:[.,]\d{1,2})?|\d+(?:[.,]\d{1,2})?\s?(?:€|eur\b|euro\b))", re.IGNORECASE
)


def find_links(text: str) -> list[str]:
    """Alle links in het bericht, zonder dubbels en zonder leesteken op het einde."""
    links = []
    for match in URL_PATTERN.findall(text):
        link = match.rstrip(".,;:!?")
        if link not in links:
            links.append(link)
    return links[:20]


def get_host(link: str) -> str:
    """Het domein van een link, bv. "track.bpost.be". Leeg als de link kapot is."""
    if "://" not in link:
        link = "https://" + link
    try:
        return (urlsplit(link).hostname or "").lower()
    except ValueError:
        return ""


def check_link(link: str) -> list[str]:
    """Geeft de verdachte kenmerken van één link."""
    host = get_host(link)
    if not host:
        return ["broken_link"]
    flags = []
    if link.lower().startswith("http://"):
        flags.append("no_https")
    if host in SHORTENERS:
        flags.append("url_shortener")
    try:
        ipaddress.ip_address(host)
        flags.append("ip_address")
    except ValueError:
        pass
    if "xn--" in host:
        flags.append("punycode")
    if host.rsplit(".", 1)[-1] in RISKY_TLDS:
        flags.append("risky_domain_ending")
    if host.count(".") >= 4:
        flags.append("many_subdomains")
    if "@" in link.split("://")[-1].split("/")[0]:
        flags.append("hidden_destination")
    if belgium.imitated_brand(host):
        flags.append("imitates_brand")
    return flags


def describe_link(link: str) -> dict:
    host = get_host(link)
    return {
        "url": link,
        "flags": check_link(link),
        "official_site_of": belgium.official_brand(host),
        "imitates": belgium.imitated_brand(host),
    }


def analyze(text: str) -> dict:
    """Alle lokale signalen samen, in een vaste structuur."""
    links = find_links(text)
    # Zonder de links zelf: anders telt "bpost" in een link als vermelding.
    plain = text
    for link in links:
        plain = plain.replace(link, " ")
    lower = plain.lower()
    return {
        "links": [describe_link(link) for link in links],
        "mentioned_brands": belgium.brands_in_text(plain),
        "urgency_words": [w for w in URGENCY_WORDS if w in lower],
        "asks_for_credentials": [w for w in CREDENTIAL_WORDS if w in lower],
        "mentions_payment": bool(PAYMENT_PATTERN.search(plain)),
    }


def minimum_score(signals: dict) -> int:
    """Doet een link een bekende organisatie na? Dan mag de AI het nooit "veilig" noemen."""
    return 60 if any(link["imitates"] for link in signals["links"]) else 0


def summary_for_ai(signals: dict) -> str:
    """Korte tekst over de signalen, als extra context voor de AI."""
    lines = []
    for link in signals["links"]:
        lines.append(f"- link {link['url']} flags: {', '.join(link['flags']) or 'none'}")
        if link["official_site_of"]:
            lines.append(f"  this is the real domain of {link['official_site_of']}")
        if link["imitates"]:
            lines.append(f"  this is NOT a real domain of {link['imitates']}, but it uses that name")
    if signals["mentioned_brands"]:
        lines.append(f"- organisations named: {', '.join(signals['mentioned_brands'])}")
    if signals["urgency_words"]:
        lines.append(f"- urgency words: {', '.join(signals['urgency_words'])}")
    if signals["asks_for_credentials"]:
        lines.append(f"- asks for codes or login data: {', '.join(signals['asks_for_credentials'])}")
    if signals["mentions_payment"]:
        lines.append("- mentions an amount of money")
    return "\n".join(lines) or "- no automatic signals found"
