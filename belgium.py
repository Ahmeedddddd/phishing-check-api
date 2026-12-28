"""Kennis over België: officiële domeinen en noodstappen. Alles vast, zonder AI."""

import re

# Naam -> (woorden in het bericht, officiële domeinen).
# Subdomeinen tellen mee: track.bpost.be hoort bij bpost.be.
BRANDS = {
    "bpost": (["bpost"], ["bpost.be"]),
    "itsme": (["itsme"], ["itsme-id.com", "itsme.be"]),
    "KBC": (["kbc"], ["kbc.be", "kbc.com"]),
    "Belfius": (["belfius"], ["belfius.be"]),
    "BNP Paribas Fortis": (["bnp", "bnpparibas", "bnpparibasfortis"], ["bnpparibasfortis.be", "bnpparibasfortis.com"]),
    "ING": (["ing"], ["ing.be", "ing.com"]),
    "Argenta": (["argenta"], ["argenta.be"]),
    "Crelan": (["crelan"], ["crelan.be"]),
    "Card Stop": (["cardstop", "card stop"], ["cardstop.be"]),
    "FOD Financiën": (["fod financiën", "spf finances", "myminfin", "minfin"], ["fgov.be", "belgium.be", "myminfin.be"]),
    "Proximus": (["proximus"], ["proximus.be", "proximus.com"]),
    "Telenet": (["telenet"], ["telenet.be"]),
    "DHL": (["dhl"], ["dhl.com", "dhl.be"]),
    "PostNL": (["postnl"], ["postnl.be", "postnl.nl", "postnl.com"]),
    "Microsoft": (["microsoft", "office365"], ["microsoft.com", "office.com", "live.com", "microsoftonline.com"]),
    "PayPal": (["paypal"], ["paypal.com"]),
}


def is_official(host: str, domains: list[str]) -> bool:
    """bpost.be en track.bpost.be zijn officieel, bpost.be.evil.com niet."""
    return any(host == domain or host.endswith("." + domain) for domain in domains)


def brands_in_text(text: str) -> list[str]:
    """Welke organisaties noemt het bericht? (Links niet meegeteld.)"""
    found = []
    for name, (words, _) in BRANDS.items():
        # "ing" is te kort: alleen in hoofdletters is het de bank.
        haystack, options = (text, ["ING"]) if name == "ING" else (text.lower(), words)
        if any(re.search(rf"(?<!\w){re.escape(word)}(?!\w)", haystack) for word in options):
            found.append(name)
    return found


def official_brand(host: str) -> str | None:
    """De organisatie waarvan dit het echte domein is, of None."""
    return next((n for n, (_, domains) in BRANDS.items() if is_official(host, domains)), None)


def imitated_brand(host: str) -> str | None:
    """De organisatie die een link nadoet: de naam staat erin, maar het domein klopt niet."""
    if official_brand(host):
        return None
    parts = re.split(r"[.-]", host)
    for name, (words, _) in BRANDS.items():
        for word in words:
            # Korte namen (ING, KBC, DHL) moeten een los woord zijn: "parking" is geen ING.
            if word in parts or (len(word) >= 5 and word in host):
                return name
    return None


# ---------- Noodstappen ----------
# Vaste tekst op basis van Safeonweb, politie en banken. Bewust niet door de AI
# geschreven: een fout telefoonnummer zou hier echt schade doen.

CARD_STOP = "078 170 170"
REPORT_EMAIL = "verdacht@safeonweb.be"

HELP = {
    "nothing": {
        "nl": ["Klik niet op links en open geen bijlagen.",
               f"Stuur het bericht of een screenshot door naar {REPORT_EMAIL}.",
               "Verwijder het bericht daarna."],
        "fr": ["Ne cliquez sur aucun lien et n'ouvrez aucune pièce jointe.",
               f"Transférez le message ou une capture d'écran à {REPORT_EMAIL}.",
               "Supprimez ensuite le message."],
        "en": ["Do not click any link and do not open attachments.",
               f"Forward the message or a screenshot to {REPORT_EMAIL}.",
               "Then delete the message."],
    },
    "clicked": {
        "nl": ["Vul niets in en sluit de pagina.",
               "Heb je iets geïnstalleerd of gedownload? Open het niet, verwijder het en scan je toestel.",
               f"Stuur het bericht door naar {REPORT_EMAIL}.",
               "Hou je bankrekening de komende dagen in het oog."],
        "fr": ["Ne remplissez rien et fermez la page.",
               "Vous avez installé ou téléchargé quelque chose ? Ne l'ouvrez pas, supprimez-le et analysez votre appareil.",
               f"Transférez le message à {REPORT_EMAIL}.",
               "Surveillez votre compte bancaire les prochains jours."],
        "en": ["Do not fill in anything and close the page.",
               "Did you install or download something? Do not open it, remove it and scan your device.",
               f"Forward the message to {REPORT_EMAIL}.",
               "Watch your bank account for the next few days."],
    },
    "password": {
        "nl": ["Verander dat wachtwoord meteen, via de echte website of app.",
               "Gebruik je het nog ergens anders? Verander het daar ook.",
               "Zet tweestapsverificatie aan.",
               f"Was het een code van je bank of itsme? Bel meteen je bank en Card Stop: {CARD_STOP}."],
        "fr": ["Changez ce mot de passe tout de suite, via le vrai site ou l'application.",
               "Vous l'utilisez ailleurs ? Changez-le là aussi.",
               "Activez la vérification en deux étapes.",
               f"C'était un code de votre banque ou d'itsme ? Appelez tout de suite votre banque et Card Stop : {CARD_STOP}."],
        "en": ["Change that password now, through the real website or app.",
               "Do you use it anywhere else? Change it there too.",
               "Turn on two-step verification.",
               f"Was it a code from your bank or itsme? Call your bank and Card Stop now: {CARD_STOP}."],
    },
    "bank": {
        "nl": [f"Bel meteen Card Stop: {CARD_STOP} (vanuit het buitenland +32 78 170 170).",
               "Bel daarna je bank en vraag om verdachte betalingen te blokkeren.",
               "Bewaar bewijs: het bericht, de link en je rekeninguittreksels.",
               "Doe aangifte bij de politie als er geld weg is.",
               f"Stuur het bericht door naar {REPORT_EMAIL}."],
        "fr": [f"Appelez tout de suite Card Stop : {CARD_STOP} (depuis l'étranger +32 78 170 170).",
               "Appelez ensuite votre banque et demandez de bloquer les paiements suspects.",
               "Gardez les preuves : le message, le lien et vos extraits de compte.",
               "Portez plainte à la police si de l'argent a disparu.",
               f"Transférez le message à {REPORT_EMAIL}."],
        "en": [f"Call Card Stop now: {CARD_STOP} (from abroad +32 78 170 170).",
               "Then call your bank and ask them to block suspicious payments.",
               "Keep the evidence: the message, the link and your bank statements.",
               "Report it to the police if money is gone.",
               f"Forward the message to {REPORT_EMAIL}."],
    },
}
