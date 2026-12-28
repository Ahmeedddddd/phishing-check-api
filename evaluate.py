"""Meet hoe goed de API werkt op 30 verzonnen berichten (15 phishing, 15 veilig).

    python evaluate.py --rules   alleen de vaste regels, zonder AI en zonder key
    python evaluate.py           de volledige controle met AI (duurt enkele minuten)

"phishing" en "suspicious" tellen allebei als een waarschuwing.
"""

import json
import sys
import time
from pathlib import Path

from fastapi import HTTPException

import main
import signals

FOLDER = Path(__file__).with_name("evaluation")
PAUSE = 10  # seconden tussen twee berichten, voor de gratis limiet van Groq


def rules_warn(text: str) -> bool:
    """Eenvoudige vergelijking zonder AI: minstens 2 punten geeft een waarschuwing."""
    found = signals.analyze(text)
    points = 2 * any(link["imitates"] for link in found["links"])
    points += any(set(link["flags"]) - {"imitates_brand"} for link in found["links"])
    points += bool(found["urgency_words"])
    points += bool(found["asks_for_credentials"])
    points += found["mentions_payment"]
    return points >= 2


def ai_warn(text: str) -> bool:
    for attempt in range(4):
        try:
            time.sleep(PAUSE * (attempt + 1))
            return main.judge(text, "other", "nl").verdict != "safe"
        except HTTPException as error:
            print(f"  opnieuw ({error.status_code}: {error.detail})")
    sys.exit("De AI antwoordt niet. Controleer je key of probeer later opnieuw.")


def score(results: list[tuple[dict, bool]]) -> dict:
    tp = sum(warned and m["label"] == "phishing" for m, warned in results)
    fp = sum(warned and m["label"] == "safe" for m, warned in results)
    fn = sum(not warned and m["label"] == "phishing" for m, warned in results)
    tn = len(results) - tp - fp - fn
    return {
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "accuracy": (tp + tn) / len(results),
        "precision": tp / (tp + fp) if tp + fp else 0.0,
        "recall": tp / (tp + fn) if tp + fn else 0.0,
    }


def report(title: str, results: list[tuple[dict, bool]]) -> str:
    s = score(results)
    lines = [
        f"# {title}", "",
        "| Accuracy | Precision | Recall |", "|---|---|---|",
        f"| {s['accuracy']:.0%} | {s['precision']:.0%} | {s['recall']:.0%} |", "",
        "| | Waarschuwing | Geen waarschuwing |", "|---|---|---|",
        f"| **Phishing** | {s['tp']} | {s['fn']} |",
        f"| **Veilig** | {s['fp']} | {s['tn']} |", "",
        "Fouten:", "",
    ]
    wrong = [m for m, warned in results if warned != (m["label"] == "phishing")]
    lines += [f"- nr. {m['id']} ({m['label']}): {m['text']}" for m in wrong] or ["- geen"]
    return "\n".join(lines) + "\n"


def run() -> None:
    rules_only = "--rules" in sys.argv
    warn = rules_warn if rules_only else ai_warn
    messages = json.loads((FOLDER / "messages.json").read_text(encoding="utf-8"))
    results = []
    for message in messages:
        results.append((message, warn(message["text"])))
        print(f"{message['id']}/{len(messages)}")
    title = "Alleen vaste regels" if rules_only else "Vaste regels + AI"
    text = report(title, results)
    (FOLDER / ("results-rules.md" if rules_only else "results-ai.md")).write_text(text, encoding="utf-8")
    print("\n" + text)


if __name__ == "__main__":
    run()
