"""Automatische tests. De AI wordt nagebootst: er is geen key of internet nodig."""

import json

import groq
import httpx
import pytest
from fastapi.testclient import TestClient

import belgium
import evaluate
import main
import signals

client = TestClient(main.app)
SMS = "Uw pakket kon niet worden geleverd. Betaal €1,99 via https://bit.ly/pakket-be binnen 24 uur."
RealGroq = groq.Groq


@pytest.fixture(autouse=True)
def fake_ai(monkeypatch):
    """Vervangt Groq door een nep-server en zet de limieten terug op nul."""
    main.limiter.reset()
    state = {"status": 200, "score": 92, "sent": None, "raw": None, "image_sent": None, "read": SMS}

    def server(request):
        state["sent"] = json.loads(request.content)
        if state["sent"]["model"] == main.VISION_MODEL:
            state["image_sent"] = state["sent"]
            content = state["read"]
        else:
            content = state["raw"] or json.dumps({
            "risk_score": state["score"],
            "summary": "Dit is phishing.",
            "reasons": ["Verkorte link", "Urgentie", "Klein bedrag"],
            "advice": ["Klik niet op de link"],
        })
        body = {
            "id": "1", "object": "chat.completion", "created": 1, "model": main.MODEL,
            "choices": [{"index": 0, "finish_reason": "stop",
                         "message": {"role": "assistant", "content": content}}],
        }
        return httpx.Response(state["status"], json=body)

    def fake_groq(**options):
        options["max_retries"] = 0
        return RealGroq(**options, http_client=httpx.Client(transport=httpx.MockTransport(server)))

    monkeypatch.setenv("GROQ_API_KEY", "test")
    monkeypatch.setattr(main.groq, "Groq", fake_groq)
    return state


def check(text=SMS, language="nl", ip="1.1.1.1", **extra):
    return client.post("/check", json={"text": text, "language": language, **extra},
                       headers={"X-Forwarded-For": ip})


# ---------- API ----------

def test_health():
    assert client.get("/health").json() == {"status": "ok"}


def test_web_page_and_docs():
    assert "Phishing Check" in client.get("/").text
    assert client.get("/docs").status_code == 200
    assert "/check" in client.get("/openapi.json").json()["paths"]


def test_phishing_message(fake_ai):
    response = check()
    assert response.status_code == 200
    data = response.json()
    assert data["verdict"] == "phishing"
    assert data["risk_score"] == 92
    assert data["reasons"] and data["advice"] and data["notice"]
    assert data["signals"]["links"][0]["flags"] == ["url_shortener"]
    assert data["signals"]["mentions_payment"] is True


@pytest.mark.parametrize("score, verdict", [(100, "phishing"), (70, "phishing"), (69, "suspicious"),
                                            (40, "suspicious"), (39, "safe"), (0, "safe")])
def test_verdict_follows_score(fake_ai, score, verdict):
    fake_ai["score"] = score
    assert check().json()["verdict"] == verdict


def test_score_is_kept_between_0_and_100(fake_ai):
    fake_ai["score"] = 250
    assert check().json()["risk_score"] == 100


def test_language_and_signals_are_sent_to_ai(fake_ai):
    check(language="fr", channel="sms")
    system, user = fake_ai["sent"]["messages"]
    assert "French" in system["content"]
    assert "Channel: sms" in user["content"]
    assert "url_shortener" in user["content"]
    assert "<message>" in user["content"]


@pytest.mark.parametrize("text", ["te kort", "x" * 5001, "              "])
def test_wrong_length_is_refused(text):
    assert check(text=text).status_code == 422


@pytest.mark.parametrize("field, value", [("language", "de"), ("channel", "fax")])
def test_unknown_values_are_refused(field, value):
    assert check(**{field: value}).status_code == 422


def test_too_large_request_is_refused():
    response = client.post("/check", content=b"x" * 40000, headers={"Content-Type": "application/json"})
    assert response.status_code == 413


def test_limit_per_visitor():
    codes = [check(ip="2.2.2.2").status_code for _ in range(6)]
    assert codes == [200] * 5 + [429]
    assert check(ip="3.3.3.3").status_code == 200  # een andere bezoeker mag nog


def test_limit_for_everyone():
    codes = [check(ip=f"10.0.0.{i}").status_code for i in range(21)]
    assert codes == [200] * 20 + [429]


@pytest.mark.parametrize("ai_status, our_status", [(500, 502), (429, 503)])
def test_ai_errors(fake_ai, ai_status, our_status):
    fake_ai["status"] = ai_status
    assert check().status_code == our_status


@pytest.mark.parametrize("raw", ["geen json", json.dumps({"summary": "x"}),
                                 json.dumps({"risk_score": "veel", "summary": "x", "reasons": [], "advice": []})])
def test_wrong_ai_answer_is_refused(fake_ai, raw):
    fake_ai["raw"] = raw
    assert check().status_code == 502


def test_missing_key(monkeypatch):
    monkeypatch.delenv("GROQ_API_KEY")
    assert check().status_code == 503


def test_signals_endpoint_needs_no_ai(monkeypatch):
    monkeypatch.delenv("GROQ_API_KEY")
    response = client.post("/signals", json={"text": SMS})
    assert response.status_code == 200
    assert response.json()["urgency_words"] == ["binnen 24 uur"]


def test_security_headers():
    assert client.get("/health").headers["X-Content-Type-Options"] == "nosniff"


# ---------- Lokale controles ----------

@pytest.mark.parametrize("link, flag", [
    ("https://bit.ly/abc", "url_shortener"),
    ("http://example.com", "no_https"),
    ("http://192.168.0.1/login", "ip_address"),
    ("https://xn--bpst-loa.com", "punycode"),
    ("https://account-check.top/renew", "risky_domain_ending"),
    ("https://a.b.c.d.example.com", "many_subdomains"),
    ("https://mijnbank.be@evil.example/login", "hidden_destination"),
])
def test_link_flags(link, flag):
    assert flag in signals.check_link(link)


def test_normal_link_has_no_flags():
    assert signals.check_link("https://www.ehb.be/opleidingen") == []


def test_links_are_found_once_without_punctuation():
    text = "Zie https://ehb.be/info. En nog eens https://ehb.be/info, of www.canvas.be!"
    assert signals.find_links(text) == ["https://ehb.be/info", "www.canvas.be"]


def test_credentials_and_payment():
    found = signals.analyze("Geef uw wachtwoord en betaal 2,50 EUR.")
    assert found["asks_for_credentials"] == ["wachtwoord"]
    assert found["mentions_payment"] is True


def test_normal_message_has_no_signals():
    found = signals.analyze("De les van vrijdag gaat door in lokaal B2.14.")
    assert found == {"links": [], "urgency_words": [], "asks_for_credentials": [], "mentions_payment": False,
                     "mentioned_brands": []}


# ---------- Belgische domeinen ----------

@pytest.mark.parametrize("host, brand", [
    ("bpost-levering.top", "bpost"), ("bpost.be.evil.com", "bpost"), ("mijn-kbc.info", "KBC"),
    ("itsme-update.be", "itsme"), ("ing-kaart.xyz", "ING"),
])
def test_imitated_domain(host, brand):
    assert belgium.imitated_brand(host) == brand


@pytest.mark.parametrize("host", ["bpost.be", "track.bpost.be", "itsme-id.com", "financien.belgium.be",
                                  "parking.be", "vrt.be"])
def test_real_or_other_domain_is_not_imitation(host):
    assert belgium.imitated_brand(host) is None


def test_ing_is_only_the_bank_in_capitals():
    assert belgium.brands_in_text("Bericht van ING over uw rekening") == ["ING"]
    assert belgium.brands_in_text("de afdeling ing. Peeters") == []


def test_ai_cannot_call_an_imitation_safe(fake_ai):
    fake_ai["score"] = 0
    data = check("Uw pakje wacht op u, volg het via https://bpost-levering.info/nl").json()
    assert (data["verdict"], data["risk_score"]) == ("suspicious", 60)
    assert data["signals"]["links"][0]["imitates"] == "bpost"


def test_link_without_http_is_found():
    assert signals.find_links("Volg je pakje: bpost-be.top/x1 of mail info@bpost.be.") == ["bpost-be.top/x1"]


def test_broken_link_does_not_crash():
    assert check("Kijk hier eens naar: http://[abc en zeg iets").status_code == 200


# ---------- Hulp ----------

@pytest.mark.parametrize("language", ["nl", "fr", "en"])
def test_help_for_bank_data_starts_with_card_stop(language):
    steps = client.get("/help/bank", params={"language": language}).json()["steps"]
    assert "078 170 170" in steps[0]


def test_unknown_situation_is_refused():
    assert client.get("/help/onbekend").status_code == 422


# ---------- Screenshots ----------

PNG = b"\x89PNG\r\n\x1a\n nep"


def check_image(data=PNG, ip="1.1.1.1"):
    return client.post("/check/image", files={"file": ("foto.png", data)}, data={"language": "nl"},
                       headers={"X-Forwarded-For": ip})


def test_screenshot_is_read_and_judged(fake_ai):
    response = check_image()
    assert response.status_code == 200
    assert response.json()["extracted_text"] == SMS
    assert "bit.ly" in fake_ai["sent"]["messages"][1]["content"]
    assert fake_ai["image_sent"]["messages"][1]["content"][0]["image_url"]["url"].startswith("data:image/png")


def test_screenshot_without_message(fake_ai):
    fake_ai["read"] = "NO MESSAGE"
    assert check_image().status_code == 422


@pytest.mark.parametrize("data, code", [(b"GIF89a", 415), (PNG + b"x" * main.MAX_IMAGE, 413)])
def test_wrong_screenshot_is_refused(data, code):
    assert check_image(data).status_code == code


def test_text_and_screenshots_share_the_limit():
    codes = [check(ip="9.9.9.9").status_code for _ in range(3)]
    codes += [check_image(ip="9.9.9.9").status_code for _ in range(3)]
    assert codes == [200] * 5 + [429]


# ---------- Meting ----------

def test_evaluation_scores():
    phishing, safe = {"label": "phishing"}, {"label": "safe"}
    result = evaluate.score([(phishing, True), (phishing, False), (safe, True), (safe, False), (safe, False)])
    assert (result["tp"], result["fp"], result["fn"], result["tn"]) == (1, 1, 1, 2)
    assert (result["precision"], result["recall"], result["accuracy"]) == (0.5, 0.5, 0.6)
