"""Questions for the AI helper, asked on the page and answered by the advisor.

The dashboard runs elevated and never runs an AI tool: it only keeps the
questions, takes the advisor's answers as plain text, and passes the advisor
the name of one of its own built-in setups.
"""
import time

import pytest

FINDING = {"key": "fail:remote:203.0.113.45", "severity": "critical", "kind": "failed-logon",
           "title": "8 failed sign-in attempts from 203.0.113.45", "detail": "x", "source": None,
           "meta": {"origin": "remote", "count": 8}}


@pytest.fixture
def page(sentinel, monkeypatch):
    import sentinel_app
    client, headers = sentinel
    monkeypatch.setattr(sentinel_app, "_latest_events", [dict(FINDING)])

    def post(path, body, **extra):
        return client.post(path, json=body, headers={**headers, **extra})

    def state():
        return client.get("/api/state", headers=headers).get_json()
    return post, state


def test_only_a_finding_on_the_page_or_everything_can_be_asked_about(page):
    post, state = page
    for key in ("nope", None, 5, ["summary"], {"key": FINDING["key"]}):
        res = post("/api/ask", {"key": key})
        assert res.status_code == 400 and res.get_json()["error"] == "that finding is no longer on the page"
    asked = post("/api/ask", {"key": FINDING["key"]}).get_json()["question"]
    assert asked["state"] == "waiting" and asked["title"] == FINDING["title"]
    summary = post("/api/ask", {"key": "summary"}).get_json()["question"]
    assert summary["title"] == "Everything on this page"
    assert [q["key"] for q in state()["questions"]] == [FINDING["key"], "summary"]


def test_a_question_waiting_is_not_asked_twice_and_an_answered_one_can_be(page):
    post, state = page
    first = post("/api/ask", {"key": "summary"}).get_json()["question"]
    assert post("/api/ask", {"key": "summary"}).get_json()["question"]["id"] == first["id"]
    post("/api/advisor/answer", {"id": first["id"], "state": "working"})
    assert post("/api/ask", {"key": "summary"}).get_json()["question"]["id"] == first["id"]
    post("/api/advisor/answer", {"id": first["id"], "state": "answered", "text": "ok", "provider": "agy"})
    again = post("/api/ask", {"key": "summary"}).get_json()["question"]
    assert again["id"] != first["id"] and again["state"] == "waiting"
    assert len(state()["questions"]) == 1


def test_the_list_of_questions_is_bounded(page, monkeypatch):
    import sentinel_app
    post, state = page
    events = [dict(FINDING, key=f"k{n}", title=f"finding {n}") for n in range(20)]
    monkeypatch.setattr(sentinel_app, "_latest_events", events)
    for event in events:
        assert post("/api/ask", {"key": event["key"]}).status_code == 200
    keys = [q["key"] for q in state()["questions"]]
    assert len(keys) == sentinel_app.QUESTION_LIMIT and keys[-1] == "k19" and "k0" not in keys


def test_the_advisor_checks_in_and_gets_the_waiting_questions(page):
    post, state = page
    assert state()["advisor"]["running"] is False and state()["advisor"]["everSeen"] is False
    asked = post("/api/ask", {"key": FINDING["key"]}).get_json()["question"]
    res = post("/api/advisor/poll", {"enabled": True, "preset": "claude", "provider": "claude",
                                     "error": None}).get_json()
    assert res == {"ok": True, "wanted": None, "questions": [{"id": asked["id"], "key": FINDING["key"]}]}
    advisor = state()["advisor"]
    assert advisor["running"] and advisor["enabled"] and advisor["preset"] == "claude"
    assert advisor["choices"] == ["agy", "claude", "codex", "gemini", "ollama"]
    post("/api/advisor/answer", {"id": asked["id"], "state": "working"})
    assert post("/api/advisor/poll", {}).get_json()["questions"] == []       # taken


def test_what_the_advisor_reports_about_itself_is_bounded_text(page):
    post, state = page
    post("/api/advisor/poll", {"enabled": "yes", "preset": "calc.exe", "provider": "x" * 300,
                               "error": "bad\x1b[31m\x00 thing " + "y" * 900})
    advisor = state()["advisor"]
    assert advisor["enabled"] is False and advisor["preset"] is None
    assert len(advisor["provider"]) <= 40 and len(advisor["error"]) <= 300
    assert "\x1b" not in advisor["error"] and "\x00" not in advisor["error"]
    post("/api/advisor/poll", {"preset": "custom", "error": 7})
    assert state()["advisor"]["preset"] == "custom" and state()["advisor"]["error"] is None


def test_a_quiet_advisor_shows_as_not_running(page, monkeypatch):
    import sentinel_app
    post, state = page
    post("/api/advisor/poll", {"enabled": True, "preset": "agy"})
    later = time.time() + 120
    monkeypatch.setattr(sentinel_app.time, "time", lambda: later)
    advisor = state()["advisor"]
    assert advisor["running"] is False and advisor["everSeen"] is True


def test_the_page_can_only_choose_one_of_the_built_in_setups(page):
    post, state = page
    for odd in ("calc", "agy --yolo", "", None, ["agy"], {"command": ["calc"]}):
        assert post("/api/advisor/choose", {"preset": odd}).status_code == 400
    assert state()["advisor"]["wanted"] is None
    assert post("/api/advisor/choose", {"preset": "codex"}).status_code == 200
    assert post("/api/advisor/poll", {"enabled": True, "preset": "agy"}).get_json()["wanted"] == "codex"
    assert state()["advisor"]["wanted"] == "codex"
    assert post("/api/advisor/poll", {"enabled": True, "preset": "codex"}).get_json()["wanted"] is None
    assert state()["advisor"]["wanted"] is None                              # it switched


def test_answers_are_plain_bounded_text_for_a_known_question(page):
    post, state = page
    qid = post("/api/ask", {"key": FINDING["key"]}).get_json()["question"]["id"]
    assert post("/api/advisor/answer", {"id": qid, "state": "done"}).status_code == 400
    assert post("/api/advisor/answer", {"id": qid, "state": "answered", "text": "  "}).status_code == 400
    assert post("/api/advisor/answer", {"id": qid, "state": "answered", "text": 5}).status_code == 400
    assert post("/api/advisor/answer", {"id": "other", "state": "working"}).status_code == 404
    assert post("/api/advisor/answer", {"id": ["x"], "state": "working"}).status_code == 404
    hostile = "<img src=x onerror=alert(1)>\x07\x1b[2J line\n" + "A" * 9000
    assert post("/api/advisor/answer", {"id": qid, "state": "answered", "text": hostile,
                                        "provider": "p" * 99}).status_code == 200
    question = state()["questions"][0]
    assert question["state"] == "answered" and len(question["text"]) <= 4000
    assert "\x07" not in question["text"] and "\x1b" not in question["text"]
    assert question["text"].startswith("<img")       # kept as text; the page escapes it
    assert len(question["provider"]) <= 40 and question["answered"]
    post("/api/advisor/answer", {"id": qid, "state": "failed", "error": None})
    assert state()["questions"][0]["error"] == "the AI did not answer"


def test_another_site_cannot_ask_or_choose(page):
    post, _ = page
    for path, body in (("/api/ask", {"key": "summary"}), ("/api/advisor/choose", {"preset": "agy"}),
                       ("/api/advisor/poll", {}), ("/api/advisor/answer", {"id": "x", "state": "working"})):
        assert post(path, body, Origin="https://evil.example").status_code == 403
        assert post(path, body, **{"Sec-Fetch-Site": "cross-site"}).status_code == 403


def test_without_the_key_nothing_is_answered(sentinel):
    client, headers = sentinel
    bare = {"Host": headers["Host"]}
    for path in ("/api/ask", "/api/advisor/choose", "/api/advisor/poll", "/api/advisor/answer"):
        assert client.post(path, json={}, headers=bare).status_code == 401


def test_a_busy_check_in_takes_no_new_work(page):
    post, state = page
    post("/api/ask", {"key": "summary"})
    assert post("/api/advisor/poll", {"enabled": True, "preset": "agy", "busy": True}).get_json()["questions"] == []
    assert state()["advisor"]["running"]
    assert len(post("/api/advisor/poll", {"enabled": True, "preset": "agy"}).get_json()["questions"]) == 1


def test_a_question_left_working_can_be_asked_again_later(page, monkeypatch):
    import sentinel_app
    post, _ = page
    first = post("/api/ask", {"key": "summary"}).get_json()["question"]
    post("/api/advisor/answer", {"id": first["id"], "state": "working"})
    assert post("/api/ask", {"key": "summary"}).get_json()["question"]["id"] == first["id"]
    later = time.time() + sentinel_app.STUCK_SECONDS + 1
    monkeypatch.setattr(sentinel_app.time, "time", lambda: later)
    again = post("/api/ask", {"key": "summary"}).get_json()["question"]
    assert again["id"] != first["id"] and again["state"] == "waiting"
