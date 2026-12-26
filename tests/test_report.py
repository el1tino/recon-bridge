"""The report: fixed order, honest words, and no way in for text from a website."""

import json
import random
import re
from html.parser import HTMLParser
from pathlib import Path

import httpx
import pytest
from conftest import run_check

from recon_bridge import exposure, practice, report, rules
from recon_bridge.context import ToolRefused
from recon_bridge.practice import Answer
from recon_bridge.tools.check_exposure import check_exposure
from recon_bridge.tools.exposure_report import exposure_report

DOCS = Path(__file__).parent.parent / "docs"
NOTHING = "We found nothing in these checks. That does not mean there is nothing to find."


@pytest.fixture(autouse=True)
def folder(tmp_path, monkeypatch):
    """Reports go in the working folder, so give each test its own."""
    monkeypatch.chdir(tmp_path)
    return tmp_path


def _write(b, domain="acme.example"):
    """Write the report and return the HTML and the Markdown."""
    result = exposure_report(b.ctx, domain)
    return Path(result["html"]).read_text("utf-8"), Path(result["markdown"]).read_text("utf-8")


class _Text(HTMLParser):
    """The tags of a page, and the text a reader sees."""

    def __init__(self, page):
        super().__init__()
        self.tags, self.attributes, self.words, self._skip = [], [], [], False
        self.feed(page)
        self.text = " ".join(" ".join(self.words).split())

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        self.attributes += [(tag, key, value or "") for key, value in attrs]
        self._skip = tag == "style"

    def handle_endtag(self, _tag):
        self._skip = False

    def handle_data(self, data):
        if not self._skip:
            self.words.append(data)


# --- fixed rules --------------------------------------------------------------------


def test_every_planted_problem_has_a_rule_with_everything_the_reader_needs(town, proved):
    town.move_in(practice.weak_company())
    used = {rules.rule_for(f).key for f in run_check(proved())["findings"]}
    assert len(used) >= 10
    for rule in rules.RULES:
        assert rule.level in rules.LEVELS
        assert rule.title and rule.why and rule.fix and rule.sure and rule.sources, rule.key


def test_every_kind_of_finding_has_a_rule():
    for look in exposure.LOOKS.values():
        rules.rule_for({"kind": look.kind})
    for system in set(exposure._FORGOTTEN.values()):
        rules.rule_for({"kind": "forgotten_system", "system": system})
    for sure in (True, False):
        rules.rule_for({"kind": "leaked_secret", "type": "x", "sure": sure})


def test_every_quote_and_link_is_on_the_page_that_was_checked():
    page = " ".join((DOCS / "sources.md").read_text("utf-8").split())
    for rule in rules.RULES:
        for support in rule.sources:
            quotes = re.findall("“(.+?)”", support.text)
            assert quotes, f"no quote in: {support.text}"
            for quote in quotes:
                assert quote in page, quote
            assert support.source.url in page


def test_the_docs_show_the_same_order_as_the_code():
    rows = re.findall(r"^\| \d+ \| (.+?) \| (.+?) \|", (DOCS / "sorting.md").read_text("utf-8"), re.MULTILINE)
    assert rows == [(rule.title, rule.level) for rule in rules.RULES]


def test_the_levels_come_in_order_and_the_input_order_does_not_matter():
    findings = [
        {"kind": "login_page", "host": "a.example", "place": "https://a.example/login"},
        {"kind": "private_file", "host": "b.example", "place": "https://b.example/.env"},
        {"kind": "private_file", "host": "a.example", "place": "https://a.example/.env"},
        {"kind": "admin_page", "host": "a.example", "place": "https://a.example/admin/"},
    ]
    expected = [f["place"] for f in rules.in_order(findings)]
    assert expected == [
        "https://a.example/.env", "https://b.example/.env", "https://a.example/admin/",
        "https://a.example/login",
    ]
    for _ in range(10):
        random.shuffle(findings)
        assert [f["place"] for f in rules.in_order(findings)] == expected


def test_an_ordinary_login_page_and_a_vpn_are_only_good_to_know():
    assert rules.rule_for({"kind": "login_page"}).level == rules.GOOD_TO_KNOW
    assert rules.rule_for({"kind": "forgotten_system", "system": "a VPN"}).level == rules.GOOD_TO_KNOW


# --- what the reader sees ----------------------------------------------------------


def test_both_files_show_every_finding_with_its_reason_fix_time_and_source(town, proved):
    town.move_in(practice.weak_company())
    b = proved()
    result = run_check(b)
    page, markdown = _write(b)
    text = _Text(page).text

    for found in result["findings"]:
        assert found["place"] in text
        assert found["place"].split("://")[1].split(":")[0] in markdown
    for rule in {rules.rule_for(f).key: rules.rule_for(f) for f in result["findings"]}.values():
        for part in (rule.title, rule.why, *rule.fix, rule.sure):
            assert part in text
            assert part in markdown
        for support in rule.sources:
            assert support.text in text
            assert support.text in markdown
            assert support.source.url in page
            assert support.source.url in markdown
    assert text.index("Fix today") < text.index("Fix soon") < text.index("Good to know")
    assert re.search(r"\d{1,2} \w+ 20\d\d, \d\d:\d\d UTC", text)
    assert "no source says in which order" in text  # the order is our own choice, and we say so


def test_uncertain_things_are_called_uncertain(town, proved):
    town.move_in(practice.weak_company())
    b = proved()
    result = run_check(b)
    for found in result["findings"]:
        if found["kind"] == "leaked_secret":
            assert "looks like" in found["what"]
        if not found.get("sure", True):
            assert rules.rule_for(found).sure.startswith("Not certain")
    assert "Not certain" in _Text(_write(b)[0]).text


def test_the_words_we_never_use(town, proved):
    town.move_in(practice.weak_company())
    b = proved()
    run_check(b)
    first = _write(b)
    town.sites = {host: {"/": Answer("hi")} for host in town.sites}
    run_check(b, start_again=True)
    second = _write(b)
    rule_text = json.dumps([[r.title, r.why, r.fix, r.sure] for r in rules.RULES])
    for text in (*first, *second, rule_text):
        body = re.sub(r"https?://\S+", "", text)
        never = r"\b(safe|safely|secure|secured|securely|passed|score|grade)\b"
        assert not re.search(never, body, re.IGNORECASE)


def test_nothing_found_is_said_in_the_agreed_words(town, proved):
    town.move_in(practice.tidy_company())
    b = proved("tidy.example")
    run_check(b, "tidy.example")
    page, markdown = _write(b, "tidy.example")
    assert NOTHING in _Text(page).text
    assert NOTHING in markdown


def test_a_check_that_saw_nothing_at_all_does_not_say_it_found_nothing(town, proved):
    town.move_in({"acme.example": lambda _path: Answer("no", 403)})
    b = proved()
    run_check(b)
    for text in _write(b):
        assert "We found nothing" not in text
        assert "could not look at any" in text


def test_what_we_could_not_check_is_always_there(town, proved):
    town.move_in(practice.tidy_company())
    b = proved("tidy.example")
    run_check(b, "tidy.example")
    for text in _write(b, "tidy.example"):
        assert "What we could not check" in text
        assert "permissions inside the company" in text


def test_failed_parts_and_skipped_hosts_are_in_the_report(town, proved, dns_server):
    town.move_in({"acme.example": {"/": Answer("hi")}})
    town.certificates = httpx.ConnectError("no route")
    b = proved()
    b.ctx.engagement.record_subdomains("acme.example", ["help.acme.example"])
    dns_server.alias("help.acme.example", "acme.desk.example")
    dns_server.add("acme.desk.example", "127.0.0.2")
    run_check(b)
    for text in _write(b):
        assert "crt.sh" in text
        assert "acme.desk.example" in text


# --- text from a website stays text ------------------------------------------------------

EVIL = "<script>alert(1)</script><img src=x onerror=alert(1)> [click](http://evil.example) `x` | y"


def test_hostile_text_cannot_become_part_of_the_page(town, proved):
    town.move_in({"acme.example": {"/": Answer("hi", headers={"Server": f"Evil/1.0 {EVIL}"})}})
    b = proved()
    run_check(b)
    state = b.ctx.engagement.exposure["acme.example"]
    state["findings"][0]["place"] += EVIL
    state["gaps"].append({"what": EVIL, "why": EVIL})
    state["hosts"][EVIL] = {"state": "dns_only", "points_to": [EVIL]}

    page, markdown = _write(b)

    parsed = _Text(page)
    assert not {"script", "img", "iframe", "form", "object", "base", "link"} & set(parsed.tags)
    assert not [name for _, name, _ in parsed.attributes if name.startswith("on")]
    assert "alert(1)" in parsed.text  # it is shown, as text
    assert "<script" not in markdown and "<img" not in markdown
    assert "](http://evil" not in markdown


def test_the_page_loads_nothing_and_links_only_to_the_sources(town, proved):
    town.move_in(practice.weak_company())
    b = proved()
    run_check(b)
    page = _write(b)[0]
    parsed = _Text(page)
    links = {value for tag, key, value in parsed.attributes if key in ("href", "src")}
    assert {link for link in links if not link.startswith("#")} == {
        rules.FBI.url, rules.CISA.url, rules.MICROSOFT.url
    }
    assert "default-src 'none'" in page
    assert "url(" not in page and "@import" not in page


def test_no_secret_is_in_the_report(town, proved):
    town.move_in(practice.weak_company())
    b = proved()
    run_check(b)
    answer = json.dumps(exposure_report(b.ctx, "acme.example"))
    for text in (*_write(b), b.ctx.engagement.report_markdown({}), answer):
        for secret in practice.SECRETS:
            assert secret not in text
            assert secret[:10] not in text


# --- a second run -----------------------------------------------------------------------


@pytest.fixture
def clock(monkeypatch):
    """``clock("2026-12-01")`` sets the date that the check writes down."""

    def set_to(day):
        monkeypatch.setattr(exposure, "_now", lambda: f"{day}T09:00:00+00:00")

    set_to("2026-12-01")
    return set_to


def _changes(result):
    return {
        name: {(f["kind"], f["host"]) for f in result["changes"][name]}
        for name in ("new", "still_open", "fixed", "not_checked_again")
    }


ENV = Answer("A=1\n")
LOGIN = Answer("<form><input type=password></form>")


def test_a_first_run_has_nothing_to_compare_with(town, proved):
    town.move_in({"acme.example": {"/": Answer("hi"), "/.env": ENV}})
    b = proved()
    assert run_check(b)["changes"] is None
    assert "Since the last check" not in _write(b)[0]


def test_a_second_run_shows_what_is_new_fixed_and_still_open(town, proved, clock):
    town.move_in({"acme.example": {"/": Answer("hi"), "/.env": ENV, "/login": LOGIN}})
    b = proved()
    run_check(b)
    clock("2026-12-20")
    details = Answer("phpinfo() PHP Version")
    town.sites["acme.example"] = {"/": Answer("hi"), "/login": LOGIN, "/phpinfo.php": details}

    result = run_check(b, start_again=True)

    assert _changes(result) == {
        "new": {("server_details", "acme.example")},
        "still_open": {("login_page", "acme.example")},
        "fixed": {("private_file", "acme.example")},
        "not_checked_again": set(),
    }
    page, markdown = _write(b)
    for text in (_Text(page).text, markdown):
        assert "Since the last check" in text
        assert "1 December 2026" in text  # first seen, and the date of the last check
        assert "/.env" in text
        assert "Before: A settings file that anyone can read" in text


def test_a_problem_is_not_called_fixed_when_we_could_not_look(town, proved, clock):
    town.move_in({"acme.example": {"/": Answer("hi")}, "app.acme.example": {"/": Answer("hi"), "/.env": ENV}})
    b = proved()
    run_check(b)
    clock("2026-12-20")
    town.sites["app.acme.example"] = lambda _path: Answer("slow down", 503)

    result = run_check(b, start_again=True)

    assert _changes(result)["fixed"] == set()
    assert _changes(result)["not_checked_again"] == {("private_file", "app.acme.example")}
    text = _Text(_write(b)[0]).text
    assert "may still be there" in text
    assert "It was under “Fix today”" in text  # how urgent it was, in case it is still there


@pytest.mark.parametrize(
    "second",
    [
        lambda path: {"/": Answer("hi"), "/.env": Answer("broken", 500)}.get(path, Answer("no", 404)),
        # It starts to say no to everything: we may be blocked.
        lambda path: Answer("hi") if path == "/" else Answer("no", 403 if len(path) < 40 else 404),
    ],
)
def test_an_error_or_a_block_is_not_a_fix(town, proved, second):
    town.move_in({"acme.example": {"/": Answer("hi"), "/.env": ENV}})
    b = proved()
    run_check(b)
    town.sites["acme.example"] = second
    changes = _changes(run_check(b, start_again=True))
    assert changes["fixed"] == set()
    assert changes["not_checked_again"] == {("private_file", "acme.example")}


def test_a_host_that_is_missing_from_the_new_list_is_not_fixed(town, proved):
    town.move_in({"acme.example": {}, "app.acme.example": {"/": Answer("hi"), "/.env": ENV}})
    b = proved()
    run_check(b)
    b.ctx.engagement.assets.clear()
    town.certificates = httpx.ConnectError("no route")
    changes = _changes(run_check(b, start_again=True))
    assert changes["fixed"] == set()
    assert changes["not_checked_again"] == {("private_file", "app.acme.example")}


def test_a_host_that_no_longer_exists_is_fixed(town, proved, dns_server):
    town.move_in({"acme.example": {}, "old.acme.example": {"/": Answer("hi")}})
    b = proved()
    run_check(b)
    del dns_server.records[("old.acme.example", "A")]
    assert _changes(run_check(b, start_again=True))["fixed"] == {("forgotten_system", "old.acme.example")}


def test_the_same_key_in_a_renamed_file_is_still_open(town, proved):
    def site(name):
        code = f'k="{practice.STRIPE_KEY}"'
        return {"/": Answer(f"<script src=/{name}></script>"), f"/{name}": Answer(code)}

    town.move_in({"acme.example": site("app.111.js")})
    b = proved()
    run_check(b)
    town.sites["acme.example"] = site("app.222.js")
    changes = _changes(run_check(b, start_again=True))
    assert changes["still_open"] == {("leaked_secret", "acme.example")}
    assert changes["new"] == changes["fixed"] == set()


def test_a_key_that_is_gone_must_still_be_replaced(town, proved):
    town.move_in({"acme.example": {"/": Answer(f'k="{practice.STRIPE_KEY}"')}})
    b = proved()
    run_check(b)
    town.sites["acme.example"] = {"/": Answer("hi")}
    run_check(b, start_again=True)
    for text in _write(b):
        assert "the key itself may still work" in text


def test_a_key_is_not_fixed_when_a_script_could_not_be_read(town, proved):
    home = Answer("<script src=/a.js></script>")
    town.move_in({"acme.example": {"/": home, "/a.js": Answer(f'k="{practice.STRIPE_KEY}"')}})
    b = proved()
    run_check(b)
    town.sites["acme.example"] = {"/": home, "/a.js": Answer("no", 403)}
    changes = _changes(run_check(b, start_again=True))
    assert changes["not_checked_again"] == {("leaked_secret", "acme.example")}


def test_what_was_not_checked_again_is_remembered_for_the_third_run(town, proved, clock):
    good = {"/": Answer("hi"), "/.env": ENV}
    town.move_in({"acme.example": good})
    b = proved()
    run_check(b)
    clock("2026-12-10")
    town.sites["acme.example"] = lambda _path: Answer("slow down", 503)
    run_check(b, start_again=True)
    clock("2026-12-20")
    town.sites["acme.example"] = good
    result = run_check(b, start_again=True)
    assert _changes(result)["still_open"] == {("private_file", "acme.example")}
    assert result["findings"][0]["first_seen"].startswith("2026-12-01")


def test_starting_again_halfway_keeps_the_last_finished_check_to_compare_with(town, proved, monkeypatch):
    town.move_in({"acme.example": {"/": Answer("hi"), "/.env": ENV}})
    b = proved()
    run_check(b)
    monkeypatch.setattr(exposure, "SECONDS_PER_CALL", 0)
    assert check_exposure(b.ctx, "acme.example", start_again=True)["status"] == "working"
    result = run_check(b, start_again=True)
    assert _changes(result)["still_open"] == {("private_file", "acme.example")}


# --- the tool --------------------------------------------------------------------------------


def test_the_files_are_in_the_folder_that_git_ignores(town, proved, network):
    town.move_in({"acme.example": {}})
    b = proved()
    run_check(b)
    network.contacted.clear()
    result = exposure_report(b.ctx, "acme.example")
    assert Path(result["html"]) == Path("reports/acme.example.html")
    assert Path(result["markdown"]) == Path("reports/acme.example.md")
    assert "reports/" in (DOCS.parent / ".gitignore").read_text().splitlines()
    assert network.contacted == []


def test_a_new_report_replaces_the_old_one_but_nothing_else(town, proved):
    town.move_in({"acme.example": {}})
    b = proved()
    run_check(b)
    exposure_report(b.ctx, "acme.example")
    exposure_report(b.ctx, "acme.example")
    Path("reports/acme.example.html").write_text("my own page")
    with pytest.raises(ToolRefused):
        exposure_report(b.ctx, "acme.example")
    assert Path("reports/acme.example.html").read_text() == "my own page"


def test_there_is_no_report_without_a_finished_check(town, proved, monkeypatch):
    town.move_in({"acme.example": {}})
    b = proved()
    assert exposure_report(b.ctx, "acme.example")["status"] == "no_check_yet"
    monkeypatch.setattr(exposure, "SECONDS_PER_CALL", 0)
    check_exposure(b.ctx, "acme.example")
    assert exposure_report(b.ctx, "acme.example")["status"] == "check_not_finished"
    assert not Path("reports").exists()


@pytest.mark.parametrize("bad", ["", "../../etc/passwd", "acme.example/../x", "*.acme.example"])
def test_a_report_name_cannot_leave_the_folder(town, proved, bad):
    with pytest.raises(ToolRefused):
        exposure_report(proved().ctx, bad)


def test_the_answer_for_the_model_is_short(town, proved):
    town.move_in(practice.weak_company())
    b = proved()
    run_check(b)
    result = exposure_report(b.ctx, "acme.example")
    assert result["counts"] == {"Fix today": 8, "Fix soon": 9, "Good to know": 6}
    assert len(json.dumps(result)) < 1500


def test_the_task_tree_gets_the_same_order(town, proved):
    town.move_in(practice.weak_company())
    b = proved()
    run_check(b)
    severity = {f.detail["kind"]: f.severity for f in b.ctx.engagement.findings if f.category == "exposure"}
    assert severity["private_file"] == "high"
    assert severity["admin_page"] == "medium"
    assert severity["login_page"] == "low"


def test_the_date_is_easy_to_read():
    assert report.day_and_time("2026-12-01T09:05:00+00:00") == "1 December 2026, 09:05 UTC"


def test_a_check_on_one_day_shows_that_day_once():
    assert report.period("2026-12-01T09:05:00+00:00", "2026-12-01T09:25:00+00:00") == (
        "1 December 2026, 09:05 to 09:25 UTC"
    )
    assert report.period("2026-12-01T23:05:00+00:00", "2026-12-02T00:25:00+00:00") == (
        "1 December 2026, 23:05 UTC to 2 December 2026, 00:25 UTC"
    )


def test_a_check_saved_by_an_older_version_is_started_again(town, proved):
    town.move_in({"acme.example": {"/": Answer("hi"), "/.env": ENV}})
    b = proved()
    b.ctx.engagement.exposure["acme.example"] = {"started": "x", "finished": "x", "findings": []}
    assert exposure_report(b.ctx, "acme.example")["status"] == "no_check_yet"
    assert len(run_check(b)["findings"]) == 1
    b.ctx.engagement.exposure["acme.example"] = {"started": "x", "finished": "x", "findings": []}
    assert len(run_check(b, start_again=True)["findings"]) == 1
