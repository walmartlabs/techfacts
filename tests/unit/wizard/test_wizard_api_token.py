# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""The wizard page sends tf-wizard's per-run token with every API request.

tf-wizard opens the page at http://127.0.0.1:PORT/#token=... and refuses API
requests without that token. The page takes the token out of the address,
keeps it for reloads, and tells the user what to do when it has none. The
page served without tf-wizard never talks to an API and never shows that.
"""

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

_WIZARD_HTML = Path(__file__).resolve().parents[3] / "docs" / "wizard" / "index.html"
_NODE = shutil.which("node")
_STORAGE_KEY = "techfacts-wizard-token"

_FUNCTIONS = (
    "takeWizardTokenFromAddress",
    "adoptWizardTokenFromAddress",
    "initWizardToken",
    "setWizardTokenNotice",
    "wizardTokenRefused",
    "wizardApiFetch",
    "probeWizardSession",
)
_NOT_RUNNING = "tf-wizard is not running. Start tf-wizard and open the address it prints."

# scenario.responses answers each fetch in turn: a status, or "reject" for a
# network error such as the reset a refused upload can end in
_HARNESS = r"""
const fs = require("fs");
const vm = require("vm");
const [code, scenarioText] = process.argv.slice(2).map((path) => fs.readFileSync(path, "utf8"));
const scenario = JSON.parse(scenarioText);
const notice = { style: { display: "none" }, scrollIntoView() {} };
const stored = Object.assign({}, scenario.stored || {});
const replaced = [];
const fetched = [];
const rejections = [];
const listeners = {};
const context = vm.createContext({
    window: {
        TF_CONNECTED: !scenario.hosted,
        location: { hash: scenario.hash || "", pathname: "/", search: scenario.search || "" },
        addEventListener(name, listener) { listeners[name] = listener; },
    },
    history: { state: null, replaceState(state, title, url) { replaced.push(url); } },
    sessionStorage: {
        getItem(key) { return key in stored ? stored[key] : null; },
        setItem(key, value) { stored[key] = String(value); },
    },
    document: { getElementById(id) { return id === "wizard-token-notice" ? notice : null; } },
    fetch(path, options) {
        fetched.push({ path: path, options: options });
        const answer = (scenario.responses || [scenario.status || 200])[fetched.length - 1];
        if (answer === "reject") {
            rejections.push(new TypeError("Failed to fetch"));
            return Promise.reject(rejections[rejections.length - 1]);
        }
        return Promise.resolve({ status: answer });
    },
});
(async () => {
    vm.runInContext(code, context);
    vm.runInContext("initWizardToken();", context);
    const out = { noticeAfterLoad: notice.style.display };
    if (scenario.hashchange !== undefined) {
        context.window.location.hash = scenario.hashchange;
        listeners.hashchange();
    }
    if (scenario.call) {
        try {
            await vm.runInContext(
                'wizardApiFetch("/api/generate", { method: "POST", '
                + 'headers: { "Content-Type": "application/json" }, body: "{}" })',
                context
            );
            out.outcome = "resolved";
        } catch (err) {
            out.outcome = err.tokenRefused ? "tokenRefused" : "error: " + err.message;
            // Which fetch rejected with this very error object, or -1
            out.rethrown = rejections.indexOf(err);
        }
    }
    Object.assign(out, {
        token: context.wizardToken, stored: stored, replaced: replaced,
        fetched: fetched, notice: notice.style.display,
    });
    process.stdout.write(JSON.stringify(out));
})();
"""


@pytest.fixture(scope="module")
def wizard_html() -> str:
    return _WIZARD_HTML.read_text(encoding="utf-8")


def _function(html: str, name: str) -> str:
    match = re.search(rf"^function {name}\(.*?^}}\n", html, re.MULTILINE | re.DOTALL)
    assert match, f"function {name} not found in {_WIZARD_HTML.name}"
    return match.group(0)


def _run(tmp_path: Path, html: str, scenario: dict) -> dict:
    declarations = re.findall(r"^var (?:WIZARD_TOKEN_KEY|wizardToken) = .*;$", html, re.MULTILINE)
    code = "\n".join([*declarations, *(_function(html, name) for name in _FUNCTIONS)])
    files = {
        "harness.js": _HARNESS,
        "wizard.js": code,
        "scenario.json": json.dumps(scenario),
    }
    for name, text in files.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    assert _NODE is not None
    done = subprocess.run(
        [_NODE, *(str(tmp_path / name) for name in files)],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


# --- Static checks on the page ---


def test_every_api_request_goes_through_the_token_helper(wizard_html: str) -> None:
    probe = _function(wizard_html, "probeWizardSession")
    paths = re.findall(r"""["']/api/[^"']*["']""", wizard_html.replace(probe, ""))
    sent_with_token = re.findall(r"""wizardApiFetch\(\s*["']/api/[^"']*["']""", wizard_html)

    assert paths, "the page calls tf-wizard's API"
    assert len(sent_with_token) == len(paths)
    assert "fetch(path, request)" in _function(wizard_html, "wizardApiFetch")
    assert '"X-TechFacts-Token": wizardToken' in _function(wizard_html, "wizardApiFetch")
    # The check after a failed request sends the token too
    assert re.findall(r"""["']/api/[^"']*["']""", probe) == ['"/api/session"']
    assert '"X-TechFacts-Token": wizardToken' in probe


def test_the_token_leaves_the_address_bar(wizard_html: str) -> None:
    take = _function(wizard_html, "takeWizardTokenFromAddress")

    assert re.search(
        r"history\.replaceState\([^;]*window\.location\.pathname \+ window\.location\.search\)",
        take,
    )
    assert f'var WIZARD_TOKEN_KEY = "{_STORAGE_KEY}";' in wizard_html


def test_only_the_page_tf_wizard_serves_reads_a_token(wizard_html: str) -> None:
    """docs/wizard/index.html served without tf-wizard generates in Pyodide."""
    calls = re.findall(r"^.*\binitWizardToken\(\);.*$", wizard_html, re.MULTILINE)

    assert calls == ["    if (window.TF_CONNECTED) initWizardToken();"]


def test_the_notice_starts_hidden_and_does_not_use_alert(wizard_html: str) -> None:
    notice = re.search(r'<div class="resume-banner" id="wizard-token-notice"[^>]*>', wizard_html)

    assert notice, "the notice reuses the resume banner's style"
    assert "style=" not in notice.group(0)
    for name in _FUNCTIONS:
        assert "alert(" not in _function(wizard_html, name), name


# --- The page's token handling, run in Node ---

needs_node = pytest.mark.skipif(_NODE is None, reason="Node.js is not installed")


@needs_node
def test_the_page_takes_the_token_from_the_address(tmp_path: Path, wizard_html: str) -> None:
    out = _run(tmp_path, wizard_html, {"hash": "#token=abc%2D1", "search": "?step=2"})

    assert out["token"] == "abc-1"
    assert out["stored"] == {_STORAGE_KEY: "abc-1"}
    assert out["replaced"] == ["/?step=2"]
    assert out["notice"] == "none"


@needs_node
def test_a_reload_uses_the_stored_token(tmp_path: Path, wizard_html: str) -> None:
    out = _run(tmp_path, wizard_html, {"stored": {_STORAGE_KEY: "saved"}, "call": True})

    assert out["token"] == "saved"
    assert out["replaced"] == []
    assert out["notice"] == "none"
    assert out["fetched"][0]["options"]["headers"]["X-TechFacts-Token"] == "saved"


@needs_node
def test_api_requests_carry_the_token(tmp_path: Path, wizard_html: str) -> None:
    out = _run(tmp_path, wizard_html, {"hash": "#token=abc", "call": True})

    assert out["outcome"] == "resolved"
    assert out["fetched"] == [
        {
            "path": "/api/generate",
            "options": {
                "method": "POST",
                "headers": {"Content-Type": "application/json", "X-TechFacts-Token": "abc"},
                "body": "{}",
            },
        }
    ]


@needs_node
def test_without_a_token_the_page_says_what_to_open(tmp_path: Path, wizard_html: str) -> None:
    out = _run(tmp_path, wizard_html, {"call": True})

    assert out["noticeAfterLoad"] == "flex"
    assert out["outcome"] == "tokenRefused"
    assert out["fetched"] == []


@needs_node
def test_a_refused_token_shows_the_notice(tmp_path: Path, wizard_html: str) -> None:
    """A restarted tf-wizard has a new token; the tab still holds the old one."""
    out = _run(
        tmp_path, wizard_html, {"stored": {_STORAGE_KEY: "old"}, "call": True, "status": 401}
    )

    assert out["noticeAfterLoad"] == "none"
    assert out["outcome"] == "tokenRefused"
    assert out["notice"] == "flex"


@needs_node
def test_pasting_the_new_address_into_the_tab_adopts_its_token(
    tmp_path: Path, wizard_html: str
) -> None:
    """Only the fragment changes, so the page does not reload."""
    out = _run(tmp_path, wizard_html, {"hashchange": "#token=new", "call": True})

    assert out["noticeAfterLoad"] == "flex"
    assert out["token"] == "new"
    assert out["replaced"] == ["/"]
    assert out["notice"] == "none"
    assert out["outcome"] == "resolved"


@needs_node
def test_other_fragments_keep_the_token(tmp_path: Path, wizard_html: str) -> None:
    out = _run(tmp_path, wizard_html, {"hash": "#token=abc", "hashchange": "#main-content"})

    assert out["token"] == "abc"
    assert out["replaced"] == ["/"]


# --- A request that fails with no answer ---
# tf-wizard refuses an upload before it reads the body and closes the
# connection, so the browser can report a network error instead of the 401.


@needs_node
def test_a_refused_upload_that_drops_the_connection_shows_the_notice(
    tmp_path: Path, wizard_html: str
) -> None:
    out = _run(
        tmp_path,
        wizard_html,
        {"stored": {_STORAGE_KEY: "old"}, "call": True, "responses": ["reject", 401]},
    )

    assert out["outcome"] == "tokenRefused"
    assert out["notice"] == "flex"
    assert out["fetched"][1] == {
        "path": "/api/session",
        "options": {"headers": {"X-TechFacts-Token": "old"}, "cache": "no-store"},
    }


@needs_node
def test_a_dropped_connection_with_an_accepted_token_keeps_the_error(
    tmp_path: Path, wizard_html: str
) -> None:
    out = _run(
        tmp_path,
        wizard_html,
        {"stored": {_STORAGE_KEY: "abc"}, "call": True, "responses": ["reject", 204]},
    )

    assert out["outcome"] == "error: Failed to fetch"
    assert out["rethrown"] == 0, "the error of the first request, unchanged"
    assert out["notice"] == "none"
    assert [request["path"] for request in out["fetched"]] == ["/api/generate", "/api/session"]


@needs_node
def test_a_dropped_connection_without_tf_wizard_says_to_start_it(
    tmp_path: Path, wizard_html: str
) -> None:
    out = _run(
        tmp_path,
        wizard_html,
        {"stored": {_STORAGE_KEY: "abc"}, "call": True, "responses": ["reject", "reject"]},
    )

    assert out["outcome"] == f"error: {_NOT_RUNNING}"
    assert out["notice"] == "none"
    assert len(out["fetched"]) == 2


@needs_node
@pytest.mark.parametrize("status", [200, 401, 500])
def test_a_request_with_an_answer_never_asks_about_the_token(
    tmp_path: Path, wizard_html: str, status: int
) -> None:
    out = _run(
        tmp_path, wizard_html, {"stored": {_STORAGE_KEY: "abc"}, "call": True, "status": status}
    )

    assert out["outcome"] == {401: "tokenRefused"}.get(status, "resolved")
    assert [request["path"] for request in out["fetched"]] == ["/api/generate"]


@needs_node
def test_the_page_served_without_tf_wizard_never_asks_about_the_token(
    tmp_path: Path, wizard_html: str
) -> None:
    out = _run(
        tmp_path,
        wizard_html,
        {"hosted": True, "stored": {_STORAGE_KEY: "abc"}, "call": True, "responses": ["reject"]},
    )

    assert out["outcome"] == "error: Failed to fetch"
    assert out["rethrown"] == 0
    assert [request["path"] for request in out["fetched"]] == ["/api/generate"]
