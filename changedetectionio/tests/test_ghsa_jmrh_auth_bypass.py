"""
Regression tests for GHSA-jmrh-xmgh-x9j4 — auth bypass via substring match
in shared_diff_access gate.

Vulnerability (now fixed)
------------------------
Both ``login_optionally_required`` (auth_decorator.py) and ``before_request``
(flask_app.py) previously used a **substring** check to decide whether an
endpoint is the public diff viewer:

    'diff_history_page' in request.endpoint

Because the extract endpoints are named ``diff_history_page_extract_GET`` and
``diff_history_page_extract_POST``, they *contained* the substring
``diff_history_page`` and therefore bypassed authentication when
``shared_diff_access`` was enabled.

Fix: replaced substring checks with exact-match against a frozenset of
read-only endpoint names (``SHARED_DIFF_READ_ONLY_ENDPOINTS``).

How to run
----------
    pip install -e '.[test]'
    pytest -xvs changedetectionio/tests/test_ghsa_jmrh_auth_bypass.py

Expected result (fixed code):
    The extract endpoints correctly return 302 → /login, confirming the
    auth bypass is patched.
"""

from .util import live_server_setup, wait_for_all_checks
from flask import url_for
import pytest


def _setup_watch_and_enable_shared_diff(app, client):
    """Helper: import a URL, gather two snapshots, enable password + shared_diff_access."""
    with app.test_client(use_cookies=True) as c:
        # Import a watch so we have something to view on the diff page
        res = c.post(
            url_for("imports.import_page"),
            data={"urls": url_for("test_random_content_endpoint", _external=True)},
            follow_redirects=True,
        )
        assert b"1 Imported" in res.data
        wait_for_all_checks(client)

        # Trigger a recheck to get a second snapshot (diff page needs >= 2)
        res = c.get(url_for("ui.form_watch_checknow"), follow_redirects=True)
        assert b"Queued 1 watch for rechecking." in res.data
        wait_for_all_checks(client)

        # Enable password protection AND shared_diff_access
        res = c.post(
            url_for("settings.settings_page"),
            data={
                "application-password": "s3cret",
                "application-shared_diff_access": "True",
                "requests-time_between_check-minutes": 180,
                "application-fetch_backend": "html_requests",
            },
            follow_redirects=True,
        )
        assert b"Password protection enabled." in res.data


def test_ghsa_jmrh_auth_bypass_extract_get(app, client, live_server, measure_memory_usage, datastore_path):
    """
    GHSA-jmrh-xmgh-x9j4 — GET /diff/<uuid>/extract bypasses auth.

    With shared_diff_access enabled and the user logged out, the extract GET
    endpoint should require authentication (302 → login).  On vulnerable code
    the substring check lets it through (200).
    """
    _setup_watch_and_enable_shared_diff(app, client)

    with app.test_client(use_cookies=True) as anon:
        # Verify we are logged out — watchlist redirects to login
        res = anon.get(url_for("watchlist.index"), follow_redirects=True)
        assert b"Login" in res.data, "Precondition: user must be logged out"

        # The read-only diff page IS allowed (by design)
        res = anon.get(url_for("ui.ui_diff.diff_history_page", uuid="first"))
        assert res.status_code == 200, "Shared diff page should be accessible anonymously"

        # The extract GET endpoint should NOT be accessible anonymously.
        res = anon.get(url_for("ui.ui_diff.diff_history_page_extract_GET", uuid="first"))

        # Fixed code redirects to login (302).
        assert res.status_code == 302, (
            f"REGRESSION: extract GET endpoint is reachable without auth "
            f"(status {res.status_code}) — the substring-match auth bypass "
            f"(GHSA-jmrh-xmgh-x9j4) has not been patched."
        )


def test_ghsa_jmrh_auth_bypass_extract_post(app, client, live_server, measure_memory_usage, datastore_path):
    """
    GHSA-jmrh-xmgh-x9j4 — POST /diff/<uuid>/extract bypasses auth.

    Same substring-match issue: an unauthenticated user can POST an
    arbitrary regex and receive extracted data as CSV.
    """
    _setup_watch_and_enable_shared_diff(app, client)

    with app.test_client(use_cookies=True) as anon:
        # Verify we are logged out
        res = anon.get(url_for("watchlist.index"), follow_redirects=True)
        assert b"Login" in res.data, "Precondition: user must be logged out"

        res = anon.post(
            url_for("ui.ui_diff.diff_history_page_extract_POST", uuid="first"),
            data={"extract_regex": ".*", "extract_submit_button": "Extract as CSV"},
        )

        # Fixed code redirects to login (302).
        assert res.status_code == 302, (
            f"REGRESSION: extract POST endpoint is reachable without auth "
            f"(status {res.status_code}) — the substring-match auth bypass "
            f"(GHSA-jmrh-xmgh-x9j4) has not been patched."
        )


def test_ghsa_jmrh_root_cause_substring_match(app, client, live_server, measure_memory_usage, datastore_path):
    """
    Demonstrate the root cause: substring containment vs exact match.

    This test does not hit any HTTP endpoint — it simply shows that the
    endpoint names for the extract routes contain 'diff_history_page' as a
    substring, which is why the ``in`` check is too broad.
    """
    extract_get_endpoint = "ui.ui_diff.diff_history_page_extract_GET"
    extract_post_endpoint = "ui.ui_diff.diff_history_page_extract_POST"
    safe_endpoint = "ui.ui_diff.diff_history_page"

    # The read-only diff page matches trivially
    assert "diff_history_page" in safe_endpoint

    # The extract endpoints ALSO match — this is the bug
    assert "diff_history_page" in extract_get_endpoint, (
        "Root cause: 'diff_history_page' is a substring of the extract GET "
        "endpoint name, so `'diff_history_page' in request.endpoint` is True "
        "for requests that should NOT be exempt from auth."
    )
    assert "diff_history_page" in extract_post_endpoint, (
        "Root cause: same substring issue for the extract POST endpoint."
    )

    # What the fix should do — exact equality (or frozenset membership)
    allowed = frozenset({"ui.ui_diff.diff_history_page"})
    assert safe_endpoint in allowed
    assert extract_get_endpoint not in allowed, "With exact match, extract GET is correctly excluded"
    assert extract_post_endpoint not in allowed, "With exact match, extract POST is correctly excluded"
