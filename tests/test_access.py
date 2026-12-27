"""Who may do what: every address, for every role and for nobody."""

from __future__ import annotations

import importlib
import pkgutil
import re
import uuid

import pytest

import app.routes

OPEN = {"/healthz", "/login", "/login/second", "/setup"}
VIEWER = {
    ("GET", "/"),
    ("GET", "/assets"),
    ("GET", "/assets/{asset_id}"),
    ("GET", "/assets/{asset_id}/history"),
    ("GET", "/changes"),
    ("GET", "/map"),
    ("POST", "/map/arrange"),
    ("POST", "/map/clients"),
    ("POST", "/map/fold"),
    ("POST", "/map/layout"),
    ("POST", "/map/places"),
    ("GET", "/racks"),
    ("GET", "/duplicates"),
    ("GET", "/sources"),
    ("GET", "/sources/{source_id}"),
    ("GET", "/account"),
    ("POST", "/account/password"),
    ("POST", "/account/mfa/app"),
    ("GET", "/account/mfa/app"),
    ("POST", "/account/mfa/app/confirm"),
    ("POST", "/account/mfa/key"),
    ("GET", "/account/mfa/key"),
    ("POST", "/account/mfa/key/confirm"),
    ("POST", "/account/mfa/codes"),
    ("POST", "/account/mfa/later"),
    ("GET", "/account/mfa/{factor_id}/remove"),
    ("POST", "/account/mfa/{factor_id}/remove"),
    ("POST", "/theme"),
    ("POST", "/logout"),
}
ADMIN_ONLY = ("/users", "/logins", "/activity", "/sources", "/timezone", "/updates")
EDITOR = {("POST", "/sources/{source_id}/sync"), ("POST", "/sources/{source_id}/confirm")}


def _addresses() -> list[tuple[str, str]]:
    found = []
    for item in pkgutil.iter_modules(app.routes.__path__):
        router = importlib.import_module(f"app.routes.{item.name}").router
        found += [(method, route.path) for route in router.routes for method in route.methods]
    return sorted(address for address in found if address[1] not in OPEN)


ADDRESSES = _addresses()


def _needed(method: str, path: str) -> str:
    if (method, path) in VIEWER:
        return "viewer"
    return "admin" if path.startswith(ADMIN_ONLY) and (method, path) not in EDITOR else "editor"


def _fill(path: str) -> str:
    path = path.replace("{login_id}", str(uuid.UUID(int=1)))
    return re.sub(r"\{\w+\}", "1", path)


def test_the_list_of_addresses_is_not_empty():
    assert len(ADDRESSES) > 30 and VIEWER | EDITOR <= set(ADDRESSES)


@pytest.mark.parametrize(("method", "path"), ADDRESSES)
def test_nobody_gets_in_without_signing_in(open_browser, method, path):
    answer = open_browser().request(method, _fill(path), data={} if method == "POST" else None)
    assert answer.status_code == 303 and answer.headers["location"].startswith(("/login", "/setup"))


@pytest.mark.parametrize("role", ["viewer", "editor", "admin"])
def test_each_role_gets_only_what_it_may(sign_in, role):
    browser = sign_in(role)
    order = ["viewer", "editor", "admin"]
    for method, path in ADDRESSES:
        if path == "/logout":
            continue
        if method == "POST":
            answer = browser.submit(_fill(path))
        else:
            answer = browser.get(_fill(path))
        allowed = order.index(role) >= order.index(_needed(method, path))
        assert (answer.status_code != 403) == allowed, f"{role} {method} {path}"
        assert answer.status_code < 500, f"{role} {method} {path}"


def test_a_viewer_sees_no_buttons_for_what_it_may_not_do(sign_in):
    asset = sign_in("editor").submit("/assets/new", kind="device", name="box")
    viewer = sign_in("viewer")
    page = viewer.get(asset.headers["location"]).text
    assert "box" in page
    for words in ("Retire</", "Edit</a>", "Add a part", "Add a link", "/logins", "/users"):
        assert words not in page
    assert "/assets/new" not in viewer.get("/assets").text


@pytest.mark.parametrize(("method", "path"), [a for a in ADDRESSES if a[0] == "POST"])
def test_every_form_needs_this_sessions_token(admin, method, path):
    for form in ({"other": "1"}, {"csrf": "0" * 64}, {"csrf": "é"}):
        assert admin.post(_fill(path), data=form).status_code == 403


def test_forms_from_another_site_are_refused(admin, open_browser):
    headers = {"sec-fetch-site": "cross-site"}
    form = {"csrf": admin.token(), "theme": "dark"}
    assert admin.post("/theme", data=form, headers=headers).status_code == 403
    login = {"username": "admin", "password": "x"}
    assert open_browser().post("/login", data=login, headers=headers).status_code == 403


def test_odd_and_oversized_forms_are_refused(admin):
    token = admin.token()
    kind = {"content-type": "application/x-www-form-urlencoded"}
    assert admin.post("/theme", json={"csrf": token}).status_code == 415
    assert admin.post("/theme", content=b"a=" + b"x" * 300_000, headers=kind).status_code == 413
    assert admin.post("/theme", content=b"a=%ff", headers=kind).status_code == 400
    assert admin.post("/theme", content=b"&".join([b"a=1"] * 500), headers=kind).status_code == 400


def test_pages_are_not_kept_and_cannot_be_framed(viewer):
    for url in ("/", "/nothing"):
        headers = viewer.get(url).headers
        assert headers["cache-control"] == "no-store"
        assert "frame-ancestors 'none'" in headers["content-security-policy"]
        assert "unsafe" not in headers["content-security-policy"]
    assert viewer.get("/static/style.css").status_code == 200


def test_pages_use_nothing_the_content_policy_blocks(sign_in):
    browser = sign_in("admin")
    for method, path in ADDRESSES:
        if method == "GET":
            page = browser.get(_fill(path)).text
            assert not re.search(r"<style|<script(?! src=\"/static/)| style=| on\w+=", page), path


def test_there_is_no_open_api_page(open_browser):
    for url in ("/docs", "/redoc", "/openapi.json"):
        assert open_browser().get(url).status_code == 404
