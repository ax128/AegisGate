from __future__ import annotations

from pathlib import Path


_ROOT = Path(__file__).resolve().parents[2]
_HTML = (_ROOT / "www" / "index.html").read_text(encoding="utf-8")
_JS = (_ROOT / "www" / "assets" / "providers.js").read_text(encoding="utf-8")


def test_provider_panel_and_assets_are_registered() -> None:
    assert 'href="#providers"' in _HTML
    assert '<section id="providers"' in _HTML
    assert 'src="/__ui__/assets/providers.js"' in _HTML
    assert 'id="provider-secret"' in _HTML
    assert 'type="password"' in _HTML
    assert 'id="route-provider"' in _HTML
    assert 'id="provider-credential-replace"' in _HTML
    assert 'id="provider-edit-id"' in _HTML
    assert 'id="provider-migration-apply"' in _HTML
    assert "provider_id: provider.id" in _JS
    assert "providerById(selectedId)" in _JS
    assert "editProvider" in _JS
    assert "deleteProvider" in _JS
    assert 'input.value = ""' in _JS
    for endpoint in (
        "/__ui__/api/providers",
        "/__ui__/api/routes",
        "/credential",
        "/probe",
        "/models",
        "/provider-migration/check",
        "/provider-migration/apply",
    ):
        assert endpoint in _JS


def test_provider_secret_has_no_browser_persistence_or_dom_data_binding() -> None:
    assert "localStorage." not in _JS
    assert "sessionStorage." not in _JS
    assert 'name="secret"' in _HTML
    assert 'input.value = ""' in _JS
    assert "console.log" not in _JS
    assert "data-secret" not in _HTML
    assert "data-api-key" not in _HTML


def test_provider_ui_only_copies_gateway_base_url() -> None:
    assert "navigator.clipboard.writeText(item.base_url)" in _JS
    assert "upstream_base" not in _JS
    assert "item.origin" in _JS
    assert "secret_value" not in _JS
    assert "body.secret" in _JS
