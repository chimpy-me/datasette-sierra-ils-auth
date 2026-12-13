import pytest

from .helpers import make_ds


@pytest.mark.asyncio
async def test_plugin_is_installed(monkeypatch, tmp_path):
    datasette = make_ds(monkeypatch, tmp_path)
    response = await datasette.client.get("/-/plugins.json")
    assert response.status_code == 200
    installed_plugins = {p["name"] for p in response.json()}
    assert "datasette-sierra-ils-auth" in installed_plugins
