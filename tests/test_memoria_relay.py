"""Memoria del relay: caché de acceso web acotado, identificador validado,
tope de cuerpo y cliente HTTP compartido. Sin red real."""
import importlib.util
import socket
from pathlib import Path
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi.testclient import TestClient

spec = importlib.util.spec_from_file_location("relay_memoria", Path(__file__).parents[1] / "main.py")
relay = importlib.util.module_from_spec(spec)
spec.loader.exec_module(relay)
OBTENER_ACCESO_ORIGINAL = relay.obtener_acceso_web
CONNECT = socket.socket.connect
CUIT = "20123456789"


@pytest.fixture(autouse=True)
def aislado(monkeypatch):
    def solo_local(sock, address):
        assert address[0] in {"127.0.0.1", "::1"}, "Red externa prohibida"
        return CONNECT(sock, address)

    monkeypatch.setattr(socket.socket, "connect", solo_local)
    relay.web_access_cache.clear()
    relay._http = None
    yield
    relay.web_access_cache.clear()


@pytest.fixture
def client():
    with TestClient(relay.app) as c:
        yield c


def licencias_simulado(monkeypatch, responder):
    llamadas = []
    original = httpx.AsyncClient

    def atender(req):
        llamadas.append(req)
        return responder(req)

    monkeypatch.setattr(relay.httpx, "AsyncClient", lambda **kw: original(**kw, transport=httpx.MockTransport(atender)))
    return llamadas


# (a) identificador del primer tramo -------------------------------------------

@pytest.mark.parametrize("ruta", ["/wp-admin/setup.php", "/.env/x", "/a.b/c", "/" + "9" * 41 + "/x"])
def test_identificador_invalido_da_404_sin_consultar_ni_cachear(client, monkeypatch, ruta):
    llamadas = licencias_simulado(monkeypatch, lambda req: httpx.Response(200, json={"habilitado": True}))
    assert client.get(ruta).status_code == 404
    assert llamadas == []
    assert relay.web_access_cache == {}


def test_cuit_valido_si_consulta_y_cachea(client, monkeypatch):
    llamadas = licencias_simulado(monkeypatch, lambda req: httpx.Response(200, json={"habilitado": True}))
    assert client.get(f"/{CUIT}/productos").status_code == 503  # habilitado, pero no hay PC conectada
    assert len(llamadas) == 1
    assert CUIT in relay.web_access_cache


def test_cache_acceso_web_respeta_tope_y_vencimiento(monkeypatch):
    monkeypatch.setattr(relay, "WEB_ACCESS_CACHE_MAX", 5)
    for i in range(5):
        relay.web_access_cache[f"v{i}"] = (100.0 + i, {})
    relay._podar_acceso_web(ahora=102.5)          # vencen v0, v1, v2
    assert set(relay.web_access_cache) == {"v3", "v4"}
    for i in range(10):
        relay.web_access_cache[f"n{i}"] = (1000.0 + i, {})
        relay._podar_acceso_web(ahora=500.0)
    assert len(relay.web_access_cache) <= 5
    assert "n9" in relay.web_access_cache and "n0" not in relay.web_access_cache


# (b) tope de cuerpo --------------------------------------------------------------

def test_cuerpo_mayor_al_tope_da_413_por_content_length(client, monkeypatch):
    llamadas = licencias_simulado(monkeypatch, lambda req: httpx.Response(200, json={"habilitado": True}))
    r = client.post(f"/{CUIT}/pedidos", content=b"x" * (relay.MAX_CUERPO_PROXY + 1))
    assert r.status_code == 413
    assert llamadas == []


def test_cuerpo_real_mayor_al_tope_da_413_aunque_no_declare_largo(client, monkeypatch):
    licencias_simulado(monkeypatch, lambda req: httpx.Response(200, json={"habilitado": True}))
    monkeypatch.setitem(relay.connections, CUIT, object())  # hay "PC"; se corta antes de enviarle
    monkeypatch.setattr(relay, "MAX_CUERPO_PROXY", 1024)

    def trozos():
        yield b"x" * 800
        yield b"x" * 800

    try:
        assert client.post(f"/{CUIT}/pedidos", content=trozos()).status_code == 413
    finally:
        relay.connections.pop(CUIT, None)


# (d) cliente HTTP compartido -----------------------------------------------------

def test_un_solo_cliente_http_y_se_cierra_al_apagar(monkeypatch):
    creados = []
    original = httpx.AsyncClient

    def fabrica(**kw):
        c = original(**kw, transport=httpx.MockTransport(lambda req: httpx.Response(200, json={"habilitado": True})))
        creados.append(c)
        return c

    monkeypatch.setattr(relay.httpx, "AsyncClient", fabrica)
    with TestClient(relay.app) as c:
        for cuit in ("20111111111", "20222222222", "20333333333"):
            relay.web_access_cache.clear()
            assert c.get(f"/{cuit}/x").status_code == 503
    assert len(creados) == 1
    assert creados[0].is_closed
    assert relay._http is None


def test_salud_expone_tamanos(client):
    memoria = client.get("/").json()["memoria"]
    assert memoria["web_access_cache"] == 0
    assert all(isinstance(v, int) for v in memoria.values())
