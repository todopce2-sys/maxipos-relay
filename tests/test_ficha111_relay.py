"""Ficha 111: relay. Sockets ASGI en memoria; ninguna llamada a servicios reales.

Etapa 1 (R1-R8): lista de CUIT sin clave, cierre de la PC desplazada, alerta
de doble origen, límite de login y error sin detalle técnico.
Etapa 3 (R9-R15): identidad por licencia y PC, verificada contra Licencias
(simulado con httpx.MockTransport).
"""
import concurrent.futures
import importlib.util
import json
import logging
import socket
from pathlib import Path
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

spec = importlib.util.spec_from_file_location("relay_ficha111", Path(__file__).parents[1] / "main.py")
relay = importlib.util.module_from_spec(spec)
spec.loader.exec_module(relay)

CUIT_A = "20123456789"
CUIT_B = "27999888776"
CONNECT = socket.socket.connect
ESTADO = ("connections", "pending", "capacidades", "avisos_pendientes", "ultimos_avisos", "nonces",
          "rechazos", "intentos_ip", "intentos_global", "autenticadas", "origenes_sin_clave",
          "logins_ip", "logins_cuit", "web_access_cache")


@pytest.fixture(autouse=True)
def aislado(monkeypatch):
    monkeypatch.setenv("RELAY_PERMITIR_SIN_CLAVE", "1")
    monkeypatch.delenv("RELAY_SIN_CLAVE_CUITS", raising=False)
    monkeypatch.delenv("RELAY_LICENCIAS_SECRETO", raising=False)
    monkeypatch.setattr(relay, "LATIDO_SEGUNDOS", 3600)

    def solo_local(sock, address):
        assert address[0] in {"127.0.0.1", "::1"}, "Red externa prohibida"
        return CONNECT(sock, address)

    monkeypatch.setattr(socket.socket, "connect", solo_local)
    for nombre in ESTADO:
        getattr(relay, nombre).clear()
    monkeypatch.setattr(relay, "obtener_acceso_web", AsyncMock(return_value={"habilitado": True}))
    yield
    assert not relay.connections
    assert not relay.capacidades
    assert not relay.autenticadas


@pytest.fixture
def client():
    with TestClient(relay.app) as c:
        yield c


def rechazada(client, ruta, headers=None):
    with pytest.raises(WebSocketDisconnect) as cierre:
        with client.websocket_connect(ruta, headers=headers or {}) as ws:
            ws.receive_json()
    return cierre.value.code


class PCFalsa:
    """Ocupa connections[cuit] y contesta al instante; cuenta lo que le llega."""

    def __init__(self, error=None):
        self.recibidos = []
        self.error = error

    async def send_text(self, raw):
        if self.error:
            raise self.error
        msg = json.loads(raw)
        self.recibidos.append(msg)
        relay.pending[msg["request_id"]].set_result({"status": 401, "body": {"detail": "Usuario o contraseña incorrectos."}})


def con_pc_falsa(cuit, pc):
    relay.connections[cuit] = pc
    return pc


def login(client, cuit=CUIT_A, ip="9.9.9.9"):
    return client.post(f"/{cuit}/auth/login", json={"username": "admin", "password": "x"},
                       headers={"x-forwarded-for": f"1.2.3.4, {ip}"})


# ── Etapa 1 ──────────────────────────────────────────────────────────────────

def test_r1_sin_lista_y_flag_prendido_acepta_como_hoy(client):
    with client.websocket_connect(f"/ws/{CUIT_A}"):
        assert CUIT_A in relay.connections


def test_r1b_flag_apagado_rechaza_aunque_este_en_la_lista(client, monkeypatch):
    monkeypatch.setenv("RELAY_PERMITIR_SIN_CLAVE", "0")
    monkeypatch.setenv("RELAY_SIN_CLAVE_CUITS", CUIT_A)
    assert rechazada(client, f"/ws/{CUIT_A}") == 1008


def test_r2_lista_solo_deja_los_cuit_anotados(client, monkeypatch):
    monkeypatch.setenv("RELAY_SIN_CLAVE_CUITS", f" 20-12345678-9 , 30111222333")
    with client.websocket_connect(f"/ws/{CUIT_A}"):
        assert CUIT_A in relay.connections
    assert rechazada(client, f"/ws/{CUIT_B}") == 1008


def test_r2b_lista_definida_vacia_no_deja_a_nadie(client, monkeypatch):
    monkeypatch.setenv("RELAY_SIN_CLAVE_CUITS", "")
    assert rechazada(client, f"/ws/{CUIT_A}") == 1008


def test_r3_sin_clave_nueva_cierra_a_la_anterior_con_4002(client):
    with client.websocket_connect(f"/ws/{CUIT_A}") as primera:
        with client.websocket_connect(f"/ws/{CUIT_A}") as segunda:
            with pytest.raises(WebSocketDisconnect) as cierre:
                primera.receive_json()
            assert cierre.value.code == 4002
            with concurrent.futures.ThreadPoolExecutor() as pool:
                respuesta = pool.submit(client.get, f"/{CUIT_A}/api/algo")
                msg = segunda.receive_json()
                segunda.send_json({"request_id": msg["request_id"], "status": 200, "body": {"de": "segunda"}})
                assert respuesta.result(timeout=3).json() == {"de": "segunda"}


def test_r4_la_conexion_con_clave_sigue_sin_poder_ser_desplazada(client, monkeypatch):
    # Equivale a test_aviso_tienda.py::test_a1_sin_clave_no_desplaza_a_la_autenticada.
    con_pc_falsa(CUIT_A, PCFalsa())
    relay.autenticadas.add(id(relay.connections[CUIT_A]))
    try:
        assert rechazada(client, f"/ws/{CUIT_A}") == 1008
    finally:
        relay.autenticadas.clear(); relay.connections.clear()


def test_r5_once_logins_de_la_misma_ip_el_ultimo_no_llega_a_la_pc(client):
    pc = con_pc_falsa(CUIT_A, PCFalsa())
    try:
        estados = [login(client).status_code for _ in range(11)]
        assert estados[:10] == [401] * 10
        r = login(client)
        assert r.status_code == 429
        assert r.json() == {"detail": relay.MENSAJE_DEMASIADOS_INTENTOS}
        assert estados[10] == 429
        assert len(pc.recibidos) == 10
        # Otra IP sí puede, y otras rutas no cuentan.
        assert login(client, ip="8.8.8.8").status_code == 401
        assert client.get(f"/{CUIT_A}/productos", headers={"x-forwarded-for": "9.9.9.9"}).status_code == 401
    finally:
        relay.connections.clear()


def test_r5b_recuperacion_de_contrasena_tambien_cuenta(client):
    pc = con_pc_falsa(CUIT_A, PCFalsa())
    try:
        for _ in range(10):
            client.post(f"/{CUIT_A}/usuarios//resetear-password/", json={}, headers={"x-forwarded-for": "7.7.7.7"})
        assert login(client, ip="7.7.7.7").status_code == 429
        assert len(pc.recibidos) == 10
    finally:
        relay.connections.clear()


def test_r5c_pasado_el_minuto_vuelve_a_dejar(client):
    con_pc_falsa(CUIT_A, PCFalsa())
    try:
        for _ in range(10):
            login(client)
        assert login(client).status_code == 429
        for mapa in (relay.logins_ip, relay.logins_cuit):
            for clave in mapa:
                mapa[clave] = [t - 61 for t in mapa[clave]]
        assert login(client).status_code == 401
    finally:
        relay.connections.clear()


def test_r6_treinta_y_un_logins_de_ip_distintas_al_mismo_cuit(client):
    pc = con_pc_falsa(CUIT_A, PCFalsa())
    try:
        for n in range(30):
            assert login(client, ip=f"10.0.0.{n}").status_code == 401
        assert login(client, ip="10.0.1.1").status_code == 429
        assert len(pc.recibidos) == 30
    finally:
        relay.connections.clear()


def test_r7_dos_ip_sin_clave_al_mismo_cuit_dejan_alerta(client, caplog):
    caplog.set_level(logging.WARNING)
    with client.websocket_connect(f"/ws/{CUIT_A}", headers={"x-forwarded-for": "1.1.1.1"}):
        pass
    assert "[alerta]" not in caplog.text
    with client.websocket_connect(f"/ws/{CUIT_A}", headers={"x-forwarded-for": "2.2.2.2"}):
        pass
    alertas = [r.getMessage() for r in caplog.records if "[alerta]" in r.getMessage()]
    assert len(alertas) == 1
    assert CUIT_A not in alertas[0] and CUIT_A[-4:] in alertas[0]
    assert "2.2.2.2" not in caplog.text and "1.1.1.1" not in caplog.text


def test_r7b_la_misma_ip_que_reconecta_no_es_alerta(client, caplog):
    caplog.set_level(logging.WARNING)
    for _ in range(3):
        with client.websocket_connect(f"/ws/{CUIT_A}", headers={"x-forwarded-for": "1.1.1.1"}):
            pass
    assert "[alerta]" not in caplog.text


def test_r8_error_interno_no_muestra_la_excepcion(client):
    con_pc_falsa(CUIT_A, PCFalsa(error=RuntimeError("detalle-interno-secreto")))
    try:
        r = client.get(f"/{CUIT_A}/api/algo")
        assert r.status_code == 502
        assert "detalle-interno-secreto" not in r.text
        assert r.json() == {"detail": "No se pudo completar el pedido a MaxiPOS. Intentá de nuevo."}
    finally:
        relay.connections.clear()
