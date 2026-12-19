"""
MaxiPOS Relay Server
--------------------
Permite que la app móvil se comunique con MaxiPOS aunque la PC del
cliente esté detrás de un router sin IP fija ni puerto abierto.

Flujo:
  [App móvil] ──HTTP──► [Relay] ──WebSocket──► [MaxiPOS en PC cliente]
                                ◄──────────────────────────────────────

Variables de entorno (Render; nunca los valores en el repositorio):
  LICENCIAS_URL              URL de Licencias (por defecto la de Render).
  RELAY_AUTH_URL             verificación de la clave de la tienda (ficha 73).
  RELAY_AVISO_SECRETO        firma de los avisos de la tienda (ficha 73).
  RELAY_PERMITIR_SIN_CLAVE   "1" deja conectar PC sin clave (instaladores viejos).
  RELAY_SIN_CLAVE_CUITS      ficha 111: si está definida, la conexión sin clave
                             vale solo para estos CUIT (separados por coma).
  RELAY_LICENCIAS_SECRETO    ficha 111: secreto compartido con Licencias (el
                             mismo valor en los dos servicios, mín. 32).
"""

import asyncio
import contextlib
import json
import hashlib
import hmac
import re
from urllib.parse import urlparse
import logging
import os
import time
import uuid
from typing import Dict, Optional

import httpx
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Request, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger(__name__)

# Cliente HTTP compartido (punto d): un único httpx.AsyncClient para todas las
# verificaciones (Licencias y tienda). Se crea la primera vez que se usa y se
# cierra al apagar la app. Antes se abría uno nuevo en cada verificación.
_http: Optional[httpx.AsyncClient] = None


def _cliente_http() -> httpx.AsyncClient:
    global _http
    if _http is None:
        _http = httpx.AsyncClient(
            timeout=httpx.Timeout(8.0, connect=5.0),
            follow_redirects=False,
            trust_env=False,
            limits=httpx.Limits(max_connections=20, max_keepalive_connections=5, keepalive_expiry=30),
        )
    return _http


@contextlib.asynccontextmanager
async def _ciclo_de_vida(_app: FastAPI):
    yield
    global _http
    cliente, _http = _http, None
    if cliente is not None:
        await cliente.aclose()


app = FastAPI(title="MaxiPOS Relay", version="1.0.0", lifespan=_ciclo_de_vida)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# cuit → WebSocket activo
connections: Dict[str, WebSocket] = {}

# request_id → Future con la respuesta pendiente
pending: Dict[str, asyncio.Future] = {}

TIMEOUT_SECS = 20
LICENCIAS_URL = os.getenv("LICENCIAS_URL", "https://maxipos-licencias.onrender.com").rstrip("/")
WEB_ACCESS_CACHE_SECS = 15
web_access_cache: Dict[str, tuple[float, dict]] = {}
WEB_ACCESS_CACHE_MAX = 5000   # tope de entradas: el caché ya no crece sin límite
# Primer tramo de la URL del proxy: CUIT (11 dígitos, a veces con guiones). Todo
# lo demás (/wp-admin, /favicon.ico, ...) es ruido de bots: 404 sin consultar.
IDENTIFICADOR_URL = re.compile(r"^[A-Za-z0-9_-]{1,40}$")
# El regex genérico deja pasar nombres como "wp-admin": además debe ser un CUIT\n# (solo dígitos y guiones, 11 dígitos), que es lo único que acepta el WebSocket.
CUIT_EN_URL = re.compile(r"[0-9-]+")
MAX_CUERPO_PROXY = 8 * 1024 * 1024   # 8 MB por pedido que entra al proxy


def _podar_acceso_web(ahora: float) -> None:
    """Saca lo vencido y, si aún pasa el tope, lo que vence primero."""
    for clave, (vence, _) in list(web_access_cache.items()):
        if vence <= ahora:
            web_access_cache.pop(clave, None)
    while len(web_access_cache) >= WEB_ACCESS_CACHE_MAX:
        web_access_cache.pop(min(web_access_cache, key=lambda k: web_access_cache[k][0]), None)


async def obtener_acceso_web(cuit: str) -> dict | None:
    """Consulta la vigencia del adicional y conserva una cache corta por CUIT."""
    cacheado = web_access_cache.get(cuit)
    ahora = time.monotonic()
    if cacheado and cacheado[0] > ahora:
        return cacheado[1]

    # Ficha 111, etapa 3: con el secreto, Licencias responde completo aunque
    # tenga apagada la respuesta pública (WEB_ACCESO_PUBLICO_COMPLETO=0).
    secreto = os.getenv("RELAY_LICENCIAS_SECRETO", "").strip()
    encabezados = {"X-Relay-Secreto": secreto} if len(secreto) >= 32 else {}
    try:
        respuesta = await _cliente_http().get(
            f"{LICENCIAS_URL}/licencia/web-acceso",
            params={"cuit": cuit},
            headers=encabezados,
        )
        respuesta.raise_for_status()
        acceso = respuesta.json()
    except (httpx.HTTPError, ValueError) as error:
        log.warning("No se pudo verificar MaxiPOS Web para CUIT=…%s: %s", _clave_cuit(cuit)[-4:], type(error).__name__)
        return None

    _podar_acceso_web(ahora)
    web_access_cache[cuit] = (ahora + WEB_ACCESS_CACHE_SECS, acceso)
    return acceso


# Estado efímero acotado. Nunca se conservan claves ni datos de pedidos.
LATIDO_SEGUNDOS = 30
AGRUPAR_SEGUNDOS = 3
capacidades: Dict[int, set] = {}
avisos_pendientes: Dict[str, float] = {}
ultimos_avisos: Dict[str, float] = {}
nonces: Dict[str, float] = {}


def _clave_cuit(texto: str) -> str:
    return re.sub(r"\D", "", texto)


def _podar(mapa: dict, ahora: float, ttl: float, maximo: int) -> None:
    for clave, momento in list(mapa.items()):
        if ahora - momento >= ttl:
            mapa.pop(clave, None)
    while len(mapa) > maximo:
        mapa.pop(min(mapa, key=mapa.get), None)


# D5 (Revisión Opus 2): el escritorio NO manda su clave de sincronización, sino
# sha256(clave) en hex, que es el mismo hash que la tienda ya guarda en
# claveSync. Ese valor solo sirve para este handshake: /pedidos y /cambios
# vuelven a calcular el hash de lo que reciben, así que con el hash no se leen
# pedidos ni se escribe stock. El relay nunca ve la clave completa.
CREDENCIAL = re.compile(r"[0-9a-f]{64}")
RECHAZO_RECORDAR_SEGUNDOS = 600   # un rechazo de la tienda se recuerda 10 min
AUTH_POR_IP_MAX = 10              # verificaciones contra la tienda por IP y minuto
AUTH_GLOBAL_MAX = 60              # tope total por minuto: cuida el costo de Vercel
rechazos: Dict[str, float] = {}           # sha256(cuit:credencial) -> momento
intentos_ip: Dict[str, list] = {}         # IP -> momentos de verificación
intentos_global: list = []
autenticadas: set = set()                 # id(websocket) de conexiones con clave


def _ip_cliente(websocket) -> str:
    # Render agrega la IP real al final de X-Forwarded-For; lo de la izquierda
    # lo puede inventar el cliente, así que se toma el último tramo.
    # Sirve igual para un WebSocket que para un Request HTTP (ficha 111, 1d).
    reenviado = websocket.headers.get("x-forwarded-for", "")
    if reenviado.strip():
        return reenviado.split(",")[-1].strip()
    return websocket.client.host if websocket.client else "desconocida"


# ── Ficha 111, etapa 1: cerrar lo peor sin tocar instaladores ────────────────

def _sin_clave_permitida(cuit: str) -> bool:
    """1a. Conexión sin clave: hace falta RELAY_PERMITIR_SIN_CLAVE=1 y, si
    RELAY_SIN_CLAVE_CUITS está definida (aunque sea vacía), que el CUIT esté
    en esa lista. Sin la lista definida, se comporta como antes de la ficha.
    """
    if os.getenv("RELAY_PERMITIR_SIN_CLAVE") != "1":
        return False
    lista = os.getenv("RELAY_SIN_CLAVE_CUITS")
    if lista is None:
        return True
    return cuit in {_clave_cuit(x) for x in lista.split(",") if _clave_cuit(x)}


# 1c. CUIT -> {huella de IP: último momento}. Nunca se guarda la IP en claro.
ALERTA_VENTANA_SEGUNDOS = 600
origenes_sin_clave: Dict[str, Dict[str, float]] = {}


def _registrar_origen_sin_clave(cuit: str, ip: str, ahora: float) -> None:
    huella_ip = hashlib.sha256(ip.encode()).hexdigest()[:16]
    for clave in list(origenes_sin_clave):
        _podar(origenes_sin_clave[clave], ahora, ALERTA_VENTANA_SEGUNDOS, 50)
        if not origenes_sin_clave[clave]:
            origenes_sin_clave.pop(clave, None)
    vistos = origenes_sin_clave.setdefault(cuit, {})
    if any(otra != huella_ip for otra in vistos):
        # Sin CUIT completo ni IP: alcanza para ir a mirar.
        log.warning("[alerta] CUIT=…%s dos orígenes sin clave en 10 minutos", cuit[-4:])
    vistos[huella_ip] = ahora
    while len(origenes_sin_clave) > 10000:
        origenes_sin_clave.pop(next(iter(origenes_sin_clave)), None)


# 1d. Límite de login y recuperación de contraseña a través del proxy.
LOGIN_RUTAS = {"auth/login", "usuarios/resetear-password"}
LOGIN_POR_IP_MAX = 10      # por IP y minuto
LOGIN_POR_CUIT_MAX = 30    # por CUIT y minuto
MENSAJE_DEMASIADOS_INTENTOS = "Demasiados intentos. Esperá un minuto y volvé a probar."
logins_ip: Dict[str, list] = {}
logins_cuit: Dict[str, list] = {}


def _es_ruta_login(metodo: str, path: str) -> bool:
    return metodo == "POST" and re.sub(r"/+", "/", path).strip("/").lower() in LOGIN_RUTAS


def _permitir_login(ip: str, cuit: str, ahora: float) -> bool:
    for mapa in (logins_ip, logins_cuit):
        for clave in list(mapa):
            mapa[clave] = [t for t in mapa[clave] if ahora - t < 60]
            if not mapa[clave]:
                mapa.pop(clave, None)
    if len(logins_ip.get(ip, [])) >= LOGIN_POR_IP_MAX or len(logins_cuit.get(cuit, [])) >= LOGIN_POR_CUIT_MAX:
        return False
    for mapa, clave in ((logins_ip, ip), (logins_cuit, cuit)):
        mapa.setdefault(clave, []).append(ahora)
        while len(mapa) > 10000:
            mapa.pop(min(mapa, key=lambda k: mapa[k][-1]), None)
    return True


def _permitir_verificacion(ip: str, ahora: float) -> bool:
    intentos_global[:] = [t for t in intentos_global if ahora - t < 60]
    for clave in list(intentos_ip):
        intentos_ip[clave] = [t for t in intentos_ip[clave] if ahora - t < 60]
        if not intentos_ip[clave]:
            intentos_ip.pop(clave, None)
    propios = intentos_ip.get(ip, [])
    if len(propios) >= AUTH_POR_IP_MAX or len(intentos_global) >= AUTH_GLOBAL_MAX or len(intentos_ip) >= 10000:
        return False
    intentos_ip[ip] = propios + [ahora]
    intentos_global.append(ahora)
    return True


async def verificar_clave_relay(cuit: str, credencial: str) -> Optional[bool]:
    """D5: verificar en tienda en cada handshake; no persistir la credencial.

    True = autorizada; False = la tienda la rechazó (se puede recordar);
    None = no se pudo preguntar (tienda caída, 5xx): se rechaza sin recordar.
    HTTPS obligatorio salvo loopback de pruebas. Sin redirecciones.
    """
    url = os.getenv("RELAY_AUTH_URL", "").strip()
    destino = urlparse(url)
    if destino.scheme != "https" and not (
        destino.scheme == "http" and destino.hostname in {"127.0.0.1", "::1"}
    ):
        log.warning("[auth] RELAY_AUTH_URL no está configurada")
        return None
    try:
        respuesta = await _cliente_http().post(url, headers={"Authorization": f"Bearer {credencial}"}, json={"cuit": cuit})
        if respuesta.status_code == 200:
            return respuesta.json().get("autorizado") is True
        if respuesta.status_code in (401, 403):
            return False
        log.warning("[auth] La tienda respondió %s al verificar MaxiPOS", respuesta.status_code)
        return None
    except Exception:
        log.warning("[auth] No se pudo verificar la conexión de MaxiPOS")
        return None


# ── Ficha 111, etapa 3: identidad por licencia y PC ──────────────────────────
# La PC manda "X-MaxiPOS-Licencia: <cliente_id>.<fingerprint>". Licencias dice
# qué CUIT tiene registrado esa licencia; se acepta solo si es el de la URL.
# Secreto compartido con Licencias: RELAY_LICENCIAS_SECRETO (mín. 32).
IDENTIDAD_LICENCIA = re.compile(r"([1-9][0-9]{0,9})\.([0-9a-f]{64})")


def _secreto_licencias() -> str:
    secreto = os.getenv("RELAY_LICENCIAS_SECRETO", "").strip()
    return secreto if len(secreto) >= 32 else ""


def _url_licencias_segura() -> bool:
    destino = urlparse(LICENCIAS_URL)
    return destino.scheme == "https" or (
        destino.scheme == "http" and destino.hostname in {"127.0.0.1", "::1"}
    )


async def verificar_licencia_relay(cliente_id: int, fingerprint: str) -> str | bool | None:
    """CUIT registrado (str) = autorizada; False = Licencias la rechazó (se
    puede recordar); None = no se pudo preguntar (sin secreto, Licencias
    caído, 401 por secreto mal cargado): se rechaza sin recordar.
    El fingerprint nunca va al log.
    """
    secreto = _secreto_licencias()
    if not secreto or not _url_licencias_segura():
        log.warning("[auth] RELAY_LICENCIAS_SECRETO o LICENCIAS_URL no están configurados")
        return None
    try:
        respuesta = await _cliente_http().post(
            f"{LICENCIAS_URL}/licencia/relay-auth",
            headers={"X-Relay-Secreto": secreto},
            json={"cliente_id": cliente_id, "fingerprint": fingerprint},
        )
        if respuesta.status_code != 200:
            log.warning("[auth] Licencias respondió %s al verificar una licencia", respuesta.status_code)
            return None
        datos = respuesta.json()
        if isinstance(datos, dict) and datos.get("autorizado") is True and isinstance(datos.get("cuit"), str):
            return _clave_cuit(datos["cuit"])
        return False
    except Exception:
        log.warning("[auth] No se pudo verificar la licencia con Licencias")
        return None


async def _autenticar_licencia(websocket: WebSocket, cuit: str, identidad: str) -> bool:
    coincide = IDENTIDAD_LICENCIA.fullmatch(identidad)
    if not coincide:
        # Formato inválido: se rechaza sin preguntarle a Licencias.
        log.warning("[auth] CUIT=…%s rechazado:formato-licencia", cuit[-4:])
        return False
    cliente_id, fingerprint = int(coincide.group(1)), coincide.group(2)
    ahora = time.time()
    huella = hashlib.sha256(f"lic:{cuit}:{cliente_id}:{fingerprint}".encode()).hexdigest()
    _podar(rechazos, ahora, RECHAZO_RECORDAR_SEGUNDOS, 10000)
    if huella in rechazos:
        log.warning("[auth] CUIT=…%s licencia %s rechazada:recordado", cuit[-4:], cliente_id)
        return False
    if not _permitir_verificacion(_ip_cliente(websocket), ahora):
        log.warning("[auth] CUIT=…%s licencia %s rechazada:limite", cuit[-4:], cliente_id)
        return False
    resultado = await verificar_licencia_relay(cliente_id, fingerprint)
    if resultado is None:
        return False
    if resultado is False or resultado != cuit:
        # Licencia rechazada, o es de OTRO CUIT (cierra H5): se recuerda 10 min.
        rechazos[huella] = time.time()
        motivo = "licencias" if resultado is False else "otro-cuit"
        log.warning("[auth] CUIT=…%s licencia %s rechazada:%s", cuit[-4:], cliente_id, motivo)
        return False
    log.info("[auth] CUIT=…%s conectado con licencia %s", cuit[-4:], cliente_id)
    return True


async def _autenticar(websocket: WebSocket, cuit: str, credencial: str) -> bool:
    ahora = time.time()
    huella = hashlib.sha256(f"{cuit}:{credencial}".encode()).hexdigest()
    _podar(rechazos, ahora, RECHAZO_RECORDAR_SEGUNDOS, 10000)
    if huella in rechazos:
        log.warning("[auth] CUIT=…%s rechazado:recordado", cuit[-4:])
        return False
    if not _permitir_verificacion(_ip_cliente(websocket), ahora):
        log.warning("[auth] CUIT=…%s rechazado:limite", cuit[-4:])
        return False
    resultado = await verificar_clave_relay(cuit, credencial)
    if resultado is False:
        rechazos[huella] = time.time()
        log.warning("[auth] CUIT=…%s rechazado:tienda", cuit[-4:])
    return resultado is True


async def _latidos(websocket: WebSocket) -> None:
    while True:
        await asyncio.sleep(LATIDO_SEGUNDOS)
        if "latido" in capacidades.get(id(websocket), set()):
            await websocket.send_json({"tipo": "latido"})


# ── WebSocket: MaxiPOS desktop se conecta acá ─────────────────────────────────

@app.websocket("/ws/{cuit}")
async def ws_maxipos(websocket: WebSocket, cuit: str):
    cuit = _clave_cuit(cuit)
    bearer = websocket.headers.get("authorization", "")
    identidad = websocket.headers.get("x-maxipos-licencia", "").strip()
    if len(cuit) != 11:
        await websocket.close(code=1008, reason="Conexión no autorizada.")
        return
    if bearer or identidad:
        # Ficha 111, etapa 3: licencia y/o clave de la tienda; alcanza con que
        # una sirva. Primero la licencia (no cuesta una consulta a Vercel).
        autorizada = bool(identidad) and await _autenticar_licencia(websocket, cuit, identidad)
        if not autorizada and bearer:
            credencial = bearer[7:].strip() if bearer.startswith("Bearer ") else ""
            # Formato inválido: se rechaza sin preguntarle a la tienda (cero costo).
            autorizada = bool(CREDENCIAL.fullmatch(credencial)) and await _autenticar(websocket, cuit, credencial)
        if not autorizada:
            await websocket.close(code=1008, reason="Conexión no autorizada.")
            return
        # Con licencia o con clave cuenta como "autenticada": una sin clave
        # nunca la desplaza.
        con_clave = True
    elif _sin_clave_permitida(cuit):
        # A1: una conexión sin clave nunca desplaza a una autenticada del mismo CUIT.
        actual = connections.get(cuit)
        if actual is not None and id(actual) in autenticadas:
            log.warning("[auth] CUIT=…%s sin clave rechazado: ya hay una conexión con clave", cuit[-4:])
            await websocket.close(code=1008, reason="Conexión no autorizada.")
            return
        log.warning("[auth] Conexión antigua sin clave CUIT=…%s", cuit[-4:])
        _registrar_origen_sin_clave(cuit, _ip_cliente(websocket), time.time())
        con_clave = False
    else:
        await websocket.close(code=1008, reason="Conexión no autorizada.")
        return
    await websocket.accept()
    anterior = connections.get(cuit)
    connections[cuit] = websocket
    if not con_clave and anterior is not None and anterior is not websocket and id(anterior) not in autenticadas:
        # Ficha 111, 1b: la sin clave desplazada se cierra para que la PC
        # verdadera se entere y reconecte (antes quedaba desenganchada en
        # silencio porque los latidos le seguían llegando).
        try:
            await anterior.close(code=4002, reason="Reemplazada por otra conexión.")
        except Exception:
            pass
    if con_clave:
        autenticadas.add(id(websocket))
        # A1: la conexión sin clave desplazada se cierra (podía ser de un tercero).
        # Entre dos conexiones con clave se mantiene "gana la más reciente" sin
        # cerrar, para no generar reconexiones cruzadas (cada una cuesta una
        # verificación en Vercel).
        if anterior is not None and anterior is not websocket and id(anterior) not in autenticadas:
            try:
                await anterior.close(code=4001, reason="Reemplazada por una conexión con clave.")
            except Exception:
                pass
    capacidades[id(websocket)] = set()
    latido = asyncio.create_task(_latidos(websocket))
    log.info("[+] MaxiPOS conectado CUIT=…%s total=%s", cuit[-4:], len(connections))
    try:
        while True:
            raw = await websocket.receive_text()
            try:
                msg = json.loads(raw)
            except (ValueError, TypeError):
                log.warning("[WS] Mensaje inválido ignorado")
                continue
            if not isinstance(msg, dict):
                continue
            if "tipo" in msg:
                if msg["tipo"] == "hola":
                    declaradas = msg.get("capacidades", [])
                    capacidades[id(websocket)] = {x for x in declaradas if isinstance(x, str)} if isinstance(declaradas, list) else set()
                    await websocket.send_json({"tipo": "hola_ok", "relay": 2})
                    _podar(avisos_pendientes, time.time(), 24 * 3600, 1000)
                    if cuit in avisos_pendientes and "aviso_tienda" in capacidades[id(websocket)]:
                        await websocket.send_json({"tipo": "aviso_tienda"})
                        avisos_pendientes.pop(cuit, None)
                        ultimos_avisos[cuit] = time.time()
                        _podar(ultimos_avisos, time.time(), 24 * 3600, 1000)
                elif msg["tipo"] == "eco" and capacidades[id(websocket)]:
                    await websocket.send_json({"tipo": "eco_ok"})
                continue
            req_id = msg.get("request_id")
            if req_id and req_id in pending:
                future = pending[req_id]
                if not future.done():
                    future.set_result(msg)
    except WebSocketDisconnect:
        pass
    except Exception:
        log.warning("[WS] Conexión interrumpida CUIT=…%s", cuit[-4:])
    finally:
        latido.cancel()
        capacidades.pop(id(websocket), None)
        autenticadas.discard(id(websocket))
        # No eliminar una conexión nueva al cerrarse la anterior.
        if connections.get(cuit) is websocket:
            connections.pop(cuit, None)
        log.info("[-] MaxiPOS desconectado CUIT=…%s total=%s", cuit[-4:], len(connections))
        await asyncio.gather(latido, return_exceptions=True)


# Debe registrarse antes del proxy comodín /{cuit}/{path:path}.
@app.post("/tienda/aviso", status_code=202)
async def aviso_tienda(request: Request):
    secreto = os.getenv("RELAY_AVISO_SECRETO", "")
    if len(secreto) < 32:
        raise HTTPException(503, "El aviso de la tienda no está configurado.")
    cuerpo = bytearray()
    async for bloque in request.stream():
        cuerpo.extend(bloque)
        if len(cuerpo) > 1024:
            raise HTTPException(413, "El aviso es demasiado largo.")

    def rechazar(motivo: str, cuit: str = ""):
        log.warning("[aviso] CUIT=…%s rechazado:%s", cuit[-4:], motivo)
        raise HTTPException(401, "Aviso no autorizado.")

    firma = "sha256=" + hmac.new(secreto.encode(), cuerpo, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(firma.encode(), request.headers.get("x-aviso-firma", "").encode()):
        rechazar("firma")
    try:
        datos = json.loads(cuerpo)
    except (ValueError, TypeError):
        rechazar("datos")
    if not isinstance(datos, dict) or set(datos) != {"cuit", "ts", "nonce", "motivo"} or not isinstance(datos["cuit"], str):
        rechazar("datos")
    cuit = _clave_cuit(datos["cuit"])
    if len(cuit) != 11:
        raise HTTPException(400, "Datos del aviso inválidos.")
    ahora = time.time()
    if type(datos["ts"]) is not int or abs(ahora - datos["ts"]) > 300:
        rechazar("hora", cuit)
    nonce = datos["nonce"]
    if not isinstance(nonce, str) or not re.fullmatch(r"[A-Za-z0-9_-]{16,64}", nonce) or datos["motivo"] != "pedido_pagado":
        rechazar("datos", cuit)
    _podar(nonces, ahora, 600, 10000)
    if nonce in nonces:
        rechazar("repetido", cuit)
    nonces[nonce] = ahora
    _podar(nonces, ahora, 600, 10000)
    _podar(avisos_pendientes, ahora, 24 * 3600, 1000)
    _podar(ultimos_avisos, ahora, 24 * 3600, 1000)
    ws = connections.get(cuit)
    if ws and "aviso_tienda" in capacidades.get(id(ws), set()):
        if cuit in ultimos_avisos and ahora - ultimos_avisos[cuit] < AGRUPAR_SEGUNDOS:
            log.info("[aviso] CUIT=…%s agrupado", cuit[-4:])
            return {"entregado": True, "agrupado": True}
        # Reservar antes del await también agrupa POST concurrentes.
        ultimos_avisos[cuit] = ahora
        try:
            await ws.send_json({"tipo": "aviso_tienda"})
            avisos_pendientes.pop(cuit, None)
            _podar(ultimos_avisos, ahora, 24 * 3600, 1000)
            log.info("[aviso] CUIT=…%s entregado", cuit[-4:])
            return {"entregado": True}
        except Exception:
            ultimos_avisos.pop(cuit, None)
    avisos_pendientes[cuit] = ahora
    _podar(avisos_pendientes, ahora, 24 * 3600, 1000)
    log.info("[aviso] CUIT=…%s guardado", cuit[-4:])
    return {"entregado": False, "guardado": True}


# ── HTTP: App móvil hace sus requests acá ────────────────────────────────────

@app.api_route(
    "/{cuit}/{path:path}",
    methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
)
async def proxy(cuit: str, path: str, request: Request):
    # Ficha 111, 1d: antes de todo (ni siquiera se consulta Licencias).
    if _es_ruta_login(request.method, path) and not _permitir_login(
        _ip_cliente(request), _clave_cuit(cuit), time.time()
    ):
        log.warning("[limite] login CUIT=…%s", _clave_cuit(cuit)[-4:])
        raise HTTPException(status_code=429, detail=MENSAJE_DEMASIADOS_INTENTOS)

    # Memoria: el primer tramo debe parecer un identificador real. Si no, 404 sin
    # consultar a Licencias ni cachear nada (bots que piden /wp-admin/..., etc.).
    if not (IDENTIFICADOR_URL.fullmatch(cuit) and CUIT_EN_URL.fullmatch(cuit) and len(_clave_cuit(cuit)) == 11):
        raise HTTPException(status_code=404, detail="No encontrado.")
    try:
        declarado = int(request.headers.get("content-length", "0") or 0)
    except ValueError:
        declarado = 0
    if declarado > MAX_CUERPO_PROXY:
        raise HTTPException(status_code=413, detail="El pedido es demasiado grande.")

    acceso = await obtener_acceso_web(cuit)
    if acceso is None:
        raise HTTPException(
            status_code=503,
            detail="No se pudo verificar la licencia de MaxiPOS Web. Intentá nuevamente.",
        )
    if not acceso.get("habilitado"):
        raise HTTPException(
            status_code=403,
            detail=acceso.get("mensaje") or "El adicional MaxiPOS Web no está activo.",
        )

    ws = connections.get(_clave_cuit(cuit))
    if not ws:
        raise HTTPException(
            status_code=503,
            detail=(
                "El servidor MaxiPOS no está conectado. "
                "Verificá que la PC del comercio esté encendida y MaxiPOS abierto."
            ),
        )

    req_id   = str(uuid.uuid4())
    # Se lee por tramos para cortar apenas se pasa del tope (Content-Length puede mentir).
    cuerpo = bytearray()
    async for bloque in request.stream():
        cuerpo.extend(bloque)
        if len(cuerpo) > MAX_CUERPO_PROXY:
            raise HTTPException(status_code=413, detail="El pedido es demasiado grande.")
    body_raw = bytes(cuerpo)

    # Pasamos los headers relevantes (Authorization, Content-Type)
    fwd_headers = {
        k: v
        for k, v in request.headers.items()
        if k.lower() in ("authorization", "content-type", "accept")
    }

    msg = {
        "request_id": req_id,
        "method":     request.method,
        "path":       f"/{path}",
        "query":      str(request.url.query),
        "headers":    fwd_headers,
        "body":       body_raw.decode("utf-8") if body_raw else None,
    }

    loop   = asyncio.get_event_loop()
    future: asyncio.Future = loop.create_future()
    pending[req_id] = future

    try:
        await ws.send_text(json.dumps(msg))
        response = await asyncio.wait_for(future, timeout=TIMEOUT_SECS)

        status = response.get("status", 200)
        body   = response.get("body")
        return JSONResponse(content=body, status_code=status)

    except asyncio.TimeoutError:
        raise HTTPException(
            status_code=504,
            detail="MaxiPOS no respondió a tiempo. Intentá de nuevo.",
        )
    except Exception as e:
        # Ficha 111, 1e: sin detalle técnico hacia afuera; solo el tipo al log.
        log.warning("[proxy] Error reenviando CUIT=…%s: %s", _clave_cuit(cuit)[-4:], type(e).__name__)
        raise HTTPException(
            status_code=502,
            detail="No se pudo completar el pedido a MaxiPOS. Intentá de nuevo.",
        )
    finally:
        pending.pop(req_id, None)


# ── Health check ──────────────────────────────────────────────────────────────

@app.get("/")
def health():
    return {
        "status": "ok",
        "clientes_conectados": len(connections),
        "relay": 2,
        "avisos_tienda": True,
        # Solo cantidades, para diagnosticar memoria desde afuera.
        "memoria": {
            "web_access_cache": len(web_access_cache),
            "connections": len(connections),
            "pending": len(pending),
            "capacidades": len(capacidades),
            "autenticadas": len(autenticadas),
            "avisos_pendientes": len(avisos_pendientes),
            "ultimos_avisos": len(ultimos_avisos),
            "nonces": len(nonces),
            "rechazos": len(rechazos),
            "intentos_ip": len(intentos_ip),
            "logins_ip": len(logins_ip),
            "logins_cuit": len(logins_cuit),
            "origenes_sin_clave": len(origenes_sin_clave),
        },
    }


@app.get("/ping")
@app.head("/ping")
def ping():
    return {"status": "ok"}
