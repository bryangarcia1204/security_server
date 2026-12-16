"""Alertas + WebSocket con autenticacion y rate limiting."""
import asyncio
import logging
import time
from typing import Dict, List

from fastapi import APIRouter, HTTPException, Query, WebSocket, WebSocketDisconnect

from app.auth import decode_token
from app.config import settings
from app.db import (
    delete_alert, get_alert_summary, get_alerts as db_get_alerts,
    insert_alert, clear_alerts as db_clear_alerts,
)

logger = logging.getLogger(__name__)

router = APIRouter()
active_websockets: List[WebSocket] = []
_ws_message_counts: Dict[int, list] = {}  # id(ws) -> [timestamps]


# ══════════════════════════════════════════════════════════════════════
# REST
# ══════════════════════════════════════════════════════════════════════

@router.get("/alerts")
async def get_alerts_endpoint(
    limit: int = Query(100, ge=1, le=1000),
    severity: str | None = Query(None, pattern="^(critical|high|medium|low|info)$"),
):
    return db_get_alerts(limit=limit, severity=severity)


@router.get("/alerts/summary")
async def summary():
    return get_alert_summary()


@router.delete("/alerts/{alert_id}")
async def delete_single_alert(alert_id: int):
    if delete_alert(alert_id):
        return {"status": "deleted", "id": alert_id}
    raise HTTPException(404, "Alerta no encontrada")


@router.post("/alerts/clear")
async def clear_alerts_endpoint():
    count = db_clear_alerts()
    return {"status": "cleared", "count": count}


# ══════════════════════════════════════════════════════════════════════
# WEBSOCKET
# ══════════════════════════════════════════════════════════════════════

@router.websocket("/ws/alerts")
async def ws_alerts(websocket: WebSocket):
    # Autenticacion por query param
    token = websocket.query_params.get("token")
    if not token:
        await websocket.close(code=4401, reason="Token requerido")
        return
    try:
        decode_token(token, "access")
    except Exception:
        await websocket.close(code=4401, reason="Token invalido")
        return

    await websocket.accept()
    active_websockets.append(websocket)
    ws_id = id(websocket)
    _ws_message_counts[ws_id] = []

    try:
        while True:
            # Recibir con timeout para permitir cierre limpio
            msg = await websocket.receive_text()

            # Rate limiting de mensajes
            now = time.time()
            counts = _ws_message_counts.get(ws_id, [])
            counts = [t for t in counts if now - t < 60]
            if len(counts) >= settings.WS_MESSAGES_PER_MINUTE:
                logger.warning(
                    f"[WS] Cliente excedio {settings.WS_MESSAGES_PER_MINUTE} "
                    f"mensajes/min. Cerrando."
                )
                await websocket.close(
                    code=1008, reason="Rate limit exceeded"
                )
                break
            counts.append(now)
            _ws_message_counts[ws_id] = counts

            # Limitar tamano de mensaje
            if len(msg) > 2048:
                await websocket.close(code=1009, reason="Message too large")
                break

    except WebSocketDisconnect:
        pass
    except Exception as e:
        logger.debug(f"WS error: {e}")
    finally:
        if websocket in active_websockets:
            active_websockets.remove(websocket)
        _ws_message_counts.pop(ws_id, None)


# ══════════════════════════════════════════════════════════════════════
# BROADCAST
# ══════════════════════════════════════════════════════════════════════

async def broadcast_alert(alert: dict):
    """Persiste y difunde la alerta a todos los WS activos."""
    alert.setdefault("timestamp", time.time())

    try:
        insert_alert(alert)
    except Exception as e:
        logger.error(f"Error persistiendo alerta: {e}")

    if not active_websockets:
        return

    async def send_one(ws: WebSocket):
        try:
            await asyncio.wait_for(ws.send_json(alert), timeout=1.0)
            return None
        except Exception:
            return ws

    results = await asyncio.gather(
        *[send_one(ws) for ws in active_websockets],
        return_exceptions=True,
    )

    for r in results:
        if isinstance(r, WebSocket) and r in active_websockets:
            active_websockets.remove(r)


def add_alert_sync(
    alert_type: str,
    severity: str,
    source_ip: str,
    description: str,
    **metadata,
):
    """Version sync para publicar desde threads."""
    alert = {
        "type": alert_type,
        "severity": severity,
        "source_ip": source_ip,
        "description": description,
        "timestamp": time.time(),
        "metadata": metadata,
    }
    try:
        loop = asyncio.get_event_loop()
        if loop.is_running():
            asyncio.create_task(broadcast_alert(alert))
        else:
            insert_alert(alert)
    except RuntimeError:
        insert_alert(alert)