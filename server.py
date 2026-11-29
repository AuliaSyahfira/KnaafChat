import base64
import hashlib
import hmac
import json
import secrets
import time
from collections import deque
from pathlib import Path

from aiohttp import web, WSMsgType

from modules.network_check import check_tailscale
from modules.security import PinManager

BASE_DIR = Path(__file__).resolve().parent
WEB_DIR = BASE_DIR / "web"

# ======================================================================
# AUDIT LOG: mencatat kejadian keamanan (terminal berwarna + audit.log)
# ======================================================================
LOG_FILE = Path(__file__).resolve().parent / "audit.log"
_audit_recent = deque(maxlen=200)

RED = {"PIN_FAILED", "JOIN_BLOCKED", "ACCESS_DENIED", "LOCK_REJECTED", "NOT_HOST"}
GREEN = {"JOIN_OK", "REJOIN_TOKEN", "ROOM_CREATED"}


def audit_log(event, **fields):
    """Catat kejadian keamanan ke terminal (berwarna), memori, dan audit.log."""
    entry = {"time": time.strftime("%Y-%m-%d %H:%M:%S"), "event": event, **fields}
    _audit_recent.append(entry)
    try:
        with LOG_FILE.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError:
        pass
    color = "\033[91m" if event in RED else "\033[92m" if event in GREEN else "\033[93m"
    detail = " ".join(f"{k}={v}" for k, v in fields.items())
    print(f"{color}[AUDIT] {entry['time']} {event:<14} {detail}\033[0m", flush=True)


def audit_recent(n=50):
    return list(_audit_recent)[-n:]


# ======================================================================
# GUARD: token sesi bertanda tangan + pembatas percobaan PIN
# ======================================================================
# Kunci penandatangan token, dibuat acak setiap server dinyalakan
_SECRET = secrets.token_bytes(32)


def _b64(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _unb64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _sign(body):
    return _b64(hmac.new(_SECRET, body.encode(), hashlib.sha256).digest())


def issue_token(room_type, room_id, username, ttl=3600):
    payload = {
        "room_type": room_type,
        "room_id": room_id,
        "username": username,
        "exp": int(time.time()) + ttl,
    }
    body = _b64(json.dumps(payload).encode())
    return f"{body}.{_sign(body)}"


def verify_token(token):
    """Kembalikan payload jika token asli dan belum kedaluwarsa, selain itu None."""
    try:
        body, sig = str(token).split(".")
        if not hmac.compare_digest(sig.encode(), _sign(body).encode()):
            return None
        payload = json.loads(_unb64(body))
        if payload["exp"] < time.time():
            return None
        return payload
    except Exception:
        return None


class AttemptLimiter:
    """Blokir IP sementara setelah terlalu banyak PIN salah."""

    def __init__(self, max_fails=5, window=60, block=60):
        self.max_fails, self.window, self.block = max_fails, window, block
        self.fails = {}
        self.blocked_until = {}

    def is_blocked(self, ip):
        until = self.blocked_until.get(ip, 0)
        if until > time.time():
            return True
        self.blocked_until.pop(ip, None)
        return False

    def fail(self, ip):
        """Catat kegagalan. Return True kalau IP baru saja diblokir."""
        now = time.time()
        recent = [t for t in self.fails.get(ip, []) if now - t < self.window]
        recent.append(now)
        self.fails[ip] = recent
        if len(recent) >= self.max_fails:
            self.blocked_until[ip] = now + self.block
            self.fails[ip] = []
            return True
        return False

    def reset(self, ip):
        self.fails.pop(ip, None)


# ======================================================================
# SERVER WEBSOCKET
# ======================================================================
pin_manager = PinManager()
limiter = AttemptLimiter(max_fails=5, window=60, block=60)

rooms = {"private": {}, "group": {}}
meta = {}  # {(room_type, room_id): {"host": username, "locked": bool}}
clients = {}


def is_room_type(value):
    return isinstance(value, str) and value in rooms


async def send_json(ws, data):
    try:
        await ws.send_json(data)
    except (ConnectionResetError, RuntimeError):
        pass


async def broadcast(room_type, room_id, data):
    room = rooms[room_type].get(room_id, {})
    for member in list(room.values()):
        if not member["ws"].closed:
            await send_json(member["ws"], data)


async def members_update(room_type, room_id):
    room = rooms[room_type].get(room_id, {})
    info = meta.get((room_type, room_id), {})
    await broadcast(room_type, room_id, {
        "type": "members",
        "members": [m["username"] for m in room.values()],
        "host": info.get("host"),
        "locked": info.get("locked", False),
    })


async def websocket_handler(request):
    ws = web.WebSocketResponse(heartbeat=30)
    await ws.prepare(request)

    client_ip = request.remote or ""
    if not check_tailscale(client_ip):
        audit_log("ACCESS_DENIED", ip=client_ip, reason="bukan_tailscale")
        await send_json(ws, {"type": "error",
                             "message": "Akses hanya diperbolehkan melalui Tailscale."})
        await ws.close()
        return ws

    joined_room = None

    try:
        async for message in ws:
            if message.type != WSMsgType.TEXT:
                continue
            try:
                data = json.loads(message.data)
            except json.JSONDecodeError:
                data = None
            if not isinstance(data, dict):
                await send_json(ws, {"type": "error", "message": "Format data tidak valid."})
                continue

            action = data.get("action")

            # ---------- lihat PIN (mode demo) ----------
            if action == "get_pin":
                room_type = data.get("room_type")
                if not is_room_type(room_type):
                    continue
                await send_json(ws, {
                    "type": "pin_info",
                    "pin": pin_manager.get_pin(room_type),
                    "remaining": pin_manager.remaining_time(room_type),
                })

            # ---------- masuk room (pakai PIN atau token sesi) ----------
            elif action == "join":
                room_type = data.get("room_type")
                room_id = str(data.get("room_id", "")).strip()[:32]
                username = str(data.get("username", "")).strip()[:24] or "Anonim"
                submitted_pin = str(data.get("pin", ""))
                token = data.get("token")

                if not is_room_type(room_type) or not room_id:
                    await send_json(ws, {"type": "error", "message": "Data room tidak valid."})
                    continue
                if joined_room:
                    await send_json(ws, {"type": "error", "message": "Kamu sudah berada di room."})
                    continue

                if limiter.is_blocked(client_ip):
                    audit_log("JOIN_BLOCKED", ip=client_ip, room=room_id)
                    await send_json(ws, {"type": "error",
                                         "message": "Terlalu banyak percobaan. Coba lagi 1 menit."})
                    continue

                key = (room_type, room_id)
                via_token = False
                if token:
                    payload = verify_token(token)
                    if (payload and payload["room_type"] == room_type
                            and payload["room_id"] == room_id):
                        username = payload["username"]
                        via_token = True
                    else:
                        audit_log("PIN_FAILED", ip=client_ip, room=room_id, via="token_invalid")
                        await send_json(ws, {"type": "error",
                                             "message": "Token sesi tidak valid atau kedaluwarsa."})
                        continue

                if not via_token and not pin_manager.verify_pin(room_type, submitted_pin):
                    blocked = limiter.fail(client_ip)
                    audit_log("PIN_FAILED", ip=client_ip, user=username, room=room_id)
                    if blocked:
                        audit_log("JOIN_BLOCKED", ip=client_ip, reason="5x_pin_salah")
                    await send_json(ws, {"type": "error",
                                         "message": "PIN salah atau sudah kedaluwarsa."})
                    continue

                info = meta.get(key)
                if info and info["locked"] and not via_token:
                    audit_log("LOCK_REJECTED", ip=client_ip, user=username, room=room_id)
                    await send_json(ws, {"type": "error",
                                         "message": "Room dikunci oleh host."})
                    continue

                room = rooms[room_type].setdefault(room_id, {})
                limit = 2 if room_type == "private" else 5
                if len(room) >= limit:
                    await send_json(ws, {"type": "error", "message": "Room sudah penuh."})
                    continue

                limiter.reset(client_ip)
                if key not in meta:
                    meta[key] = {"host": username, "locked": False}
                    audit_log("ROOM_CREATED", room=f"{room_type}/{room_id}", host=username)

                room[id(ws)] = {"ws": ws, "username": username}
                clients[ws] = {"room_type": room_type, "room_id": room_id, "username": username}
                joined_room = key
                audit_log("REJOIN_TOKEN" if via_token else "JOIN_OK",
                          ip=client_ip, user=username, room=f"{room_type}/{room_id}")

                await send_json(ws, {
                    "type": "joined",
                    "room_id": room_id,
                    "room_type": room_type,
                    "username": username,
                    "token": issue_token(room_type, room_id, username),
                    "is_host": meta[key]["host"] == username,
                })
                await broadcast(room_type, room_id,
                                {"type": "system", "message": f"{username} bergabung."})
                await members_update(room_type, room_id)

            # ---------- kirim pesan ----------
            elif action == "message":
                if not joined_room:
                    continue
                text = str(data.get("message", "")).strip()[:1000]
                if not text:
                    continue
                info = clients[ws]
                await broadcast(info["room_type"], info["room_id"], {
                    "type": "message",
                    "username": info["username"],
                    "message": text,
                })

            # ---------- kunci / buka room (khusus host) ----------
            elif action in ("lock", "unlock"):
                if not joined_room:
                    continue
                info = clients[ws]
                m = meta[joined_room]
                if m["host"] != info["username"]:
                    audit_log("NOT_HOST", ip=client_ip, user=info["username"],
                              room=f"{joined_room[0]}/{joined_room[1]}")
                    await send_json(ws, {"type": "error",
                                         "message": "Hanya host yang boleh mengunci room."})
                    continue
                m["locked"] = action == "lock"
                audit_log("ROOM_LOCKED" if m["locked"] else "ROOM_UNLOCKED",
                          user=info["username"], room=f"{joined_room[0]}/{joined_room[1]}")
                await broadcast(joined_room[0], joined_room[1], {
                    "type": "system",
                    "message": "Room dikunci. Tidak ada anggota baru yang bisa masuk."
                    if m["locked"] else "Room dibuka kembali."})
                await members_update(*joined_room)

            elif action == "leave":
                break
    finally:
        info = clients.pop(ws, None)
        if info:
            key = (info["room_type"], info["room_id"])
            room = rooms[info["room_type"]].get(info["room_id"], {})
            room.pop(id(ws), None)
            audit_log("LEAVE", user=info["username"], room=f"{key[0]}/{key[1]}")
            await broadcast(key[0], key[1],
                            {"type": "system", "message": f'{info["username"]} keluar.'})
            if not room:
                rooms[info["room_type"]].pop(info["room_id"], None)
                meta.pop(key, None)  # ephemeral: room kosong hilang dari memori
            else:
                await members_update(*key)
    return ws


async def audit_view(request):
    if not check_tailscale(request.remote or ""):
        raise web.HTTPForbidden()
    return web.json_response(audit_recent(50))


async def index(request):
    return web.FileResponse(WEB_DIR / "index.html")


def create_app():
    app = web.Application()
    app.router.add_get("/", index)
    app.router.add_get("/ws", websocket_handler)
    app.router.add_get("/audit", audit_view)
    app.router.add_static("/", path=WEB_DIR, show_index=False)
    return app


if __name__ == "__main__":
    web.run_app(create_app(), host="0.0.0.0", port=8000)