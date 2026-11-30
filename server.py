import json
import time
from datetime import datetime
from pathlib import Path
from aiohttp import web, WSMsgType

from modules.security import PinManager
from modules.network_check import check_tailscale

BASE_DIR = Path(__file__).resolve().parent
WEB_DIR = BASE_DIR / "web"

MAX_FAILED_ATTEMPTS = 5      # PIN salah berturut-turut sebelum diblokir
BLOCK_SECONDS = 60           # lama blokir per IP
MAX_CIPHERTEXT_LEN = 8000    # batas ukuran pesan terenkripsi

pin_manager = PinManager(rotation_seconds=300)
rooms = {}
clients = {}
failed_attempts = {}         # ip -> {"count": int, "blocked_until": float}


# ---------- Proteksi brute-force PIN ----------
def blocked_seconds(ip):
    info = failed_attempts.get(ip)
    if not info:
        return 0
    remaining = info["blocked_until"] - time.time()
    if remaining > 0:
        return int(remaining) + 1
    if info["blocked_until"]:
        failed_attempts.pop(ip, None)
    return 0


def register_failure(ip):
    info = failed_attempts.setdefault(ip, {"count": 0, "blocked_until": 0})
    info["count"] += 1
    if info["count"] >= MAX_FAILED_ATTEMPTS:
        info["blocked_until"] = time.time() + BLOCK_SECONDS
        info["count"] = 0


def clear_failures(ip):
    failed_attempts.pop(ip, None)


# ---------- Helper WebSocket ----------
async def send_json(ws, data):
    try:
        await ws.send_json(data)
    except (ConnectionResetError, RuntimeError):
        pass


async def broadcast(room_id, data):
    room = rooms.get(room_id)
    if not room:
        return

    for member in list(room["members"].values()):
        target_ws = member["ws"]
        if not target_ws.closed:
            await send_json(target_ws, data)


def leave_current_room(ws):
    info = clients.get(ws)
    if not info:
        return None

    room_id = info["room_id"]
    username = info["username"]

    room = rooms.get(room_id)
    if room:
        room["members"].pop(id(ws), None)
        if not room["members"]:
            rooms.pop(room_id, None)
            # Room kosong -> hapus juga PIN-nya supaya tidak menumpuk di memori
            pin_manager.rooms_pin.pop(room_id, None)
            pin_manager.created_at.pop(room_id, None)
        return (room_id, username)
    return None


async def websocket_handler(request):
    ws = web.WebSocketResponse(heartbeat=30)
    await ws.prepare(request)

    client_ip = request.remote or ""
    if not check_tailscale(client_ip):
        await send_json(ws, {
            "type": "error",
            "fatal": True,
            "message": (
                f"Akses ditolak: IP kamu ({client_ip or 'tidak diketahui'}) bukan IP Tailscale. "
                "Buka lewat alamat Tailscale server (100.x.x.x), bukan localhost/IP LAN."
            )
        })
        await ws.close()
        return ws

    joined_room_id = None

    try:
        async for message in ws:
            if message.type != WSMsgType.TEXT:
                continue

            try:
                data = json.loads(message.data)
            except json.JSONDecodeError:
                data = None

            if not isinstance(data, dict):
                continue

            action = data.get("action")

            if action == "get_pin":
                room_id = str(data.get("room_id", "")).strip()[:32]
                if not room_id:
                    await send_json(ws, {"type": "error", "message": "Nama/ID Room wajib diisi untuk melihat PIN."})
                    continue

                # Jangan biarkan orang luar mengintip / merotasi PIN room yang sudah berjalan
                my_info = clients.get(ws)
                is_member = bool(my_info and my_info["room_id"] == room_id)
                if room_id in rooms and not is_member:
                    await send_json(ws, {
                        "type": "error",
                        "message": "Room dengan ID itu sudah dipakai. Pilih ID Room lain."
                    })
                    continue

                new_pin = pin_manager.force_rotate_pin(room_id)
                await send_json(ws, {
                    "type": "pin_info",
                    "pin": new_pin,
                    "remaining": pin_manager.remaining_time(room_id)
                })

            elif action == "join":
                room_id = str(data.get("room_id", "")).strip()[:32]
                username = str(data.get("username", "")).strip()[:24] or "Anonim"
                submitted_pin = str(data.get("pin", "")).strip()
                is_creator = bool(data.get("is_creator", False))

                if not room_id:
                    await send_json(ws, {"type": "error", "message": "ID Room tidak valid."})
                    continue

                wait = blocked_seconds(client_ip)
                if wait:
                    await send_json(ws, {
                        "type": "error",
                        "message": f"Terlalu banyak PIN salah. Coba lagi dalam {wait} detik."
                    })
                    continue

                if joined_room_id:
                    old_info = leave_current_room(ws)
                    if old_info:
                        rid, uname = old_info
                        await broadcast(rid, {"type": "system", "message": f"{uname} keluar."})
                    joined_room_id = None
                    clients.pop(ws, None)

                new_room_limit = None

                if is_creator and room_id not in rooms:
                    try:
                        requested_limit = int(data.get("max_users", 3))
                    except (ValueError, TypeError):
                        requested_limit = 3

                    if requested_limit < 2 or requested_limit > 10:
                        await send_json(ws, {"type": "error", "message": "Kapasitas room harus antara 2 hingga 10 orang."})
                        continue

                    if room_id not in pin_manager.rooms_pin:
                        await send_json(ws, {"type": "error", "message": "Klik 'Generate PIN' dulu sebelum membuat room."})
                        continue

                    new_room_limit = requested_limit

                elif room_id not in rooms:
                    await send_json(ws, {"type": "error", "message": "Room belum dibuat. Minta pembuat room untuk membuatnya dulu."})
                    continue

                # Verifikasi PIN SEBELUM room benar-benar dibuat
                if not pin_manager.verify_pin(room_id, submitted_pin):
                    register_failure(client_ip)
                    await send_json(ws, {"type": "error", "message": "PIN salah atau sudah kedaluwarsa."})
                    continue

                clear_failures(client_ip)

                if new_room_limit is not None:
                    rooms[room_id] = {
                        "limit": new_room_limit,
                        "members": {}
                    }

                room = rooms[room_id]
                limit = room["limit"]

                if len(room["members"]) >= limit and id(ws) not in room["members"]:
                    await send_json(ws, {"type": "error", "message": f"Room sudah penuh (maksimal {limit} pengguna)."})
                    continue

                room["members"][id(ws)] = {
                    "ws": ws,
                    "username": username
                }

                clients[ws] = {
                    "room_id": room_id,
                    "username": username
                }

                joined_room_id = room_id
                current_count = len(room["members"])

                await send_json(ws, {
                    "type": "joined",
                    "room_id": room_id,
                    "username": username,
                    "client_id": id(ws),
                    "limit": limit,
                    "remaining": pin_manager.remaining_time(room_id)
                })

                await broadcast(room_id, {
                    "type": "system",
                    "message": f"{username} bergabung ({current_count}/{limit} pengguna)."
                })

            elif action == "message":
                if not joined_room_id:
                    continue

                ciphertext = str(data.get("ciphertext", "")).strip()
                iv = str(data.get("iv", "")).strip()

                if not ciphertext or not iv or len(ciphertext) > MAX_CIPHERTEXT_LEN or len(iv) > 64:
                    continue

                info = clients[ws]
                timestamp = datetime.now().strftime("%H:%M")

                await broadcast(
                    info["room_id"],
                    {
                        "type": "message",
                        "sender_id": id(ws),
                        "username": info["username"],
                        "ciphertext": ciphertext,
                        "iv": iv,
                        "timestamp": timestamp
                    }
                )

            elif action == "leave":
                old_info = leave_current_room(ws)
                if old_info:
                    rid, uname = old_info
                    await broadcast(rid, {"type": "system", "message": f"{uname} keluar."})
                joined_room_id = None
                clients.pop(ws, None)
                break

    finally:
        old_info = leave_current_room(ws)
        if old_info:
            rid, uname = old_info
            await broadcast(rid, {"type": "system", "message": f"{uname} keluar."})
        clients.pop(ws, None)

    return ws


async def index(request):
    return web.FileResponse(WEB_DIR / "index.html")


@web.middleware
async def no_cache(request, handler):
    # Cegah browser memakai app.js / index.html lama dari cache
    response = await handler(request)
    if not isinstance(response, web.WebSocketResponse):
        response.headers["Cache-Control"] = "no-store"
    return response


def create_app():
    app = web.Application(middlewares=[no_cache])
    app.router.add_get("/", index)
    app.router.add_get("/ws", websocket_handler)
    app.router.add_static("/", path=WEB_DIR, show_index=False)
    return app


if __name__ == "__main__":
    web.run_app(create_app(), host="0.0.0.0", port=8000)
