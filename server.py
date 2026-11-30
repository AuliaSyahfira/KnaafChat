import json
import uuid
from datetime import datetime
from pathlib import Path
from aiohttp import web, WSMsgType

from modules.security import PinManager
from modules.network_check import check_tailscale

BASE_DIR = Path(__file__).resolve().parent
WEB_DIR = BASE_DIR / "web"

pin_manager = PinManager(rotation_seconds=300)
rooms = {}
clients = {}


async def send_json(ws, data):
    try:
        await ws.send_json(data)
    except (ConnectionResetError, RuntimeError):
        pass


async def broadcast(room_id, data):
    room = rooms.get(room_id)
    if not room:
        return

    for member_id, member in list(room["members"].items()):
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
        room["members"].pop(info["client_id"], None)
        if not room["members"]:
            rooms.pop(room_id, None)
        return (room_id, username)
    return None


async def websocket_handler(request):
    ws = web.WebSocketResponse(heartbeat=30)
    await ws.prepare(request)

    client_ip = request.remote or ""
    if not check_tailscale(client_ip):
        await send_json(ws, {
            "type": "error",
            "message": "Akses hanya diperbolehkan melalui Tailscale."
        })
        await ws.close()
        return ws

    client_id = str(uuid.uuid4())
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

                new_pin = pin_manager.force_rotate_pin(room_id)
                await send_json(ws, {
                    "type": "pin_info",
                    "pin": new_pin,
                    "remaining": pin_manager.remaining_time(room_id)
                })

            elif action == "join":
                room_id = str(data.get("room_id", "")).strip()[:32]
                username = str(data.get("username", "")).strip()[:24] or "Anonim"
                submitted_pin = str(data.get("pin", ""))
                submitted_pass = str(data.get("passphrase", ""))
                is_creator = data.get("is_creator", False)

                if not room_id:
                    await send_json(ws, {"type": "error", "message": "ID Room tidak valid."})
                    continue

                if joined_room_id:
                    old_info = leave_current_room(ws)
                    if old_info:
                        rid, uname = old_info
                        await broadcast(rid, {"type": "system", "message": f"{uname} keluar."})
                    joined_room_id = None
                    clients.pop(ws, None)

                if room_id not in rooms:
                    if is_creator:
                        try:
                            requested_limit = int(data.get("max_users", 3))
                        except (ValueError, TypeError):
                            requested_limit = 3

                        if requested_limit < 2 or requested_limit > 10:
                            await send_json(ws, {"type": "error", "message": "Kapasitas room harus antara 2 hingga 10 orang."})
                            continue

                        if len(submitted_pass) < 8:
                            await send_json(ws, {"type": "error", "message": "Kata sandi room minimal 8 karakter."})
                            continue

                        rooms[room_id] = {
                            "limit": requested_limit,
                            "passphrase": submitted_pass,
                            "members": {}
                        }
                    else:
                        await send_json(ws, {"type": "error", "message": "Room belum dibuat oleh admin/pembuat!"})
                        continue

                room = rooms[room_id]

                if not pin_manager.verify_pin(room_id, submitted_pin):
                    await send_json(ws, {"type": "error", "message": "PIN salah atau sudah kedaluwarsa."})
                    continue

                if room.get("passphrase") and room["passphrase"] != submitted_pass:
                    await send_json(ws, {"type": "error", "message": "Kata sandi room salah!"})
                    continue

                limit = room["limit"]

                if len(room["members"]) >= limit and client_id not in room["members"]:
                    await send_json(ws, {"type": "error", "message": f"Room sudah penuh (maksimal {limit} pengguna)."})
                    continue

                room["members"][client_id] = {
                    "ws": ws,
                    "username": username
                }

                clients[ws] = {
                    "room_id": room_id,
                    "username": username,
                    "client_id": client_id
                }

                joined_room_id = room_id
                current_count = len(room["members"])

                await send_json(ws, {
                    "type": "joined",
                    "room_id": room_id,
                    "client_id": client_id,
                    "username": username,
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

                if not ciphertext or not iv:
                    continue

                info = clients[ws]
                timestamp = datetime.now().strftime("%H:%M")

                await broadcast(
                    info["room_id"],
                    {
                        "type": "message",
                        "sender_id": info["client_id"],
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


def create_app():
    app = web.Application()
    app.router.add_get("/", index)
    app.router.add_get("/ws", websocket_handler)
    app.router.add_static("/", path=WEB_DIR, show_index=False)
    return app


if __name__ == "__main__":
    web.run_app(create_app(), host="0.0.0.0", port=8000)