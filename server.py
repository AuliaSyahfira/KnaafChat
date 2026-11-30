import json
from datetime import datetime
from pathlib import Path
from aiohttp import web, WSMsgType

from modules.security import PinManager
from modules.network_check import check_tailscale

BASE_DIR = Path(__file__).resolve().parent
WEB_DIR = BASE_DIR / "web"

pin_manager = PinManager(rotation_seconds=300)  # 5 menit

rooms = {
    "private": {},
    "group": {}
}

clients = {}


def is_room_type(value):
    return isinstance(value, str) and value in rooms


async def send_json(ws, data):
    try:
        await ws.send_json(data)
    except (ConnectionResetError, RuntimeError):
        pass


async def broadcast(room_type, room_id, data):
    room = rooms[room_type].get(room_id)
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

    room_type = info["room_type"]
    room_id = info["room_id"]
    username = info["username"]

    room = rooms[room_type].get(room_id)
    if room:
        room["members"].pop(id(ws), None)
        if not room["members"]:
            rooms[room_type].pop(room_id, None)
        return (room_type, room_id, username, room.get("limit", 2))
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
                await send_json(ws, {
                    "type": "error",
                    "message": "Format data tidak valid."
                })
                continue

            action = data.get("action")

            if action == "get_pin":
                room_type = data.get("room_type")
                if not is_room_type(room_type):
                    continue

                await send_json(ws, {
                    "type": "pin_info",
                    "pin": pin_manager.get_pin(room_type),
                    "remaining": pin_manager.remaining_time(room_type)
                })

            elif action == "join":
                room_type = data.get("room_type")
                room_id = str(data.get("room_id", "")).strip()[:32]
                username = str(data.get("username", "")).strip()[:24] or "Anonim"
                submitted_pin = str(data.get("pin", ""))

                if not is_room_type(room_type) or not room_id:
                    await send_json(ws, {
                        "type": "error",
                        "message": "Data room tidak valid."
                    })
                    continue

                # Bersihkan sesi lama jika client mencoba masuk lagi untuk mencegah error "sudah berada di room"
                if joined_room:
                    old_info = leave_current_room(ws)
                    if old_info:
                        rt, rid, uname, lim = old_info
                        await broadcast(rt, rid, {
                            "type": "system",
                            "message": f"{uname} keluar."
                        })
                    joined_room = None
                    clients.pop(ws, None)

                if not pin_manager.verify_pin(room_type, submitted_pin):
                    await send_json(ws, {
                        "type": "error",
                        "message": "PIN salah atau sudah kedaluwarsa."
                    })
                    continue

                # Kapasitas room: private selalu 2, group dipilih admin (2 - 10)
                if room_type == "private":
                    requested_limit = 2
                else:
                    try:
                        requested_limit = int(data.get("max_users", 3))
                    except (ValueError, TypeError):
                        requested_limit = 3

                    if requested_limit < 2 or requested_limit > 10:
                        await send_json(ws, {
                            "type": "error",
                            "message": "Kapasitas Group Room harus antara 2 hingga 10 orang."
                        })
                        continue

                # Buat room baru jika belum ada & kunci batas kapasitas dari admin pertama
                if room_id not in rooms[room_type]:
                    rooms[room_type][room_id] = {
                        "limit": requested_limit,
                        "members": {}
                    }

                room = rooms[room_type][room_id]
                limit = room["limit"]

                if len(room["members"]) >= limit:
                    await send_json(ws, {
                        "type": "error",
                        "message": f"Room sudah penuh (maksimal {limit} pengguna)."
                    })
                    continue

                room["members"][id(ws)] = {
                    "ws": ws,
                    "username": username
                }

                clients[ws] = {
                    "room_type": room_type,
                    "room_id": room_id,
                    "username": username
                }

                joined_room = (room_type, room_id)
                current_count = len(room["members"])

                await send_json(ws, {
                    "type": "joined",
                    "room_id": room_id,
                    "room_type": room_type,
                    "username": username,
                    "limit": limit,
                    "current_count": current_count,
                    "remaining": pin_manager.remaining_time(room_type)
                })

                await broadcast(room_type, room_id, {
                    "type": "system",
                    "message": f"{username} bergabung ({current_count}/{limit} pengguna)."
                })

            elif action == "message":
                if not joined_room:
                    continue

                ciphertext = str(data.get("ciphertext", "")).strip()
                iv = str(data.get("iv", "")).strip()

                if not ciphertext or not iv:
                    continue

                info = clients[ws]
                timestamp = datetime.now().strftime("%H:%M")

                print(f"[E2EE Relay] {info['username']} -> {ciphertext[:28]}...")

                await broadcast(
                    info["room_type"],
                    info["room_id"],
                    {
                        "type": "message",
                        "username": info["username"],
                        "ciphertext": ciphertext,
                        "iv": iv,
                        "timestamp": timestamp
                    }
                )

            elif action == "leave":
                old_info = leave_current_room(ws)
                if old_info:
                    rt, rid, uname, lim = old_info
                    await broadcast(rt, rid, {
                        "type": "system",
                        "message": f"{uname} keluar."
                    })
                joined_room = None
                clients.pop(ws, None)
                break

    finally:
        old_info = leave_current_room(ws)
        if old_info:
            rt, rid, uname, lim = old_info
            await broadcast(rt, rid, {
                "type": "system",
                "message": f"{uname} keluar."
            })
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
    web.run_app(
        create_app(),
        host="0.0.0.0",
        port=8000
    )