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
    room = rooms[room_type].get(room_id, {})

    for member in list(room.values()):
        ws = member["ws"]
        if not ws.closed:
            await send_json(ws, data)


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

            # Mengambil PIN aktif & sisa waktu global
            if action == "get_pin":
                room_type = data.get("room_type")

                if not is_room_type(room_type):
                    continue

                await send_json(ws, {
                    "type": "pin_info",
                    "pin": pin_manager.get_pin(room_type),
                    "remaining": pin_manager.remaining_time(room_type)
                })

            # Masuk ke room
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

                if joined_room:
                    await send_json(ws, {
                        "type": "error",
                        "message": "Kamu sudah berada di room."
                    })
                    continue

                if not pin_manager.verify_pin(room_type, submitted_pin):
                    await send_json(ws, {
                        "type": "error",
                        "message": "PIN salah atau sudah kedaluwarsa."
                    })
                    continue

                room = rooms[room_type].setdefault(room_id, {})
                limit = 2 if room_type == "private" else 5

                if len(room) >= limit:
                    await send_json(ws, {
                        "type": "error",
                        "message": "Room sudah penuh."
                    })
                    continue

                room[id(ws)] = {
                    "ws": ws,
                    "username": username
                }

                clients[ws] = {
                    "room_type": room_type,
                    "room_id": room_id,
                    "username": username
                }

                joined_room = (room_type, room_id)

                await send_json(ws, {
                    "type": "joined",
                    "room_id": room_id,
                    "room_type": room_type,
                    "username": username,
                    "remaining": pin_manager.remaining_time(room_type)
                })

                await broadcast(room_type, room_id, {
                    "type": "system",
                    "message": f"{username} bergabung."
                })

            # Meneruskan pesan E2EE (server tidak bisa membaca isi pesan)
            elif action == "message":
                if not joined_room:
                    continue

                ciphertext = str(data.get("ciphertext", "")).strip()
                iv = str(data.get("iv", "")).strip()

                if not ciphertext or not iv:
                    continue

                info = clients[ws]
                timestamp = datetime.now().strftime("%H:%M")

                # Log di terminal server untuk bukti saat demo bahwa pesan terenkripsi (E2EE)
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
                break

    finally:
        info = clients.pop(ws, None)

        if info:
            room = rooms[info["room_type"]].get(info["room_id"], {})
            room.pop(id(ws), None)

            await broadcast(
                info["room_type"],
                info["room_id"],
                {
                    "type": "system",
                    "message": f'{info["username"]} keluar.'
                }
            )

            if not room:
                rooms[info["room_type"]].pop(info["room_id"], None)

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