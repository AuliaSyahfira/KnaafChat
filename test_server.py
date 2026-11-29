# Skrip tes lokal untuk server.py (jangan di-commit).
# Jalankan dari folder KnaafChat:  python tes_server.py
import asyncio, os, sys
from aiohttp import ClientSession
from aiohttp.test_utils import TestServer
os.environ["ALLOW_LOCAL"] = "1"
import server

passed = failed = 0
def check(name, cond):
    global passed, failed
    if cond: passed += 1; print("  OK  ", name)
    else: failed += 1; print("  FAIL", name)

async def recv(ws, typ, n=40):
    for _ in range(n):
        try: d = await asyncio.wait_for(ws.receive_json(), 1)
        except asyncio.TimeoutError: return None
        if d["type"] == typ: return d
    return None

async def main():
    srv = TestServer(server.create_app(), host="127.0.0.1")
    await srv.start_server()
    url = f"http://127.0.0.1:{srv.port}/ws"
    async with ClientSession() as s:
        a = await s.ws_connect(url); b = await s.ws_connect(url); c = await s.ws_connect(url)
        await a.send_json({"action":"get_pin","room_type":"group"})
        pin = (await recv(a,"pin_info"))["pin"]
        check("PIN 6 digit", len(pin)==6 and pin.isdigit())

        await a.send_json({"action":"join","room_type":"group","room_id":"k8","username":"aulia","pin":"000000" if pin!="000000" else "111111"})
        check("PIN salah ditolak", (await recv(a,"error")) is not None)

        await a.send_json({"action":"join","room_type":"group","room_id":"k8","username":"aulia","pin":pin})
        j = await recv(a,"joined")
        check("join PIN benar + dapat token", j and j["token"] and j["is_host"])
        token = j["token"]

        await b.send_json({"action":"join","room_type":"group","room_id":"k8","username":"budi","pin":pin})
        jb = await recv(b,"joined")
        check("anggota kedua masuk, bukan host", jb and not jb["is_host"])

        await a.send_json({"action":"message","message":"halo"})
        m = await recv(b,"message")
        check("pesan sampai ke anggota lain", m and m["message"]=="halo")

        await b.send_json({"action":"lock"})
        e = await recv(b,"error")
        check("non-host gagal kunci room", e and "host" in e["message"])

        await a.send_json({"action":"lock"})
        check("host berhasil kunci", (await recv(a,"system")) is not None)

        await c.send_json({"action":"join","room_type":"group","room_id":"k8","username":"citra","pin":pin})
        e = await recv(c,"error")
        check("PIN benar tapi room terkunci ditolak", e and "dikunci" in e["message"])

        await b.close()
        b2 = await s.ws_connect(url)
        await b2.send_json({"action":"join","room_type":"group","room_id":"k8","token":token})
        jr = await recv(b2,"joined")
        check("rejoin dengan token walau terkunci", jr is not None and jr["username"]=="aulia")

        bad = await s.ws_connect(url)
        await bad.send_json({"action":"join","room_type":"group","room_id":"k8","token":token[:-3]+"abc"})
        e = await recv(bad,"error")
        check("token dipalsukan ditolak", e and "Token" in e["message"])

        await bad.send_json({"action":"join","room_type":"group","room_id":"lain","token":token})
        e = await recv(bad,"error")
        check("token room lain ditolak", e is not None)

        # brute force
        x = await s.ws_connect(url)
        last = None
        for _ in range(6):
            await x.send_json({"action":"join","room_type":"private","room_id":"p","username":"x","pin":"abcdef"})
            last = await recv(x,"error")
        check("brute force PIN -> IP diblokir", last and "Terlalu banyak" in last["message"])

        await a.send_json({"action":"join","room_type":"group","room_id":"z","username":"q","pin":pin})
        e = await recv(a,"error")
        check("sudah di room tidak bisa join lagi", e is not None)

        r = await s.get(f"http://127.0.0.1:{srv.port}/audit")
        log = await r.json()
        evs = {x["event"] for x in log}
        check("audit log mencatat kejadian", {"JOIN_OK","PIN_FAILED","JOIN_BLOCKED","LOCK_REJECTED","NOT_HOST"} <= evs)

        # ephemeral
        for w in (a,b2,c,x,bad): await w.close()
        await asyncio.sleep(0.3)
        check("room kosong terhapus dari memori", server.rooms["group"]=={} and server.meta=={})
    await srv.close()
    print(f"\n{passed} lulus, {failed} gagal")
asyncio.run(main())