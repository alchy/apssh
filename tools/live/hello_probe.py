"""Zkouska ziveho relay: nove (neregistrovane) zarizeni otevre ridici spojeni a posle hello.

Pouziti:  python hello_probe.py <jmeno relay> [realm]
Potrebuje balicek `ithaca.ap` z ithaca-lib (python/ithaca/ap + prelozena knihovna) a aiohttp.
Nic neuklada; klice zarizeni jsou jednorazove. Adresa relay se zadava na radce, do repa nepatri.
"""
import asyncio, base64, sys, time
import aiohttp
from ithaca import ap
import ithaca.ap.core


async def main(host: str, realm: str) -> int:
    now_ms = lambda: int(time.time() * 1000)
    async with aiohttp.ClientSession() as http:
        async with http.get(f"https://{host}/ap/v1/compat", params={"client_version": "0.1.0"}) as r:
            compat = await r.json()
        print("compat:", {k: v for k, v in compat.items() if k != "service_key"})
        keys = ap.core.DeviceKeys.generate()
        info = {"device_name": "zkouska-hello", "device_class": "computer", "role": "client",
                "os_account": "zkouska", "os_version": "zkouska", "ap_version": "0.1.0"}
        config = {"service_key": base64.b64decode(compat["service_key"]), "realm": realm,
                  "device_info": info, "account": None}
        started = time.perf_counter()
        async with http.ws_connect(f"https://{host}/ap/v1/control") as ws:
            client = ap.core.ControlClient(config, keys, now_ms())
            names = []
            for _ in range(20):
                data = client.take_output()
                if data:
                    await ws.send_bytes(data)
                for event in client.take_events():
                    names.append(event["event"])
                    print("udalost:", event["event"], {k: event[k] for k in ("state", "pending") if k in event})
                for line in client.take_log():
                    print("log:", line.get("message", line))
                if "hello_completed" in names or client.state()["state"] == "closed":
                    break
                try:
                    message = await ws.receive(timeout=5)
                except asyncio.TimeoutError:
                    print("zadna odpoved do 5 s"); break
                if message.type != aiohttp.WSMsgType.BINARY:
                    print("spojeni skoncilo:", message.type, ws.close_code); break
                client.receive(message.data, now_ms())
            print("stav:", client.state().get("state"), "| cas: %.0f ms" % ((time.perf_counter() - started) * 1000))
            return 0 if "hello_completed" in names else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else "test")))
