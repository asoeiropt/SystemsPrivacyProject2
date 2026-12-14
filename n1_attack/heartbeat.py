import argparse
import json
import random
import socket
import time
from mix_server import make_wire_body, USERS


def run_heartbeat(proxy_host: str, proxy_port: int, mix_host: str, mix_port: int, interval: float, delay_jitter: float = 0.0) -> None:
    print(f"[HB-SENDER] Loop ativo a cada {interval}s via proxy {proxy_host}:{proxy_port}")
    while True:
        body = make_wire_body("heartbeat_loop", is_real=True)
        nonce_prefix = body.split(":")[0]
        src, dst = random.sample([u for u in USERS if u != "alice"], 2)

        try:
            with socket.create_connection((mix_host, mix_port), timeout=2.0) as s:
                s.sendall((json.dumps({"type": "hb_register", "nonce": nonce_prefix}) + "\n").encode())
                s.recv(1024)

            if delay_jitter > 0:
                time.sleep(random.uniform(0, delay_jitter))

            with socket.create_connection((proxy_host, proxy_port), timeout=2.0) as s:
                pkt = {"type": "send", "from": src, "to": dst, "body": body}
                s.sendall((json.dumps(pkt) + "\n").encode())
                s.recv(1024)
            print(f"[HB-SENDER] Enviado heartbeat ({src}->{dst}, nonce={nonce_prefix[:6]}...)")
        except Exception as e:
            print(f"[HB-SENDER] Erro: {e}")

        time.sleep(interval)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--proxy-host", default="127.0.0.1")
    p.add_argument("--proxy-port", type=int, default=9001)
    p.add_argument("--mix-host", default="127.0.0.1")
    p.add_argument("--mix-port", type=int, default=9000)
    p.add_argument("--interval", type=float, default=0.5)
    p.add_argument("--jitter", type=float, default=0.0)
    args = p.parse_args()
    run_heartbeat(args.proxy_host, args.proxy_port, args.mix_host, args.mix_port, args.interval, args.jitter)
