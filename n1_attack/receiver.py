"""
receiver.py — Batch Receiver
=============================
Connects to the mix, waits for the next batch to fire, and prints any
verified real messages addressed to the given recipient name (silently
discarding unauthenticated mix cover traffic).

Usage:
    python receiver.py --name bob
    python receiver.py --name bob --show-all   # print the full batch
    python receiver.py --name bob --host 127.0.0.1 --port 9000
"""

import argparse
import json
import socket
import sys
from mix_server import verify_wire_body


def receive(host: str, port: int, name: str, show_all: bool) -> None:
    print(f"[{name}] Waiting for next batch from mix at {host}:{port}…")

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((host, port))
    sock.sendall((json.dumps({"type": "recv", "recipient": name}) + "\n").encode())

    data = b""
    while b"\n" not in data:
        chunk = sock.recv(65536)
        if not chunk:
            print(f"[{name}] Connection closed before batch arrived.", file=sys.stderr)
            return
        data += chunk
    sock.close()

    response = json.loads(data.split(b"\n")[0].decode())
    if response.get("type") != "batch":
        print(f"[{name}] Unexpected response: {response}", file=sys.stderr)
        return

    messages = response["messages"]
    decoded = [(msg, *verify_wire_body(msg.get("body", ""))) for msg in messages]
    mine = [(msg, pt) for (msg, valid, pt) in decoded if valid and msg.get("to") == name]

    print(
        f"[{name}] Batch arrived — {len(messages)} messages total, "
        f"{len(mine)} verified real message(s) addressed to you.\n"
    )

    for msg, valid, plaintext in decoded:
        is_mine = valid and msg.get("to") == name
        if show_all or is_mine:
            if is_mine:
                tag = "→ YOU  "
            elif not valid:
                tag = "[DUMMY]"
            else:
                tag = "       "
            shown_body = plaintext if valid else "<unauthenticated mix cover traffic>"
            print(f"  {tag}  from={msg['from']!r:10s}  to={msg['to']!r:10s}  body={shown_body!r}")

    if not mine:
        print(f"  (no verified messages addressed to {name!r} in this batch)")


def main() -> None:
    parser = argparse.ArgumentParser(description="Mix batch receiver")
    parser.add_argument("--name", required=True, help="Your recipient pseudonym")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9000)
    parser.add_argument(
        "--show-all",
        action="store_true",
        help="Print all messages in the batch, not just yours",
    )
    args = parser.parse_args()
    receive(args.host, args.port, args.name, args.show_all)


if __name__ == "__main__":
    main()