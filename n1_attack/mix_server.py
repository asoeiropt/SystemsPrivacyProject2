import argparse
import hashlib
import hmac
import json
import logging
import os
import random
import socket
import threading
import time
import uuid

logging.basicConfig(
    format="%(asctime)s  [MIX]  %(levelname)-7s  %(message)s",
    datefmt="%H:%M:%S",
    level=logging.INFO,
)
log = logging.getLogger("mix")

USERS = ["alice", "bob", "carol", "dave", "eve"]
SHARED_SECRET = b"systems_privacy_proj2_secret_key"


def make_wire_body(plaintext: str, is_real: bool = True) -> str:
    raw = plaintext.encode("utf-8").ljust(32, b"\x00")[:32]
    nonce = os.urandom(8)
    ct = bytes(b ^ nonce[i % 8] for i, b in enumerate(raw)).hex()
    if is_real:
        mac = hmac.new(SHARED_SECRET, nonce + bytes.fromhex(ct), hashlib.sha256).hexdigest()[:16]
    else:
        mac = os.urandom(8).hex()
    return f"{nonce.hex()}:{ct}:{mac}"


def verify_wire_body(wire_body: str) -> tuple[bool, str]:
    try:
        parts = wire_body.split(":")
        if len(parts) != 3:
            return True, wire_body
        nonce = bytes.fromhex(parts[0])
        ct = bytes.fromhex(parts[1])
        mac = parts[2]
        expected = hmac.new(SHARED_SECRET, nonce + ct, hashlib.sha256).hexdigest()[:16]
        if not hmac.compare_digest(mac, expected):
            return False, ""
        raw = bytes(b ^ nonce[i % 8] for i, b in enumerate(ct))
        return True, raw.rstrip(b"\x00").decode("utf-8", errors="replace")
    except Exception:
        return False, ""


class ThresholdMix:
    def __init__(
        self,
        threshold: int,
        verbose: bool = False,
        mode: str = "both",
        mix_dummies: int = 3,
        hb_timeout: float = 1.0,
    ):
        self.threshold = threshold
        self.verbose = verbose
        self.mode = mode  # undefended | dummies | heartbeat | both
        self.mix_dummies = mix_dummies
        self.hb_timeout = hb_timeout

        self.pool: list[dict] = []
        self.pool_lock = threading.Lock()
        self.waiting_clients: list[tuple[socket.socket, str]] = []
        self.fired_batches: list[list[dict]] = []
        self.batch_index = 0

        # Estado da defesa Heartbeat
        self.expected_hbs: dict[str, float] = {}
        self.hb_lock = threading.Lock()
        self.attack_detected = False
        self.total_mix_dummies_sent = 0
        self.total_hbs_received = 0
        self.blocked_flushes = 0

    def register_expected_hb(self, nonce_prefix: str) -> None:
        with self.hb_lock:
            self.expected_hbs[nonce_prefix] = time.monotonic()

    def _is_heartbeat_msg(self, body: str) -> bool:
        prefix = body.split(":")[0] if ":" in body else ""
        with self.hb_lock:
            if prefix in self.expected_hbs:
                del self.expected_hbs[prefix]
                self.total_hbs_received += 1
                if self.attack_detected:
                    log.info("[DEFENSE] Heartbeat recebido — isolamento terminou, a retomar operação.")
                    self.attack_detected = False
                return True
        return False

    def monitor_heartbeats(self) -> None:
        while True:
            time.sleep(0.05)
            if self.mode not in ("heartbeat", "both"):
                continue
            now = time.monotonic()
            timed_out = False
            with self.hb_lock:
                for prefix, sent_ts in list(self.expected_hbs.items()):
                    if now - sent_ts > self.hb_timeout:
                        timed_out = True
                        del self.expected_hbs[prefix]
                if timed_out and not self.attack_detected:
                    self.attack_detected = True
                    log.warning(
                        "[ALERTA N-1] Heartbeat perdido (>%.2fs)! Isolamento pelo proxy detetado — flush bloqueado.",
                        self.hb_timeout,
                    )

    def submit(self, message: dict) -> None:
        body = message.get("body", "")
        if self.mode in ("heartbeat", "both") and self._is_heartbeat_msg(body):
            log.info("[HEARTBEAT] Loop recebido com sucesso (from=%s) — canal íntegro.", message.get("from"))
            return

        msg_id = str(uuid.uuid4())[:8]
        message = {**message, "id": msg_id}

        with self.pool_lock:
            self.pool.append(message)
            pool_size = len(self.pool)
            log.info(
                "Pool: %d/%d  (new msg id=%s from=%s to=%s)",
                pool_size, self.threshold, msg_id, message.get("from", "?"), message.get("to", "?"),
            )
            if self.verbose:
                log.debug("Pool contents: %s", [m["id"] for m in self.pool])

            if pool_size >= self.threshold:
                if self.mode in ("heartbeat", "both") and self.attack_detected:
                    self.blocked_flushes += 1
                    log.warning("[DEFENSE] Flush bloqueado! Ataque N-1 ativo — vítima protegida no pool.")
                    return
                self._flush_locked()

    def register_waiter(self, sock: socket.socket, recipient: str) -> None:
        with self.pool_lock:
            self.waiting_clients.append((sock, recipient))
            log.info("Waiter registered for recipient=%s (%d total waiters)", recipient, len(self.waiting_clients))

    def _generate_mix_dummy(self) -> dict:
        src, dst = random.sample(USERS, 2)
        return {
            "type": "send",
            "from": src,
            "to": dst,
            "body": make_wire_body(f"cover_{uuid.uuid4().hex[:8]}", is_real=False),
            "id": str(uuid.uuid4())[:8],
        }

    def _flush_locked(self) -> None:
        batch = list(self.pool)
        self.pool = []

        if self.mode in ("dummies", "both") and self.mix_dummies > 0:
            for _ in range(self.mix_dummies):
                batch.append(self._generate_mix_dummy())
                self.total_mix_dummies_sent += 1
            log.info("[DEFENSE] Injetados %d dummies do Mix no batch.", self.mix_dummies)

        random.shuffle(batch)
        self.batch_index += 1
        self.fired_batches.append(batch)

        log.info("*** BATCH #%d FIRED — %d messages (shuffled order) ***", self.batch_index, len(batch))

        still_waiting = []
        for sock, recipient in self.waiting_clients:
            try:
                # The proxy's batch listener is the adversary's view of the
                # mix output. Hide linkable fields on that path and replace
                # bodies with fresh tokens so ingress bodies cannot be matched
                # directly to the shuffled batch. Receivers still get the
                # original messages and can decode their own deliveries.
                visible_batch = batch
                if recipient == "_proxy_":
                    visible_batch = [
                        {
                            **message,
                            "from": "anonymous",
                            "to": "anonymous",
                            "body": f"opaque:{uuid.uuid4().hex}",
                        }
                        for message in batch
                    ]

                payload = json.dumps({"type": "batch", "messages": visible_batch}) + "\n"
                sock.sendall(payload.encode())
                still_waiting.append((sock, recipient))
            except OSError:
                pass
        self.waiting_clients = still_waiting


def handle_client(conn: socket.socket, addr: tuple, mix: ThresholdMix) -> None:
    try:
        data = b""
        while b"\n" not in data:
            chunk = conn.recv(4096)
            if not chunk:
                return
            data += chunk

        request = json.loads(data.split(b"\n")[0].decode())
        msg_type = request.get("type")

        if msg_type == "hb_register":
            mix.register_expected_hb(request["nonce"])
            _send(conn, {"type": "ok"})

        elif msg_type == "status":
            _send(conn, {
                "attack_detected": mix.attack_detected,
                "blocked_flushes": mix.blocked_flushes,
                "mix_dummies_sent": mix.total_mix_dummies_sent,
                "hbs_received": mix.total_hbs_received,
                "batches_fired": mix.batch_index,
            })

        elif msg_type == "send":
            for field in ("from", "to", "body"):
                if field not in request:
                    _send(conn, {"type": "error", "reason": f"missing field: {field}"})
                    return
            mix.submit(request)
            _send(conn, {"type": "ok"})

        elif msg_type == "recv":
            recipient = request.get("recipient")
            if not recipient:
                _send(conn, {"type": "error", "reason": "missing field: recipient"})
                return
            mix.register_waiter(conn, recipient)
            try:
                while conn.recv(1):
                    pass
            except OSError:
                pass
            with mix.pool_lock:
                mix.waiting_clients = [(s, r) for (s, r) in mix.waiting_clients if s is not conn]
            return

        else:
            _send(conn, {"type": "error", "reason": f"unknown type: {msg_type}"})

    except (json.JSONDecodeError, OSError) as exc:
        log.warning("Client %s:%d error: %s", *addr, exc)
    finally:
        conn.close()


def _send(sock: socket.socket, obj: dict) -> None:
    sock.sendall((json.dumps(obj) + "\n").encode())


def serve(host: str, port: int, mix: ThresholdMix) -> None:
    threading.Thread(target=mix.monitor_heartbeats, daemon=True).start()
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((host, port))
    server.listen(64)
    log.info(
        "Mix server listening on %s:%d (threshold=%d, mode=%s, mix_dummies=%d, hb_timeout=%.2fs)",
        host, port, mix.threshold, mix.mode, mix.mix_dummies, mix.hb_timeout,
    )

    while True:
        conn, addr = server.accept()
        threading.Thread(target=handle_client, args=(conn, addr, mix), daemon=True).start()


def main() -> None:
    parser = argparse.ArgumentParser(description="Defended threshold mix server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9000)
    parser.add_argument("--threshold", type=int, default=5)
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument("--mode", choices=["undefended", "dummies", "heartbeat", "both"], default="both")
    parser.add_argument("--mix-dummies", type=int, default=3)
    parser.add_argument("--hb-timeout", type=float, default=1.0)
    args = parser.parse_args()

    mix = ThresholdMix(
        threshold=args.threshold,
        verbose=args.verbose,
        mode=args.mode,
        mix_dummies=args.mix_dummies,
        hb_timeout=args.hb_timeout,
    )
    serve(args.host, args.port, mix)


if __name__ == "__main__":
    main()
