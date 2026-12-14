import argparse
import json
import socket
import sys
from mix_server import make_wire_body


def send_message(host: str, port: int, sender: str, recipient: str, body: str, raw: bool = False) -> dict:
    wire_body = body if raw else make_wire_body(body, is_real=True)
    payload = {
        "type": "send",
        "from": sender,
        "to": recipient,
        "body": wire_body,
    }

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.connect((host, port))
            sock.sendall((json.dumps(payload) + "\n").encode("utf-8"))

            data = b""
            while b"\n" not in data:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk

        if not data:
            print(f"[{sender}] Erro: ligação fechada sem resposta.", file=sys.stderr)
            return {"type": "error", "reason": "empty response"}

        response = json.loads(data.split(b"\n")[0].decode("utf-8"))
        if response.get("type") == "ok":
            print(f"[{sender}] Mensagem enviada para '{recipient}' -> Resposta: OK")
        else:
            print(f"[{sender}] Erro do servidor: {response}", file=sys.stderr)
        return response

    except OSError as exc:
        print(f"[{sender}] Falha na ligação a {host}:{port}: {exc}", file=sys.stderr)
        return {"type": "error", "reason": str(exc)}


def main() -> None:
    parser = argparse.ArgumentParser(description="Threshold Mix Client")
    parser.add_argument("--host", default="127.0.0.1", help="Endereço do Mix ou Proxy (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=9000, help="Porta do Mix ou Proxy (default: 9000)")
    parser.add_argument("--name", required=True, help="Nome do remetente")
    parser.add_argument(
        "--send",
        nargs=2,
        metavar=("RECIPIENT", "MESSAGE"),
        required=True,
        help="Destinatário e corpo da mensagem",
    )
    parser.add_argument("--raw", action="store_true", help="Enviar corpo em texto limpo sem HMAC/padding")
    args = parser.parse_args()

    recipient, message = args.send
    send_message(args.host, args.port, args.name, recipient, message, args.raw)


if __name__ == "__main__":
    main()