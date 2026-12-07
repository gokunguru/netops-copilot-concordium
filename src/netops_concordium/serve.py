"""Agent side: answers a client's challenge with the agent key, and nothing else.

POST /challenge {"challenge": "<badge>:<hex nonce>"} -> {"signature": "<hex>"}

The challenge format is checked before signing, and challenge_bytes() prefixes it, so this
endpoint cannot be used to sign a CIS-8 proof or any other message.
"""

import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from netops_concordium.identity import AgentKey

CHALLENGE = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{8,64}:[0-9a-f]{32}$")  # base58 badge : 16-byte hex
MAX_BODY = 1024


def make_handler(key: AgentKey, log=print):
    class Handler(BaseHTTPRequestHandler):
        def _reply(self, status: int, body: dict) -> None:
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            if self.path != "/challenge":
                return self._reply(404, {"error": "not found"})
            length = int(self.headers.get("content-length") or 0)
            if length <= 0 or length > MAX_BODY:
                return self._reply(400, {"error": "bad request"})
            try:
                challenge = json.loads(self.rfile.read(length))["challenge"]
            except (ValueError, KeyError, TypeError):
                return self._reply(400, {"error": "bad request"})
            if not isinstance(challenge, str) or not CHALLENGE.match(challenge):
                return self._reply(400, {"error": "not a challenge"})
            log(f"challenge from {self.client_address[0]}: {challenge}")
            return self._reply(200, {"signature": key.sign_challenge(challenge)})

        def log_message(self, *args):  # quiet default access log
            pass

    return Handler


def serve(key: AgentKey, host: str = "127.0.0.1", port: int = 8731) -> None:
    server = ThreadingHTTPServer((host, port), make_handler(key))
    print(f"NetOps Copilot answering challenges on http://{host}:{port} "
          f"(key {key.compressed_public_key_hex[:14]}…). Ctrl-C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
