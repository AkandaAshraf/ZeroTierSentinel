"""A stand-in for "some other program listening on the dashboard's port".

It answers every request the way it is told to and keeps every byte it was
sent, so a test can show what a client did and did not hand over. Used by
test_web_server.py (the Python clients) and test_handshake_scripts.py (the
PowerShell ones).
"""
import socket
import threading
import time

from ztmon import web

KEY = "live-server-test-key-" + "q" * 30


class Stranger:
    """Listens on a loopback port, answers every request the same way, and
    keeps everything it received."""

    def __init__(self, respond):
        self.respond = respond              # request bytes -> reply bytes (b"" to say nothing)
        self.received: list[bytes] = []
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                conn.settimeout(1.5)
                data = b""
                try:
                    while b"\r\n\r\n" not in data:
                        chunk = conn.recv(65536)
                        if not chunk:
                            break
                        data += chunk
                    # give a client that would send a body the chance to
                    conn.settimeout(0.2)
                    try:
                        if data:
                            data += conn.recv(65536)
                    except OSError:
                        pass
                    # a connection that says nothing (a port probe) gets nothing
                    reply = self.respond(data) if data else None
                    if reply:
                        conn.sendall(reply)
                    elif reply is not None:
                        time.sleep(1.0)         # asked, and staying silent
                except OSError:
                    pass
                self.received.append(data)

    def wait_for(self, count: int) -> None:
        deadline = time.time() + 5
        while len(self.received) < count and time.time() < deadline:
            time.sleep(0.05)
        assert len(self.received) >= count, "the stand-in was not asked"

    @property
    def everything(self) -> bytes:
        return b"\n".join(self.received)

    def close(self):
        self.sock.close()


def http(status: str, body: str) -> bytes:
    return (f"HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {len(body)}\r\n"
            f"Connection: close\r\n\r\n{body}").encode()


def nonce_of(request: bytes) -> str:
    return request.split(b"/hello?n=", 1)[1].split(b" ", 1)[0].decode()


# Ways a program on the port might answer the challenge. None holds the key.
IMPOSTORS = {
    "a fixed answer": lambda req: http("200 OK", "0" * 64),
    "the nonce echoed back": lambda req: http("200 OK", nonce_of(req).ljust(64, "0")),
    "a hash without the key": lambda req: http("200 OK", web.hello_answer("", 0, nonce_of(req))),
    "the right key for another port": lambda req: http("200 OK", web.hello_answer(KEY, 5056, nonce_of(req))),
    "another key": lambda req: http("200 OK", web.hello_answer("z" * 43, 0, nonce_of(req))),
    "an empty page": lambda req: http("200 OK", ""),
    "a login page": lambda req: http("200 OK", "<html>please send your key</html>"),
    "a refusal": lambda req: http("401 Unauthorized", "locked"),
    "a redirect": lambda req: (b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:9/\r\n"
                              b"Content-Length: 0\r\nConnection: close\r\n\r\n"),
    "not http": lambda req: b"\x00\x01\x02 hello\r\n",
    "silence": lambda req: b"",
}


def assert_nothing_secret_reached(listener: Stranger, *more: bytes) -> None:
    seen = listener.everything
    assert KEY.encode() not in seen
    lowered = seen.lower()
    assert b"x-zts-key" not in lowered and b"cookie" not in lowered and b"?t=" not in lowered
    assert b"authorization" not in lowered
    for secret in more:
        assert secret not in seen
    # all it ever got was the question (or a bare connection that said nothing)
    for request in listener.received:
        assert request == b"" or request.startswith(b"GET /hello?n="), request[:80]
