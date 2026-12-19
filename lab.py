"""Run from the project root with CPython and OpenSSL 3.5+."""
import json
import os
import socket
import ssl
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

CLASSIC, HYBRID = "X25519", "X25519MLKEM768"
GROUPS = {29: CLASSIC, 4588: HYBRID}
CIPHER = "TLS_AES_256_GCM_SHA384"
REQUEST = b"GET /proof HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
BODY = b"two hops, one response\n"
RESPONSE = (b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: "
            + str(len(BODY)).encode() + b"\r\n\r\n" + BODY)


def require(ok, message):
    if not ok:
        raise ValueError(message)


class Reader:
    def __init__(self, data):
        self.data = data

    def take(self, size):
        require(len(self.data) >= size, "truncated Hello")
        result, self.data = self.data[:size], self.data[size:]
        return result

    def number(self, size=2):
        return int.from_bytes(self.take(size), "big")

    def vector(self, size=2):
        return self.take(self.number(size))

    def end(self):
        require(not self.data, "trailing data")


def decode(data, client):
    frame = Reader(data)
    require(frame.number(1) == (1 if client else 2), "wrong message")
    hello = Reader(frame.vector(3))
    frame.end()
    hello.take(34)  # legacy_version and random
    hello.vector(1)  # session ID
    if client:
        hello.vector()
        hello.vector(1)
    else:
        hello.take(3)  # cipher suite and compression
    extensions = Reader(hello.vector())
    hello.end()
    shares = {}
    while extensions.data:
        kind, payload = extensions.number(), Reader(extensions.vector())
        if kind != 51:
            continue
        require(not shares, "duplicate key_share")
        entries = Reader(payload.vector()) if client else payload
        while entries.data:
            group = GROUPS[entries.number()]
            require(group not in shares, "duplicate group")
            shares[group] = len(entries.vector())
        payload.end()
    require(client and shares or len(shares) == 1, "missing or unexpected shares")
    return shares


def setup(root):
    subprocess.run(["cc", "-Wall", "-Wextra", "-O2", "client.c", "-o",
                    root / "client", "-lssl", "-lcrypto"], check=True)

    def openssl(args):
        subprocess.run(["openssl", *args.split()], cwd=root, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

    openssl("req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc "
            "-keyout ca.key -out ca.pem -days 1 -subj /CN=LabCA "
            "-addext basicConstraints=critical,CA:TRUE")
    openssl("req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -noenc "
            "-keyout leaf.key -out leaf.csr -subj /CN=localhost")
    (root / "ext").write_text("subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n"
                              "basicConstraints=critical,CA:FALSE\n")
    openssl("x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -days 1 "
            "-extfile ext -out leaf.pem")


def fetch(root, port, group, request, host="localhost"):
    result = subprocess.run([root / "client", str(port), group, root / "ca.pem", host],
                            input=request, capture_output=True, timeout=12, check=True)
    header, response = result.stdout.split(b"\n", 1)
    selected, cipher, version = header.decode().split(" ", 2)
    require(selected.upper() == group and cipher == CIPHER, header)
    require(response == RESPONSE, "HTTP mismatch")
    return response, version


def serve(root, listener, upstream=None):
    messages = []

    def observe(conn, direction, version, content, kind, data):
        if content == 22 and kind in (1, 2):
            messages.append((int(kind), len(data), decode(data, kind == 1)))

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(root / "leaf.pem", root / "leaf.key")
    ctx._msg_callback = observe
    ctx.num_tickets = 0
    raw, _ = listener.accept()
    raw.settimeout(10)
    with raw, ctx.wrap_socket(raw, server_side=True) as conn:
        require(conn.cipher()[0] == CIPHER, "server cipher mismatch")
        request = conn.recv(4096)
        while request and b"\r\n\r\n" not in request:
            chunk = conn.recv(4096)
            require(chunk and len(request) < 4096, "invalid request")
            request += chunk
        require(request == REQUEST, "unexpected request")
        body = fetch(root, *upstream, request)[0] if upstream else RESPONSE
        conn.sendall(body)
        conn.unwrap().close()
    (a, ch, offered), (b, sh, chosen) = messages
    require((a, b) == (1, 2), "expected one Hello pair")
    selected, = chosen
    return dict(selected=selected, offeredBytes=offered, serverShareBytes=chosen[selected],
                clientHelloBytes=ch, serverHelloBytes=sh)


def listener():
    sock = socket.create_server(("127.0.0.1", 0))
    sock.settimeout(10)
    return sock


def sample(root, group):
    with listener() as origin, listener() as edge, ThreadPoolExecutor(2) as pool:
        back = pool.submit(serve, root, origin)
        front = pool.submit(serve, root, edge, (origin.getsockname()[1], group))
        _, version = fetch(root, edge.getsockname()[1], HYBRID, REQUEST)
        row = dict(front=front.result(), origin=back.result())
    for hop, expected in [(row["front"], HYBRID), (row["origin"], group)]:
        sizes = (1216, 1120) if expected == HYBRID else (32, 32)
        require(hop["selected"] == expected and hop["offeredBytes"] == {expected: sizes[0]}
                and hop["serverShareBytes"] == sizes[1], "unexpected key share")
    return row, version


def main():
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        setup(root)
        cases = {}
        for group in (CLASSIC, HYBRID):
            rows = []
            for _ in range(5):
                row, version = sample(root, group)
                rows.append(row)
            require(all(r == rows[0] for r in rows), "Hello measurements varied")
            cases[group] = rows
            print(group, "5/5 verified", row["origin"])
        require(cases[CLASSIC][0]["front"] == cases[HYBRID][0]["front"], "front changed")
        report = dict(client=version, server=ssl.OPENSSL_VERSION, cipher=CIPHER,
                      tls="TLS 1.3", status=200, payload=BODY.decode(), cases=cases)
    path = Path("docs/results.json")
    path.write_text(json.dumps(report, indent=2) + "\n")
    path.chmod(0o644)
    print(version, "→", ssl.OPENSSL_VERSION)


if __name__ == "__main__":
    main()
