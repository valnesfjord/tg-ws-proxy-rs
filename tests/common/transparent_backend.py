"""Local MTProto probe responder and Worker fixture for the Linux namespace test."""

import base64
import hashlib
import pathlib
import socket
import socketserver
import struct
import subprocess
import sys
import threading
import time


def read_exact(reader, n):
    data = reader.read(n)
    if len(data) != n:
        raise EOFError
    return data


def crypt(init, data, reply=False):
    key_iv = init[8:56]
    if reply:
        key_iv = key_iv[::-1]
    advance = 0 if reply else 64
    return subprocess.run(
        ["openssl", "enc", "-aes-256-ctr", "-K", key_iv[:32].hex(),
         "-iv", key_iv[32:].hex()],
        input=bytes(advance) + data, capture_output=True, check=True,
    ).stdout[advance:]


class Fixture(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def res_pq(request):
    assert request[24:28] == struct.pack("<I", 0xBE7E8EF1)
    body = (
        struct.pack("<I", 0x05162463) + request[28:44] + bytes(16)
        + b"\x01\x05\x00\x00" + struct.pack("<IIQ", 0x1CB5C415, 1, 1)
    )
    return struct.pack("<IQQI", 20 + len(body), 0, 1, len(body)) + body


class Telegram(socketserver.StreamRequestHandler):
    def handle(self):
        try:
            first = read_exact(self.rfile, 1)
            if first == b"\xef":
                packet = read_exact(self.rfile, 5)
                if packet == b"\x01bulk":
                    assert read_exact(self.rfile, 65536) == bytes(65536)
                    self.wfile.write(b"\x01bulk")
                    return
                assert packet == b"\x01test"
                if pathlib.Path(sys.argv[2]).exists():
                    time.sleep(8)
                else:
                    self.wfile.write(b"\x01orig")
                return
            init = first + read_exact(self.rfile, 63)
            request = crypt(init, read_exact(self.rfile, 44))
            if request[24:28] != struct.pack("<I", 0xBE7E8EF1):
                return
            self.wfile.write(crypt(init, res_pq(request), reply=True))
        except (EOFError, ConnectionError):
            pass


def ws_read(reader):
    first, second = read_exact(reader, 2)
    assert first == 0x82 and second & 0x80
    size = second & 0x7F
    if size == 126:
        size = struct.unpack("!H", read_exact(reader, 2))[0]
    elif size == 127:
        size = struct.unpack("!Q", read_exact(reader, 8))[0]
    mask = read_exact(reader, 4)
    return bytes(byte ^ mask[index % 4] for index, byte in enumerate(read_exact(reader, size)))


class Worker(socketserver.StreamRequestHandler):
    def handle(self):
        request = self.rfile.readline()
        if b"/apiws?dst=149.154.167.51&dc=2&media=0" not in request:
            return
        headers = {}
        while (line := self.rfile.readline()).strip():
            name, value = line.split(b":", 1)
            headers[name.lower()] = value.strip()
        key = headers[b"sec-websocket-key"]
        accept = base64.b64encode(hashlib.sha1(key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
        self.wfile.write(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n"
                         b"Upgrade: websocket\r\n"
                         b"Sec-WebSocket-Accept: " + accept + b"\r\n\r\n")
        init = ws_read(self.rfile)
        try:
            packet = crypt(init, ws_read(self.rfile))
        except EOFError:
            return
        if len(packet) == 44:
            reply = crypt(init, res_pq(packet), reply=True)
            for chunk in (reply[:2], reply[2:]):
                self.wfile.write(bytes([0x82, len(chunk)]) + chunk)
        else:
            assert packet == b"\x01test"
            reply = crypt(init, b"\x01work", reply=True)
            self.wfile.write(bytes([0x82, len(reply)]) + reply)


class Datagram(socketserver.BaseRequestHandler):
    def handle(self):
        data, server = self.request
        server.sendto(data, self.client_address)


class DnsRedirect(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(b"dns")


if sys.argv[1] == "worker":
    Fixture(("127.0.0.1", 80), Worker).serve_forever()
elif sys.argv[1] == "dns":
    Fixture(("0.0.0.0", 1053), DnsRedirect).serve_forever()
else:
    for ip in ("149.154.167.51", "95.161.76.100", "203.0.113.42"):
        ipv4 = Fixture((ip, 443), Telegram)
        threading.Thread(target=ipv4.serve_forever, daemon=True).start()
    udp = socketserver.ThreadingUDPServer(("149.154.167.51", 443), Datagram)
    threading.Thread(target=udp.serve_forever, daemon=True).start()
    ipv6 = type("IPv6Fixture", (Fixture,), {"address_family": socket.AF_INET6})
    ipv6(("2001:67c:4e8:f002::a", 443), Telegram).serve_forever()
