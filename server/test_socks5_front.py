#!/usr/bin/env python3
"""
Tests for the lab SOCKS5 front proxy (server/socks5_front.py).

Why this proxy exists: mitmproxy's SOCKS5 mode only implements TCP CONNECT,
but tun2socks (the vpn-lab tunnel engine) also relays the victim app's DNS
traffic as SOCKS5 UDP ASSOCIATE. mitmproxy rejects every UDP ASSOCIATE, so
DNS through the tunnel never resolves and scenarios like BASELINE fail. The
front proxy adds the missing piece:

  - CONNECT      chained to the mitmproxy SOCKS5 listener (upstream), so all
                 addon manipulations keep working;
  - UDP ASSOCIATE relayed directly per RFC 1928 (lab DNS and UDP traffic).

These tests run the front proxy against a stub upstream SOCKS5 server (which
relays CONNECT like mitmproxy does) plus TCP/UDP echo servers on loopback —
no mitmproxy dependency.

Run:  python3 server/test_socks5_front.py
"""

from __future__ import annotations

import socket
import struct
import threading
import time
import unittest

import socks5_front

REPLY_LEN = 10  # VER REP RSV ATYP BND.ADDR(4) BND.PORT(2)


def read_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"EOF after {len(buf)}/{n} bytes")
        buf.extend(chunk)
    return bytes(buf)


def socks5_greeting(sock: socket.socket) -> None:
    """No-auth method negotiation."""
    sock.sendall(b"\x05\x01\x00")
    method = read_exact(sock, 2)
    assert method == b"\x05\x00", f"bad method reply {method!r}"


def serve_greeting(sock: socket.socket) -> None:
    """Server side of the no-auth method negotiation (used by the stub)."""
    greeting = read_exact(sock, 2)
    assert greeting[0] == 5, f"bad version {greeting[0]}"
    read_exact(sock, greeting[1])
    sock.sendall(b"\x05\x00")


def connect_request(host: str, port: int, cmd: int = 1) -> bytes:
    """SOCKS5 request with an IPv4 address (ATYP 1)."""
    return struct.pack("!BBBB4sH", 5, cmd, 0, 1, socket.inet_aton(host), port)


def udp_datagram(host: str, port: int, payload: bytes) -> bytes:
    """RFC 1928 UDP relay header: RSV(2) FRAG(1) ATYP(1) ADDR(4) PORT(2)."""
    return b"\x00\x00\x00" + struct.pack("!B4sH", 1, socket.inet_aton(host), port) + payload


def parse_udp_datagram(data: bytes) -> tuple[str, int, bytes]:
    rsv, frag, atyp = data[0], data[2], data[3]
    assert rsv == 0 and frag == 0, f"unexpected RSV/FRAG {(rsv, frag)}"
    if atyp == 1:
        addr = socket.inet_ntoa(data[4:8])
        port = struct.unpack("!H", data[8:10])[0]
        return addr, port, data[10:]
    raise AssertionError(f"unsupported ATYP {atyp}")


class StubUpstream:
    """
    A minimal SOCKS5 server that mimics what the front proxy needs from
    mitmproxy: accepts CONNECT, dials the target, relays bytes; replies
    REP=0x05 (connection refused) when the target is unreachable.
    """

    def __init__(self) -> None:
        self.server = socket.create_server(("127.0.0.1", 0))
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()
        self.port = self.server.getsockname()[1]

    def _serve(self) -> None:
        while True:
            try:
                client, _ = self.server.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(client,), daemon=True).start()

    def _handle(self, client: socket.socket) -> None:
        try:
            serve_greeting(client)
            header = read_exact(client, 4)
            assert header[3] == 1, "stub upstream only understands IPv4 CONNECT"
            addr = read_exact(client, 4 + 2)
            host = socket.inet_ntoa(addr[:4])
            port = struct.unpack("!H", addr[4:6])[0]
            try:
                upstream = socket.create_connection((host, port), timeout=3)
            except OSError:
                client.sendall(struct.pack("!BBBBIH", 5, 5, 0, 1, 0, 0))
                return
            client.sendall(struct.pack("!BBBBIH", 5, 0, 0, 1, 0, 0))
            socks5_front.pump(client, upstream)
        except (OSError, EOFError, AssertionError):
            pass
        finally:
            try:
                client.close()
            except OSError:
                pass

    def stop(self) -> None:
        self.server.close()


class TcpEcho:
    def __init__(self) -> None:
        self.server = socket.create_server(("127.0.0.1", 0))
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()
        self.port = self.server.getsockname()[1]

    def _serve(self) -> None:
        while True:
            try:
                client, _ = self.server.accept()
            except OSError:
                return
            threading.Thread(target=self._echo, args=(client,), daemon=True).start()

    @staticmethod
    def _echo(client: socket.socket) -> None:
        try:
            while True:
                data = client.recv(4096)
                if not data:
                    break
                client.sendall(data)
        except OSError:
            pass
        finally:
            try:
                client.close()
            except OSError:
                pass

    def stop(self) -> None:
        self.server.close()


class UdpEcho:
    """Echoes datagrams verbatim; records the last payload for assertions."""

    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.2)
        self.received: bytes | None = None
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()
        self.port = self.sock.getsockname()[1]

    def _serve(self) -> None:
        while True:
            try:
                data, peer = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                return
            self.received = data
            self.sock.sendto(data, peer)

    def stop(self) -> None:
        self.sock.close()


class FrontProxyTest(unittest.TestCase):
    def setUp(self) -> None:
        self.upstream = StubUpstream()
        self.front = socks5_front.FrontProxy("127.0.0.1", 0, ("127.0.0.1", self.upstream.port))
        self.front.start()

    def tearDown(self) -> None:
        self.front.stop()
        self.upstream.stop()

    # ---- CONNECT (chained to the upstream) --------------------------------

    def test_connect_chains_to_upstream_and_relays(self) -> None:
        echo = TcpEcho()
        try:
            with socket.create_connection(("127.0.0.1", self.front.port), timeout=3) as client:
                client.settimeout(3)
                socks5_greeting(client)
                client.sendall(connect_request("127.0.0.1", echo.port))
                reply = read_exact(client, REPLY_LEN)
                self.assertEqual(5, reply[0])
                self.assertEqual(0, reply[1], f"CONNECT through front proxy failed: {reply!r}")
                client.sendall(b"ping-through-front")
                self.assertEqual(b"ping-through-front", read_exact(client, 18))
        finally:
            echo.stop()

    def test_upstream_dial_failure_is_forwarded(self) -> None:
        with socket.create_connection(("127.0.0.1", self.front.port), timeout=3) as client:
            client.settimeout(3)
            socks5_greeting(client)
            client.sendall(connect_request("127.0.0.1", 1))  # closed port
            reply = read_exact(client, REPLY_LEN)
            self.assertEqual(5, reply[0])
            self.assertEqual(5, reply[1], f"expected forwarded failure REP, got {reply!r}")

    def test_unsupported_command_gets_error_reply(self) -> None:
        with socket.create_connection(("127.0.0.1", self.front.port), timeout=3) as client:
            client.settimeout(3)
            socks5_greeting(client)
            client.sendall(connect_request("127.0.0.1", 80, cmd=2))  # BIND unsupported
            reply = read_exact(client, REPLY_LEN)
            self.assertEqual(5, reply[0])
            self.assertEqual(7, reply[1], f"expected REP=7 (cmd not supported), got {reply!r}")

    # ---- UDP ASSOCIATE (the DNS fix) --------------------------------------

    def test_udp_associate_relays_datagrams_and_replies(self) -> None:
        echo = UdpEcho()
        try:
            with socket.create_connection(("127.0.0.1", self.front.port), timeout=3) as client:
                client.settimeout(3)
                socks5_greeting(client)
                client.sendall(connect_request("0.0.0.0", 0, cmd=3))  # UDP ASSOCIATE
                reply = read_exact(client, REPLY_LEN)
                self.assertEqual(5, reply[0])
                self.assertEqual(0, reply[1], f"UDP ASSOCIATE rejected: {reply!r}")
                bnd_port = struct.unpack("!H", reply[8:10])[0]

                udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                try:
                    udp.settimeout(3)
                    udp.sendto(udp_datagram("127.0.0.1", echo.port, b"dns-payload"),
                               ("127.0.0.1", bnd_port))
                    # The echo server must have received the bare payload...
                    deadline = 3.0
                    while echo.received is None and deadline > 0:
                        time.sleep(0.05)
                        deadline -= 0.05
                    self.assertEqual(b"dns-payload", echo.received)
                    # ...and the wrapped reply must come back to us.
                    data, _ = udp.recvfrom(65535)
                    addr, port, payload = parse_udp_datagram(data)
                    self.assertEqual("127.0.0.1", addr)
                    self.assertEqual(echo.port, port)
                    self.assertEqual(b"dns-payload", payload)
                finally:
                    udp.close()
        finally:
            echo.stop()

    def test_fragmented_datagrams_are_dropped(self) -> None:
        echo = UdpEcho()
        try:
            with socket.create_connection(("127.0.0.1", self.front.port), timeout=3) as client:
                client.settimeout(3)
                socks5_greeting(client)
                client.sendall(connect_request("0.0.0.0", 0, cmd=3))
                reply = read_exact(client, REPLY_LEN)
                bnd_port = struct.unpack("!H", reply[8:10])[0]

                udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                try:
                    udp.settimeout(1)
                    fragged = b"\x00\x00\x01" + udp_datagram("127.0.0.1", echo.port, b"frag")[3:]
                    udp.sendto(fragged, ("127.0.0.1", bnd_port))
                    time.sleep(0.3)
                    self.assertIsNone(echo.received, "fragmented datagram must be dropped")
                finally:
                    udp.close()
        finally:
            echo.stop()


if __name__ == "__main__":
    unittest.main(verbosity=2)
