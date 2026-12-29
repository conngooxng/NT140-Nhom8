#!/usr/bin/env python3
"""
SOCKS5 front proxy for the VPN lab.

Why this exists: mitmproxy's SOCKS5 mode (--mode socks5) only implements the
TCP CONNECT command. The tunnel engine used by vpn-lab (tun2socks v2) relays
the victim app's DNS traffic as SOCKS5 UDP ASSOCIATE (RFC 1928 CMD=3), which
mitmproxy rejects ("Unsupported SOCKS5 request"), so DNS through the tunnel
never resolved and scenarios such as BASELINE failed.

This front proxy sits on the lab-visible address (10.42.0.1:1080) and splits
the job:

  - CONNECT       chained to the mitmproxy SOCKS5 listener (UPSTREAM, default
                  127.0.0.1:1080), so every addon manipulation (ad blocking,
                  injection, hijack, ...) keeps working;
  - UDP ASSOCIATE relayed directly per RFC 1928 (lab DNS and any other UDP).

Configuration via environment (mirrors tls_wrap.py):

  LISTEN_HOST  address to bind (default 0.0.0.0)
  LISTEN_PORT  port to bind (default 1080)
  UPSTREAM     "host:port" of the mitmproxy SOCKS5 listener for CONNECT
               chaining (default 127.0.0.1:1080)

UDP relay notes:
  - datagrams are relayed from the lab host itself (no chaining to mitmproxy);
  - fragmented datagrams (FRAG != 0) are dropped, as most SOCKS5 relays do;
  - datagrams from any source that is neither the associating client nor a
    previously used destination are dropped (basic source filtering).
"""

from __future__ import annotations

import os
import socket
import struct
import threading
import time

REPLY_LEN = 10  # VER REP RSV ATYP BND.ADDR(4) BND.PORT(2)
UDP_HEADER_LEN = 10  # RSV(2) FRAG(1) ATYP(1) ADDR PORT(2)

CMD_CONNECT = 1
CMD_BIND = 2
CMD_UDP_ASSOCIATE = 3

ATYP_IPV4 = 1
ATYP_DOMAIN = 3
ATYP_IPV6 = 4

REP_SUCCESS = 0
REP_GENERAL_FAILURE = 1
REP_CMD_NOT_SUPPORTED = 7

CONNECT_TIMEOUT = 10.0
PUMP_BUFFER = 64 * 1024
UDP_IDLE_POLL = 0.5


def log(message: str) -> None:
    stamp = time.strftime("%H:%M:%S")
    print(f"[{stamp}][socks5-front] {message}", flush=True)


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"closed after {len(buf)}/{n} bytes")
        buf.extend(chunk)
    return bytes(buf)


def reply_bytes(rep: int, bnd_addr: str = "0.0.0.0", bnd_port: int = 0) -> bytes:
    """Builds a SOCKS5 reply (always ATYP=1 IPv4)."""
    return struct.pack("!BBBBIH", 5, rep, 0, ATYP_IPV4,
                       struct.unpack("!I", socket.inet_aton(bnd_addr))[0], bnd_port)


def read_address(sock: socket.socket, atyp: int) -> tuple[str, int, bytes]:
    """Reads ADDR+PORT from [sock] for address type [atyp].

    Returns (host, port, raw) where [raw] holds exactly the bytes that were
    read (ADDR followed by PORT) so requests can be forwarded verbatim.
    """
    if atyp == ATYP_IPV4:
        raw = recv_exact(sock, 6)
        host = socket.inet_ntoa(raw[:4])
        port = struct.unpack("!H", raw[4:6])[0]
        return host, port, raw
    if atyp == ATYP_DOMAIN:
        n = recv_exact(sock, 1)[0]
        raw = recv_exact(sock, n + 2)
        host = raw[:n].decode("ascii", errors="replace")
        port = struct.unpack("!H", raw[n:n + 2])[0]
        return host, port, bytes([n]) + raw
    if atyp == ATYP_IPV6:
        raw = recv_exact(sock, 18)
        host = socket.inet_ntop(socket.AF_INET6, raw[:16])
        port = struct.unpack("!H", raw[16:18])[0]
        return host, port, raw
    raise ValueError(f"unsupported ATYP {atyp}")


def parse_udp_header(data: bytes) -> tuple[str, int, bytes]:
    """Parses an RFC 1928 UDP relay header: RSV(2) FRAG(1) ATYP(1) ADDR PORT.

    Returns (host, port, payload). Raises ValueError for unsupported formats
    (callers drop fragmented datagrams before parsing).
    """
    if len(data) < UDP_HEADER_LEN:
        raise ValueError("short UDP relay header")
    frag = data[2]
    if frag != 0:
        raise ValueError(f"fragmented datagram (FRAG={frag})")
    atyp = data[3]
    body = data[4:]  # bytes after the ATYP field
    if atyp == ATYP_IPV4:
        host = socket.inet_ntoa(body[:4])
        port = struct.unpack("!H", body[4:6])[0]
        return host, port, body[6:]
    if atyp == ATYP_DOMAIN:
        n = body[0]
        host = body[1:1 + n].decode("ascii", errors="replace")
        port = struct.unpack("!H", body[1 + n:1 + n + 2])[0]
        return host, port, body[1 + n + 2:]
    if atyp == ATYP_IPV6:
        host = socket.inet_ntop(socket.AF_INET6, body[:16])
        port = struct.unpack("!H", body[16:18])[0]
        return host, port, body[18:]
    raise ValueError(f"unsupported ATYP {atyp}")


def wrap_udp_header(addr: tuple[str, int], payload: bytes) -> bytes:
    """Builds the RFC 1928 UDP relay header for a reply from [addr]."""
    return struct.pack("!BBBB4sH", 0, 0, 0, ATYP_IPV4,
                       socket.inet_aton(addr[0]), addr[1]) + payload


def _copy(src: socket.socket, dst: socket.socket) -> None:
    try:
        while True:
            data = src.recv(PUMP_BUFFER)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def pump(client: socket.socket, upstream: socket.socket) -> None:
    """Relays one TCP session in both directions; half-closes on EOF."""
    threads = [
        threading.Thread(target=_copy, args=(client, upstream), daemon=True),
        threading.Thread(target=_copy, args=(upstream, client), daemon=True),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    for sock in (client, upstream):
        try:
            sock.close()
        except OSError:
            pass


class FrontProxy:
    """SOCKS5 CONNECT chaining + UDP ASSOCIATE relay on one listener."""

    def __init__(self, listen_host: str, listen_port: int,
                 upstream: tuple[str, int]) -> None:
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.upstream = upstream
        self._server: socket.socket | None = None
        self._accept_thread: threading.Thread | None = None
        self._relay_sockets: set[socket.socket] = set()
        self._relay_lock = threading.Lock()
        self._running = False

    @property
    def port(self) -> int:
        """The actually bound port (useful when started with port 0)."""
        if self._server is not None:
            return self._server.getsockname()[1]
        return self.listen_port

    def start(self) -> None:
        if self._running:
            return
        server = socket.create_server((self.listen_host, self.listen_port))
        server.listen(128)
        self._server = server
        self._running = True
        self._accept_thread = threading.Thread(
            target=self._accept_loop, args=(server,), daemon=True)
        self._accept_thread.start()
        log(f"listening on {self.listen_host}:{self.listen_port} "
            f"-> upstream {self.upstream[0]}:{self.upstream[1]}")

    def stop(self) -> None:
        self._running = False
        if self._server is not None:
            try:
                self._server.close()
            except OSError:
                pass
            self._server = None
        with self._relay_lock:
            relays = list(self._relay_sockets)
            self._relay_sockets.clear()
        for relay in relays:
            try:
                relay.close()
            except OSError:
                pass

    def _accept_loop(self, server: socket.socket) -> None:
        while self._running:
            try:
                client, peer = server.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(client, peer),
                             daemon=True).start()

    def _handle(self, client: socket.socket, peer: tuple[str, int]) -> None:
        try:
            client.settimeout(CONNECT_TIMEOUT)
            greeting = recv_exact(client, 2)
            if greeting[0] != 5:
                raise ValueError(f"not socks5 (ver={greeting[0]})")
            methods = recv_exact(client, greeting[1])
            if 0 not in methods:
                client.sendall(b"\x05\xff")
                return
            client.sendall(b"\x05\x00")

            header = recv_exact(client, 4)
            cmd = header[1]
            host, port, raw_addr = read_address(client, header[3])

            if cmd == CMD_CONNECT:
                self._chain(client, header + raw_addr, host, port)
            elif cmd == CMD_UDP_ASSOCIATE:
                self._udp_associate(client, peer)
            else:
                client.sendall(reply_bytes(REP_CMD_NOT_SUPPORTED))
                log(f"unsupported SOCKS5 cmd {cmd} from {peer[0]}:{peer[1]}")
        except (OSError, EOFError, ValueError) as exc:
            log(f"client {peer[0]}:{peer[1]} failed: {exc}")
        finally:
            try:
                client.close()
            except OSError:
                pass

    # ---- CONNECT ------------------------------------------------------------

    def _chain(self, client: socket.socket, request: bytes,
               host: str, port: int) -> None:
        """CONNECT: nested SOCKS5 CONNECT through the mitmproxy upstream."""
        try:
            upstream = socket.create_connection(self.upstream, timeout=CONNECT_TIMEOUT)
        except OSError as exc:
            log(f"upstream {self.upstream[0]}:{self.upstream[1]} unreachable: {exc}")
            client.sendall(reply_bytes(REP_GENERAL_FAILURE))
            return
        try:
            upstream.settimeout(CONNECT_TIMEOUT)
            upstream.sendall(b"\x05\x01\x00")
            method = recv_exact(upstream, 2)
            if method[1] != 0:
                raise ValueError(f"upstream rejected no-auth ({method.hex()})")
            # Forward the client's request verbatim (VER CMD RSV ATYP ADDR PORT).
            upstream.sendall(request)
            rep_header = recv_exact(upstream, 4)
            if rep_header[0] != 5:
                raise ValueError(f"bad upstream reply version {rep_header[0]}")
            read_address(upstream, rep_header[3])
            if rep_header[1] != REP_SUCCESS:
                client.sendall(reply_bytes(rep_header[1]))
                log(f"upstream CONNECT {host}:{port} failed (REP={rep_header[1]})")
                return
            client.sendall(reply_bytes(REP_SUCCESS))
            log(f"CONNECT {host}:{port} relayed via upstream")
            client.settimeout(None)
            upstream.settimeout(None)
            pump(client, upstream)
        finally:
            try:
                upstream.close()
            except OSError:
                pass

    # ---- UDP ASSOCIATE ------------------------------------------------------

    def _udp_associate(self, client: socket.socket,
                       peer: tuple[str, int]) -> None:
        """UDP ASSOCIATE: replies with a relay endpoint and relays datagrams.

        The relay socket is bound to 0.0.0.0 and datagrams leave from the lab
        host itself (DNS to 10.42.0.2 and other lab UDP services).
        """
        relay = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            relay.bind(("0.0.0.0", 0))
            relay.settimeout(UDP_IDLE_POLL)
        except OSError:
            relay.close()
            raise
        bnd_addr = self._reachable_address(client)
        bnd_port = relay.getsockname()[1]
        client.sendall(reply_bytes(REP_SUCCESS, bnd_addr, bnd_port))
        with self._relay_lock:
            self._relay_sockets.add(relay)
        log(f"UDP ASSOCIATE from {peer[0]}:{peer[1]} on {bnd_addr}:{bnd_port}")
        # The control socket is only watched from here on: unblock it so the
        # MSG_PEEK watcher below can wait for EOF indefinitely.
        client.settimeout(None)
        threading.Thread(target=self._watch_control, args=(client, relay),
                         daemon=True).start()
        self._relay_loop(relay)

    def _reachable_address(self, client: socket.socket) -> str:
        """The address the client must use to reach our UDP relay."""
        local = client.getsockname()[0]
        if local != "0.0.0.0":
            return local
        # Wildcard listener: pick the local source address that routes to the
        # client (UDP connect trick; no packet is actually sent).
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            probe.connect(client.getpeername()[:2])
            return probe.getsockname()[0]
        except OSError:
            return "0.0.0.0"
        finally:
            probe.close()

    def _watch_control(self, client: socket.socket, relay: socket.socket) -> None:
        """Closes the UDP relay when the TCP control connection ends."""
        while True:
            try:
                data = client.recv(256, socket.MSG_PEEK)
            except OSError:
                break
            if not data:
                break
            time.sleep(UDP_IDLE_POLL)
        relay.close()

    def _relay_loop(self, relay: socket.socket) -> None:
        """Single receive loop: client datagrams out, target replies back."""
        client_addr: tuple[str, int] | None = None
        targets: set[tuple[str, int]] = set()
        try:
            while True:
                try:
                    data, src = relay.recvfrom(65535)
                except socket.timeout:
                    if not self._running:
                        return
                    continue
                except OSError:
                    return
                if src in targets:
                    # Reply from a destination: wrap with the relay header and
                    # forward to the associating client.
                    if client_addr is not None:
                        relay.sendto(wrap_udp_header(src, data), client_addr)
                    continue
                if client_addr is None:
                    client_addr = src
                elif src != client_addr:
                    continue  # neither the client nor a target: drop
                try:
                    host, port, payload = parse_udp_header(data)
                except ValueError as exc:
                    log(f"dropped datagram from {src[0]}:{src[1]}: {exc}")
                    continue
                dst = (host, port)
                targets.add(dst)
                relay.sendto(payload, dst)
        finally:
            with self._relay_lock:
                self._relay_sockets.discard(relay)
            try:
                relay.close()
            except OSError:
                pass


def main() -> None:
    listen_host = os.environ.get("LISTEN_HOST", "0.0.0.0")
    listen_port = int(os.environ.get("LISTEN_PORT", "1080"))
    upstream = os.environ.get("UPSTREAM", "127.0.0.1:1080")
    host, _, port = upstream.rpartition(":")
    if not host:
        raise SystemExit(f"invalid UPSTREAM {upstream!r}; expected host:port")
    proxy = FrontProxy(listen_host, listen_port, (host, int(port)))
    proxy.start()
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass
    finally:
        proxy.stop()


if __name__ == "__main__":
    main()
