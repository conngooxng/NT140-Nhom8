#!/usr/bin/env python3
"""TLS wrapper for the OBFUSCATED scenario.

Terminates TLS on LISTEN_HOST:LISTEN_PORT (default 10.42.0.1:4433) using the
cdn.lab.test leaf certificate, then relays the decrypted byte stream to
UPSTREAM (default 127.0.0.1:1080, the mitmproxy SOCKS5 listener). An observer
on the wire sees only a TLS session (SNI cdn.lab.test) instead of a bare SOCKS5
stream -- the detection-evading path.

Run via server/run_tls.sh.

Environment overrides:
    LISTEN_HOST   host to bind (default 10.42.0.1)
    LISTEN_PORT   port to bind (default 4433)
    UPSTREAM      "host:port" to forward decrypted traffic to (default 127.0.0.1:1080)
"""

import asyncio
import os
import ssl

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CERT = os.path.join(BASE_DIR, "certs", "cdn.lab.test.pem")
KEY = os.path.join(BASE_DIR, "certs", "cdn.lab.test.key")

LISTEN_HOST = os.environ.get("LISTEN_HOST", "10.42.0.1")
LISTEN_PORT = int(os.environ.get("LISTEN_PORT", "4433"))
UPSTREAM = os.environ.get("UPSTREAM", "127.0.0.1:1080")

CHUNK = 64 * 1024


def _upstream_addr():
    host, _, port = UPSTREAM.rpartition(":")
    if not host:
        raise SystemExit(f"invalid UPSTREAM {UPSTREAM!r}; expected host:port")
    return host, int(port)


def _close(writer):
    if writer is not None:
        try:
            writer.close()
        except (OSError, RuntimeError):
            pass


async def _pump(reader, writer):
    """Copy reader -> writer until EOF, then half-close the write side."""
    try:
        while True:
            data = await reader.read(CHUNK)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except (ConnectionError, OSError):
        pass
    finally:
        if writer is not None:
            try:
                writer.write_eof()
            except (OSError, RuntimeError):
                pass


async def handle(client_reader, client_writer):
    upstream_reader = upstream_writer = None
    try:
        upstream_reader, upstream_writer = await asyncio.open_connection(*_upstream_addr())
        # Relay both directions concurrently. Each pump half-closes (write_eof)
        # its peer on EOF so pending data can drain before the final close.
        await asyncio.gather(
            _pump(client_reader, upstream_writer),
            _pump(upstream_reader, client_writer),
        )
    except (ConnectionError, OSError):
        pass
    finally:
        _close(upstream_writer)
        _close(client_writer)


async def main():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(CERT, KEY)

    server = await asyncio.start_server(
        handle,
        host=LISTEN_HOST,
        port=LISTEN_PORT,
        ssl=context,
    )
    addrs = ", ".join(str(s.getsockname()) for s in server.sockets)
    print(
        f"[tls_wrap] TLS on {addrs} -> upstream {UPSTREAM} (cert CN=cdn.lab.test)",
        flush=True,
    )
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
