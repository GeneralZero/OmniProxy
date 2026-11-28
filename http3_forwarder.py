"""
HTTP/3 (QUIC) Proxy Implementation
HTTP/3 uses QUIC protocol which runs over UDP with built-in encryption

This terminates the client's QUIC/HTTP3 connection with a per-SNI cloned
certificate, then opens its own QUIC connection to the real upstream server and
relays requests (headers + body + stream end) and responses between them. Full
messages are reported to the decoder via the message callback.

Upstream selection: the hostname from the client's TLS SNI is used, falling back
to --destination when the ClientHello carries no SNI. NOTE: the proxy resolves
that hostname itself, so the proxy's own DNS must point at the real server (only
the client's DNS is expected to be poisoned toward this proxy).
"""

import asyncio
import logging
from typing import Dict, Optional

from aioquic.asyncio import connect, serve
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, H3Event, HeadersReceived, PushPromiseReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import QuicEvent
from aioquic import tls as _tls
from aioquic.tls import pull_client_hello

import omnidns
from decoders import HTTPMessageTracker

log = logging.getLogger("http3")

MESSAGE_CALLBACK = None
CERT_RESOLVER = None   # callable(server_name) -> (certfile, keyfile) or None


def setMessageCallback(callback):
    """callback(connection, protocol, direction, stream_id, headers, body, trailers)"""
    global MESSAGE_CALLBACK
    MESSAGE_CALLBACK = callback


def set_cert_resolver(resolver):
    """resolver(server_name) -> (certfile, keyfile): clone a cert for the SNI host."""
    global CERT_RESOLVER
    CERT_RESOLVER = resolver
    _install_sni_cert_patch()


# ---------------------------------------------------------------------------
# Per-SNI certificate selection
#
# aioquic builds one TLS context per connection from a single configuration, with
# no public per-SNI certificate hook. We wrap the server ClientHello handler so
# that, before the certificate is chosen, we peek the SNI, clone a matching
# certificate and install it on this connection's context. The peek re-parses a
# copy of the ClientHello and restores the buffer position, leaving aioquic's own
# parsing untouched.
# ---------------------------------------------------------------------------

_sni_patch_installed = False
_cert_cache = {}   # server_name -> (certificate, certificate_chain, private_key)


def _load_cert(server_name):
    if server_name in _cert_cache:
        return _cert_cache[server_name]
    if CERT_RESOLVER is None:
        return None
    files = CERT_RESOLVER(server_name)
    if not files:
        return None
    certfile, keyfile = files
    cfg = QuicConfiguration(is_client=False)
    cfg.load_cert_chain(certfile, keyfile)
    loaded = (cfg.certificate, cfg.certificate_chain, cfg.private_key)
    _cert_cache[server_name] = loaded
    return loaded


def _install_sni_cert_patch():
    global _sni_patch_installed
    if _sni_patch_installed:
        return
    original = _tls.Context._server_handle_hello

    def patched(self, input_buf, *args, **kwargs):
        try:
            pos = input_buf.tell()
            hello = pull_client_hello(input_buf)
            input_buf.seek(pos)
            sni = hello.server_name
            self._omni_sni = sni
            if sni:
                loaded = _load_cert(sni)
                if loaded:
                    self.certificate, self.certificate_chain, self.certificate_private_key = loaded
        except Exception as e:
            log.debug("SNI cert selection skipped: %s", e)
        return original(self, input_buf, *args, **kwargs)

    _tls.Context._server_handle_hello = patched
    _sni_patch_installed = True


def _track(tracker, connection, event):
    """Feed aioquic H3 events into a message tracker for automatic decoding."""
    if isinstance(event, HeadersReceived):
        tracker.headers(event.stream_id, event.headers)
    elif isinstance(event, DataReceived):
        tracker.data(event.stream_id, event.data)
    else:
        return
    if event.stream_ended:
        tracker.end(event.stream_id, connection, MESSAGE_CALLBACK)


class HTTP3ProxyClient(QuicConnectionProtocol):
    """HTTP/3 client that forwards to the remote server."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.h3_conn = H3Connection(self._quic)
        self.stream_map = {}         # server_stream_id -> client_stream_id (responses)
        self.client_to_server = {}   # client_stream_id -> server_stream_id (forwarding)
        self.server_protocol = None
        self.messages = HTTPMessageTracker('http3', 'C<-S')

    def quic_event_received(self, event: QuicEvent):
        for h3_event in self.h3_conn.handle_event(event):
            self.h3_event_received(h3_event)

    def h3_event_received(self, event: H3Event):
        _track(self.messages, self, event)
        if isinstance(event, HeadersReceived):
            if event.stream_id in self.stream_map and self.server_protocol:
                self.server_protocol.send_headers(
                    self.stream_map[event.stream_id], event.headers, event.stream_ended)
        elif isinstance(event, DataReceived):
            if event.stream_id in self.stream_map and self.server_protocol:
                self.server_protocol.send_data(
                    self.stream_map[event.stream_id], event.data, event.stream_ended)

    def send_request(self, client_stream_id: int, headers: list, end_stream: bool = False):
        """Open a new upstream stream and send the request headers."""
        server_stream_id = self._quic.get_next_available_stream_id()
        self.stream_map[server_stream_id] = client_stream_id
        self.client_to_server[client_stream_id] = server_stream_id
        try:
            self.h3_conn.send_headers(server_stream_id, headers, end_stream=end_stream)
            self.transmit()
        except Exception as e:
            log.debug("upstream send_headers failed: %s", e)

    def send_request_data(self, client_stream_id: int, data: bytes, end_stream: bool = False):
        """Forward a request body chunk to the upstream server."""
        server_stream_id = self.client_to_server.get(client_stream_id)
        if server_stream_id is None:
            return
        try:
            self.h3_conn.send_data(server_stream_id, data, end_stream=end_stream)
            self.transmit()
        except Exception as e:
            log.debug("upstream send_data failed: %s", e)


class HTTP3ProxyServer(QuicConnectionProtocol):
    """HTTP/3 server that accepts client connections."""

    def __init__(self, *args, remote_host: str, remote_port: int, ca_cert: Optional[str] = None, **kwargs):
        super().__init__(*args, **kwargs)
        self.h3_conn = H3Connection(self._quic)
        self.stream_map = {}
        self.client_protocol = None
        self.remote_host = remote_host
        self.remote_port = remote_port
        self.ca_cert = ca_cert
        self.pending = []            # ops buffered until the upstream connects
        self._connect_started = False
        self.messages = HTTPMessageTracker('http3', 'C->S')

    def _upstream_host(self):
        """SNI hostname the client requested, falling back to --destination."""
        sni = getattr(self._quic.tls, "_omni_sni", None)
        return sni or self.remote_host

    async def connect_to_remote(self):
        """Open a QUIC/HTTP3 connection to the real upstream and flush pending ops."""
        host = self._upstream_host()
        configuration = QuicConfiguration(alpn_protocols=H3_ALPN, is_client=True, server_name=host)
        if self.ca_cert:
            configuration.load_verify_locations(self.ca_cert)
        try:
            # Resolve through the trusted resolver (keeping `host` as the SNI) so a
            # redirected host resolver can't make the proxy connect back to itself.
            # Run the (blocking) lookup in a worker thread so other connections keep flowing.
            upstream_ip = await asyncio.get_running_loop().run_in_executor(None, omnidns.resolve, host)
            async with connect(upstream_ip, self.remote_port, configuration=configuration,
                               create_protocol=HTTP3ProxyClient) as client:
                self.client_protocol = client
                client.server_protocol = self
                pending, self.pending = self.pending, []
                for op in pending:
                    self._dispatch(op)
                # Pump the upstream connection: bridging two QUIC connections,
                # a large forwarded burst fills the congestion window and the
                # remainder only drains when transmit() is driven again, so we
                # nudge it until the connection closes.
                pump = asyncio.ensure_future(self._pump(client))
                try:
                    await client.wait_closed()
                finally:
                    pump.cancel()
        except Exception as e:
            log.warning("HTTP/3 upstream connection to %s:%s failed: %s", host, self.remote_port, e)
            try:
                self._quic.close()
                self.transmit()
            except Exception:
                pass

    async def _pump(self, client):
        """Keep driving the upstream connection's outgoing datagrams."""
        try:
            while True:
                await asyncio.sleep(0.01)
                client.transmit()
        except asyncio.CancelledError:
            pass
        except Exception as e:
            log.debug("upstream pump stopped: %s", e)

    def quic_event_received(self, event: QuicEvent):
        # Start the upstream connection once the handshake has produced the SNI.
        if not self._connect_started:
            self._connect_started = True
            asyncio.ensure_future(self.connect_to_remote())
        for h3_event in self.h3_conn.handle_event(event):
            self.h3_event_received(h3_event)

    def h3_event_received(self, event: H3Event):
        _track(self.messages, self, event)
        if isinstance(event, HeadersReceived):
            self.stream_map[event.stream_id] = event.stream_id
            self._forward(('request', event.stream_id, event.headers, event.stream_ended))
        elif isinstance(event, DataReceived):
            if event.stream_id in self.stream_map:
                self._forward(('data', event.stream_id, event.data, event.stream_ended))

    def _forward(self, op):
        if self.client_protocol is None:
            self.pending.append(op)
        else:
            self._dispatch(op)

    def _dispatch(self, op):
        kind = op[0]
        if kind == 'request':
            self.client_protocol.send_request(op[1], op[2], end_stream=op[3])
        elif kind == 'data':
            self.client_protocol.send_request_data(op[1], op[2], end_stream=op[3])

    def send_headers(self, stream_id: int, headers: list, end_stream: bool = False):
        """Send response headers back to the client."""
        try:
            self.h3_conn.send_headers(stream_id, headers, end_stream=end_stream)
            self.transmit()
        except Exception as e:
            log.debug("downstream send_headers failed: %s", e)

    def send_data(self, stream_id: int, data: bytes, end_stream: bool = False):
        """Send response data back to the client."""
        try:
            self.h3_conn.send_data(stream_id, data, end_stream=end_stream)
            self.transmit()
        except Exception as e:
            log.debug("downstream send_data failed: %s", e)


class HTTP3ProxyServerProtocol:
    """Protocol factory for the HTTP/3 proxy server."""

    def __init__(self, remote_host: str, remote_port: int, ca_cert: Optional[str] = None):
        self.remote_host = remote_host
        self.remote_port = remote_port
        self.ca_cert = ca_cert

    def __call__(self, *args, **kwargs):
        return HTTP3ProxyServer(*args, remote_host=self.remote_host,
                                remote_port=self.remote_port, ca_cert=self.ca_cert, **kwargs)


async def start_http3_proxy(listen_host: str, listen_port: int, remote_host: str, remote_port: int,
                            cert_file: str, key_file: str, ca_cert: Optional[str] = None):
    """
    Start the HTTP/3 (QUIC) proxy server.

    cert_file/key_file are the default certificate (used when the ClientHello has
    no SNI); per-SNI certificates are cloned on the fly when a cert resolver has
    been registered with set_cert_resolver().
    """
    configuration = QuicConfiguration(alpn_protocols=H3_ALPN, is_client=False)
    configuration.load_cert_chain(cert_file, key_file)

    await serve(listen_host, listen_port, configuration=configuration,
                create_protocol=HTTP3ProxyServerProtocol(remote_host, remote_port, ca_cert))

    await asyncio.Future()  # run forever


def http3ToHTTP3(localhost: str, localport: int, remotehost: str, remoteport: int,
                 cert_file: str, key_file: str, ca_cert: Optional[str] = None):
    """Create an HTTP/3 to HTTP/3 proxy (returns a coroutine to run with asyncio)."""
    return start_http3_proxy(localhost, localport, remotehost, remoteport, cert_file, key_file, ca_cert)
