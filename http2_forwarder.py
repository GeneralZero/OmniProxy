from twisted.internet import protocol, reactor, ssl, threads
from twisted.python import log
import h2.connection
import h2.events
import h2.config
import time
import omnidns
from decoders import HTTPMessageTracker

MESSAGE_CALLBACK = None

def setMessageCallback(callback):
    """callback(connection, protocol, direction, stream_id, headers, body, trailers)"""
    global MESSAGE_CALLBACK
    MESSAGE_CALLBACK = callback

class _OutboundStreams:
    """Per-stream send buffers that respect the peer's HTTP/2 flow-control window.

    Data is queued with data(), the stream is finished with end() (optionally
    with trailers), and flush() sends as much as the windows allow. Call
    flush() again whenever the peer opens its window (WindowUpdated /
    RemoteSettingsChanged).
    """

    def __init__(self, h2_conn):
        self.h2_conn = h2_conn
        self.streams = {}    # stream_id -> [bytearray, end_pending, trailers]
        self.closed = set()  # streams already ended/reset locally

    def _state(self, stream_id):
        return self.streams.setdefault(stream_id, [bytearray(), False, None])

    def data(self, stream_id, data):
        if stream_id in self.closed:
            return
        self._state(stream_id)[0] += data

    def end(self, stream_id, trailers=None):
        if stream_id in self.closed:
            return
        st = self._state(stream_id)
        if st[1]:
            return
        st[1] = True
        st[2] = trailers

    def drop(self, stream_id):
        self.streams.pop(stream_id, None)
        self.closed.add(stream_id)

    def flush(self):
        for stream_id in list(self.streams):
            buf, end, trailers = self.streams[stream_id]
            try:
                sent_end = False
                while buf:
                    window = min(self.h2_conn.local_flow_control_window(stream_id),
                                 self.h2_conn.max_outbound_frame_size)
                    if window <= 0:
                        break
                    chunk = bytes(buf[:window])
                    del buf[:window]
                    last = end and not buf and trailers is None
                    self.h2_conn.send_data(stream_id, chunk, end_stream=last)
                    sent_end = last
                if buf or not end:
                    continue  # wait for more data / WINDOW_UPDATE / end
                if trailers is not None:
                    self.h2_conn.send_headers(stream_id, trailers, end_stream=True)
                elif not sent_end:
                    self.h2_conn.end_stream(stream_id)
                del self.streams[stream_id]
                self.closed.add(stream_id)
            except Exception as e:
                log.msg("HTTP/2 flush error on stream {}: {}".format(stream_id, e))
                self.drop(stream_id)


class H2ClientContextFactory(ssl.ClientContextFactory):
    """Upstream TLS context that negotiates ALPN h2.

    HTTP2ProxyClient sends the HTTP/2 preface straight away, so the upstream
    must agree on h2 or it will treat the connection as HTTP/1.1.
    """

    def getContext(self):
        ctx = ssl.ClientContextFactory.getContext(self)
        ctx.set_alpn_protos([b'h2'])
        return ctx


class HTTP2ProxyClient(protocol.Protocol):
    """HTTP/2 client that forwards to remote server"""
    server = None
    noisy = False

    def __init__(self):
        self.h2_conn = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=True))
        self.streams = {}            # server_stream_id -> client_stream_id (for responses)
        self.client_to_server = {}   # client_stream_id -> server_stream_id (for forwarding)
        self.sender = _OutboundStreams(self.h2_conn)  # request bodies to upstream
        self.messages = HTTPMessageTracker('http2', 'C<-S')

    def connectionMade(self):
        # The proxy only speaks HTTP/2 upstream, so refuse an upstream that
        # did not agree to h2 via ALPN rather than sending it garbage.
        try:
            negotiated = self.transport.negotiatedProtocol
        except Exception:
            negotiated = None
        if negotiated is not None and negotiated != b'h2':
            log.msg("HTTP/2 upstream negotiated {!r} instead of h2; closing".format(negotiated))
            self.transport.loseConnection()
            return

        self.server.setClient(self)
        self.client = self

        # Initiate HTTP/2 connection
        self.h2_conn.initiate_connection()
        self.transport.write(self.h2_conn.data_to_send())

        self.transport.registerProducer(self.server.transport, True)
        self.server.transport.unregisterProducer()
        self.server.transport.registerProducer(self.transport, True)
        self.server.transport.resumeProducing()

    def dataReceived(self, data):
        """Receive HTTP/2 frames from remote server"""
        if self.server is None:
            return

        try:
            events = self.h2_conn.receive_data(data)

            for event in events:
                try:
                    self._handle_event(event)
                except Exception as e:
                    log.msg("HTTP/2 Client event error ({}): {}".format(type(event).__name__, e))

            # Send any pending data
            data_to_send = self.h2_conn.data_to_send()
            if data_to_send:
                self.transport.write(data_to_send)

        except Exception as e:
            log.msg("HTTP/2 Client error: {}".format(e))

    def _handle_event(self, event):
        self._track(event)
        if isinstance(event, h2.events.ResponseReceived):
            # Map stream from server to client
            if event.stream_id in self.streams:
                client_stream_id = self.streams[event.stream_id]
                # Forward headers to client
                self.server.sendHeaders(client_stream_id, event.headers)

        elif isinstance(event, h2.events.DataReceived):
            # Forward data to client
            if event.stream_id in self.streams:
                client_stream_id = self.streams[event.stream_id]
                self.server.sendData(client_stream_id, event.data)

            # Acknowledge data
            self.h2_conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)

        elif isinstance(event, h2.events.TrailersReceived):
            # Forward response trailers (e.g. grpc-status); they end the stream
            if event.stream_id in self.streams:
                client_stream_id = self.streams[event.stream_id]
                self.server.sendTrailers(client_stream_id, event.headers)

        elif isinstance(event, h2.events.StreamEnded):
            # Forward stream end to client (no-op if trailers already ended it)
            if event.stream_id in self.streams:
                client_stream_id = self.streams[event.stream_id]
                self.server.endStream(client_stream_id)

        elif isinstance(event, h2.events.StreamReset):
            # Forward stream reset to client
            if event.stream_id in self.streams:
                client_stream_id = self.streams[event.stream_id]
                self.server.resetStream(client_stream_id)

        elif isinstance(event, (h2.events.WindowUpdated, h2.events.SettingsAcknowledged, h2.events.RemoteSettingsChanged)):
            # Flow control window opened up: flush any buffered request body
            self._flush_outbound()

    def _track(self, event):
        """Feed h2 events into the message tracker for automatic decoding."""
        sid = getattr(event, 'stream_id', None)
        if isinstance(event, (h2.events.RequestReceived, h2.events.ResponseReceived, h2.events.TrailersReceived, h2.events.InformationalResponseReceived)):
            if not isinstance(event, h2.events.InformationalResponseReceived):
                self.messages.headers(sid, event.headers)
        elif isinstance(event, h2.events.DataReceived):
            self.messages.data(sid, event.data)
        elif isinstance(event, (h2.events.StreamEnded, h2.events.StreamReset)):
            self.messages.end(sid, self, MESSAGE_CALLBACK)

    def connectionLost(self, reason):
        if self.server is not None:
            self.server.transport.loseConnection()
            self.server = None

    def setServer(self, server):
        self.server = server
        self.client = self
        # server.client is set later in connectionMade->setClient, once this
        # upstream connection has actually initiated its HTTP/2 session, so the
        # server buffers early requests instead of dispatching to a cold client.

    def _transmit(self):
        data_to_send = self.h2_conn.data_to_send()
        if data_to_send:
            self.transport.write(data_to_send)

    def sendRequest(self, stream_id, headers, end_stream=False):
        """Open a new upstream stream and send the request headers."""
        server_stream_id = self.h2_conn.get_next_available_stream_id()
        self.streams[server_stream_id] = stream_id
        self.client_to_server[stream_id] = server_stream_id
        self.h2_conn.send_headers(server_stream_id, headers, end_stream=end_stream)
        self._transmit()

    def sendRequestData(self, stream_id, data, end_stream=False):
        """Forward a request body chunk to the upstream server (flow-control aware)."""
        server_stream_id = self.client_to_server.get(stream_id)
        if server_stream_id is None:
            return
        self.sender.data(server_stream_id, data)
        if end_stream:
            self.sender.end(server_stream_id)
        self._flush_outbound()

    def endRequest(self, stream_id, trailers=None):
        """Signal end-of-request to upstream, optionally with request trailers."""
        server_stream_id = self.client_to_server.get(stream_id)
        if server_stream_id is None:
            return
        self.sender.end(server_stream_id, trailers)
        self._flush_outbound()

    def resetRequest(self, stream_id, error_code=0):
        server_stream_id = self.client_to_server.get(stream_id)
        if server_stream_id is None:
            return
        try:
            self.h2_conn.reset_stream(server_stream_id, error_code=error_code)
            self._transmit()
        except Exception:
            pass
        self.sender.drop(server_stream_id)

    def _flush_outbound(self):
        """Send as much buffered request body as the flow-control window allows."""
        self.sender.flush()
        self._transmit()


class HTTP2ProxyClientFactory(protocol.ClientFactory):
    protocol = HTTP2ProxyClient

    def __init__(self, server, *args, **kw):
        super().__init__(*args, **kw)
        self.server = server

    def buildProtocol(self, *args, **kw):
        prot = self.protocol()
        prot.setServer(self.server)
        return prot

    def clientConnectionFailed(self, connector, reason):
        self.server.transport.loseConnection()


class HTTP2ProxyServer(protocol.Protocol):
    """HTTP/2 server that accepts client connections"""
    clientProtocolFactory = HTTP2ProxyClientFactory
    reactor = None
    noisy = False

    def __init__(self):
        self.h2_conn = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=False))
        self.streams = {}
        self.pending = []   # ops buffered until the upstream connection is ready
        self.sender = _OutboundStreams(self.h2_conn)  # response bodies to the client
        self.messages = HTTPMessageTracker('http2', 'C->S')

    def connectionMade(self):
        self.server = self
        self.client = None

        # Initiate HTTP/2 server connection
        self.h2_conn.initiate_connection()
        self.transport.write(self.h2_conn.data_to_send())

    def SNICallback(self, connection):
        """Called after SNI negotiation"""
        self.dst_host, self.dst_port = connection.get_context().new_host

        if self.reactor is None:
            self.reactor = reactor

        # Resolve via the trusted resolver so a redirected host resolver can't
        # make the proxy connect back to itself. The lookup runs in a worker
        # thread so a slow resolver doesn't stall the reactor; requests that
        # arrive meanwhile are buffered in self.pending.
        d = threads.deferToThread(omnidns.resolve, self.dst_host)
        d.addCallbacks(self._connectUpstream, self._resolveFailed)
        d.addErrback(self._upstreamError)

    def _upstreamError(self, failure):
        log.err(failure, "HTTP/2 upstream connect to {}:{} failed".format(self.dst_host, self.dst_port))
        self.transport.loseConnection()

    def _resolveFailed(self, failure):
        log.msg("HTTP/2 upstream DNS resolution failed for {}: {}".format(self.dst_host, failure.getErrorMessage()))
        self.transport.loseConnection()

    def _connectUpstream(self, upstream_ip):
        if not self.transport or getattr(self.transport, 'disconnected', False):
            return
        # Connect to remote server with HTTP/2
        self.reactor.connectSSL(
            upstream_ip,
            self.dst_port,
            self.clientProtocolFactory(self),
            self.factory.clientContextFactory
        )

    def dataReceived(self, data):
        """Receive HTTP/2 frames from client"""
        if not hasattr(self, 'h2_conn'):
            return

        try:
            events = self.h2_conn.receive_data(data)

            for event in events:
                self._track(event)
                if isinstance(event, h2.events.RequestReceived):
                    self.streams[event.stream_id] = event.stream_id
                    self._forward(('request', event.stream_id, event.headers))

                elif isinstance(event, h2.events.DataReceived):
                    if event.stream_id in self.streams:
                        self._forward(('data', event.stream_id, event.data))
                    # Acknowledge data so the client's flow-control window reopens
                    self.h2_conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)

                elif isinstance(event, h2.events.TrailersReceived):
                    # Request trailers end the request; the StreamEnded that
                    # follows becomes a no-op upstream.
                    if event.stream_id in self.streams:
                        self._forward(('end', event.stream_id, event.headers))

                elif isinstance(event, h2.events.StreamEnded):
                    if event.stream_id in self.streams:
                        self._forward(('end', event.stream_id))

                elif isinstance(event, (h2.events.WindowUpdated, h2.events.RemoteSettingsChanged)):
                    # Client opened its window: send buffered response data
                    self.sender.flush()

                elif isinstance(event, h2.events.StreamReset):
                    if event.stream_id in self.streams:
                        self._forward(('reset', event.stream_id, event.error_code or 0))

            # Send any pending data
            data_to_send = self.h2_conn.data_to_send()
            if data_to_send:
                self.transport.write(data_to_send)

        except Exception as e:
            log.msg("HTTP/2 Server error: {}".format(e))

    def _forward(self, op):
        """Dispatch a request op to the upstream client, or buffer it until connected."""
        if self.client is None:
            self.pending.append(op)
            return
        self._dispatch(op)

    def _dispatch(self, op):
        kind = op[0]
        if kind == 'request':
            self.client.sendRequest(op[1], op[2])
        elif kind == 'data':
            self.client.sendRequestData(op[1], op[2])
        elif kind == 'end':
            self.client.endRequest(op[1], op[2] if len(op) > 2 else None)
        elif kind == 'reset':
            self.client.resetRequest(op[1], op[2])

    def _track(self, event):
        """Feed h2 events into the message tracker for automatic decoding."""
        sid = getattr(event, 'stream_id', None)
        if isinstance(event, (h2.events.RequestReceived, h2.events.ResponseReceived, h2.events.TrailersReceived, h2.events.InformationalResponseReceived)):
            if not isinstance(event, h2.events.InformationalResponseReceived):
                self.messages.headers(sid, event.headers)
        elif isinstance(event, h2.events.DataReceived):
            self.messages.data(sid, event.data)
        elif isinstance(event, (h2.events.StreamEnded, h2.events.StreamReset)):
            self.messages.end(sid, self, MESSAGE_CALLBACK)

    def connectionLost(self, reason):
        if self.client is not None:
            self.client.transport.loseConnection()
            self.client = None

    def setClient(self, client):
        self.client = client
        self.server = self
        # Upstream is ready: replay any requests that arrived before it connected
        pending, self.pending = self.pending, []
        for op in pending:
            self._dispatch(op)

    def sendHeaders(self, stream_id, headers):
        """Send response headers to client"""
        self.h2_conn.send_headers(stream_id, headers)
        data_to_send = self.h2_conn.data_to_send()
        if data_to_send:
            self.transport.write(data_to_send)

    def _flush(self):
        self.sender.flush()
        data_to_send = self.h2_conn.data_to_send()
        if data_to_send:
            self.transport.write(data_to_send)

    def sendData(self, stream_id, data):
        """Queue response data for the client, sent as its flow-control window allows"""
        self.sender.data(stream_id, data)
        self._flush()

    def sendTrailers(self, stream_id, trailers):
        """Send response trailers (ends the stream once buffered data is out)"""
        self.sender.end(stream_id, trailers)
        self._flush()

    def endStream(self, stream_id):
        """End a stream once its buffered data has been sent"""
        self.sender.end(stream_id)
        self._flush()

    def resetStream(self, stream_id):
        """Reset a stream"""
        self.sender.drop(stream_id)
        try:
            self.h2_conn.reset_stream(stream_id)
        except Exception as e:
            log.msg("HTTP/2 reset error on stream {}: {}".format(stream_id, e))
        data_to_send = self.h2_conn.data_to_send()
        if data_to_send:
            self.transport.write(data_to_send)


class HTTP2ProxyFactory(protocol.Factory):
    """Factory for HTTP/2 proxy"""
    protocol = HTTP2ProxyServer

    def __init__(self, clientContextFactory):
        self.clientContextFactory = clientContextFactory

    def buildProtocol(self, addr):
        p = self.protocol()
        p.factory = self  # needed for factory.clientContextFactory in _connectUpstream
        return p


def http2ToHTTP2(localhost, localport, remotehost, remoteport, CA, serverContextFactory, clientContextFactory=None):
    """Create HTTP/2 to HTTP/2 proxy"""
    if clientContextFactory is None:
        clientContextFactory = H2ClientContextFactory()
    return reactor.listenSSL(localport, HTTP2ProxyFactory(clientContextFactory), serverContextFactory, interface=localhost)
