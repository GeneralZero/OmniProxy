"""
Automatic Protocol Detection for OmniProxy
Uses ALPN (Application-Layer Protocol Negotiation) to detect HTTP/2 and HTTP/3
"""

from twisted.internet import protocol, reactor, ssl
from twisted.python import log
import struct

# Import protocol-specific forwarders
try:
    import http2_forwarder
    HTTP2_AVAILABLE = True
except ImportError:
    HTTP2_AVAILABLE = False

try:
    from twisted.protocols import portforward
    TCP_AVAILABLE = True
except ImportError:
    TCP_AVAILABLE = False


class AutoProtocolDetector(protocol.Protocol):
    """
    Automatically detects the protocol being used and delegates to the appropriate handler.
    Uses ALPN during TLS handshake to determine if HTTP/2 is being used.
    """

    def __init__(self):
        self.buffer = b""
        self.protocol_detected = False
        self.delegated_protocol = None

    def connectionMade(self):
        """Called when connection is established"""
        self.server = self
        self.client = None

        # Get SSL context
        try:
            ssl_context = self.transport._tlsConnection.get_context()
            ssl_context._server_context = self
        except:
            pass

    def dataReceived(self, data):
        """
        Receive data and detect protocol.
        For SSL/TLS connections, ALPN will have already negotiated the protocol.
        For non-SSL, we can try to detect HTTP/2 by looking at the connection preface.
        """
        if not self.protocol_detected:
            self.buffer += data

            # Try to get ALPN negotiated protocol
            alpn_protocol = self._get_alpn_protocol()

            if alpn_protocol:
                self._delegate_to_protocol(alpn_protocol)
            elif self._is_http2_preface():
                # HTTP/2 connection preface detected
                self._delegate_to_protocol('h2')
            elif len(self.buffer) > 24:
                # If we have enough data and it's not HTTP/2, assume HTTP/1.1 or raw TCP
                self._delegate_to_protocol('http/1.1')
            else:
                # Need more data to determine protocol
                return

        # Forward data to delegated protocol
        if self.delegated_protocol:
            self.delegated_protocol.dataReceived(data)

    def _get_alpn_protocol(self):
        """Get the ALPN negotiated protocol from the TLS connection"""
        try:
            connection = self.transport._tlsConnection
            alpn_proto = connection.get_alpn_proto_negotiated()
            if alpn_proto:
                return alpn_proto.decode('utf-8') if isinstance(alpn_proto, bytes) else alpn_proto
        except:
            pass
        return None

    def _is_http2_preface(self):
        """
        Check if buffer starts with HTTP/2 connection preface.
        HTTP/2 connection preface: PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n (24 bytes)
        """
        HTTP2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
        return self.buffer.startswith(HTTP2_PREFACE)

    def _delegate_to_protocol(self, protocol_name):
        """Delegate to the appropriate protocol handler"""
        self.protocol_detected = True

        print(f"Detected protocol: {protocol_name}")

        if protocol_name in ['h2', 'h2c']:  # h2 = HTTP/2 over TLS, h2c = HTTP/2 cleartext
            if HTTP2_AVAILABLE:
                # Use HTTP/2 handler
                from http2_forwarder import HTTP2ProxyServer
                self.delegated_protocol = HTTP2ProxyServer()
                self.delegated_protocol.factory = self.factory
                self.delegated_protocol.transport = self.transport
                self.delegated_protocol.connectionMade()

                # Process buffered data
                if self.buffer:
                    self.delegated_protocol.dataReceived(self.buffer)
                    self.buffer = b""
            else:
                log.msg("HTTP/2 detected but h2 library not available. Falling back to HTTP/1.1")
                self._use_default_handler()

        elif protocol_name == 'h3':
            # HTTP/3 uses QUIC over UDP, not TCP/TLS
            # This shouldn't happen in a TCP connection
            log.msg("HTTP/3 detected on TCP connection - this is unusual")
            self._use_default_handler()

        else:
            # Default to HTTP/1.1 / raw SSL proxy
            self._use_default_handler()

    def _use_default_handler(self):
        """Use the default SSL/TCP proxy handler"""
        from forwarder import SSLProxyServer

        self.delegated_protocol = SSLProxyServer()
        self.delegated_protocol.factory = self.factory
        self.delegated_protocol.transport = self.transport
        self.delegated_protocol.server = self
        self.delegated_protocol.client = self.client

        # Get SSL context and set server context
        try:
            ssl_context = self.transport._tlsConnection.get_context()
            ssl_context._server_context = self.delegated_protocol
        except:
            pass

        # Process buffered data
        if self.buffer:
            self.delegated_protocol.dataReceived(self.buffer)
            self.buffer = b""

    def SNICallback(self, connection):
        """SNI callback - delegate to the protocol handler if it exists"""
        if self.delegated_protocol and hasattr(self.delegated_protocol, 'SNICallback'):
            self.delegated_protocol.SNICallback(connection)
        else:
            # Store for later use
            self.dst_host, self.dst_port = connection.get_context().new_host

            if self.reactor is None:
                self.reactor = reactor

            # Will connect once protocol is determined
            self.pending_sni = connection

    def connectionLost(self, reason):
        """Connection lost"""
        if self.delegated_protocol:
            self.delegated_protocol.connectionLost(reason)

    def setClient(self, client):
        """Set client connection"""
        self.client = client
        if self.delegated_protocol:
            self.delegated_protocol.setClient(client)


class AutoProtocolFactory(protocol.Factory):
    """Factory for automatic protocol detection"""
    protocol = AutoProtocolDetector

    def __init__(self, clientContextFactory):
        self.clientContextFactory = clientContextFactory

    def buildProtocol(self, addr):
        p = self.protocol()
        p.factory = self
        return p
