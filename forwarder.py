from twisted.internet import reactor
from twisted.internet import ssl
from twisted.protocols import portforward
from twisted.internet import task
from twisted.internet import threads

from twisted.internet import protocol
from twisted.python import log
import sys, time
import omnidns

#log.startLogging(sys.stdout)

class ALPNClientContextFactory(ssl.ClientContextFactory):
	"""Upstream TLS context that offers exactly the given ALPN protocols."""

	def __init__(self, protocols):
		self.protocols = [p.encode("ascii") if isinstance(p, str) else p for p in protocols]

	def getContext(self):
		ctx = ssl.ClientContextFactory.getContext(self)
		ctx.set_alpn_protos(self.protocols)
		return ctx

##Foward data from Proxy to => Remote Server
class SSLProxyClient(protocol.Protocol):
	server = None
	noisy = False

	def connectionMade(self):
		#log.msg("SSLProxyClient.connectionMade")
		self.server.setClient(self)
		self.client = self

		# Upstream should have agreed on the protocol the client negotiated;
		# if not, the relay still works byte-for-byte but say so.
		wanted = getattr(self.server, 'alpn_protocol', None)
		if wanted is not None:
			try:
				got = self.transport.negotiatedProtocol
			except Exception:
				got = None
			if got is not None and got.decode('ascii', 'replace') != wanted:
				log.msg("Upstream ALPN {!r} differs from client's {!r}".format(got, wanted))

		self.transport.registerProducer(self.server.transport, True)
		self.server.transport.unregisterProducer()
		self.server.transport.registerProducer(self.transport, True)

		# We're connected, everybody can read to their hearts content.
		self.server.transport.resumeProducing()

		# Deliver anything the client sent before the upstream connection was up
		self.server.flushPending()

	def dataReceived(self, data):
		#log.msg("SSLProxyClient.dataReceived:")
		if self.server is not None:
			self.server.transport.write(data)
	
	def connectionLost(self, reason):
		#log.msg("SSLProxyClient.connectionLost")
		if self.server is not None:
			self.server.transport.loseConnection()
			self.server = None
		elif self.noisy:
			#log.msg("Unable to connect to peer: {}".format(reason))
			pass

	def setServer(self, server):
		#log.msg("SSLProxy.setServer")
		self.server = server
		self.client = self
		self.server.client = self

class SSLProxyClientFactory(protocol.ClientFactory):
	protocol = SSLProxyClient

	def __init__(self, server, *args, **kw):
		#log.msg("SSLProxyClientFactory.__init__")
		super().__init__(*args, **kw)
		self.server = server	

	def buildProtocol(self, *args, **kw):
		#log.msg("SSLProxyClientFactory.buildProtocol")
		prot = super().buildProtocol(*args, **kw)
		#print(self.server)
		prot.setServer(self.server)
		return prot

	def clientConnectionFailed(self, connector, reason):
		#log.msg("SSLProxyClientFactory.clientConnectionFailed")
		self.server.transport.loseConnection()

#Proxy Server Class with ALPN support
class SSLProxyServer(protocol.Protocol):
	clientProtocolFactory = SSLProxyClientFactory
	reactor = None
	noisy = False

	def __init__(self):
		self.pending = []
		self.alpn_protocol = None  # set by the ALPN callback during the handshake

	def upstreamReady(self):
		client = getattr(self, 'client', None)
		return client is not None and client.transport is not None

	def flushPending(self):
		"""Replay data buffered before the upstream connection was established."""
		pending, self.pending = self.pending, []
		for data in pending:
			self.dataReceived(data)

	def connectionMade(self):
		#log.msg("SSLProxyServer.connectionMade")
		self.server = self
		self.client = None

		#self.transport.pauseProducing()

	def SNICallback(self, connection):
		#log.msg("SSLProxyServer.SNICallback: {}".format(connection))
		self.dst_host, self.dst_port = connection.get_context().new_host

		if self.reactor is None:
			self.reactor = reactor

		# Resolve the upstream through the trusted resolver so a redirected host
		# resolver cannot make the proxy connect back to itself. The lookup runs
		# off the reactor thread; client data is buffered until upstream is up.
		d = threads.deferToThread(omnidns.resolve, self.dst_host)
		d.addCallbacks(self._connectUpstream, self._resolveFailed)
		d.addErrback(self._upstreamError)

	def _upstreamError(self, failure):
		log.err(failure, "Upstream connect to {}:{} failed".format(self.dst_host, self.dst_port))
		self.transport.loseConnection()

	def _connectUpstream(self, upstream_ip):
		if not self.transport or getattr(self.transport, 'disconnected', False):
			return
		# Runs after the handshake's ALPN callback, so offer the upstream the
		# same protocol the client negotiated (none if the client sent none).
		if self.alpn_protocol:
			contextFactory = ALPNClientContextFactory([self.alpn_protocol])
		else:
			contextFactory = self.factory.clientContextFactory
		self.reactor.connectSSL(upstream_ip, self.dst_port, self.clientProtocolFactory(self), contextFactory)

	def _resolveFailed(self, failure):
		log.msg("Upstream DNS resolution failed for {}: {}".format(self.dst_host, failure.getErrorMessage()))
		self.transport.loseConnection()


	#Client -> Proxy
	def dataReceived(self, data):
		#log.msg("SSLProxyServer.dataReceived: {}".format(data))
		# Forward raw data: both sides negotiated the same ALPN protocol
		if self.client is not None:
			self.client.transport.write(data)

	def connectionLost(self, reason):
		#log.msg("SSLProxyServer.connectionLost")
		self.pending = []
		if self.client is not None:
			self.client.transport.loseConnection()
			self.client = None
		elif self.noisy:
			#log.msg("Unable to connect to peer: {}".format(reason))
			pass

	def setClient(self, client):
		#log.msg("SSLProxyServer.setClient")
		self.client = client
		self.server = self


class SSLProxyFactory(protocol.Factory):
	"""Factory for port forwarder."""
	protocol = SSLProxyServer

	def __init__(self, clientContextFactory):
		#log.msg("SSLProxyFactory.__init__")
		self.clientContextFactory = clientContextFactory

	def setClient(self, client):
		#log.msg("SSLProxyServer.setClient")
		self.client = client


class UDPProxyClient(protocol.DatagramProtocol):
	noisy = False
	idle_timeout = 120  # seconds without traffic before the flow is torn down
	close_callback = None  # set by setUDPCloseCallback(); called as callback(server, client)

	def __init__(self, server, src_host, src_port, dst_host, dst_port):
		self.server = server
		self.client = self
		self.port = None
		self.idle_call = None
		self.socket_key = "{}:{}".format(src_host, src_port)

		self.server_srchost = src_host
		self.server_srcport = src_port

		self.client_dsthost = dst_host
		self.client_dstport = dst_port

	def datagramReceived(self, data, hostAndPort):
		#log.msg("UDPProxyClient.datagramReceived: [{}]  {}".format(hostAndPort, data))
		#Received From Destination Server
		#Sending back to origional Client
		self.server.transport.write(data, (self.server_srchost, self.server_srcport))
		self.touch()

	def touch(self):
		"""Reset the idle timer; the flow stays open while traffic keeps flowing."""
		if self.idle_call is not None and self.idle_call.active():
			self.idle_call.reset(self.idle_timeout)
		else:
			self.idle_call = reactor.callLater(self.idle_timeout, self.expire)

	def expire(self):
		self.idle_call = None
		self.server.removeRoute(self.socket_key)
		if self.port is not None:
			self.port.stopListening()
			self.port = None
		# UDP has no connectionLost, so tell the logger the flow is over
		# (flushes and releases its decoder state).
		if UDPProxyClient.close_callback is not None:
			try:
				UDPProxyClient.close_callback(self.server, self)
			except Exception as e:
				log.msg("UDP close callback failed: {}".format(e))


class UDPProxyServer(protocol.DatagramProtocol):
	noisy = False
	def __init__(self, localhost, localport, host, port):
		#log.msg("UDPProxyServer.__init__: {}:{}".format(host, port))
		self.server = self

		self.listenhost = localhost
		self.listenport = localport

		self.client_dsthost = host
		self.client_dstport = port

		self.route_table = {}

	def removeRoute(self, socket_key):
		route = self.route_table.pop(socket_key, None)

	def datagramReceived(self, data, hostAndPort):
		#log.msg("UDPProxyServer.datagramReceived: [{}]  {}".format(hostAndPort, data))

		#Get Host Info
		socket_key = "{}:{}".format(self.proxyserver_srchost, self.proxyserver_srcport)

		#Inital Connection
		if socket_key not in self.route_table:
			proxyclient = UDPProxyClient(self, self.proxyserver_srchost, self.proxyserver_srcport, self.client_dsthost, self.client_dstport)
			self.route_table[socket_key] = proxyclient
			#self.route_table[socket_key]
			proxy_socket = reactor.listenUDP(0, proxyclient)
			proxyclient.port = proxy_socket
			proxyclient.srchost = proxy_socket.getHost().host
			proxyclient.srcport = proxy_socket.getHost().port

		proxyclient = self.route_table[socket_key]
		proxyclient.transport.write(data, (self.client_dsthost, self.client_dstport))
		proxyclient.touch()


#Creating inital Proxyies
def tcpToTcp(localhost, localport, remotehost, remoteport):
	#log.msg("TCP on {}:{} forwarding to TCP {}:{}".format(localhost, localport, remotehost, remoteport))
	return reactor.listenTCP(localport, portforward.ProxyFactory(remotehost, remoteport), interface=localhost)

def sslToTcp(localhost, localport, remotehost, remoteport, serverContextFactory):
	#log.msg("SSL on {}:{} forwarding to TCP {}:{}".format(localhost, localport, remotehost, remoteport))
	return reactor.listenSSL(localport, portforward.ProxyFactory(remotehost, remoteport), serverContextFactory, interface=localhost)


def tcpToSSL(localhost, localport, remotehost, remoteport, clientContextFactory=ssl.ClientContextFactory()):
	#log.msg("TCP on {}:{} forwarding to SSL {}:{}".format(localhost, localport, remotehost, remoteport))
	return reactor.listenTCP(localport, SSLProxyFactory(clientContextFactory), interface=localhost)


def sslToSSL(localhost, localport, remotehost, remoteport, CA, serverContextFactory, clientContextFactory=ssl.ClientContextFactory()):
	#log.msg("SSL on {}:{} forwarding to SSL {}:{}".format(localhost, localport, remotehost, remoteport))
	return reactor.listenSSL(localport, SSLProxyFactory(clientContextFactory), serverContextFactory, interface=localhost)

def udpToUDP(localhost, localport, remotehost, remoteport):
	#log.msg("UDP on {}:{} forwarding to UDP {}:{}".format(localhost, localport, remotehost, remoteport))
	return reactor.listenUDP(localport, UDPProxyServer(localhost, localport, remotehost, remoteport), interface=localhost)


#Setting Callbacks on Receve and Transmit
def setTCPServerReceiveCallback(callback):
	def server_dataReceived(self, data):
		data = callback(self, data)
		portforward.ProxyServer._dataReceived(self, data)

	portforward.ProxyServer._dataReceived = portforward.ProxyServer.dataReceived
	portforward.ProxyServer.dataReceived = server_dataReceived

def setSSLServerReceiveCallback(callback):
	def server_ssl_dataReceived(self, data):
		# Upstream not connected yet: buffer instead of dropping, replayed by flushPending()
		if not self.upstreamReady():
			self.pending.append(data)
			return
		data = callback(self, data)
		SSLProxyServer._dataReceived(self, data)

	SSLProxyServer._dataReceived = SSLProxyServer.dataReceived
	SSLProxyServer.dataReceived = server_ssl_dataReceived

def setUDPServerReceiveCallback(callback):
	def server_dataReceived(self, data, hostAndPort):
		self.proxyserver_srchost, self.proxyserver_srcport = hostAndPort
		data = callback(self, data)
		UDPProxyServer._datagramReceived(self, data, hostAndPort)

	UDPProxyServer._datagramReceived = UDPProxyServer.datagramReceived
	UDPProxyServer.datagramReceived = server_dataReceived


def setServerReceiveCallback(callback):
	setSSLServerReceiveCallback(callback)
	setTCPServerReceiveCallback(callback)
	setUDPServerReceiveCallback(callback)


def setTCPClientReceiveCallback(callback):
	def client_dataReceived(self, data):
		data = callback(self, data)
		portforward.ProxyClient._dataReceived(self, data)

	portforward.ProxyClient._dataReceived = portforward.ProxyClient.dataReceived
	portforward.ProxyClient.dataReceived = client_dataReceived

def setSSLClientReceiveCallback(callback):
	def client_ssl_dataReceived(self, data):
		data = callback(self, data)
		SSLProxyClient._dataReceived(self, data)

	SSLProxyClient._dataReceived = SSLProxyClient.dataReceived
	SSLProxyClient.dataReceived = client_ssl_dataReceived

def setUDPClientReceiveCallback(callback):
	def client_dataReceived(self, data, hostAndPort):
		self.server_source = hostAndPort
		data = callback(self, data)
		UDPProxyClient._datagramReceived(self, data, hostAndPort)

	UDPProxyClient._datagramReceived = UDPProxyClient.datagramReceived
	UDPProxyClient.datagramReceived = client_dataReceived

def setClientReceiveCallback(callback):
	setSSLClientReceiveCallback(callback)
	setTCPClientReceiveCallback(callback)
	setUDPClientReceiveCallback(callback)



def setTCPClientStartCallback(callback):
	def client_connectionMade(self):
		callback(self)
		portforward.ProxyClient._connectionMade(self)

	portforward.ProxyClient._connectionMade = portforward.ProxyClient.connectionMade
	portforward.ProxyClient.connectionMade = client_connectionMade

def setSSLClientStartCallback(callback):
	def client_ssl_connectionMade(self):
		callback(self)
		SSLProxyClient._connectionMade(self)

	SSLProxyClient._connectionMade = SSLProxyClient.connectionMade
	SSLProxyClient.connectionMade = client_ssl_connectionMade

def setUDPPClientStartCallback(callback):
	def client_connectionMade(self):
		callback(self)
		portforward.ProxyClient._connectionMade(self)

	portforward.ProxyClient._connectionMade = portforward.ProxyClient.connectionMade
	portforward.ProxyClient.connectionMade = client_connectionMade

def setClientStartCallback(callback):
	setSSLClientStartCallback(callback)
	setTCPClientStartCallback(callback)


def setTCPServerStartCallback(callback):
	def server_connectionMade(self):
		callback(self)
		portforward.ProxyServer._connectionMade(self)

	portforward.ProxyServer._connectionMade = portforward.ProxyServer.connectionMade
	portforward.ProxyServer.connectionMade = server_connectionMade

def setSSLServerStartCallback(callback):
	def server_ssl_connectionMade(self):
		callback(self)
		SSLProxyServer._connectionMade(self)

	SSLProxyServer._connectionMade = SSLProxyServer.connectionMade
	SSLProxyServer.connectionMade = server_ssl_connectionMade

def setServerStartCallback(callback):
	setSSLServerStartCallback(callback)
	setTCPServerStartCallback(callback)



def setTCPServerCloseCallback(callback):
	def server_connectionLost(self, reason):
		callback(self, reason)
		portforward.ProxyServer._connectionLost(self, reason)

	portforward.ProxyServer._connectionLost = portforward.ProxyServer.connectionLost
	portforward.ProxyServer.connectionLost  = server_connectionLost

def setSSLServerCloseCallback(callback):
	def server_ssl_connectionLost(self, reason):
		callback(self, reason)
		SSLProxyServer._connectionLost(self, reason)

	SSLProxyServer._connectionLost = SSLProxyServer.connectionLost
	SSLProxyServer.connectionLost = server_ssl_connectionLost

def setUDPCloseCallback(callback):
	"""callback(server, client) runs when an idle UDP flow is torn down."""
	UDPProxyClient.close_callback = staticmethod(callback)

def setServerCloseCallback(callback):
	setSSLServerCloseCallback(callback)
	setTCPServerCloseCallback(callback)

def setTCPClientCloseCallback(callback):
	def client_connectionLost(self, reason):
		callback(self, reason)
		portforward.ProxyClient._connectionLost(self, reason)

	portforward.ProxyClient._connectionLost = portforward.ProxyClient.connectionLost
	portforward.ProxyClient.connectionLost = client_connectionLost

def setSSLClientCloseCallback(callback):
	def client_ssl_connectionLost(self, reason):
		callback(self, reason)
		SSLProxyClient._connectionLost(self, reason)

	SSLProxyClient._connectionLost = SSLProxyClient.connectionLost
	SSLProxyClient.connectionLost = client_ssl_connectionLost

def setClientCloseCallback(callback):
	setSSLClientCloseCallback(callback)
	setTCPClientCloseCallback(callback)
