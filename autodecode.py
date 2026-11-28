"""
Automatic protocol detection and decoding, used by SocketLogger.

feed() takes raw bytes from either side of a proxied connection and returns
human readable lines. Detection happens per connection (stream) or per flow
(datagram); protocol switches such as WebSocket upgrades, STARTTLS, PostgreSQL
and MySQL SSL requests, and CONNECT tunnels are followed automatically.
"""

from stream_decoders import detect_stream, DeadSession, STARTTLS_RE
from datagram_decoders import DatagramFlow


class AutoDecoder:

	def __init__(self):
		self.sessions = {}   # conn_key -> stream session
		self.flows = {}      # conn_key -> DatagramFlow
		self.pending = {}    # (conn_key, from_client) -> bytes seen before detection

	def feed(self, conn_key, protocol, data, from_client, alpn=None, port=None):
		if not data:
			return []
		if protocol == "udp":
			flow = self.flows.get(conn_key)
			if flow is None:
				flow = self.flows[conn_key] = DatagramFlow(port)
			try:
				return flow.feed(data, from_client)
			except Exception as e:
				return ["[decoder error] {}: {}".format(type(e).__name__, e)]
		if protocol in ("ssl", "tcp", "http2"):
			return self._stream(conn_key, data, from_client, alpn, port, protocol)
		return []

	def _stream(self, key, data, from_client, alpn, port, protocol, depth=0):
		out = []
		sess = self.sessions.get(key)
		if sess is None:
			# A chunk that is recognisable on its own (e.g. a ClientHello after
			# STARTTLS) wins; otherwise accumulate a prefix so protocols split
			# across small reads are still detected.
			sess = detect_stream(data, from_client, port, alpn, protocol)
			if sess is not None:
				# Anything buffered before belongs to an earlier protocol phase
				# (e.g. SMTP before STARTTLS), not to this session.
				self.pending.pop((key, from_client), None)
				self.pending.pop((key, not from_client), None)
			else:
				buffered = self.pending.get((key, from_client), b"") + data
				sess = detect_stream(buffered, from_client, port, alpn, protocol)
				if sess is None:
					if from_client and STARTTLS_RE.search(data):
						out.append("[starttls] client requested a TLS upgrade")
					self.pending[(key, from_client)] = buffered[-4096:] if len(buffered) <= 4096 else b""
					return out
				self.pending.pop((key, from_client), None)
				data = buffered
			# Bytes the other side sent before detection belong to this session too
			other = self.pending.pop((key, not from_client), b"")
			self.sessions[key] = sess
			out.append("[auto] detected {}".format(sess.name))
			if other:
				out.extend(self._feed(key, sess, other, not from_client))
				sess = self.sessions.get(key, sess)

		out.extend(self._feed(key, sess, data, from_client))
		sess = self.sessions.get(key)
		if sess is None:
			return out

		# Follow protocol switches (upgrade, STARTTLS, CONNECT...)
		while sess.switch is not None and depth < 4:
			new, leftovers = sess.switch
			sess.switch = None
			if new is None:
				self.sessions.pop(key, None)
				for fc, rest in leftovers.items():
					if rest:
						out.extend(self._stream(key, rest, fc, None, port, protocol, depth + 1))
				break
			self.sessions[key] = new
			out.append("[auto] switched to {}".format(new.name))
			for fc, rest in leftovers.items():
				if rest:
					out.extend(new.feed(rest, fc))
			sess = new
		return out

	def _feed(self, key, sess, data, from_client):
		try:
			return sess.feed(data, from_client)
		except Exception as e:
			self.sessions[key] = DeadSession()
			return ["[decoder error] {} decoder failed, disabled for this connection: {}: {}".format(sess.name, type(e).__name__, e)]

	def close(self, conn_key):
		"""Flush and forget a connection. Returns any final lines."""
		self.flows.pop(conn_key, None)
		self.pending.pop((conn_key, True), None)
		self.pending.pop((conn_key, False), None)
		sess = self.sessions.pop(conn_key, None)
		if sess is None:
			return []
		try:
			return sess.close()
		except Exception:
			return []
