"""
Stream (TCP / decrypted TLS) protocol decoders for OmniProxy.

Each *Session object decodes both directions of one connection:
	feed(data, from_client) -> list of output lines
	close() -> list of output lines (flush anything pending)
	switch -> None, or (new_session_or_None, {from_client: leftover_bytes})
	          set when the connection changes protocol (WebSocket upgrade,
	          STARTTLS, CONNECT tunnel...). None means "re-detect".
"""

import re, json, struct, zlib, ipaddress

from decoders import (decode_body, format_headers, headers_to_dict, _s, _is_text,
	HTTP2FrameDecoder, H2_PREFACE, split_handshake, decode_handshake_message)

MAX_BODY = 2 * 1024 * 1024
MAX_ROWS = 50


class Incomplete(Exception):
	pass


def _trunc(text, limit=2000):
	text = _s(text)
	return text if len(text) <= limit else text[:limit] + "... ({} more chars)".format(len(text) - limit)


class StreamSession:
	name = "stream"

	def __init__(self):
		self.switch = None

	def feed(self, data, from_client):
		return []

	def close(self):
		return []


class DeadSession(StreamSession):
	"""Placeholder after a decoder failed, so errors are reported only once."""
	name = "undecodable"


# ---------------------------------------------------------------------------
# HTTP/2 (prior knowledge, ALPN h2, or h2c upgrade)
# ---------------------------------------------------------------------------

class H2Session(StreamSession):
	name = "http2"

	def __init__(self):
		super().__init__()
		self.dec = {True: HTTP2FrameDecoder(), False: HTTP2FrameDecoder()}

	def feed(self, data, from_client):
		return self.dec[from_client].feed(data)


# ---------------------------------------------------------------------------
# HTTP/1.x
# ---------------------------------------------------------------------------

REQ_RE = re.compile(rb"^[A-Z][A-Z_-]{1,15} \S+ HTTP/1\.[01]\r?\n")
RESP_RE = re.compile(rb"^HTTP/1\.[01] \d{3}")


def looks_like_http1(data):
	return bool(REQ_RE.match(data[:4096]) or RESP_RE.match(data[:16]))


class HTTP1Parser:
	"""One direction of an HTTP/1.x connection."""

	def __init__(self, session, is_request):
		self.session = session
		self.is_request = is_request
		self.buf = b""
		self.state = "head"
		self.msg = None
		self.remaining = 0

	def _add(self, data):
		self.msg["size"] += len(data)
		if len(self.msg["body"]) < MAX_BODY:
			self.msg["body"] += data[:MAX_BODY - len(self.msg["body"])]

	def _finish(self, out):
		m = self.msg
		if m and m["size"]:
			out.append(decode_body(bytes(m["body"]), m["headers"]))
			if m["size"] > len(m["body"]):
				out.append("(body truncated, {} bytes total)".format(m["size"]))
		self.msg = None
		self.state = "head"

	def feed(self, data):
		self.buf += data
		out = []
		while True:
			if self.state == "head":
				while self.buf.startswith(b"\r\n"):
					self.buf = self.buf[2:]
				idx = self.buf.find(b"\r\n\r\n")
				if idx < 0:
					if len(self.buf) > 65536:
						out.append("[http1] header block too large, giving up")
						self.state = "dead"
					break
				head = self.buf[:idx].decode("iso-8859-1")
				self.buf = self.buf[idx + 4:]
				lines = head.split("\r\n")
				headers = []
				for l in lines[1:]:
					if ":" in l:
						k, v = l.split(":", 1)
						headers.append((k.strip(), v.strip()))
				self.msg = {"start": lines[0], "headers": headers, "body": bytearray(), "size": 0}
				out.append("[http1] " + lines[0])
				out.append(format_headers(headers))
				self._start_body(lines[0], headers_to_dict(headers), out)

			elif self.state == "length":
				take = self.buf[:self.remaining]
				self.buf = self.buf[len(take):]
				self._add(take)
				self.remaining -= len(take)
				if self.remaining:
					break
				self._finish(out)

			elif self.state == "chunk_size":
				idx = self.buf.find(b"\r\n")
				if idx < 0:
					break
				line = self.buf[:idx].split(b";")[0].strip()
				self.buf = self.buf[idx + 2:]
				try:
					size = int(line, 16)
				except ValueError:
					out.append("[http1] bad chunk size {!r}".format(line[:20]))
					self.state = "dead"
					break
				if size == 0:
					self.state = "trailers"
				else:
					self.remaining, self.state = size, "chunk_data"

			elif self.state == "chunk_data":
				take = self.buf[:self.remaining]
				self.buf = self.buf[len(take):]
				self._add(take)
				self.remaining -= len(take)
				if self.remaining:
					break
				self.state = "chunk_crlf"

			elif self.state == "chunk_crlf":
				if len(self.buf) < 2:
					break
				self.buf = self.buf[2:]
				self.state = "chunk_size"

			elif self.state == "trailers":
				idx = self.buf.find(b"\r\n")
				if idx < 0:
					break
				line = self.buf[:idx]
				self.buf = self.buf[idx + 2:]
				if line:
					out.append("  [trailer] " + _s(line))
				else:
					self._finish(out)

			elif self.state == "close":
				self._add(self.buf)
				self.buf = b""
				break

			else:  # dead / switched
				break
		return out

	def _start_body(self, start, h, out):
		te = h.get("transfer-encoding", "").lower()
		cl = h.get("content-length")
		if self.is_request:
			method = start.split(" ", 1)[0].upper()
			self.session.methods.append(method)
			if h.get("upgrade"):
				self.session.upgrade_requested = h.get("upgrade").lower()
		else:
			try:
				status = int(start.split()[1])
			except (IndexError, ValueError):
				status = 0
			if status == 101:
				self.session.do_upgrade(h)
				self.state = "switched"
				return
			if 100 <= status < 200:
				self.state = "head"
				return
			method = self.session.methods.pop(0) if self.session.methods else None
			if method == "CONNECT" and 200 <= status < 300:
				out.append("[http1] CONNECT tunnel established, re-detecting inner protocol")
				self.session.switch = (None, {True: self.session.parsers[True].buf, False: self.buf})
				self.state = "switched"
				return
			if status in (204, 304) or method == "HEAD":
				self._finish(out)
				return
			if "chunked" not in te and cl is None:
				self.state = "close"
				return
		if "chunked" in te:
			self.state = "chunk_size"
		elif cl is not None and cl.strip().isdigit() and int(cl) > 0:
			self.remaining, self.state = int(cl), "length"
		else:
			self._finish(out)


class HTTP1Session(StreamSession):
	name = "http/1.1"

	def __init__(self):
		super().__init__()
		self.methods = []
		self.upgrade_requested = None
		self.parsers = {True: HTTP1Parser(self, True), False: HTTP1Parser(self, False)}

	def feed(self, data, from_client):
		return self.parsers[from_client].feed(data)

	def do_upgrade(self, h):
		proto = h.get("upgrade", "").lower()
		leftovers = {True: self.parsers[True].buf, False: self.parsers[False].buf}
		self.parsers[True].buf = self.parsers[False].buf = b""
		if proto == "websocket":
			new = WebSocketSession(h.get("sec-websocket-extensions", ""), h.get("sec-websocket-protocol", ""))
		elif proto == "h2c":
			new = H2Session()
		else:
			new = None
		self.switch = (new, leftovers)

	def close(self):
		out = []
		for p in self.parsers.values():
			if p.state == "close" and p.msg:
				p._finish(out)
		return out


# ---------------------------------------------------------------------------
# WebSocket (RFC 6455 + permessage-deflate RFC 7692)
# ---------------------------------------------------------------------------

WS_OPS = {0: "continuation", 1: "text", 2: "binary", 8: "close", 9: "ping", 10: "pong"}


def _unmask(payload, mask):
	n = len(payload)
	if not n:
		return payload
	key = (mask * (n // 4 + 1))[:n]
	return (int.from_bytes(payload, "big") ^ int.from_bytes(key, "big")).to_bytes(n, "big")


class WebSocketSession(StreamSession):
	name = "websocket"

	def __init__(self, extensions="", subprotocol=""):
		super().__init__()
		ext = extensions.lower()
		self.deflate = "permessage-deflate" in ext
		self.no_ctx = {True: "client_no_context_takeover" in ext, False: "server_no_context_takeover" in ext}
		self.subprotocol = subprotocol.lower().strip()
		self.buf = {True: b"", False: b""}
		self.frag = {True: None, False: None}
		self.inflater = {True: None, False: None}
		# MQTT over WebSocket: hand binary messages to the MQTT decoder
		self.inner = MQTTSession() if self.subprotocol.startswith("mqtt") else None

	def _inflate(self, fc, data):
		if self.inflater[fc] is None or self.no_ctx[fc]:
			self.inflater[fc] = zlib.decompressobj(-15)
		return self.inflater[fc].decompress(data + b"\x00\x00\xff\xff")

	def feed(self, data, from_client):
		fc = from_client
		buf = self.buf[fc] + data
		out = []
		while len(buf) >= 2:
			b0, b1 = buf[0], buf[1]
			ln, p = b1 & 0x7f, 2
			if ln == 126:
				if len(buf) < 4:
					break
				ln, p = struct.unpack(">H", buf[2:4])[0], 4
			elif ln == 127:
				if len(buf) < 10:
					break
				ln, p = struct.unpack(">Q", buf[2:10])[0], 10
			mask = None
			if b1 & 0x80:
				if len(buf) < p + 4:
					break
				mask, p = buf[p:p + 4], p + 4
			if len(buf) < p + ln:
				break
			payload = buf[p:p + ln]
			buf = buf[p + ln:]
			if mask:
				payload = _unmask(payload, mask)
			out.extend(self._frame(fc, b0 & 0x80, b0 & 0x40, b0 & 0x0f, payload))
		self.buf[fc] = buf
		return out

	def _frame(self, fc, fin, rsv1, op, payload):
		if op >= 8:
			line = "[ws] {}".format(WS_OPS.get(op, "opcode {}".format(op)))
			if op == 8 and len(payload) >= 2:
				line += " code={} reason={!r}".format(struct.unpack(">H", payload[:2])[0], _s(payload[2:]))
			elif payload:
				line += " {!r}".format(payload[:125])
			return [line]
		if op != 0:
			self.frag[fc] = [op, bool(rsv1), bytearray(payload)]
		elif self.frag[fc] is None:
			return ["[ws] unexpected continuation frame ({} bytes)".format(len(payload))]
		else:
			self.frag[fc][2] += payload
		if not fin:
			return []
		op, compressed, data = self.frag[fc]
		self.frag[fc] = None
		data = bytes(data)
		notes = []
		if compressed and self.deflate:
			try:
				data = self._inflate(fc, data)
				notes.append("permessage-deflate")
			except zlib.error as e:
				notes.append("inflate failed: {}".format(e))
		head = "[ws] {} message {} bytes{}".format(WS_OPS.get(op), len(data), " (" + ", ".join(notes) + ")" if notes else "")
		if op == 2 and self.inner is not None:
			return [head] + self.inner.feed(data, fc)
		if op == 1:
			text = data.decode("utf-8", "replace")
			try:
				body = json.dumps(json.loads(text), indent=2, ensure_ascii=False)
			except ValueError:
				body = _trunc(text)
		else:
			body = decode_body(data, [])
		return [head, body]


# ---------------------------------------------------------------------------
# TLS on a plain TCP connection (handshake only; STARTTLS lands here too)
# ---------------------------------------------------------------------------

TLS_CT = {20: "ChangeCipherSpec", 21: "Alert", 22: "Handshake", 23: "ApplicationData", 24: "Heartbeat"}
TLS_VERSIONS = {0x0300: "SSL3.0", 0x0301: "TLS1.0", 0x0302: "TLS1.1", 0x0303: "TLS1.2", 0x0304: "TLS1.3"}


def looks_like_tls(data):
	return len(data) >= 6 and data[0] == 22 and data[1] == 3 and data[2] <= 4 and data[5] in (1, 2)


class TLSSession(StreamSession):
	name = "tls"

	def __init__(self):
		super().__init__()
		self.buf = {True: b"", False: b""}
		self.hs = {True: b"", False: b""}
		self.encrypted = {True: False, False: False}
		self.appdata = {True: 0, False: 0}
		self.version = None

	def feed(self, data, from_client):
		fc = from_client
		buf = self.buf[fc] + data
		out = []
		while len(buf) >= 5:
			ct, ver, ln = buf[0], struct.unpack(">H", buf[1:3])[0], struct.unpack(">H", buf[3:5])[0]
			if ct not in TLS_CT or ver >> 8 != 3:
				out.append("[tls] lost record sync")
				buf = b""
				break
			if len(buf) < 5 + ln:
				break
			payload = buf[5:5 + ln]
			buf = buf[5 + ln:]
			if ct == 22 and not self.encrypted[fc]:
				self.hs[fc] += payload
				msgs, self.hs[fc] = split_handshake(self.hs[fc])
				for htype, msg in msgs:
					lines = decode_handshake_message(htype, msg)
					out.extend("[tls] " + l for l in lines)
					if htype == 2:
						if any("supported_versions: 0304" in l for l in lines):
							# TLS 1.3: everything after ServerHello is encrypted
							self.version = "TLS1.3"
							self.encrypted[False] = True
						else:
							self.version = TLS_VERSIONS.get(struct.unpack(">H", msg[:2])[0])
			elif ct == 20:
				out.append("[tls] ChangeCipherSpec")
				self.encrypted[fc] = True
			elif ct == 21:
				if len(payload) == 2 and not self.encrypted[fc]:
					out.append("[tls] Alert level={} description={}".format(payload[0], payload[1]))
				else:
					out.append("[tls] Alert (encrypted)")
			elif ct == 23 or (ct == 22 and self.encrypted[fc]):
				self.encrypted[fc] = True
				self.appdata[fc] += 1
				if self.appdata[fc] == 1:
					out.append("[tls] {} encrypted records follow (not decoded)".format(self.version or TLS_VERSIONS.get(ver, hex(ver))))
		self.buf[fc] = buf
		return out


STARTTLS_RE = re.compile(rb"^(?:\S+ )?(STARTTLS|STLS|AUTH TLS|AUTH SSL)\s*\r?\n", re.I | re.M)


# ---------------------------------------------------------------------------
# Redis (RESP2 / RESP3)
# ---------------------------------------------------------------------------

def parse_resp(buf, pos=0):
	if pos >= len(buf):
		raise Incomplete
	t = buf[pos:pos + 1]
	end = buf.find(b"\r\n", pos)
	if end < 0:
		raise Incomplete
	line = buf[pos + 1:end]
	nxt = end + 2
	if t in (b"+", b"(", b","):
		return ("str", _s(line)), nxt
	if t == b"-":
		return ("err", _s(line)), nxt
	if t == b":":
		return ("int", int(line)), nxt
	if t == b"_":
		return ("nil", None), nxt
	if t == b"#":
		return ("bool", line == b"t"), nxt
	if t in (b"$", b"=", b"!"):
		n = int(line)
		if n < 0:
			return ("nil", None), nxt
		if len(buf) < nxt + n + 2:
			raise Incomplete
		return ("err" if t == b"!" else "bulk", buf[nxt:nxt + n]), nxt + n + 2
	if t in (b"*", b"~", b">", b"%", b"|"):
		n = int(line)
		if n < 0:
			return ("nil", None), nxt
		count = n * 2 if t in (b"%", b"|") else n
		items = []
		for _ in range(count):
			v, nxt = parse_resp(buf, nxt)
			items.append(v)
		if t == b"|":  # attribute: followed by the actual value
			return parse_resp(buf, nxt)
		return ("map" if t == b"%" else "array", items), nxt
	# inline command
	return ("inline", _s(line).split()), nxt


def format_resp(v, indent=""):
	kind, val = v
	if kind == "bulk":
		text = _is_text(val)
		return repr(text) if text is not None else "<{} bytes> {}".format(len(val), val[:32].hex())
	if kind == "err":
		return "(error) " + _s(val)
	if kind == "int":
		return "(integer) {}".format(val)
	if kind == "nil":
		return "(nil)"
	if kind == "bool":
		return "(boolean) {}".format(val)
	if kind == "str":
		return val
	if kind in ("array", "map"):
		if not val:
			return "(empty)"
		return "\n".join("{}{}) {}".format(indent, i + 1, format_resp(x, indent + "   ")) for i, x in enumerate(val))
	return str(val)


def looks_like_redis(data, from_client, port):
	if from_client and re.match(rb"^\*\d+\r\n\$\d+\r\n", data):
		return True
	return port == 6379 and data[:1] in (b"+", b"-", b":", b"$", b"*", b"P", b"H", b"A")


class RedisSession(StreamSession):
	name = "redis"

	def __init__(self):
		super().__init__()
		self.buf = {True: b"", False: b""}

	def feed(self, data, from_client):
		buf = self.buf[from_client] + data
		out, pos = [], 0
		while pos < len(buf):
			try:
				v, pos2 = parse_resp(buf, pos)
			except Incomplete:
				break
			except ValueError:
				out.append("[redis] parse error")
				pos = len(buf)
				break
			pos = pos2
			if from_client and v[0] in ("array", "inline"):
				args = v[1] if v[0] == "inline" else [format_resp(a) if a[0] != "bulk" else (_is_text(a[1]) or "<{} bytes>".format(len(a[1]))) for a in v[1]]
				out.append("[redis] > " + _trunc(" ".join(str(a) for a in args), 1000))
			else:
				out.append("[redis] < " + format_resp(v))
		self.buf[from_client] = buf[pos:]
		return out


# ---------------------------------------------------------------------------
# MQTT 3.1 / 3.1.1 / 5
# ---------------------------------------------------------------------------

MQTT_TYPES = {1: "CONNECT", 2: "CONNACK", 3: "PUBLISH", 4: "PUBACK", 5: "PUBREC", 6: "PUBREL", 7: "PUBCOMP",
	8: "SUBSCRIBE", 9: "SUBACK", 10: "UNSUBSCRIBE", 11: "UNSUBACK", 12: "PINGREQ", 13: "PINGRESP",
	14: "DISCONNECT", 15: "AUTH"}


def mqtt_varint(buf, pos):
	val, mult = 0, 1
	for _ in range(4):
		if pos >= len(buf):
			raise Incomplete
		b = buf[pos]; pos += 1
		val += (b & 0x7f) * mult
		mult *= 128
		if not b & 0x80:
			return val, pos
	raise ValueError("bad MQTT varint")


def looks_like_mqtt(data):
	if len(data) < 10 or data[0] != 0x10:
		return False
	try:
		_, p = mqtt_varint(data, 1)
	except (Incomplete, ValueError):
		return False
	return data[p:p + 6] == b"\x00\x04MQTT" or data[p:p + 8] == b"\x00\x06MQIsdp"


class MQTTSession(StreamSession):
	name = "mqtt"

	def __init__(self):
		super().__init__()
		self.buf = {True: b"", False: b""}
		self.version = 4

	def feed(self, data, from_client):
		buf = self.buf[from_client] + data
		out, pos = [], 0
		while pos + 2 <= len(buf):
			try:
				rl, body_start = mqtt_varint(buf, pos + 1)
			except Incomplete:
				break
			except ValueError:
				out.append("[mqtt] bad packet")
				pos = len(buf)
				break
			if body_start + rl > len(buf):
				break
			try:
				out.extend(self._packet(buf[pos], buf[body_start:body_start + rl]))
			except Exception as e:
				out.append("[mqtt] decode error: {}".format(e))
			pos = body_start + rl
		self.buf[from_client] = buf[pos:]
		return out

	def _str(self, b, p):
		n = struct.unpack(">H", b[p:p + 2])[0]
		return b[p + 2:p + 2 + n], p + 2 + n

	def _props(self, b, p):
		if self.version < 5:
			return p
		n, p = mqtt_varint(b, p)
		return p + n

	def _packet(self, h, b):
		t, flags = h >> 4, h & 0x0f
		name = MQTT_TYPES.get(t, "type {}".format(t))
		if t == 1:
			proto, p = self._str(b, 0)
			self.version = b[p]
			cflags = b[p + 1]
			keepalive = struct.unpack(">H", b[p + 2:p + 4])[0]
			p = self._props(b, p + 4)
			cid, p = self._str(b, p)
			lines = ["[mqtt] CONNECT {} v{} client_id={!r} keepalive={} clean={}".format(_s(proto), self.version, _s(cid), keepalive, bool(cflags & 2))]
			if cflags & 0x04:
				p = self._props(b, p)
				wt, p = self._str(b, p)
				wp, p = self._str(b, p)
				lines.append("  will topic={!r} qos={} retain={} payload={!r}".format(_s(wt), (cflags >> 3) & 3, bool(cflags & 0x20), _trunc(wp, 200)))
			if cflags & 0x80:
				u, p = self._str(b, p)
				lines.append("  username={!r}".format(_s(u)))
			if cflags & 0x40:
				pw, p = self._str(b, p)
				lines.append("  password={!r}".format(_s(pw)))
			return lines
		if t == 2:
			return ["[mqtt] CONNACK session_present={} code={}".format(b[0] & 1, b[1])]
		if t == 3:
			qos = (flags >> 1) & 3
			topic, p = self._str(b, 0)
			pid = ""
			if qos:
				pid = " id={}".format(struct.unpack(">H", b[p:p + 2])[0]); p += 2
			p = self._props(b, p)
			payload = b[p:]
			return ["[mqtt] PUBLISH topic={!r} qos={} retain={} dup={}{} ({} bytes)".format(_s(topic), qos, flags & 1, (flags >> 3) & 1, pid, len(payload)),
				decode_body(payload, [])]
		if t in (4, 5, 6, 7, 11):
			return ["[mqtt] {} id={}".format(name, struct.unpack(">H", b[0:2])[0])]
		if t in (8, 10):
			pid = struct.unpack(">H", b[0:2])[0]
			p = self._props(b, 2)
			topics = []
			while p < len(b):
				tp, p = self._str(b, p)
				if t == 8:
					topics.append("{} (qos {})".format(_s(tp), b[p] & 3)); p += 1
				else:
					topics.append(_s(tp))
			return ["[mqtt] {} id={} topics: {}".format(name, pid, ", ".join(topics))]
		if t == 9:
			pid = struct.unpack(">H", b[0:2])[0]
			p = self._props(b, 2)
			return ["[mqtt] SUBACK id={} codes={}".format(pid, list(b[p:]))]
		return ["[mqtt] {}".format(name)]


# ---------------------------------------------------------------------------
# PostgreSQL wire protocol (v3)
# ---------------------------------------------------------------------------

PG_SSL, PG_GSS, PG_CANCEL, PG_V3 = 80877103, 80877104, 80877102, 196608
PG_AUTH = {0: "AuthenticationOk", 2: "KerberosV5", 3: "CleartextPassword", 5: "MD5Password", 7: "GSS",
	8: "GSSContinue", 9: "SSPI", 10: "SASL", 11: "SASLContinue", 12: "SASLFinal"}
PG_ERR_FIELDS = {"S": "severity", "V": "severity", "C": "code", "M": "message", "D": "detail", "H": "hint", "P": "position"}


def looks_like_postgres(data, from_client):
	if not from_client or len(data) < 8:
		return False
	ln, code = struct.unpack(">II", data[:8])
	return 8 <= ln <= 10000 and code in (PG_SSL, PG_GSS, PG_CANCEL, PG_V3)


def _cstrings(b):
	return [_s(x) for x in b.split(b"\x00")]


class PostgresSession(StreamSession):
	name = "postgresql"

	def __init__(self):
		super().__init__()
		self.buf = {True: b"", False: b""}
		self.startup = True
		self.ssl_requested = False
		self.columns = []
		self.rows = 0

	def feed(self, data, from_client):
		buf = self.buf[from_client] + data
		out, pos = [], 0
		while True:
			if not from_client and self.ssl_requested and pos < len(buf):
				self.ssl_requested = False
				answer = buf[pos:pos + 1]
				pos += 1
				if answer == b"S":
					out.append("[pg] server accepted SSL, TLS handshake follows")
					self.switch = (TLSSession(), {True: self.buf[True], False: buf[pos:]})
					self.buf = {True: b"", False: b""}
					return out
				out.append("[pg] server refused SSL ({!r})".format(answer))
				continue
			if from_client and self.startup:
				if len(buf) - pos < 8:
					break
				ln, code = struct.unpack(">II", buf[pos:pos + 8])
				if len(buf) - pos < ln:
					break
				body = buf[pos + 8:pos + ln]
				pos += ln
				if code in (PG_SSL, PG_GSS):
					out.append("[pg] {}".format("SSLRequest" if code == PG_SSL else "GSSENCRequest"))
					self.ssl_requested = True
				elif code == PG_CANCEL:
					out.append("[pg] CancelRequest")
				else:
					parts = _cstrings(body)
					params = dict(zip(parts[0::2], parts[1::2]))
					params.pop("", None)
					out.append("[pg] StartupMessage v3 {}".format(params))
					self.startup = False
				continue
			if len(buf) - pos < 5:
				break
			t = chr(buf[pos])
			ln = struct.unpack(">I", buf[pos + 1:pos + 5])[0]
			if len(buf) - pos < 1 + ln:
				break
			body = buf[pos + 5:pos + 1 + ln]
			pos += 1 + ln
			try:
				line = self._client(t, body) if from_client else self._server(t, body)
			except Exception as e:
				line = "[pg] {} decode error: {}".format(t, e)
			if line:
				out.append(line)
		self.buf[from_client] = buf[pos:]
		return out

	def _client(self, t, b):
		if t == "Q":
			return "[pg] > Query: " + _trunc(b.rstrip(b"\x00"))
		if t == "P":
			parts = b.split(b"\x00", 2)
			return "[pg] > Parse stmt={!r}: {}".format(_s(parts[0]), _trunc(parts[1]))
		if t == "B":
			parts = b.split(b"\x00", 2)
			return "[pg] > Bind portal={!r} stmt={!r}".format(_s(parts[0]), _s(parts[1]))
		if t == "E":
			return "[pg] > Execute portal={!r}".format(_s(b.split(b"\x00")[0]))
		if t == "p":
			return "[pg] > Password/SASL response: {!r}".format(_trunc(b.rstrip(b"\x00"), 300))
		names = {"S": "Sync", "X": "Terminate", "D": "Describe", "C": "Close", "H": "Flush", "d": "CopyData", "c": "CopyDone", "f": "CopyFail", "F": "FunctionCall"}
		return "[pg] > {}".format(names.get(t, "message {!r}".format(t)))

	def _server(self, t, b):
		if t == "R":
			code = struct.unpack(">I", b[:4])[0]
			extra = ""
			if code == 5:
				extra = " salt={}".format(b[4:8].hex())
			elif code == 10:
				extra = " mechanisms={}".format([m for m in _cstrings(b[4:]) if m])
			return "[pg] < Auth {}{}".format(PG_AUTH.get(code, code), extra)
		if t == "S":
			k, v = _cstrings(b)[:2]
			return "[pg] < ParameterStatus {}={}".format(k, v)
		if t == "K":
			return None
		if t == "Z":
			return "[pg] < ReadyForQuery ({})".format(chr(b[0]))
		if t == "T":
			n = struct.unpack(">H", b[:2])[0]
			p, cols = 2, []
			for _ in range(n):
				e = b.index(b"\x00", p)
				cols.append(_s(b[p:e]))
				p = e + 1 + 18
			self.columns, self.rows = cols, 0
			return "[pg] < RowDescription {}".format(cols)
		if t == "D":
			self.rows += 1
			if self.rows > MAX_ROWS:
				return "[pg] < ... (more rows not shown)" if self.rows == MAX_ROWS + 1 else None
			n = struct.unpack(">H", b[:2])[0]
			p, vals = 2, []
			for _ in range(n):
				ln = struct.unpack(">i", b[p:p + 4])[0]; p += 4
				if ln < 0:
					vals.append(None)
				else:
					vals.append(_trunc(b[p:p + ln], 200)); p += ln
			if len(self.columns) == len(vals):
				return "[pg] < Row " + ", ".join("{}={!r}".format(c, v) for c, v in zip(self.columns, vals))
			return "[pg] < Row {}".format(vals)
		if t == "C":
			return "[pg] < CommandComplete {}".format(_s(b.rstrip(b"\x00")))
		if t in ("E", "N"):
			fields = {}
			for f in b.split(b"\x00"):
				if f:
					fields[PG_ERR_FIELDS.get(chr(f[0]), chr(f[0]))] = _s(f[1:])
			return "[pg] < {} {}".format("Error" if t == "E" else "Notice", fields)
		names = {"1": "ParseComplete", "2": "BindComplete", "3": "CloseComplete", "n": "NoData", "s": "PortalSuspended",
			"t": "ParameterDescription", "I": "EmptyQueryResponse", "A": "Notification", "G": "CopyInResponse", "H": "CopyOutResponse", "d": "CopyData", "c": "CopyDone"}
		return "[pg] < {}".format(names.get(t, "message {!r}".format(t)))


# ---------------------------------------------------------------------------
# MySQL / MariaDB client-server protocol
# ---------------------------------------------------------------------------

MYSQL_CMDS = {0x01: "QUIT", 0x02: "INIT_DB", 0x03: "QUERY", 0x04: "FIELD_LIST", 0x09: "STATISTICS", 0x0e: "PING",
	0x11: "CHANGE_USER", 0x16: "STMT_PREPARE", 0x17: "STMT_EXECUTE", 0x18: "STMT_SEND_LONG_DATA", 0x19: "STMT_CLOSE",
	0x1a: "STMT_RESET", 0x1f: "RESET_CONNECTION"}
CLIENT_CONNECT_WITH_DB, CLIENT_SSL, CLIENT_SECURE_CONN = 0x8, 0x800, 0x8000
CLIENT_PLUGIN_AUTH, CLIENT_LENENC_AUTH, CLIENT_DEPRECATE_EOF = 0x80000, 0x200000, 0x1000000


def looks_like_mysql(data, from_client):
	if from_client or len(data) < 10 or data[3] != 0 or data[4] != 0x0a:
		return False
	ln = int.from_bytes(data[0:3], "little")
	nul = data.find(b"\x00", 5)
	return ln <= len(data) - 4 + 64 and 5 < nul < 5 + 64 and _is_text(data[5:nul]) is not None


def mysql_lenenc(b, p):
	f = b[p]
	if f < 0xfb:
		return f, p + 1
	if f == 0xfb:
		return None, p + 1
	if f == 0xfc:
		return int.from_bytes(b[p + 1:p + 3], "little"), p + 3
	if f == 0xfd:
		return int.from_bytes(b[p + 1:p + 4], "little"), p + 4
	return int.from_bytes(b[p + 1:p + 9], "little"), p + 9


def mysql_lenenc_str(b, p):
	n, p = mysql_lenenc(b, p)
	if n is None:
		return None, p
	return b[p:p + n], p + n


class MySQLSession(StreamSession):
	name = "mysql"

	def __init__(self):
		super().__init__()
		self.buf = {True: b"", False: b""}
		self.phase = "handshake"
		self.server_caps = 0
		self.caps = 0
		self.rs = None
		self.last_cmd = None

	def feed(self, data, from_client):
		buf = self.buf[from_client] + data
		out, pos = [], 0
		while len(buf) - pos >= 4:
			ln = int.from_bytes(buf[pos:pos + 3], "little")
			seq = buf[pos + 3]
			if len(buf) - pos < 4 + ln:
				break
			payload = buf[pos + 4:pos + 4 + ln]
			pos += 4 + ln
			try:
				lines = self._client(payload, seq) if from_client else self._server(payload)
			except Exception as e:
				lines = ["[mysql] decode error: {}".format(e)]
			out.extend(lines)
			if self.switch is not None:
				self.switch = (self.switch[0], {True: buf[pos:] if from_client else self.buf[True],
					False: self.buf[False] if from_client else buf[pos:]})
				self.buf = {True: b"", False: b""}
				return out
		self.buf[from_client] = buf[pos:]
		return out

	def _client(self, p, seq):
		if self.phase == "handshake" and seq == 1:
			caps = struct.unpack("<I", p[0:4])[0]
			self.caps = caps & self.server_caps if self.server_caps else caps
			if len(p) == 32:
				self.switch = (TLSSession(), {})
				return ["[mysql] > SSLRequest (TLS handshake follows)"]
			q = 32
			e = p.index(b"\x00", q)
			user = _s(p[q:e]); q = e + 1
			if caps & CLIENT_LENENC_AUTH:
				auth, q = mysql_lenenc_str(p, q)
			elif caps & CLIENT_SECURE_CONN:
				auth = p[q + 1:q + 1 + p[q]]; q += 1 + p[q]
			else:
				e = p.index(b"\x00", q); auth = p[q:e]; q = e + 1
			db = plugin = ""
			if caps & CLIENT_CONNECT_WITH_DB and q < len(p):
				e = p.index(b"\x00", q); db = _s(p[q:e]); q = e + 1
			if caps & CLIENT_PLUGIN_AUTH and q < len(p):
				e = p.find(b"\x00", q); plugin = _s(p[q:e if e >= 0 else len(p)])
			self.phase = "auth"
			return ["[mysql] > Login user={!r} db={!r} plugin={!r} auth={}".format(user, db, plugin, (auth or b"").hex())]
		if self.phase != "command":
			return ["[mysql] > auth data {}".format(p.hex()[:128])]
		cmd = p[0]
		self.last_cmd, self.rs = cmd, None
		name = MYSQL_CMDS.get(cmd, "COMMAND 0x{:02x}".format(cmd))
		if cmd in (0x02, 0x03, 0x16):
			return ["[mysql] > {}: {}".format(name, _trunc(p[1:]))]
		if cmd in (0x17, 0x19, 0x1a) and len(p) >= 5:
			return ["[mysql] > {} stmt_id={}".format(name, struct.unpack("<I", p[1:5])[0])]
		return ["[mysql] > {}".format(name)]

	def _server(self, p):
		if not p:
			return []
		h = p[0]
		if self.phase == "handshake" and h == 0x0a:
			e = p.index(b"\x00", 1)
			version = _s(p[1:e]); q = e + 1
			conn_id = struct.unpack("<I", p[q:q + 4])[0]; q += 4 + 8 + 1
			caps = struct.unpack("<H", p[q:q + 2])[0]; q += 2
			if len(p) > q + 5:
				caps |= struct.unpack("<H", p[q + 3:q + 5])[0] << 16
			self.server_caps = caps
			plugin = _s(p[p.rfind(b"\x00", 0, len(p) - 1) + 1:].rstrip(b"\x00")) if caps & CLIENT_PLUGIN_AUTH else ""
			return ["[mysql] < Greeting version={} conn_id={} ssl={} plugin={}".format(version, conn_id, bool(caps & CLIENT_SSL), plugin)]
		if h == 0xff:
			code = struct.unpack("<H", p[1:3])[0]
			msg = p[3:]
			state = ""
			if msg[:1] == b"#":
				state, msg = _s(msg[1:6]), msg[6:]
			self.rs = None
			return ["[mysql] < ERR {} {} {}".format(code, state, _s(msg))]
		if self.phase == "auth":
			if h == 0x00:
				self.phase = "command"
				return ["[mysql] < Auth OK"]
			if h == 0xfe:
				return ["[mysql] < AuthSwitchRequest plugin={}".format(_s(p[1:].split(b"\x00")[0]))]
			if h == 0x01:
				return ["[mysql] < AuthMoreData {}".format({b"\x03": "fast auth OK", b"\x04": "full auth required"}.get(p[1:2], p[1:].hex()[:64]))]
			return []
		if self.phase != "command":
			return []
		return self._result(p)

	def _result(self, p):
		h = p[0]
		rs = self.rs
		if rs is None:
			if h == 0x00:
				if self.last_cmd == 0x16 and len(p) >= 12:
					sid, ncols, nparams = struct.unpack("<IHH", p[1:9])
					self.rs = {"skip": True}
					return ["[mysql] < STMT_PREPARE_OK stmt_id={} columns={} params={}".format(sid, ncols, nparams)]
				rows, q = mysql_lenenc(p, 1)
				last_id, q = mysql_lenenc(p, q)
				return ["[mysql] < OK affected_rows={} last_insert_id={}".format(rows, last_id)]
			if h == 0xfe and len(p) < 9:
				return ["[mysql] < EOF"]
			if h == 0xfb:
				return ["[mysql] < LOCAL INFILE request {!r}".format(_s(p[1:]))]
			n, _ = mysql_lenenc(p, 0)
			self.rs = {"n": n, "cols": [], "state": "cols", "rows": 0, "binary": self.last_cmd == 0x17}
			return []
		if rs.get("skip"):
			return []
		if rs["state"] == "cols":
			q = 0
			for _ in range(4):  # catalog, schema, table, org_table
				_, q = mysql_lenenc_str(p, q)
			name, q = mysql_lenenc_str(p, q)
			rs["cols"].append(_s(name))
			if len(rs["cols"]) == rs["n"]:
				rs["state"] = "rows" if self.caps & CLIENT_DEPRECATE_EOF else "col_eof"
				return ["[mysql] < Columns {}".format(rs["cols"])]
			return []
		if rs["state"] == "col_eof":
			rs["state"] = "rows"
			if h == 0xfe and len(p) < 9:
				return []
		if h == 0xfe and len(p) < 0xffffff and (len(p) < 9 or self.caps & CLIENT_DEPRECATE_EOF):
			self.rs = None
			return ["[mysql] < End of result set ({} rows)".format(rs["rows"])]
		rs["rows"] += 1
		if rs["rows"] > MAX_ROWS:
			return ["[mysql] < ... (more rows not shown)"] if rs["rows"] == MAX_ROWS + 1 else []
		if rs["binary"]:
			return ["[mysql] < Binary row {}".format(p[:64].hex())]
		vals, q = [], 0
		while q < len(p):
			v, q = mysql_lenenc_str(p, q)
			vals.append(None if v is None else _trunc(v, 200))
		if len(vals) == len(rs["cols"]):
			return ["[mysql] < Row " + ", ".join("{}={!r}".format(c, v) for c, v in zip(rs["cols"], vals))]
		return ["[mysql] < Row {}".format(vals)]


# ---------------------------------------------------------------------------
# DNS over TCP (2-byte length prefix)
# ---------------------------------------------------------------------------

class DNSTCPSession(StreamSession):
	name = "dns-tcp"

	def __init__(self):
		super().__init__()
		self.buf = {True: b"", False: b""}

	def feed(self, data, from_client):
		from datagram_decoders import decode_dns
		buf = self.buf[from_client] + data
		out = []
		while len(buf) >= 2:
			ln = struct.unpack(">H", buf[:2])[0]
			if len(buf) < 2 + ln:
				break
			out.extend(decode_dns(buf[2:2 + ln]) or ["[dns] unparseable message"])
			buf = buf[2 + ln:]
		self.buf[from_client] = buf
		return out


# ---------------------------------------------------------------------------
# Detection
# ---------------------------------------------------------------------------

def detect_stream(data, from_client, port=None, alpn=None, protocol="tcp"):
	"""Pick a session for the first bytes seen on a connection, or None."""
	n = min(len(data), len(H2_PREFACE))
	if alpn == "h2" or (from_client and n >= 3 and data[:n] == H2_PREFACE[:n]):
		return H2Session()
	if looks_like_http1(data):
		return HTTP1Session()
	if looks_like_tls(data):
		return TLSSession()
	if looks_like_postgres(data, from_client):
		return PostgresSession()
	if looks_like_mysql(data, from_client):
		return MySQLSession()
	if looks_like_mqtt(data):
		return MQTTSession()
	if looks_like_redis(data, from_client, port):
		return RedisSession()
	if port == 53 and len(data) >= 14:
		return DNSTCPSession()
	return None
