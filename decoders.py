"""
Automatic protocol / payload decoders for OmniProxy.

- HTTP/2: stateful frame decoder (hyperframe + HPACK) for raw TLS/TCP streams
- QUIC (UDP): long/short header parsing, Initial packet decryption (v1/v2),
  CRYPTO frame reassembly and TLS ClientHello/ServerHello decoding (SNI, ALPN)
- HTTP/3: frame decoder for raw HTTP/3 stream payloads
- Bodies: Content-Encoding (gzip/deflate/br/zstd), JSON, form-urlencoded,
  gRPC (length-prefixed), schemaless protobuf, text

Every decoder is best effort: on any error it returns None/partial output and
never raises into the proxy data path.
"""

import gzip, json, struct, zlib, string
from urllib.parse import parse_qsl

try:
	import brotli
except ImportError:
	brotli = None

try:
	import zstandard
except ImportError:
	zstandard = None

try:
	from hyperframe.frame import Frame, HeadersFrame, ContinuationFrame, DataFrame, PushPromiseFrame
	from hpack import Decoder as HPACKDecoder
	H2_DECODE = True
except ImportError:
	H2_DECODE = False

try:
	from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
	from cryptography.hazmat.primitives.ciphers.aead import AESGCM
	from cryptography.hazmat.primitives import hashes, hmac
	QUIC_DECRYPT = True
except ImportError:
	QUIC_DECRYPT = False

MAX_BODY_PREVIEW = 4096
PRINTABLE = set(string.printable)


def _s(v):
	return v.decode('utf-8', 'replace') if isinstance(v, (bytes, bytearray)) else str(v)


def _hexpreview(data, limit=256):
	from logger_callbacks import hexdump
	out = hexdump(bytes(data[:limit]))
	if len(data) > limit:
		out += "\n... ({} more bytes)".format(len(data) - limit)
	return out


def _is_text(data):
	try:
		text = bytes(data).decode('utf-8')
	except UnicodeDecodeError:
		return None
	if all(c in PRINTABLE or ord(c) > 127 for c in text):
		return text
	return None


def headers_to_dict(headers):
	"""Normalize a list of (name, value) pairs (bytes or str) to a lowercase dict."""
	d = {}
	for k, v in headers or []:
		d[_s(k).lower()] = _s(v)
	return d


def format_headers(headers, indent="  "):
	return "\n".join("{}{}: {}".format(indent, _s(k), _s(v)) for k, v in headers)


# ---------------------------------------------------------------------------
# Varints
# ---------------------------------------------------------------------------

def quic_varint(buf, pos):
	"""QUIC variable-length integer (RFC 9000 16). Returns (value, new_pos)."""
	first = buf[pos]
	length = 1 << (first >> 6)
	if pos + length > len(buf):
		raise ValueError("truncated varint")
	value = first & 0x3f
	for i in range(1, length):
		value = (value << 8) | buf[pos + i]
	return value, pos + length


def pb_varint(buf, pos):
	"""Protobuf base-128 varint. Returns (value, new_pos)."""
	result = shift = 0
	while True:
		if pos >= len(buf) or shift > 63:
			raise ValueError("bad varint")
		b = buf[pos]
		pos += 1
		result |= (b & 0x7f) << shift
		if not b & 0x80:
			return result, pos
		shift += 7


# ---------------------------------------------------------------------------
# Body decoders
# ---------------------------------------------------------------------------

def decompress(data, encoding):
	"""Undo Content-Encoding / grpc-encoding. Returns (data, applied_list)."""
	applied = []
	for enc in reversed([e.strip().lower() for e in (encoding or "").split(",") if e.strip()]):
		try:
			if enc in ("gzip", "x-gzip"):
				data = gzip.decompress(data)
			elif enc == "deflate":
				try:
					data = zlib.decompress(data)
				except zlib.error:
					data = zlib.decompress(data, -zlib.MAX_WBITS)
			elif enc == "br" and brotli:
				data = brotli.decompress(data)
			elif enc == "zstd" and zstandard:
				data = zstandard.ZstdDecompressor().decompressobj().decompress(data)
			elif enc == "identity":
				continue
			else:
				applied.append(enc + "(unsupported)")
				break
			applied.append(enc)
		except Exception as e:
			applied.append("{}(failed: {})".format(enc, e))
			break
	return data, applied


def decode_protobuf(data, depth=0, max_depth=6):
	"""Schemaless protobuf decode. Returns list of lines or None if not protobuf."""
	pos, lines, pad = 0, [], "  " * depth
	data = bytes(data)
	try:
		while pos < len(data):
			key, pos = pb_varint(data, pos)
			field, wt = key >> 3, key & 7
			if field == 0:
				return None
			if wt == 0:
				v, pos = pb_varint(data, pos)
				lines.append("{}{}: {}".format(pad, field, v))
			elif wt == 1:
				if pos + 8 > len(data):
					return None
				raw = data[pos:pos + 8]; pos += 8
				lines.append("{}{}: 0x{} (double {})".format(pad, field, raw[::-1].hex(), struct.unpack("<d", raw)[0]))
			elif wt == 5:
				if pos + 4 > len(data):
					return None
				raw = data[pos:pos + 4]; pos += 4
				lines.append("{}{}: 0x{} (float {})".format(pad, field, raw[::-1].hex(), struct.unpack("<f", raw)[0]))
			elif wt == 2:
				ln, pos = pb_varint(data, pos)
				if pos + ln > len(data):
					return None
				chunk = data[pos:pos + ln]; pos += ln
				nested = decode_protobuf(chunk, depth + 1, max_depth) if depth < max_depth and chunk else None
				text = _is_text(chunk)
				if text is not None and (nested is None or all(32 <= c < 127 for c in chunk)):
					lines.append("{}{}: {!r}".format(pad, field, text))
				elif nested:
					lines.append("{}{} {{".format(pad, field))
					lines.extend(nested)
					lines.append("{}}}".format(pad))
				else:
					lines.append("{}{}: <{} bytes> {}".format(pad, field, ln, chunk[:64].hex()))
			else:
				return None
	except ValueError:
		return None
	return lines


def decode_grpc(data, grpc_encoding=None):
	"""gRPC length-prefixed messages (1 byte flag + 4 byte length)."""
	pos, out, n = 0, [], 0
	while pos + 5 <= len(data):
		flag = data[pos]
		ln = struct.unpack(">I", data[pos + 1:pos + 5])[0]
		msg = bytes(data[pos + 5:pos + 5 + ln])
		pos += 5 + ln
		if flag & 1:
			msg, _ = decompress(msg, grpc_encoding or "gzip")
		out.append("gRPC message #{} ({} bytes{})".format(n, ln, ", compressed" if flag & 1 else ""))
		pb = decode_protobuf(msg)
		out.extend(["  " + l for l in pb] if pb else [_hexpreview(msg)])
		n += 1
	if pos != len(data):
		out.append("({} trailing bytes)".format(len(data) - pos))
	return "\n".join(out) if n else None


def decode_body(body, headers=None):
	"""Decode an HTTP body using its headers. Returns a human readable string."""
	if not body:
		return ""
	h = headers_to_dict(headers)
	ctype = h.get("content-type", "").lower()
	notes = []

	data, applied = decompress(bytes(body), h.get("content-encoding"))
	if applied:
		notes.append("content-encoding: " + ", ".join(applied))

	result = None
	try:
		if "dns-message" in ctype:
			from datagram_decoders import decode_dns
			dns = decode_dns(data)
			result = "\n".join(dns) if dns else None
			notes.append("dns-message")
		elif "grpc" in ctype:
			result = decode_grpc(data, h.get("grpc-encoding"))
			notes.append("grpc")
		elif "json" in ctype or data[:1] in (b"{", b"["):
			try:
				result = json.dumps(json.loads(data), indent=2, ensure_ascii=False)
				notes.append("json")
			except ValueError:
				pass
		elif "x-www-form-urlencoded" in ctype:
			pairs = parse_qsl(_s(data), keep_blank_values=True)
			result = "\n".join("  {} = {}".format(k, v) for k, v in pairs)
			notes.append("form")
		elif "protobuf" in ctype or "x-protobuf" in ctype:
			pb = decode_protobuf(data)
			result = "\n".join(pb) if pb else None
			notes.append("protobuf")
	except Exception as e:
		notes.append("decode error: {}".format(e))

	if result is None:
		text = _is_text(data)
		if text is not None:
			result = text if len(text) <= MAX_BODY_PREVIEW else text[:MAX_BODY_PREVIEW] + "\n... ({} more chars)".format(len(text) - MAX_BODY_PREVIEW)
		else:
			pb = decode_protobuf(data) if len(data) < 65536 else None
			if pb and len(pb) > 0:
				notes.append("guessed protobuf")
				result = "\n".join(pb)
			else:
				result = _hexpreview(data)

	header = "[body {} bytes{}]".format(len(body), "; " + "; ".join(notes) if notes else "")
	return header + "\n" + result


def format_http_message(direction, stream_id, headers, body, trailers=None):
	lines = ["{} stream {}".format(direction, stream_id), format_headers(headers)]
	if body:
		lines.append(decode_body(body, headers))
	if trailers:
		lines.append("  [trailers]")
		lines.append(format_headers(trailers, "    "))
	return "\n".join(lines)


# ---------------------------------------------------------------------------
# HTTP/2 raw frame decoder
# ---------------------------------------------------------------------------

H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


class HTTP2FrameDecoder:
	"""Stateful decoder for one direction of an HTTP/2 connection."""

	def __init__(self):
		self.buf = b""
		self.hpack = HPACKDecoder() if H2_DECODE else None
		self.header_block = {}   # stream_id -> bytes (until END_HEADERS)
		self.streams = {}        # stream_id -> {"headers": [...], "body": bytearray}
		self.preface_checked = False

	def feed(self, data):
		"""Feed raw bytes. Returns list of output lines (may be empty)."""
		if not H2_DECODE:
			return []
		self.buf += data
		out = []
		if not self.preface_checked:
			if len(self.buf) < len(H2_PREFACE) and H2_PREFACE.startswith(self.buf):
				return out
			if self.buf.startswith(H2_PREFACE):
				self.buf = self.buf[len(H2_PREFACE):]
				out.append("HTTP/2 connection preface")
			self.preface_checked = True

		while len(self.buf) >= 9:
			try:
				frame, length = Frame.parse_frame_header(memoryview(self.buf[:9]))
			except Exception as e:
				out.append("HTTP/2 frame header error: {}".format(e))
				self.buf = b""
				break
			if len(self.buf) < 9 + length:
				break
			body = self.buf[9:9 + length]
			self.buf = self.buf[9 + length:]
			try:
				frame.parse_body(memoryview(body))
			except Exception as e:
				out.append("HTTP/2 frame body error: {}".format(e))
				continue
			out.extend(self._handle(frame))
		return out

	def _handle(self, frame):
		name = type(frame).__name__.replace("Frame", "").upper()
		flags = ",".join(sorted(frame.flags))
		out = ["[h2] {} stream={} flags=[{}] len={}".format(name, frame.stream_id, flags, frame.body_len)]
		sid = frame.stream_id

		if isinstance(frame, (HeadersFrame, PushPromiseFrame, ContinuationFrame)):
			target = frame.promised_stream_id if isinstance(frame, PushPromiseFrame) else sid
			self.header_block[target] = self.header_block.get(target, b"") + frame.data
			if "END_HEADERS" in frame.flags:
				block = self.header_block.pop(target)
				try:
					headers = self.hpack.decode(block, raw=True)
				except Exception as e:
					out.append("  HPACK decode error: {}".format(e))
					return out
				st = self.streams.setdefault(target, {"headers": None, "body": bytearray(), "trailers": None})
				if st["headers"] is None:
					st["headers"] = headers
				else:
					st["trailers"] = headers
				out.append(format_headers(headers))
		elif isinstance(frame, DataFrame):
			st = self.streams.setdefault(sid, {"headers": None, "body": bytearray(), "trailers": None})
			st["body"] += frame.data
		else:
			details = {k: v for k, v in vars(frame).items() if k not in ("flags", "stream_id", "body_len", "data") and not k.startswith("_")}
			if details:
				out.append("  " + ", ".join("{}={}".format(k, v) for k, v in details.items()))

		if "END_STREAM" in frame.flags and sid in self.streams:
			st = self.streams.pop(sid)
			if st["body"]:
				out.append(decode_body(st["body"], st["headers"]))
		return out


# ---------------------------------------------------------------------------
# HTTP/3 frame decoder (for decrypted stream payloads)
# ---------------------------------------------------------------------------

H3_FRAME_TYPES = {0x0: "DATA", 0x1: "HEADERS", 0x3: "CANCEL_PUSH", 0x4: "SETTINGS",
				  0x5: "PUSH_PROMISE", 0x7: "GOAWAY", 0xd: "MAX_PUSH_ID"}
H3_SETTINGS = {0x1: "QPACK_MAX_TABLE_CAPACITY", 0x6: "MAX_FIELD_SECTION_SIZE",
			   0x7: "QPACK_BLOCKED_STREAMS", 0x8: "ENABLE_CONNECT_PROTOCOL", 0x33: "H3_DATAGRAM"}


def decode_h3_frames(data):
	"""Decode HTTP/3 frames from a stream payload. Returns list of lines."""
	pos, out = 0, []
	try:
		while pos < len(data):
			ftype, pos = quic_varint(data, pos)
			flen, pos = quic_varint(data, pos)
			payload = data[pos:pos + flen]
			pos += flen
			name = H3_FRAME_TYPES.get(ftype, "UNKNOWN(0x{:x})".format(ftype))
			out.append("[h3] {} len={}".format(name, flen))
			if ftype == 0x4:
				p = 0
				while p < len(payload):
					k, p = quic_varint(payload, p)
					v, p = quic_varint(payload, p)
					out.append("  {} = {}".format(H3_SETTINGS.get(k, hex(k)), v))
			elif ftype in (0x3, 0x7, 0xd):
				v, _ = quic_varint(payload, 0)
				out.append("  id = {}".format(v))
	except Exception as e:
		out.append("[h3] decode stopped: {}".format(e))
	return out


# ---------------------------------------------------------------------------
# TLS handshake (ClientHello / ServerHello) decoder
# ---------------------------------------------------------------------------

TLS_EXT = {0: "server_name", 5: "status_request", 10: "supported_groups", 11: "ec_point_formats", 13: "signature_algorithms", 16: "alpn",
		   18: "signed_cert_timestamp", 21: "padding", 22: "encrypt_then_mac", 23: "extended_master_secret", 27: "compress_certificate",
		   28: "record_size_limit", 35: "session_ticket", 17513: "application_settings", 17613: "application_settings",
		   65037: "encrypted_client_hello", 65281: "renegotiation_info",
		   43: "supported_versions", 45: "psk_key_exchange_modes", 51: "key_share",
		   57: "quic_transport_parameters", 0xffa5: "quic_transport_parameters(draft)", 41: "pre_shared_key", 42: "early_data"}


TLS_HANDSHAKE_TYPES = {0: "HelloRequest", 1: "ClientHello", 2: "ServerHello", 3: "HelloVerifyRequest",
	4: "NewSessionTicket", 8: "EncryptedExtensions", 11: "Certificate", 12: "ServerKeyExchange",
	13: "CertificateRequest", 14: "ServerHelloDone", 15: "CertificateVerify", 16: "ClientKeyExchange",
	20: "Finished", 24: "KeyUpdate"}


def decode_handshake_message(htype, msg, dtls=False):
	"""Decode one complete TLS/DTLS handshake message body."""
	try:
		if htype in (1, 2):
			return _decode_hello(htype, msg, dtls)
		if htype == 11:
			return decode_certificates(msg)
		if htype == 3 and len(msg) >= 3:
			return ["DTLS HelloVerifyRequest cookie={}".format(msg[3:3 + msg[2]].hex())]
		return ["TLS {} ({} bytes)".format(TLS_HANDSHAKE_TYPES.get(htype, "handshake type {}".format(htype)), len(msg))]
	except Exception as e:
		return ["TLS decode error: {}".format(e)]


def decode_certificates(msg):
	"""TLS 1.2 Certificate message: list of DER certs -> subject/issuer/SANs."""
	lines = ["TLS Certificate chain"]
	try:
		from cryptography import x509
	except ImportError:
		return lines
	p, end = 3, 3 + int.from_bytes(msg[0:3], "big")
	n = 0
	while p + 3 <= end:
		ln = int.from_bytes(msg[p:p + 3], "big")
		der = bytes(msg[p + 3:p + 3 + ln])
		p += 3 + ln
		try:
			cert = x509.load_der_x509_certificate(der)
			lines.append("  [{}] subject: {}".format(n, cert.subject.rfc4514_string()))
			lines.append("      issuer:  {}".format(cert.issuer.rfc4514_string()))
			try:
				san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
				names = [str(v.value) for v in san]
				lines.append("      SAN:     {}".format(", ".join(names[:20]) + (" ..." if len(names) > 20 else "")))
			except x509.ExtensionNotFound:
				pass
		except Exception as e:
			lines.append("  [{}] unparseable certificate: {}".format(n, e))
		n += 1
	return lines


def split_handshake(buf, header_len=4):
	"""Split a TLS handshake byte stream into complete (type, body) messages + remainder."""
	msgs, pos = [], 0
	while pos + header_len <= len(buf):
		hlen = int.from_bytes(buf[pos + 1:pos + 4], "big")
		if pos + header_len + hlen > len(buf):
			break
		msgs.append((buf[pos], bytes(buf[pos + header_len:pos + header_len + hlen])))
		pos += header_len + hlen
	return msgs, buf[pos:]


def decode_tls_handshake(data):
	"""Decode TLS handshake messages (no record layer). Returns list of lines."""
	out = []
	msgs, _ = split_handshake(data)
	for htype, msg in msgs:
		out.extend(decode_handshake_message(htype, msg))
	return out


def _decode_hello(htype, m, dtls=False):
	p = 2 + 32
	sid_len = m[p]; p += 1 + sid_len
	lines = []
	if htype == 1 and dtls:
		cookie_len = m[p]
		if cookie_len:
			lines.append("  DTLS cookie: {}".format(m[p + 1:p + 1 + cookie_len].hex()))
		p += 1 + cookie_len
	if htype == 1:
		cs_len = struct.unpack(">H", m[p:p + 2])[0]
		suites = [struct.unpack(">H", m[p + 2 + i:p + 4 + i])[0] for i in range(0, cs_len, 2)]
		p += 2 + cs_len
		p += 1 + m[p]
		lines.insert(0, "TLS ClientHello ciphers=[{}]".format(", ".join("0x{:04x}".format(s) for s in suites)))
	else:
		lines.append("TLS ServerHello cipher=0x{:04x}".format(struct.unpack(">H", m[p:p + 2])[0]))
		p += 3
	if p + 2 > len(m):
		return lines
	ext_end = p + 2 + struct.unpack(">H", m[p:p + 2])[0]
	p += 2
	names = []
	while p + 4 <= ext_end:
		et, el = struct.unpack(">HH", m[p:p + 4])
		ed = m[p + 4:p + 4 + el]
		p += 4 + el
		names.append("GREASE" if (et & 0x0f0f) == 0x0a0a and (et >> 8) == (et & 0xff) else TLS_EXT.get(et, str(et)))
		if et == 0 and len(ed) > 5:
			nl = struct.unpack(">H", ed[3:5])[0]
			lines.append("  SNI: {}".format(_s(ed[5:5 + nl])))
		elif et == 16 and len(ed) > 2:
			q, protos = 2, []
			while q < len(ed):
				protos.append(_s(ed[q + 1:q + 1 + ed[q]])); q += 1 + ed[q]
			lines.append("  ALPN: {}".format(", ".join(protos)))
		elif et == 43:
			vers = [ed[i:i + 2].hex() for i in range(1 if htype == 1 else 0, len(ed), 2)]
			lines.append("  supported_versions: {}".format(", ".join(vers)))
	lines.append("  extensions: {}".format(", ".join(names)))
	return lines


# ---------------------------------------------------------------------------
# QUIC packet decoder (UDP)
# ---------------------------------------------------------------------------

QUIC_V1, QUIC_V2 = 0x00000001, 0x6b3343cf
QUIC_SALTS = {
	QUIC_V1: bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a"),
	QUIC_V2: bytes.fromhex("0dede3def700a6db819381be6e269dcbf9bd2ed9"),
}
LONG_TYPES = {
	QUIC_V1: {0: "Initial", 1: "0-RTT", 2: "Handshake", 3: "Retry"},
	QUIC_V2: {1: "Initial", 2: "0-RTT", 3: "Handshake", 0: "Retry"},
}


def _hkdf_extract(salt, ikm):
	h = hmac.HMAC(salt, hashes.SHA256()); h.update(ikm); return h.finalize()


def _hkdf_expand_label(secret, label, length):
	full = b"tls13 " + label
	info = struct.pack(">H", length) + bytes([len(full)]) + full + b"\x00"
	out, t, i = b"", b"", 1
	while len(out) < length:
		h = hmac.HMAC(secret, hashes.SHA256()); h.update(t + info + bytes([i]))
		t = h.finalize(); out += t; i += 1
	return out[:length]


def quic_initial_keys(dcid, version, is_client):
	salt = QUIC_SALTS[version]
	secret = _hkdf_expand_label(_hkdf_extract(salt, dcid), b"client in" if is_client else b"server in", 32)
	pre = b"quicv2 " if version == QUIC_V2 else b"quic "
	return (_hkdf_expand_label(secret, pre + b"key", 16),
			_hkdf_expand_label(secret, pre + b"iv", 12),
			_hkdf_expand_label(secret, pre + b"hp", 16))


def looks_like_quic(data):
	if len(data) < 7:
		return False
	b0 = data[0]
	if b0 & 0x80:
		ver = struct.unpack(">I", data[1:5])[0]
		return ver in (0, QUIC_V1, QUIC_V2) or (ver & 0xffffff00) == 0xff000000 or (ver & 0x0f0f0f0f) == 0x0a0a0a0a
	return False


class QUICDecoder:
	"""
	Stateful decoder for one UDP flow (both directions share one instance so
	the server's Initial packets can be decrypted with the client's DCID).
	"""

	def __init__(self):
		self.original_dcid = None
		self.is_quic = False
		self.crypto = {True: {}, False: {}}   # is_client -> {offset: bytes}
		self.crypto_done = {True: 0, False: 0}

	def feed(self, data, from_client):
		data = bytes(data)
		if not self.is_quic:
			if not looks_like_quic(data):
				return []
			self.is_quic = True
		out, pos = [], 0
		while pos < len(data):
			try:
				consumed, lines = self._packet(data, pos, from_client)
			except Exception as e:
				out.append("[quic] parse error: {}".format(e))
				break
			out.extend(lines)
			if consumed <= 0:
				break
			pos += consumed
		return out

	def _packet(self, data, pos, from_client):
		b0 = data[pos]
		if not b0 & 0x80:
			rest = data[pos:]
			if not any(rest):
				return len(rest), ["[quic] datagram padding ({} bytes)".format(len(rest))]
			if not b0 & 0x40:
				return len(rest), ["[quic] not a QUIC packet ({} bytes)".format(len(rest))]
			return len(rest), ["[quic] 1-RTT short header packet ({} bytes, encrypted)".format(len(rest))]

		ver = struct.unpack(">I", data[pos + 1:pos + 5])[0]
		p = pos + 5
		dcid = data[p + 1:p + 1 + data[p]]; p += 1 + data[p]
		scid = data[p + 1:p + 1 + data[p]]; p += 1 + data[p]

		if ver == 0:
			vers = [data[i:i + 4].hex() for i in range(p, len(data), 4)]
			return len(data) - pos, ["[quic] Version Negotiation: {}".format(", ".join(vers))]

		ptype = LONG_TYPES.get(ver, LONG_TYPES[QUIC_V1]).get((b0 >> 4) & 3, "?")
		head = "[quic] {} v=0x{:08x} dcid={} scid={}".format(ptype, ver, dcid.hex(), scid.hex())
		if ptype == "Retry":
			return len(data) - pos, [head]

		if ptype == "Initial":
			tlen, p = quic_varint(data, p)
			p += tlen
		length, p = quic_varint(data, p)
		end = p + length
		lines = [head + " len={}".format(length)]

		if ptype == "Initial" and from_client and self.original_dcid is None:
			self.original_dcid = dcid

		if ptype == "Initial" and QUIC_DECRYPT and ver in QUIC_SALTS and self.original_dcid is not None:
			try:
				lines.extend(self._decrypt_initial(data, pos, p, end, ver, from_client))
			except Exception as e:
				lines.append("  decrypt failed: {}".format(e))
		else:
			lines.append("  (encrypted)")
		return end - pos, lines

	def _decrypt_initial(self, data, start, pn_offset, end, ver, from_client):
		key, iv, hp = quic_initial_keys(self.original_dcid, ver, from_client)
		sample = data[pn_offset + 4:pn_offset + 20]
		enc = Cipher(algorithms.AES(hp), modes.ECB()).encryptor()
		mask = enc.update(sample) + enc.finalize()

		header = bytearray(data[start:pn_offset + 4])
		header[0] ^= mask[0] & 0x0f
		pn_len = (header[0] & 0x03) + 1
		rel = pn_offset - start
		for i in range(pn_len):
			header[rel + i] ^= mask[1 + i]
		header = bytes(header[:rel + pn_len])
		pn = int.from_bytes(header[rel:], "big")

		nonce = (int.from_bytes(iv, "big") ^ pn).to_bytes(12, "big")
		payload = AESGCM(key).decrypt(nonce, data[pn_offset + pn_len:end], header)
		return ["  pn={} decrypted {} bytes".format(pn, len(payload))] + self._frames(payload, from_client)

	def _frames(self, payload, from_client):
		out, p, padding = [], 0, 0
		while p < len(payload):
			ft = payload[p]
			if ft == 0x00:
				padding += 1; p += 1; continue
			ft, p = quic_varint(payload, p)
			if ft == 0x01:
				out.append("  PING")
			elif ft in (0x02, 0x03):
				largest, p = quic_varint(payload, p)
				_, p = quic_varint(payload, p)
				count, p = quic_varint(payload, p)
				_, p = quic_varint(payload, p)
				for _ in range(count * 2):
					_, p = quic_varint(payload, p)
				if ft == 0x03:
					for _ in range(3):
						_, p = quic_varint(payload, p)
				out.append("  ACK largest={}".format(largest))
			elif ft == 0x06:
				off, p = quic_varint(payload, p)
				ln, p = quic_varint(payload, p)
				self.crypto[from_client][off] = payload[p:p + ln]
				p += ln
				out.append("  CRYPTO offset={} len={}".format(off, ln))
				out.extend("  " + l for l in self._reassemble(from_client))
			elif ft in (0x1c, 0x1d):
				code, p = quic_varint(payload, p)
				if ft == 0x1c:
					_, p = quic_varint(payload, p)
				rl, p = quic_varint(payload, p)
				out.append("  CONNECTION_CLOSE code=0x{:x} reason={!r}".format(code, _s(payload[p:p + rl])))
				p += rl
			else:
				out.append("  frame 0x{:x} (stopping)".format(ft))
				break
		if padding:
			out.append("  PADDING x{}".format(padding))
		return out

	def _reassemble(self, from_client):
		chunks, done = self.crypto[from_client], self.crypto_done[from_client]
		if done < 0:
			return []
		buf, off = b"", 0
		while off in chunks:
			buf += chunks[off]; off += len(chunks[off])
		if len(buf) < 4:
			return []
		need = 4 + int.from_bytes(buf[1:4], "big")
		if len(buf) < need:
			return ["(TLS handshake {} / {} bytes buffered)".format(len(buf), need)]
		self.crypto_done[from_client] = -1
		self.crypto[from_client] = {}
		return decode_tls_handshake(buf[:need])


# ---------------------------------------------------------------------------
# Message reassembly for the HTTP/2 and HTTP/3 forwarders
# ---------------------------------------------------------------------------

class HTTPMessageTracker:
	"""Collects headers/body/trailers per stream and emits complete messages."""

	def __init__(self, protocol, direction):
		self.protocol = protocol
		self.direction = direction
		self.streams = {}

	def _st(self, sid):
		return self.streams.setdefault(sid, {"headers": None, "body": bytearray(), "trailers": None})

	def headers(self, sid, headers):
		st = self._st(sid)
		if st["headers"] is None:
			st["headers"] = list(headers)
		else:
			st["trailers"] = list(headers)

	def data(self, sid, data):
		self._st(sid)["body"] += data

	def end(self, sid, connection, callback):
		st = self.streams.pop(sid, None)
		if st is None or callback is None:
			return
		try:
			callback(connection, self.protocol, self.direction, sid, st["headers"] or [], bytes(st["body"]), st["trailers"])
		except Exception as e:
			print("[decoder] message callback error: {}".format(e))
