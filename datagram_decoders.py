"""
Datagram (UDP) protocol decoders for OmniProxy: DNS/mDNS/LLMNR, DTLS, STUN/TURN,
RTP/RTCP. QUIC lives in decoders.py.

WebRTC-style flows multiplex STUN, DTLS, TURN ChannelData and RTP/RTCP on one
port; they are told apart by the first byte (RFC 7983):
	0-3 STUN | 20-63 DTLS | 64-79 TURN ChannelData | 128-191 RTP/RTCP
QUIC long headers start at >= 0xC0 and short headers at 0x40-0x7F.
"""

import struct, ipaddress

from decoders import _s, decode_handshake_message, TLS_HANDSHAKE_TYPES, looks_like_quic, QUICDecoder

# ---------------------------------------------------------------------------
# DNS
# ---------------------------------------------------------------------------

DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 13: "HINFO", 15: "MX", 16: "TXT", 28: "AAAA",
	33: "SRV", 35: "NAPTR", 41: "OPT", 43: "DS", 46: "RRSIG", 47: "NSEC", 48: "DNSKEY", 50: "NSEC3",
	64: "SVCB", 65: "HTTPS", 99: "SPF", 252: "AXFR", 255: "ANY", 257: "CAA"}
DNS_RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
DNS_PORTS = (53, 5353, 5355)


def _dns_name(buf, pos):
	labels, end, hops = [], None, 0
	while True:
		if pos >= len(buf):
			raise ValueError("name out of bounds")
		l = buf[pos]
		if l == 0:
			pos += 1
			break
		if l & 0xc0 == 0xc0:
			if end is None:
				end = pos + 2
			pos = ((l & 0x3f) << 8) | buf[pos + 1]
			hops += 1
			if hops > 32:
				raise ValueError("compression loop")
			continue
		if l & 0xc0:
			raise ValueError("bad label")
		labels.append(buf[pos + 1:pos + 1 + l].decode("ascii", "replace"))
		pos += 1 + l
	return (".".join(labels) or "."), (end if end is not None else pos)


def _dns_rdata(t, buf, p, ln):
	rd = buf[p:p + ln]
	if t == 1 and ln == 4:
		return str(ipaddress.IPv4Address(rd))
	if t == 28 and ln == 16:
		return str(ipaddress.IPv6Address(rd))
	if t in (2, 5, 12):
		return _dns_name(buf, p)[0]
	if t == 15:
		return "{} {}".format(struct.unpack(">H", rd[:2])[0], _dns_name(buf, p + 2)[0])
	if t == 16:
		parts, q = [], 0
		while q < ln:
			parts.append(repr(_s(rd[q + 1:q + 1 + rd[q]]))); q += 1 + rd[q]
		return " ".join(parts)
	if t == 33:
		prio, weight, port = struct.unpack(">HHH", rd[:6])
		return "{} {} {} {}".format(prio, weight, port, _dns_name(buf, p + 6)[0])
	if t == 6:
		mname, q = _dns_name(buf, p)
		rname, q = _dns_name(buf, q)
		serial = struct.unpack(">I", buf[q:q + 4])[0]
		return "{} {} serial={}".format(mname, rname, serial)
	if t in (64, 65):
		prio = struct.unpack(">H", rd[:2])[0]
		target, _ = _dns_name(buf, p + 2)
		return "{} {} (+{} bytes params)".format(prio, target, ln)
	return rd[:64].hex() + ("..." if ln > 64 else "")


def decode_dns(data, strict=False):
	"""Decode a DNS message. Returns lines, or None if it does not parse (strict mode is stricter)."""
	try:
		if len(data) < 12:
			return None
		tid, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", data[:12])
		qr, opcode, rcode = flags >> 15, (flags >> 11) & 0xf, flags & 0xf
		if strict and (qd == 0 or qd > 10 or an + ns + ar > 200 or opcode not in (0, 2, 4, 5)):
			return None
		fl = [n for bit, n in ((10, "aa"), (9, "tc"), (8, "rd"), (7, "ra"), (5, "ad"), (4, "cd")) if flags >> bit & 1]
		lines = ["[dns] {} id=0x{:04x} {}{} flags=[{}]".format("response" if qr else "query", tid,
			"opcode={} ".format(opcode) if opcode else "", DNS_RCODES.get(rcode, "rcode={}".format(rcode)), ",".join(fl))]
		p = 12
		for _ in range(qd):
			name, p = _dns_name(data, p)
			qt, qc = struct.unpack(">HH", data[p:p + 4]); p += 4
			lines.append("  ? {} {}{}".format(name, DNS_TYPES.get(qt, qt), " (unicast-response)" if qc & 0x8000 else ""))
		for section, count in (("ans", an), ("auth", ns), ("add", ar)):
			for _ in range(count):
				name, p = _dns_name(data, p)
				t, c, ttl, ln = struct.unpack(">HHIH", data[p:p + 10]); p += 10
				if p + ln > len(data):
					raise ValueError("rdata out of bounds")
				if t == 41:
					lines.append("  [{}] OPT udp_size={} do={}".format(section, c, bool(ttl & 0x8000)))
				else:
					lines.append("  [{}] {} {} {} {}".format(section, name, ttl, DNS_TYPES.get(t, t), _dns_rdata(t, data, p, ln)))
				p += ln
		if strict and p != len(data):
			return None
		return lines
	except (ValueError, IndexError, struct.error):
		return None


# ---------------------------------------------------------------------------
# DTLS (1.0 / 1.2, plus 1.3 detection)
# ---------------------------------------------------------------------------

DTLS_VERSIONS = {0xfeff: "DTLS1.0", 0xfefd: "DTLS1.2", 0xfefc: "DTLS1.3"}
CT_NAMES = {20: "ChangeCipherSpec", 21: "Alert", 22: "Handshake", 23: "ApplicationData", 24: "Heartbeat", 25: "tls12_cid"}


def looks_like_dtls(data):
	return len(data) >= 13 and 20 <= data[0] <= 63 and data[1] == 0xfe


class DTLSDecoder:
	def __init__(self):
		self.frags = {True: {}, False: {}}   # msg_seq -> [type, length, bytearray, received]
		self.encrypted_seen = {True: False, False: False}

	def feed(self, data, from_client):
		out, pos = [], 0
		while pos + 13 <= len(data):
			ct = data[pos]
			if (ct & 0xe0) == 0x20:
				out.append("[dtls] DTLS1.3 encrypted record ({} bytes)".format(len(data) - pos))
				break
			ver = struct.unpack(">H", data[pos + 1:pos + 3])[0]
			epoch = struct.unpack(">H", data[pos + 3:pos + 5])[0]
			seq = int.from_bytes(data[pos + 5:pos + 11], "big")
			ln = struct.unpack(">H", data[pos + 11:pos + 13])[0]
			payload = data[pos + 13:pos + 13 + ln]
			pos += 13 + ln
			vname = DTLS_VERSIONS.get(ver, hex(ver))
			if epoch > 0:
				if not self.encrypted_seen[from_client] or ct != 23:
					out.append("[dtls] {} {} epoch={} seq={} len={} (encrypted)".format(vname, CT_NAMES.get(ct, ct), epoch, seq, ln))
				self.encrypted_seen[from_client] = True
				continue
			if ct == 22:
				out.extend(self._handshake(payload, from_client, vname))
			elif ct == 20:
				out.append("[dtls] ChangeCipherSpec")
			elif ct == 21 and len(payload) == 2:
				out.append("[dtls] Alert level={} description={}".format(payload[0], payload[1]))
			else:
				out.append("[dtls] {} {} len={}".format(vname, CT_NAMES.get(ct, ct), ln))
		return out

	def _handshake(self, payload, fc, vname):
		out, p = [], 0
		while p + 12 <= len(payload):
			htype = payload[p]
			total = int.from_bytes(payload[p + 1:p + 4], "big")
			mseq = struct.unpack(">H", payload[p + 4:p + 6])[0]
			foff = int.from_bytes(payload[p + 6:p + 9], "big")
			flen = int.from_bytes(payload[p + 9:p + 12], "big")
			frag = payload[p + 12:p + 12 + flen]
			p += 12 + flen
			entry = self.frags[fc].setdefault(mseq, [htype, total, bytearray(total), set()])
			entry[2][foff:foff + len(frag)] = frag
			entry[3].update(range(foff, foff + len(frag)))
			if len(entry[3]) >= total:
				del self.frags[fc][mseq]
				out.append("[dtls] {} {} (msg_seq={})".format(vname, TLS_HANDSHAKE_TYPES.get(htype, htype), mseq))
				out.extend("  " + l for l in decode_handshake_message(htype, bytes(entry[2]), dtls=True))
		return out


# ---------------------------------------------------------------------------
# STUN / TURN
# ---------------------------------------------------------------------------

STUN_MAGIC = 0x2112A442
STUN_METHODS = {1: "Binding", 3: "Allocate", 4: "Refresh", 6: "Send", 7: "Data", 8: "CreatePermission", 9: "ChannelBind"}
STUN_CLASSES = {0: "request", 1: "indication", 2: "success", 3: "error"}
STUN_ATTRS = {0x0001: "MAPPED-ADDRESS", 0x0006: "USERNAME", 0x0008: "MESSAGE-INTEGRITY", 0x0009: "ERROR-CODE",
	0x000a: "UNKNOWN-ATTRIBUTES", 0x000c: "CHANNEL-NUMBER", 0x000d: "LIFETIME", 0x0012: "XOR-PEER-ADDRESS",
	0x0013: "DATA", 0x0014: "REALM", 0x0015: "NONCE", 0x0016: "XOR-RELAYED-ADDRESS", 0x0019: "REQUESTED-TRANSPORT",
	0x0020: "XOR-MAPPED-ADDRESS", 0x0024: "PRIORITY", 0x0025: "USE-CANDIDATE", 0x8022: "SOFTWARE",
	0x8023: "ALTERNATE-SERVER", 0x8028: "FINGERPRINT", 0x8029: "ICE-CONTROLLED", 0x802a: "ICE-CONTROLLING",
	0x001c: "MESSAGE-INTEGRITY-SHA256", 0xc057: "GOOG-NETWORK-INFO"}


def looks_like_stun(data):
	return len(data) >= 20 and data[0] < 4 and struct.unpack(">I", data[4:8])[0] == STUN_MAGIC


def _stun_addr(v, txid, xor):
	fam, port = v[1], struct.unpack(">H", v[2:4])[0]
	addr = v[4:]
	if xor:
		port ^= STUN_MAGIC >> 16
		key = struct.pack(">I", STUN_MAGIC) + (txid if fam == 2 else b"")
		addr = bytes(a ^ b for a, b in zip(addr, key))
	ip = ipaddress.IPv4Address(addr[:4]) if fam == 1 else ipaddress.IPv6Address(addr[:16])
	return "{}:{}".format(ip, port) if fam == 1 else "[{}]:{}".format(ip, port)


def decode_stun(data):
	mt, ln = struct.unpack(">HH", data[:4])
	txid = data[8:20]
	method = (mt & 0xf) | ((mt >> 1) & 0x70) | ((mt >> 2) & 0xf80)
	cls = ((mt >> 4) & 1) | ((mt >> 7) & 2)
	lines = ["[stun] {} {} txid={}".format(STUN_METHODS.get(method, hex(method)), STUN_CLASSES[cls], txid.hex())]
	p = 20
	while p + 4 <= min(len(data), 20 + ln):
		at, al = struct.unpack(">HH", data[p:p + 4])
		v = data[p + 4:p + 4 + al]
		p += 4 + al + (-al % 4)
		name = STUN_ATTRS.get(at, "0x{:04x}".format(at))
		try:
			if at in (0x0001, 0x8023):
				val = _stun_addr(v, txid, False)
			elif at in (0x0020, 0x0012, 0x0016):
				val = _stun_addr(v, txid, True)
			elif at in (0x0006, 0x0014, 0x0015, 0x8022):
				val = repr(_s(v))
			elif at == 0x0009:
				val = "{} {}".format(v[2] * 100 + v[3], _s(v[4:]))
			elif at in (0x000d, 0x0024):
				val = str(struct.unpack(">I", v)[0])
			elif at == 0x000c:
				val = "0x{:04x}".format(struct.unpack(">H", v[:2])[0])
			elif at == 0x0013:
				val = "{} bytes".format(len(v))
			else:
				val = v.hex()[:64]
		except Exception:
			val = v.hex()[:64]
		lines.append("  {}: {}".format(name, val))
	return lines


# ---------------------------------------------------------------------------
# RTP / RTCP (headers only; SRTP payloads are encrypted anyway)
# ---------------------------------------------------------------------------

RTCP_TYPES = {200: "SR", 201: "RR", 202: "SDES", 203: "BYE", 204: "APP", 205: "RTPFB", 206: "PSFB", 207: "XR"}


def decode_rtcp(data):
	lines, p = [], 0
	while p + 4 <= len(data):
		pt = data[p + 1]
		ln = (struct.unpack(">H", data[p + 2:p + 4])[0] + 1) * 4
		ssrc = struct.unpack(">I", data[p + 4:p + 8])[0] if p + 8 <= len(data) else 0
		lines.append("[rtcp] {} ssrc=0x{:08x} count={} len={}".format(RTCP_TYPES.get(pt, pt), ssrc, data[p] & 0x1f, ln))
		p += ln
	return lines


def decode_rtp(data):
	b0, b1 = data[0], data[1]
	seq, ts, ssrc = struct.unpack(">HII", data[2:12])
	return ["[rtp] pt={} seq={} ts={} ssrc=0x{:08x} marker={} csrc={} ext={} payload={} bytes".format(
		b1 & 0x7f, seq, ts, ssrc, b1 >> 7, b0 & 0x0f, (b0 >> 4) & 1, len(data) - 12 - 4 * (b0 & 0x0f))]


# ---------------------------------------------------------------------------
# Per-flow dispatcher
# ---------------------------------------------------------------------------

class DatagramFlow:
	"""State for one UDP flow; picks a decoder per datagram."""

	def __init__(self, port=None):
		self.port = port
		self.quic = None
		self.dtls = None
		self.webrtc = False
		self.ssrcs = set()
		self.rtp_count = 0

	def feed(self, data, from_client):
		data = bytes(data)
		if len(data) < 4:
			return []
		b0 = data[0]

		if self.port in DNS_PORTS:
			return decode_dns(data) or []

		if looks_like_stun(data):
			self.webrtc = True
			return decode_stun(data)

		if self.webrtc and 64 <= b0 <= 79:
			chan, ln = struct.unpack(">HH", data[:4])
			return ["[turn] ChannelData channel=0x{:04x} len={}".format(chan, ln)] + ["  " + l for l in self.feed(data[4:4 + ln], from_client)]

		if looks_like_dtls(data) or (self.dtls is not None and 20 <= b0 <= 63):
			self.webrtc = True
			if self.dtls is None:
				self.dtls = DTLSDecoder()
			return self.dtls.feed(data, from_client)

		if self.quic is not None or (b0 >= 0xc0 and looks_like_quic(data)):
			if self.quic is None:
				self.quic = QUICDecoder()
			return self.quic.feed(data, from_client)

		if 128 <= b0 <= 191 and len(data) >= 12:
			if 200 <= data[1] <= 207 and (struct.unpack(">H", data[2:4])[0] + 1) * 4 <= len(data):
				return decode_rtcp(data)
			ssrc = data[8:12]
			seen = ssrc in self.ssrcs
			self.ssrcs.add(ssrc)
			if self.webrtc or seen:
				self.rtp_count += 1
				# Media is high-rate: show the first few packets then sample
				if self.rtp_count <= 5 or self.rtp_count % 500 == 0:
					return decode_rtp(data) + (["[rtp] (further packets sampled every 500)"] if self.rtp_count == 5 else [])
				return []

		dns = decode_dns(data, strict=True)
		if dns:
			return dns
		return []
