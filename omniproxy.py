#!/usr/bin/env python

from twisted.internet import reactor
from twisted.internet import ssl as twistedssl
import forwarder
import omnidns
from logger_callbacks import SocketLogger

from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa, dsa, ec
from OpenSSL.crypto import load_certificate, dump_certificate, dump_privatekey, load_privatekey, FILETYPE_PEM
import OpenSSL.SSL
from OpenSSL.SSL import SSLv23_METHOD, Context

import ssl, socket, argparse, os, re, sys, asyncio

# Import HTTP/2 and HTTP/3 forwarders
try:
	import http2_forwarder
	HTTP2_AVAILABLE = True
except ImportError:
	HTTP2_AVAILABLE = False

try:
	import http3_forwarder
	HTTP3_AVAILABLE = True
except ImportError:
	HTTP3_AVAILABLE = False

def server_protocol_for(connection):
	"""The proxy protocol object (SSLProxyServer / HTTP2ProxyServer) behind an
	OpenSSL connection. Twisted stores its TLS wrapper as the connection's app
	data, so this is per-connection (unlike state stashed on a shared Context)."""
	tls = connection.get_app_data()
	return getattr(tls, "wrappedProtocol", None)


# (host, port, offered protocols) -> protocol the real upstream selects (or None)
_UPSTREAM_ALPN_CACHE = {}

def probe_upstream_alpn(host, port, offered):
	"""Ask the real upstream which of the client's ALPN protocols it would pick.

	Lets the proxy give the client exactly what the upstream will speak, so the
	raw relay carries the same protocol on both sides. Failures aren't cached."""
	key = (host, port, tuple(offered))
	if key in _UPSTREAM_ALPN_CACHE:
		return _UPSTREAM_ALPN_CACHE[key]
	names = []
	for p in offered:
		try:
			names.append(p.decode("ascii"))
		except UnicodeDecodeError:
			pass  # Python's ssl module only takes ASCII protocol names
	if not names:
		return None
	ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
	ctx.check_hostname = False
	ctx.verify_mode = ssl.CERT_NONE
	ctx.set_alpn_protocols(names)
	try:
		upstream_ip = omnidns.resolve(host)
		with socket.create_connection((upstream_ip, port), timeout=5) as raw:
			with ctx.wrap_socket(raw, server_hostname=host) as tls:
				chosen = tls.selected_alpn_protocol()
	except Exception as e:
		print("ALPN probe of {}:{} failed: {}".format(host, port, e))
		return None
	selected = chosen.encode("ascii") if chosen else None
	_UPSTREAM_ALPN_CACHE[key] = selected
	return selected


#Creating Custom SSLServerContext with ALPN support
class SNISSLServerContext(twistedssl.DefaultOpenSSLContextFactory):
	def __init__(self, CA,  default_server, default_port, privateKeyFileName, certificateFileName, sslmethod=SSLv23_METHOD, enable_alpn=True, alpn_protocols=None):
		self.default_version = sslmethod
		# alpn_protocols=None: mirror the upstream (pick whatever the real server
		# picks from the client's list), so the raw relay keeps the protocol the
		# client came in with. A tuple: a fixed list in preference order, for
		# forwarders that only speak those protocols (e.g. --http2 -> (b'h2',)).
		self.alpn_protocols = tuple(alpn_protocols) if alpn_protocols is not None else None
		self.default_server = default_server
		self.default_port = default_port
		self.CA = CA
		self.enable_alpn = enable_alpn

		return super().__init__(privateKeyFileName, certificateFileName, sslmethod)

	def cacheContext(self):
		return super().cacheContext()

	def ALPNCallback(self, connection, protocols):
		"""
		ALPN callback: choose the protocol for the client side of the connection.
		"""
		if self.alpn_protocols is not None:
			selected = next((p for p in self.alpn_protocols if p in protocols), None)
		else:
			host, port = getattr(connection.get_context(), "new_host", (self.default_server, self.default_port))
			selected = probe_upstream_alpn(host, port, protocols)

		# Never select a protocol the client did not offer
		if selected is None or selected not in protocols:
			return OpenSSL.SSL.NO_OVERLAPPING_PROTOCOLS

		# Tell the forwarder, so the upstream connection offers the same
		# protocol and the decoders know what they're looking at.
		server_object = server_protocol_for(connection)
		if server_object is not None:
			server_object.alpn_protocol = selected.decode("ascii", "replace")
		return selected

	def SNICallback(self, connection):
		#Stop Producing Data untill connection is made
		server_object = server_protocol_for(connection)
		server_object.transport.pauseProducing()

		#Get Host from SNI
		host = connection.get_servername()
		if host:
			host = host.decode("utf-8")
		else:
			host = self.default_server

		#Get Certificate from Server
		ssl_certs = self.CA.clone_certificate({"server": host, "port": self.default_port })


		#Update the SSL Context
		new_context = Context(self.default_version)
		new_context.new_host = (host, self.default_port)
		new_context.use_privatekey(load_privatekey(FILETYPE_PEM, open(ssl_certs["keyfile"]).read()))
		new_context.use_certificate(load_certificate(FILETYPE_PEM, open(ssl_certs["certfile"]).read()))

		# Set ALPN callback for automatic protocol detection
		if self.enable_alpn:
			new_context.set_alpn_select_callback(self.ALPNCallback)

		connection.set_context(new_context)

		#Call Proxy Server to finish setting up the Connection
		server_object.SNICallback(connection)


	def getContext(self):
		# Register callbacks only once: pyOpenSSL refuses to mutate a Context
		# after it has been used for a connection, which broke every TLS
		# connection after the first one.
		if not getattr(self, '_callbacks_set', False):
			self._context.set_tlsext_servername_callback(self.SNICallback)

			# Set ALPN callback for automatic HTTP/2 detection
			if self.enable_alpn:
				self._context.set_alpn_select_callback(self.ALPNCallback)
			self._callbacks_set = True

		return self._context


class CertificateAuthority(object):
	"""docstring for CertificateAuthority"""	
	def __init__(self, ca_file, cache_dir="ssl_cache"):
		#print("Initializing CertificateAuthority ca_file={} cache_dir={}".format(ca_file, cache_dir))
		self.ca_file = ca_file
		self.cache_dir = cache_dir
		self.CERT_PREFIX = "fake_cert"

		if not os.path.exists(cache_dir):
			os.mkdir(cache_dir)

		if not os.path.exists(ca_file):
			raise Exception("No cert exists at {}".format(ca_file))
		else:
			self._read_ca(ca_file)

	def clone_certificate(self, remote_server):
		cert_string = self.get_certificate_from_server(remote_server)

		#Get Certificate properties
		cert_dict = self.parse_pem(cert_string)

		#Check if exists in cache
		cnp = os.path.sep.join([self.cache_dir, '{}-{}.pem'.format(self.CERT_PREFIX, cert_dict["subject"]["commonName"])])
		if os.path.exists(cnp):
			print("Cert already exists common_name={}".format(cert_dict["subject"]["commonName"]))
		else:
			print("Creating and signing cert common_name={}".format(cert_dict["subject"]["commonName"]))

			#Generating the Correct Private Keytype
			if cert_dict["public_key"] == "RSA":
				private_key = rsa.generate_private_key(public_exponent=cert_dict["public_key_pub_exp"],
										key_size=cert_dict["public_key_size"], backend=default_backend())

			elif cert_dict["public_key"] == "DSA":
				private_key = dsa.generate_private_key(key_size=cert_dict["public_key_size"], backend=default_backend())

			elif cert_dict["public_key"] == "EllipticCurve":
				private_key = ec.generate_private_key(cert_dict["public_key_curve"], default_backend())


			#Generate Certificate Signing Request
			csr_subject = cert_dict["subject_object"]

			#csr = x509.CertificateSigningRequestBuilder().subject_name(x509.Name(csr_subject))


			#for extension in cert_dict["ext_object"]:
			#	print("{}, {}".format(extension.oid._name, extension.critical))
			#	if extension.oid._name not in ["signedCertificateTimestampList"]:
			#		csr = csr.add_extension(extension.value, critical=extension.critical)

			#csr = csr.sign(private_key, cert_dict["signature_hash_algorithm"], default_backend())

			#Generate Certificate
			cert = x509.CertificateBuilder().subject_name(csr_subject)
			cert = cert.issuer_name(self.cert.subject)
			cert = cert.public_key(private_key.public_key())
			cert = cert.serial_number(cert_dict["serial_number"])
			cert = cert.not_valid_before(cert_dict["not_valid_before"])
			cert = cert.not_valid_after(cert_dict["not_valid_after"])
			for extension in cert_dict["ext_object"]:
				#print("{}, {}".format(extension.oid._name, extension.critical))
				if extension.oid._name not in ["signedCertificateTimestampList"]:
					cert = cert.add_extension(extension.value, critical=extension.critical)
					
			cert = cert.sign(self.key, cert_dict["signature_hash_algorithm"], default_backend())

			# Write our certificate out to disk.
			with open(cnp, 'wb+') as f:
				f.write(cert.public_bytes(serialization.Encoding.PEM))
			with open(cnp[:-3] + "key", 'wb+') as f:
				f.write(private_key.private_bytes(encoding=serialization.Encoding.PEM, encryption_algorithm=serialization.NoEncryption(), format=serialization.PrivateFormat.TraditionalOpenSSL))

		return {"certfile": cnp, "keyfile": cnp[:-3] + "key"}


	def _read_ca(self, file):
		#Load Certificate
		self.cert = load_certificate(FILETYPE_PEM, open(file).read())
		self.cert = x509.load_pem_x509_certificate(dump_certificate(FILETYPE_PEM, self.cert), backend=default_backend())

		#Load Key File
		self.key = load_privatekey(FILETYPE_PEM, open(file).read())
		self.key = serialization.load_pem_private_key(dump_privatekey(FILETYPE_PEM, self.key), password=None, backend=default_backend())

	def parse_pem(self, cert_data):
		try:
			cert = x509.load_pem_x509_certificate(str.encode(cert_data), default_backend())

			cert_dict = {}

			#Clone Serial Number
			cert_dict["serial_number"] = cert.serial_number

			#Keytype
			if isinstance(cert.public_key(), rsa.RSAPublicKey):
				#print("Keytype: RSA")
				cert_dict["public_key"] = "RSA"
				cert_dict["public_key_size"] = cert.public_key().key_size
				cert_dict["public_key_pub_exp"] = cert.public_key().public_numbers().e
			elif isinstance(cert.public_key(), dsa.DSAPublicKey):
				#print("Keytype: DSA")
				cert_dict["public_key"] = "DSA"
				cert_dict["public_key_size"] = cert.public_key().key_size
			elif isinstance(cert.public_key(), ec.EllipticCurvePublicKey):
				#print("Keytype: EllipticCurve")
				cert_dict["public_key"] = "EllipticCurve"
				cert_dict["public_key_size"] = cert.public_key().key_size
				cert_dict["public_key_curve"] = cert.public_key().curve
			else:
				raise Exception("Invalid Keytype")

			#Copy Validity Start Date
			cert_dict["not_valid_before"] = cert.not_valid_before
			
			#Copy Validity End Date
			cert_dict["not_valid_after"] = cert.not_valid_after

			#Use Same Signature Algorithum
			cert_dict["signature_hash_algorithm"] = cert.signature_hash_algorithm

			#Copy Subject and other object data 
			cert_dict["subject"] = dict()
			cert_dict["subject_object"] = cert.subject
			
			for attribute in cert.subject:
				cert_dict["subject"][attribute.oid._name] = attribute.value

			#Do not copy the Origional Issuer Data
			#cert_dict["issuer"] = dict()
			#for attribute in cert.issuer:
				#cert_dict["issuer"][attribute.oid._name] = attribute.value
				#print("Issuer {}: {}".format(attribute.oid._name, attribute.value))

			#Copy the Certificate Extentions
			cert_dict["ext_object"] = cert.extensions
			return cert_dict
		except Exception as e:
			print("Error decoding certificate: {}".format(e))


	def get_certificate_from_server(self, remote_server):
		print("Getting Server Certificate from {}:{}".format(remote_server["server"], remote_server["port"]))
		try:
			# Resolve via the trusted resolver, but keep the hostname for SNI so
			# the real server returns the certificate we want to clone.
			upstream_ip = omnidns.resolve(remote_server["server"])
			with ssl.create_connection((upstream_ip, remote_server["port"])) as conn:
				context = ssl.SSLContext(ssl.PROTOCOL_TLS)
				sock = context.wrap_socket(conn, server_hostname=remote_server["server"])
				certificate = ssl.DER_cert_to_PEM_cert(sock.getpeercert(True))
				return certificate
		except Exception as e:
			print("Network error: {}".format(e))



if __name__ == '__main__':
	p = argparse.ArgumentParser(description="Modular Intercept Proxy")
	p.add_argument("--local-port","-p",type=int, default=443,
					metavar="<port>",
					help="Local proxy port (default:443)")
	p.add_argument("--destination","-d",default="",
					metavar="<destination>",required=True,
					help="Server Destination example www.google.com:80")
	p.add_argument("--listen-address","-l", default="0.0.0.0",
					metavar="<listen-address>",
					help="Specify the listen address (default is 0.0.0.0)")
	p.add_argument("--tcp", "-t", action='store_true')
	p.add_argument("--udp", "-u", action='store_true')
	p.add_argument("--http2", action='store_true', help="Enable HTTP/2 proxy mode")
	p.add_argument("--http3", action='store_true', help="Enable HTTP/3 (QUIC) proxy mode")
	p.add_argument("--cafile","-c",	metavar="<certificate-file>")
	p.add_argument("--upstream-cafile", metavar="<certificate-file>", default=None,
		help="CA bundle used to verify upstream servers in --http3 mode (default: system trust store)")
	p.add_argument("--log-folder", default="logs")
	p.add_argument("--quiet", "-q", action='store_true')
	p.add_argument("--no-decode", action='store_true', help="Disable automatic HTTP/2, HTTP/3, QUIC and body decoders")
	p.add_argument("--dns", default="1.1.1.1", help="Resolver for upstream hostnames (default 1.1.1.1; use 'system' for the OS resolver). Avoids connecting back to the proxy when the host's own DNS is redirected.")

	args = p.parse_args()

	server = args.destination.split(":")

	# Fix Destination Server and modify defaults
	if len(server) == 2:
		remote_server = {"server": server[0] ,"port": int(server[1])}
	else:
		remote_server = {"server": server[0] ,"port": args.local_port}

	proxy = args.listen_address.split(":")

	# Destination Server
	if len(proxy) == 2:
		proxy_server = {"server": proxy[0] ,"port": int(proxy[1])}
	elif proxy[0].isdigit():
		proxy_server = {server: None, "port": proxy[0]}
		#TODO set default SSL Context 
	else:
		proxy_server = {"server": proxy[0] ,"port": 443}

	#Configure the upstream resolver (defaults to 1.1.1.1)
	omnidns.set_nameservers([n.strip() for n in args.dns.split(',') if n.strip()])

	#Set Logger Functions
	logger = SocketLogger(args.log_folder, not args.quiet, decode=not args.no_decode)
	if HTTP2_AVAILABLE:
		http2_forwarder.setMessageCallback(logger.on_http_message)
	if HTTP3_AVAILABLE:
		http3_forwarder.setMessageCallback(logger.on_http_message)
	forwarder.setClientReceiveCallback(logger.on_server2client_done_read)
	forwarder.setServerReceiveCallback(logger.on_client2server_done_read)
	forwarder.setClientStartCallback(logger.on_client2server_new_connection)
	forwarder.setServerStartCallback(logger.on_server2client_new_connection)
	forwarder.setClientCloseCallback(logger.on_client2server_close_connection)
	forwarder.setServerCloseCallback(logger.on_server2client_close_connection)
	forwarder.setUDPCloseCallback(lambda server, client: logger.flush_decoder(client))


	#Switch on the specific TCP, UDP, SSL Server
	if args.tcp:
		#Start TCP Proxy Server
		forwarder.tcpToTcp(args.listen_address, args.local_port, remote_server["server"], remote_server["port"])

		print("TCP {}:{} -> {}:{}".format(args.listen_address, args.local_port, remote_server["server"], remote_server["port"]))

	elif args.udp:
		#Start UDP Proxy Server
		forwarder.udpToUDP(args.listen_address, args.local_port, remote_server["server"], remote_server["port"])

		print("UDP {}:{} -> {}:{}".format(args.listen_address, args.local_port, remote_server["server"], remote_server["port"]))

	elif args.http2:
		# Start HTTP/2 Proxy Server
		if not HTTP2_AVAILABLE:
			raise Exception("HTTP/2 support not available. Install with: pip install h2 hyperframe")

		if not args.cafile:
			raise Exception("CA File Required for HTTP/2")

		#Get CA File to sign new Certificates
		CA = CertificateAuthority(args.cafile)

		#Get the default endpoint Certificate
		ssl_certs = CA.clone_certificate(remote_server)

		#Create a Custom SSL Context to clone Certificates and resign them
		serverContextFactory = SNISSLServerContext(CA, remote_server["server"], remote_server["port"], ssl_certs["keyfile"], ssl_certs["certfile"], alpn_protocols=(b'h2',))

		# HTTP/2 requires ALPN negotiation
		http2_forwarder.http2ToHTTP2(args.listen_address, args.local_port, remote_server["server"], remote_server["port"], CA, serverContextFactory)

		print("HTTP/2 {}:{} -> {}:{}".format(args.listen_address, args.local_port, remote_server["server"], remote_server["port"]))

	elif args.http3:
		# Start HTTP/3 (QUIC) Proxy Server
		if not HTTP3_AVAILABLE:
			raise Exception("HTTP/3 support not available. Install with: pip install aioquic")

		if not args.cafile:
			raise Exception("CA File Required for HTTP/3")

		#Get CA File to sign new Certificates
		CA = CertificateAuthority(args.cafile)

		#Get the default endpoint Certificate (used when the ClientHello has no SNI)
		ssl_certs = CA.clone_certificate(remote_server)

		#Clone a certificate per SNI hostname the client requests
		def http3_cert_resolver(server_name, _CA=CA, _port=remote_server["port"]):
			try:
				certs = _CA.clone_certificate({"server": server_name, "port": _port})
				return (certs["certfile"], certs["keyfile"])
			except Exception as e:
				print("HTTP/3 cert clone failed for {}: {}".format(server_name, e))
				return None
		http3_forwarder.set_cert_resolver(http3_cert_resolver)

		print("HTTP/3 (QUIC) {}:{} -> {}:{}".format(args.listen_address, args.local_port, remote_server["server"], remote_server["port"]))

		# HTTP/3 uses asyncio, not Twisted reactor
		asyncio.run(http3_forwarder.http3ToHTTP3(
			args.listen_address,
			args.local_port,
			remote_server["server"],
			remote_server["port"],
			ssl_certs["certfile"],
			ssl_certs["keyfile"],
			# Trust store for verifying the *real* upstream. Never the MITM CA:
			# real servers aren't signed by it. None = system/certifi defaults.
			args.upstream_cafile
		))

	else:
		# If using SSL Proxy a CA Certificate is Required
		if not args.cafile:
			raise Exception("CA File Required")

		#Get CA File to sign new Certificates
		CA = CertificateAuthority(args.cafile)

		#Get get the default endpoint Certificate
		ssl_certs = CA.clone_certificate(remote_server)

		#Create a Custom SSL Context to clone Certificates and resign them
		# ALPN mirrors the upstream: the client gets whatever protocol the real
		# server would pick, and the upstream connection offers that same protocol.
		serverContextFactory = SNISSLServerContext(CA, remote_server["server"], remote_server["port"], ssl_certs["keyfile"], ssl_certs["certfile"], enable_alpn=True)


		forwarder.sslToSSL(args.listen_address, args.local_port, remote_server["server"], remote_server["port"], CA, serverContextFactory)

		print("TCP[SSL with ALPN] {}:{} -> {}:{} (ALPN passed through: h2, http/1.1, ... as negotiated)".format(args.listen_address, args.local_port, remote_server["server"], remote_server["port"]))

	# Only run reactor for non-HTTP/3 modes (HTTP/3 uses asyncio)
	if not args.http3:
		reactor.run()
