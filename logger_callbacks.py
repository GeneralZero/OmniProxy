import time, os, string, socket, itertools
import decoders
from autodecode import AutoDecoder

_CONN_IDS = itertools.count(1)

def hexdump(src, length=16, sep='.'):
	FILTER = ''.join([(len(repr(chr(x))) == 3) and chr(x) or sep for x in range(256)])
	lines = []
	for c in range(0, len(src), length):
		chars = src[c: c + length]
		hex_ = ' '.join(['{:02x}'.format(x) for x in chars])
		if len(hex_) > 24:
			hex_ = '{} {}'.format(hex_[:24], hex_[24:])
		printable = ''.join(['{}'.format((x <= 127 and FILTER[x]) or sep) for x in chars])
		lines.append('{0:08x}  {1:{2}s} |{3:{4}s}|'.format(c, hex_, length * 3, printable, length))
	return '\n'.join(lines)

##Logger Class for the Connection Information
class SocketLogger():
	"""docstring for TCPLogger"""
	def __init__(self, log_folder=False, verbose=True, decode=True):
		self.connid = 0
		self.verbose = verbose
		self.decode = decode
		self.auto_decoder = AutoDecoder()

		self.log_folder = log_folder
		if not os.path.exists(log_folder):
			os.makedirs(log_folder)

	def common_info(self, connection):
		connection_dict = {}

		#If SSL
		if connection.__class__.__name__ in ["SSLProxyClient", "SSLProxyServer"]:
			connection_dict['socket_protocol'] = 'ssl'

			#Set ProxyServer Source IP, PORT
			connection_dict['server_src'] = connection.server.transport.getPeer()

			#Set ProxyServer Destination IP, PORT
			connection_dict['server_dst'] = connection.server.transport.getHost()

			#Set ProxyClient Source IP, PORT
			connection_dict['client_src'] = connection.client.transport.getHost()

			#Set ProxyClient Destination IP, PORT
			connection_dict['client_dst'] = connection.client.transport.getPeer()

			#SSL information
			connection_dict['client_ssl_info'] = connection.client.transport.getHandle()

			connection_dict['dst_str'] = "{}_{}".format(connection.client.transport.getPeer().host, connection.client.transport.getPeer().port)

		elif connection.__class__.__name__ in ["HTTP2ProxyClient", "HTTP2ProxyServer"]:
			connection_dict['socket_protocol'] = 'http2'

			#Set ProxyServer Source IP, PORT
			connection_dict['server_src'] = connection.server.transport.getPeer()

			#Set ProxyServer Destination IP, PORT
			connection_dict['server_dst'] = connection.server.transport.getHost()

			#Set ProxyClient Source IP, PORT
			connection_dict['client_src'] = connection.client.transport.getHost()

			#Set ProxyClient Destination IP, PORT
			connection_dict['client_dst'] = connection.client.transport.getPeer()

			connection_dict['dst_str'] = "{}_{}".format(connection.client.transport.getPeer().host, connection.client.transport.getPeer().port)

		elif connection.__class__.__name__ in ["HTTP3ProxyClient", "HTTP3ProxyServer"]:
			connection_dict['socket_protocol'] = 'http3'
			# HTTP/3 over QUIC has different transport layer
			connection_dict['dst_str'] = "http3_connection"

		elif connection.__class__.__name__ in ["ProxyServer", "ProxyClient"]:
			connection_dict['socket_protocol'] = 'tcp'

			if connection.__class__.__name__ == "ProxyServer":
				client = connection.peer
				server = connection
			else:
				server = connection.peer
				client = connection				

			#Set ProxyServer Source IP, PORT
			connection_dict['server_src'] = server.transport.getPeer()

			#Set ProxyServer Destination IP, PORT
			connection_dict['server_dst'] = server.transport.getHost()

			#Set ProxyClient Source IP, PORT
			connection_dict['client_src'] = client.transport.getHost()

			#Set ProxyClient Destination IP, PORT
			connection_dict['client_dst'] = client.transport.getPeer()

			connection_dict['dst_str'] = "{}_{}".format(client.transport.getPeer().host, client.transport.getPeer().port)

		elif connection.__class__.__name__ in ["UDPProxyClient", "UDPProxyServer"]:
			connection_dict['socket_protocol'] = 'udp'

			#Set ProxyServer Source IP, PORT
			connection_dict['server_src'] = (connection.server.proxyserver_srchost, connection.server.proxyserver_srcport)

			#Set ProxyServer Destination IP, PORT
			connection_dict['server_dst'] = (connection.server.listenhost, connection.server.listenport)

			#Set ProxyClient Source IP, PORT
			#connection_dict['client_src'] = (connection.proxyclient_srchost, connection.proxyclient_dstport)

			#Set ProxyClient Destination IP, PORT
			connection_dict['client_dst'] = (connection.server.client_dsthost, connection.server.client_dstport)

			connection_dict['dst_str'] = "{}_{}".format(connection.server.client_dsthost, connection.server.client_dstport)

		return connection_dict

	@staticmethod
	def conn_key(connection):
		"""Stable key shared by both halves of a proxied connection / UDP flow."""
		name = connection.__class__.__name__
		if name == "UDPProxyServer":
			return "udp:{}:{}".format(connection.proxyserver_srchost, connection.proxyserver_srcport)
		if name == "UDPProxyClient":
			return "udp:{}:{}".format(connection.server_srchost, connection.server_srcport)
		if name == "ProxyClient":
			owner = getattr(connection, "peer", None) or connection
		elif name == "ProxyServer":
			owner = connection
		else:
			owner = getattr(connection, "server", None) or connection
		# A unique counter stored on the connection object, not id(): id() values
		# are reused once an object is freed, which could mix two connections' state.
		key = getattr(owner, "_omni_conn_key", None)
		if key is None:
			key = next(_CONN_IDS)
			owner._omni_conn_key = key
		return key

	@staticmethod
	def alpn_of(connection):
		for obj in (connection, getattr(connection, "server", None)):
			alpn = getattr(obj, "alpn_protocol", None)
			if alpn:
				return alpn
		return None

	def run_decoders(self, connection, connection_dict, data, from_client):
		if not self.decode:
			return
		try:
			port = None
			dst = str(connection_dict.get('dst_str', ''))
			if '_' in dst and dst.rsplit('_', 1)[1].isdigit():
				port = int(dst.rsplit('_', 1)[1])
			lines = self.auto_decoder.feed(self.conn_key(connection), connection_dict.get('socket_protocol'), data, from_client, self.alpn_of(connection), port)
		except Exception as e:
			lines = ["[decoder error] {}".format(e)]
		if lines:
			self.emit_decoded(connection_dict, "C->S" if from_client else "C<-S", "\n".join(lines))

	def emit_decoded(self, connection_dict, direction, text):
		if self.verbose:
			print("#{}:{} [decoded]\n{}".format(self.connid, direction, text))
		if self.log_folder:
			try:
				folder = "{}/{}".format(self.log_folder, connection_dict.get('dst_str', 'unknown'))
				os.makedirs(folder, exist_ok=True)
				with open("{}/decoded.log".format(folder), "a") as f:
					f.write("{} #{} {} {}\n{}\n\n".format(time.strftime("%Y-%m-%d %H:%M:%S"), self.connid, connection_dict.get('socket_protocol'), direction, text))
			except Exception:
				pass

	def on_http_message(self, connection, protocol, direction, stream_id, headers, body, trailers=None):
		"""Called by the HTTP/2 and HTTP/3 forwarders with complete messages."""
		if not self.decode:
			return
		try:
			connection_dict = self.common_info(connection)
		except Exception:
			connection_dict = {}
		connection_dict.setdefault('socket_protocol', protocol)
		connection_dict.setdefault('dst_str', "{}_{}".format(getattr(connection, 'remote_host', getattr(connection, 'dst_host', protocol)), getattr(connection, 'remote_port', getattr(connection, 'dst_port', ''))))
		self.emit_decoded(connection_dict, direction, decoders.format_http_message("[{}] {}".format(protocol, direction), stream_id, headers, body, trailers))

	def on_server2client_done_read(self, connection, data):
		#Set Common Varables in dictionary
		connection_dict = self.common_info(connection)
		#print(connection_dict)

		#Check if printable
		try:
			if self.log_folder:
				with open("{}/{}/{}_{}_dst".format(self.log_folder, connection_dict['dst_str'], int(time.time()*100000), connection_dict['socket_protocol']), "wb") as f:
					f.write(data)
			if self.verbose:
				data_string = data.decode('utf8')
				if all(c in string.printable for c in data_string):
					print("#{}:C<-S ({} bytes):\n{}".format(self.connid, len(data), data_string))
				else: 
					print("#{}:C<-S ({} bytes):\n{}".format(self.connid, len(data), hexdump(data)) )
		except Exception as e:
			if self.verbose:
				print("#{}:C<-S ({} bytes):\n{}".format(self.connid, len(data), hexdump(data)) )
		
		self.run_decoders(connection, connection_dict, data, False)

		#Add Callback to Change Return Data here
		return data
		
	def on_client2server_done_read(self, connection, data):
		#Set Common Varables in dictionary
		connection_dict = self.common_info(connection)
		#print(connection_dict)

		try:
			if self.log_folder:
				if not os.path.exists(self.log_folder + "/" + connection_dict['dst_str']):
					os.makedirs(self.log_folder + "/" + connection_dict['dst_str'])		

				with open("{}/{}/{}_{}_src".format(self.log_folder, connection_dict['dst_str'], int(time.time()*100000), connection_dict['socket_protocol']), "wb") as f:
					f.write(data)
			if self.verbose:
				data_string = data.decode('utf8')
				if all(c in string.printable for c in data_string):
					print("#{}:C->S ({} bytes):\n{}".format(self.connid, len(data), data_string))
				else: 
					print("#{}:C->S ({} bytes):\n{}".format(self.connid, len(data), hexdump(data)) )
			
		except Exception as e:
			print(e)
			if self.verbose:
				print("#{}:C->S ({} bytes):\n{}".format(self.connid, len(data), hexdump(data)) )
		
		self.run_decoders(connection, connection_dict, data, True)

		#Add Callback to Change Sending Data here
		return data

	def on_server2client_new_connection(self, connection):
		print("#{}: New Connection to destination {}".format(self.connid, connection))

	def on_client2server_new_connection(self, connection):
		print("#{}: New Connection on local server {}".format(self.connid, connection))
		self.connid +=1

	def flush_decoder(self, connection):
		try:
			lines = self.auto_decoder.close(self.conn_key(connection))
			if lines:
				try:
					connection_dict = self.common_info(connection)
				except Exception:
					connection_dict = {}
				self.emit_decoded(connection_dict, "close", "\n".join(lines))
		except Exception:
			pass

	def on_server2client_close_connection(self, connection, reason):
		self.flush_decoder(connection)
		print("#{}: Server closed connection".format(self.connid))

	def on_client2server_close_connection(self, connection, reason):
		self.flush_decoder(connection)
		print("#{}: Client closed connected".format(self.connid))

