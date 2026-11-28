# OmniProxy
A TCP, UDP, SSL, HTTP/2, and HTTP/3 Proxy supporting SNI and modern protocols.

## Installing

```bash
# Install core dependencies
>>> pip install -r requirements.txt

# Or install manually:
>>> pip install pyOpenSSL twisted cryptography h2 hyperframe aioquic

>>> ./omniproxy.py -h
usage: omniproxy.py [-h] [--local-port <port>] --destination <destination> [--listen-address <listen-address>]
                    [--tcp] [--udp] [--http2] [--http3] [--cafile <certificate-file>]
                    [--log-folder LOG_FOLDER] [--quiet]

Modular Intercept Proxy

optional arguments:
  -h, --help            show this help message and exit
  --local-port <port>, -p <port>
                        Local proxy port (default:443)
  --destination <destination>, -d <destination>
                        Server Destination example www.google.com:80
  --listen-address <listen-address>, -l <listen-address>
                        Specify the listen address (default is 0.0.0.0)
  --tcp, -t             Enable TCP proxy mode
  --udp, -u             Enable UDP proxy mode
  --http2               Enable HTTP/2 proxy mode
  --http3               Enable HTTP/3 (QUIC) proxy mode
  --cafile <certificate-file>, -c <certificate-file>
  --upstream-cafile <certificate-file>
                        CA bundle used to verify upstream servers in --http3 mode
                        (default: system trust store)
  --log-folder LOG_FOLDER
  --quiet, -q
```

#### Converting Burp Certs

1. Export your Burp Certificate
  - Export with the **Certificate in DER format** option
2. Export your Burp Private key
  - Export with the **Private Key in DER format** option
3. Use the **./burp2omni.sh** script
  - This Converts both the Private Key and Certifate from the binary DER format to the base64 PEM format. Then merges them into a single file.

## SNI Proxy with Automatic Protocol Detection

When the Proxy receives an SSL Connection, the first packet (the **Client Hello Packet**) contains the destination server. Using this information we can block any more data transfer and query the Destination Server for their Certificate.

Once the Server has the parameters for that certificate you can generate a new key certificate pair and sign it with a CA Cert.

TLDR: This proxy waits until the connection tells the proxy where the original destination is. Then it clones that server's Certificate and continues negotiating the connection.

This makes it possible to have a single proxy on a single port and forward it to many destinations.

### ALPN Pass-Through

In the default SSL mode, the protocol the client comes in with is the protocol that goes out to the server. During the TLS handshake the proxy:

1. Reads the protocols the client offers via ALPN (Application-Layer Protocol Negotiation), such as `h2` or `http/1.1`
2. Asks the real destination server which of those it would pick (cached per host, port and offered list)
3. Selects that same protocol for the client
4. Opens the upstream connection offering only that protocol, then relays the bytes unchanged

So HTTP/2 stays HTTP/2, HTTP/1.1 stays HTTP/1.1, and any other ALPN protocol is passed through as-is. A client that sends no ALPN gets an upstream connection without ALPN. The automatic decoders use the negotiated protocol to decode the traffic (for example, HTTP/2 frames).

Use `--http2` instead when you want the proxy to terminate HTTP/2 itself and handle each request and stream.

**SNI Proxy Example (with automatic HTTP/2 detection):**
```bash
[gen0@gen0-test OmniProxy]$ sudo ./omniproxy.py -c ca.pem --local-port 443 -d example.com:443
Getting Server Certificate from example.com:443
Cert already exists common_name=www.example.org
TCP[SSL with ALPN] 0.0.0.0:443 -> example.com:443 (ALPN passed through: h2, http/1.1, ... as negotiated)
#0: New Connection to destination <forwarder.SSLProxyServer object at 0x7f080ea639a0>
Getting Server Certificate from example.com:443
Cert already exists common_name=www.example.org
#0: New Connection on local server <forwarder.SSLProxyClient object at 0x7f080ea79460>
#1:C->S (75 bytes):
GET / HTTP/1.1
Host: example.com
User-Agent: curl/7.74.0
Accept: */*


#1:C<-S (335 bytes):
HTTP/1.1 200 OK
Age: 534892
Cache-Control: max-age=604800
Content-Type: text/html; charset=UTF-8
Date: Mon, 18 Jan 2021 19:57:15 GMT
Etag: "3147526947+ident"
Expires: Mon, 25 Jan 2021 19:57:15 GMT
Last-Modified: Thu, 17 Oct 2019 07:18:26 GMT
Server: ECS (nyb/1D1A)
Vary: Accept-Encoding
X-Cache: HIT
Content-Length: 1256


#1:C<-S (1256 bytes):
<!doctype html>
<html>
<head>
    <title>Example Domain</title>

    <meta charset="utf-8" />
    <meta http-equiv="Content-type" content="text/html; charset=utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <style type="text/css">
    body {
        background-color: #f0f0f2;
        margin: 0;
        padding: 0;
        font-family: -apple-system, system-ui, BlinkMacSystemFont, "Segoe UI", "Open Sans", "Helvetica Neue", Helvetica, Arial, sans-serif;
        
    }
    div {
        width: 600px;
        margin: 5em auto;
        padding: 2em;
        background-color: #fdfdff;
        border-radius: 0.5em;
        box-shadow: 2px 3px 7px 2px rgba(0,0,0,0.02);
    }
    a:link, a:visited {
        color: #38488f;
        text-decoration: none;
    }
    @media (max-width: 700px) {
        div {
            margin: 0 auto;
            width: auto;
        }
    }
    </style>    
</head>

<body>
<div>
    <h1>Example Domain</h1>
    <p>This domain is for use in illustrative examples in documents. You may use this
    domain in literature without prior coordination or asking for permission.</p>
    <p><a href="https://www.iana.org/domains/example">More information...</a></p>
</div>
</body>
</html>

#1: Server closed connection
#1: Client closed connected
```

## TCP Proxy

**TCP Proxy Example:**
```bash
gen0@gen0-test OmniProxy]$ sudo ./omniproxy.py --local-port 80 --tcp -d example.com:80
TCP 0.0.0.0:80 -> example.com:80
#0: New Connection to destination <twisted.protocols.portforward.ProxyServer object at 0x7f467df20850>
#0: New Connection on local server <twisted.protocols.portforward.ProxyClient object at 0x7f467df20af0>
#1:C->S (75 bytes):
GET / HTTP/1.1
Host: example.com
User-Agent: curl/7.74.0
Accept: */*


#1:C<-S (1591 bytes):
HTTP/1.1 200 OK
Age: 471203
Cache-Control: max-age=604800
Content-Type: text/html; charset=UTF-8
Date: Mon, 18 Jan 2021 19:46:18 GMT
Etag: "3147526947+ident"
Expires: Mon, 25 Jan 2021 19:46:18 GMT
Last-Modified: Thu, 17 Oct 2019 07:18:26 GMT
Server: ECS (nyb/1D0C)
Vary: Accept-Encoding
X-Cache: HIT
Content-Length: 1256

<!doctype html>
<html>
<head>
    <title>Example Domain</title>

    <meta charset="utf-8" />
    <meta http-equiv="Content-type" content="text/html; charset=utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <style type="text/css">
    body {
        background-color: #f0f0f2;
        margin: 0;
        padding: 0;
        font-family: -apple-system, system-ui, BlinkMacSystemFont, "Segoe UI", "Open Sans", "Helvetica Neue", Helvetica, Arial, sans-serif;
        
    }
    div {
        width: 600px;
        margin: 5em auto;
        padding: 2em;
        background-color: #fdfdff;
        border-radius: 0.5em;
        box-shadow: 2px 3px 7px 2px rgba(0,0,0,0.02);
    }
    a:link, a:visited {
        color: #38488f;
        text-decoration: none;
    }
    @media (max-width: 700px) {
        div {
            margin: 0 auto;
            width: auto;
        }
    }
    </style>    
</head>

<body>
<div>
    <h1>Example Domain</h1>
    <p>This domain is for use in illustrative examples in documents. You may use this
    domain in literature without prior coordination or asking for permission.</p>
    <p><a href="https://www.iana.org/domains/example">More information...</a></p>
</div>
</body>
</html>

#1: Server closed connection
#1: Client closed connected
```

## UDP Proxy


**UDP Proxy Example:**
```bash
[gen0@gen0-test OmniProxy]$ ./omniproxy.py --local-port 2222 --udp -d 1.1.1.1:53
UDP 0.0.0.0:2222 -> 1.1.1.1:53
#0:C->S (51 bytes):
00000000  0e 4a 01 20 00 01 00 00  00 00 00 01 06 67 6f 6f |.J. .........goo|
00000010  67 6c 65 03 63 6f 6d 00  00 01 00 01 00 00 29 10 |gle.com.......).|
00000020  00 00 00 00 00 00 0c 00  0a 00 08 cb b3 64 2d 51 |.............d-Q|
00000030  45 47 7d                                         |EG}             |
#0:C<-S (55 bytes):
00000000  0e 4a 81 80 00 01 00 01  00 00 00 01 06 67 6f 6f |.J...........goo|
00000010  67 6c 65 03 63 6f 6d 00  00 01 00 01 c0 0c 00 01 |gle.com.........|
00000020  00 01 00 00 00 74 00 04  ac d9 09 ee 00 00 29 04 |.....t........).|
00000030  d0 00 00 00 00 00 00                             |.......         |
```

## HTTP/2 Proxy

HTTP/2 is a binary protocol that runs over TLS and provides features like multiplexing, header compression, and server push. The HTTP/2 proxy supports SNI and can intercept HTTP/2 traffic.

**HTTP/2 Pass-Through (Recommended):**

By default, the SSL proxy passes HTTP/2 through when both the client and the server support it (see ALPN Pass-Through above), and the decoders show the HTTP/2 frames. Just run the standard SSL proxy command:

```bash
[gen0@gen0-test OmniProxy]$ sudo ./omniproxy.py -c ca.pem --local-port 443 -d www.example.com:443
Getting Server Certificate from www.example.com:443
Cert already exists common_name=www.example.org
TCP[SSL with ALPN] 0.0.0.0:443 -> www.example.com:443 (ALPN passed through: h2, http/1.1, ... as negotiated)
# When an HTTP/2 client connects, the decoded output shows:
[auto] detected http2
```

**Explicit HTTP/2 Mode (Optional):**

You can also force HTTP/2 mode with the `--http2` flag:

```bash
[gen0@gen0-test OmniProxy]$ sudo ./omniproxy.py -c ca.pem --local-port 443 --http2 -d www.example.com:443
Getting Server Certificate from www.example.com:443
Cert already exists common_name=www.example.org
HTTP/2 0.0.0.0:443 -> www.example.com:443
#0: New Connection to destination <http2_forwarder.HTTP2ProxyServer object at 0x7f080ea639a0>
#0: New Connection on local server <http2_forwarder.HTTP2ProxyClient object at 0x7f080ea79460>
```

**Key Features:**
- Binary framing for improved efficiency
- Multiplexing multiple requests over a single connection
- Header compression using HPACK
- Server push support (if enabled by remote server)
- Full SNI support for certificate cloning
- **Automatic detection via ALPN** (no manual configuration needed!)

**Request forwarding:** the HTTP/2 proxy terminates the client connection and opens
its own HTTP/2 connection upstream, relaying full requests (headers, body, stream
end, and resets) and responses in both directions. Request bodies are forwarded
with flow control, and requests that arrive before the upstream connection is
established are buffered and replayed once it connects. The upstream host comes
from the client's SNI, falling back to `--destination` when there is no SNI.

## HTTP/3 (QUIC) Proxy

HTTP/3 uses the QUIC protocol which runs over UDP and has built-in encryption. QUIC provides improved performance, especially on unreliable networks, with features like 0-RTT connection establishment and improved loss recovery.

**HTTP/3 Proxy Example:**
```bash
[gen0@gen0-test OmniProxy]$ sudo ./omniproxy.py -c ca.pem --local-port 443 --http3 -d www.example.com:443
Getting Server Certificate from www.example.com:443
Cert already exists common_name=www.example.org
HTTP/3 (QUIC) 0.0.0.0:443 -> www.example.com:443
```

**Key Features:**
- UDP-based transport with built-in encryption (TLS 1.3)
- 0-RTT connection establishment for faster reconnections
- Improved congestion control and loss recovery
- Connection migration support (survives IP address changes)
- Eliminates head-of-line blocking at the transport layer

**Request forwarding:** like HTTP/2, the HTTP/3 proxy terminates the client's QUIC
connection and opens its own QUIC/HTTP3 connection upstream, relaying full requests
(headers, body, stream end) and responses. A certificate is cloned per SNI
hostname the client requests, so a single listener can front many hosts. The
upstream host is taken from the SNI, falling back to `--destination` when the
ClientHello carries no SNI.

**Note:**
- HTTP/3 support requires the `aioquic` library
- The protocol uses a different event loop (asyncio) compared to HTTP/1.1, HTTP/2, TCP, and UDP modes which use Twisted's reactor
- HTTP/3 runs over UDP (QUIC protocol), so it requires a separate listener and cannot be auto-detected on the same port as HTTP/1.1 and HTTP/2
- You must explicitly use the `--http3` flag to enable HTTP/3 mode
- **DNS:** the upstream SNI hostname is resolved by the proxy itself. To avoid
  connecting back to the proxy when the host's own resolver is redirected (the
  same poisoning often used to steer clients), upstream lookups go through a
  trusted resolver, **1.1.1.1 by default**. Change it with `--dns` (e.g.
  `--dns 8.8.8.8`, a comma-separated list, or `--dns system` to use the OS
  resolver). IP literals and `--destination` given as an address are used as-is.

## Automatic Decoders

Every mode detects the protocol on each connection and prints a decoded view after the raw dump (`[decoded]`). With `--log-folder`, the decoded view is also appended to `decoded.log` in each connection's folder. Use `--no-decode` to turn this off.

**TCP / TLS (decrypted in SSL mode):**
- **HTTP/1.x**: requests and responses, including chunked, pipelined and close-delimited bodies. `CONNECT` tunnels are followed and the inner protocol is re-detected.
- **WebSocket**: followed automatically after the `101` upgrade. Client frames are unmasked, fragmented messages are reassembled and `permessage-deflate` is decompressed. JSON is pretty-printed, and MQTT-over-WebSocket is decoded as MQTT.
- **HTTP/2**: frames and HPACK headers, with bodies reassembled per stream. Works over ALPN `h2`, prior-knowledge `h2c` and `Upgrade: h2c`.
- **TLS on plain TCP** (including after STARTTLS, PostgreSQL SSLRequest or MySQL SSLRequest): ClientHello and ServerHello (SNI, ALPN, ciphers, versions, extensions). For TLS 1.2 the certificate chain is shown too (subject, issuer, SANs).
- **Redis** (RESP2/RESP3), **MQTT** 3.1/3.1.1/5 (credentials and payloads), **PostgreSQL** (startup, auth, queries, rows, errors), **MySQL/MariaDB** (greeting, login, queries, result sets, errors), and **DNS over TCP**.

**UDP:**
- **QUIC**: packet headers. Initial packets are decrypted to show the TLS ClientHello and ServerHello.
- **DNS / mDNS / LLMNR**: on standard ports, or anywhere a packet parses cleanly as DNS.
- **WebRTC-style flows**: STUN/TURN (including XOR-MAPPED-ADDRESS), TURN ChannelData, DTLS handshakes, and RTP/RTCP headers (RTP is sampled).

**Bodies (all HTTP versions, WebSocket, MQTT):** gzip, deflate, br and zstd are decompressed (br and zstd need the optional `brotli` / `zstandard` packages). JSON, form data, gRPC, protobuf (decoded without a schema) and `application/dns-message` (DNS over HTTPS) are decoded.

## Customizing the Data sent and recieved

There are 6 Callback functions that are called on specific events.
- **ClientReceiveCallback**: Called when the Destination Server Responds with data for the Client (C<-S)
- **ServerReceiveCallback**: Called when data is sent to the Desination Server from the Client. (C->S)
- **ServerStartCallback**: Called when the Proxy Server Makes the connection to the desitnation server.
- **ClientStartCallback**: Called when the Proxy Server Gets a Connection from the The origin of the request.
- **ServerStartCallback**: Called when the Proxy Server Connection is closed.
- **ClientStartCallback**: Called when the Client Connection is closed.

An implimentation of the Callbacks are located in the *logger_callbacks.py* file in the *SocketLogger* Class. 
These can change the information before the data is sent or recieved from the server. 

**Setting the Callback Function:**
```python
logger = SocketLogger(args.log_folder, not args.quiet)
forwarder.setClientReceiveCallback(logger.on_server2client_done_read)
forwarder.setServerReceiveCallback(logger.on_client2server_done_read)
forwarder.setClientStartCallback(logger.on_client2server_new_connection)
forwarder.setServerStartCallback(logger.on_server2client_new_connection)
forwarder.setClientCloseCallback(logger.on_client2server_close_connection)
forwarder.setServerCloseCallback(logger.on_server2client_close_connection)
```



