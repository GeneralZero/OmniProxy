"""
Upstream hostname resolution for OmniProxy.

The proxy must reach the *real* upstream server, so it resolves upstream
hostnames itself through a trusted resolver (default 1.1.1.1) instead of the
host's /etc/resolv.conf. This matters when the host running the proxy has its
DNS redirected toward the proxy (e.g. the same poisoning used to steer clients):
using the system resolver would make the proxy connect back to itself. IP
literals are returned unchanged.
"""

import ipaddress
import socket
import sys
import time

try:
	import dns.resolver
	_HAVE_DNSPYTHON = True
except ImportError:
	_HAVE_DNSPYTHON = False

DEFAULT_NAMESERVERS = ["1.1.1.1"]

_nameservers = list(DEFAULT_NAMESERVERS)
_use_system = False
_cache = {}   # host -> (ip, expires_at)


def set_nameservers(nameservers):
	"""Set the resolver(s) for upstream lookups. Pass ['system'] for the OS resolver."""
	global _nameservers, _use_system
	_cache.clear()
	if not nameservers or nameservers == ["system"]:
		_use_system = True
		_nameservers = []
	else:
		_use_system = False
		_nameservers = list(nameservers)
		if not _HAVE_DNSPYTHON:
			# Falling back silently would reintroduce the connect-to-self loop
			# this module exists to prevent, so make it loud.
			sys.stderr.write(
				"WARNING: --dns {} requested but dnspython is not installed; "
				"upstream lookups will use the SYSTEM resolver. "
				"Install it with: pip install dnspython\n".format(",".join(_nameservers)))


def _is_ip(host):
	try:
		ipaddress.ip_address(host)
		return True
	except ValueError:
		return False


def _resolve_system(host):
	# AF_UNSPEC: let getaddrinfo return A or AAAA
	infos = socket.getaddrinfo(host, None)
	# prefer IPv4 for widest compatibility with the upstream context factories
	infos.sort(key=lambda i: 0 if i[0] == socket.AF_INET else 1)
	return infos[0][4][0]


def _resolve_dns(host):
	resolver = dns.resolver.Resolver(configure=False)
	resolver.nameservers = _nameservers
	last_exc = None
	for rtype in ("A", "AAAA"):
		try:
			answer = resolver.resolve(host, rtype)
			return str(answer[0]), answer.rrset.ttl
		except Exception as e:
			last_exc = e
	raise last_exc if last_exc else Exception("no address for {}".format(host))


def resolve(host):
	"""Resolve host to an IP string via the configured resolver. IPs pass through."""
	if not host or _is_ip(host):
		return host

	cached = _cache.get(host)
	now = time.time()
	if cached and cached[1] > now:
		return cached[0]

	if _use_system or not _HAVE_DNSPYTHON:
		ip = _resolve_system(host)
		ttl = 60
	else:
		ip, ttl = _resolve_dns(host)

	_cache[host] = (ip, now + max(5, min(ttl, 3600)))
	return ip
