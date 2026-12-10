# Copyright (c) 2026, Click and contributors
# For license information, please see license.txt

"""
Network Check buttons on PNB Relay Settings (System Manager only).

  Port Check (Telnet): for every IP of the host, can this server open a TCP connection
                       to the PNB ports? "timed out" on 4448 while 443 connects usually
                       means PNB has not whitelisted this server's IP.
  Traceroute:          the routers between this server and the host (like `traceroute`).

Only hosts listed in Allowed PNB Hosts can be checked, and only the fixed PNB ports,
so these buttons cannot be used to scan anything else.
"""

import select
import shutil
import socket
import struct
import subprocess
import time

import frappe
import requests
from frappe import _

SETTINGS = "PNB Relay Settings"
PORTS = (4448, 4444, 443)  # 4448 production API, 4444 UAT API, 443 web
CONNECT_TIMEOUT = 5
MAX_HOPS = 25
PROBES = 3
HOP_WAIT = 1.5  # seconds to wait for the replies of one hop
STOP_AFTER_SILENT_HOPS = 6

# Linux: ICMP errors for an unprivileged UDP socket (how traceroute works without root).
IP_RECVERR = 11
MSG_ERRQUEUE = 0x2000
SO_EE_ORIGIN_ICMP = 2
ICMP_DEST_UNREACH = 3
BASE_PORT = 33434


def _allowed_host(host):
	frappe.only_for("System Manager")
	host = (host or "").strip().lower()
	allowed = [
		h.strip().lower()
		for h in (frappe.db.get_single_value(SETTINGS, "allowed_hosts") or "").splitlines()
		if h.strip()
	]
	if not host or host not in allowed:
		frappe.throw(_("Choose a host from Allowed PNB Hosts."))
	return host


def _ipv4_addresses(host):
	try:
		return sorted({info[4][0] for info in socket.getaddrinfo(host, None, socket.AF_INET)})
	except socket.gaierror as e:
		frappe.throw(_("Could not resolve {0}: {1}").format(host, e))


def _public_ip():
	try:
		return requests.get("https://api.ipify.org", timeout=5).text.strip()
	except Exception:
		return "unknown"


def _port_line(ip, port):
	start = time.monotonic()
	try:
		with socket.create_connection((ip, port), timeout=CONNECT_TIMEOUT):
			return f"{ip}:{port:<5} -> CONNECTED ({(time.monotonic() - start) * 1000:.0f} ms)"
	except socket.timeout:
		return f"{ip}:{port:<5} -> FAILED (timed out after {CONNECT_TIMEOUT}s)"
	except ConnectionRefusedError:
		return f"{ip}:{port:<5} -> FAILED (connection refused)"
	except OSError as e:
		return f"{ip}:{port:<5} -> FAILED ({e.strerror or e})"


@frappe.whitelist(methods=["POST"])
def port_check(host=None):
	"""Telnet-style check of the PNB ports on every IP of `host`."""
	host = _allowed_host(host)
	lines = [
		f"Port check from this server (public IP {_public_ip()}) to {host}",
		f"Time: {frappe.utils.now()}",
		"",
	]
	for ip in _ipv4_addresses(host):
		lines += [_port_line(ip, port) for port in PORTS]
	return "\n".join(lines)


def _traceroute_command(host):
	"""Use the server's own traceroute when it is installed."""
	binary = shutil.which("traceroute")
	if not binary:
		return None
	try:
		result = subprocess.run(
			[binary, "-n", "-m", str(MAX_HOPS), "-q", str(PROBES), "-w", "2", host],
			capture_output=True,
			text=True,
			timeout=120,
		)
		return (result.stdout or "") + (result.stderr or "")
	except Exception:
		return None


def _hop(target_ip, ttl):
	"""Send PROBES UDP probes with this TTL. Returns ([(router_ip, ms) or None, ...], reached_target)."""
	sockets, sent_at = [], {}
	for i in range(PROBES):
		s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
		s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
		s.setsockopt(socket.IPPROTO_IP, IP_RECVERR, 1)
		s.setblocking(False)
		s.connect((target_ip, BASE_PORT + ttl * PROBES + i))
		sent_at[s.fileno()] = time.monotonic()
		try:
			s.send(b"pnb-relay-traceroute")
		except OSError:
			pass  # an ICMP error may already be queued; it is read below
		sockets.append(s)

	results, reached = {}, False
	poller = select.poll()
	for s in sockets:
		poller.register(s, select.POLLERR)
	deadline = time.monotonic() + HOP_WAIT
	while len(results) < len(sockets) and time.monotonic() < deadline:
		for fd, _event in poller.poll(max(0, deadline - time.monotonic()) * 1000):
			if fd in results:
				continue
			s = next(x for x in sockets if x.fileno() == fd)
			try:
				_data, ancdata, _flags, _addr = s.recvmsg(512, 512, MSG_ERRQUEUE)
			except OSError:
				continue
			for level, kind, data in ancdata:
				if level != socket.IPPROTO_IP or kind != IP_RECVERR or len(data) < 24:
					continue
				_errno, origin, icmp_type, _code = struct.unpack_from("=IBBB", data)
				if origin != SO_EE_ORIGIN_ICMP:
					continue
				router = socket.inet_ntoa(data[20:24])
				results[fd] = (router, (time.monotonic() - sent_at[fd]) * 1000)
				if icmp_type == ICMP_DEST_UNREACH or router == target_ip:
					reached = True
	replies = [results.get(fd) for fd in sent_at]
	for s in sockets:
		s.close()
	return replies, reached


def _format_hop(ttl, replies):
	parts, last = [], None
	for reply in replies:
		if not reply:
			parts.append("*")
			continue
		router, ms = reply
		parts.append(f"{ms:.3f} ms" if router == last else f"{router}  {ms:.3f} ms")
		last = router
	return f"{ttl:>2}  " + "  ".join(parts)


@frappe.whitelist(methods=["POST"])
def traceroute(host=None):
	"""Routers between this server and `host`, like `traceroute -n`."""
	host = _allowed_host(host)
	target_ip = _ipv4_addresses(host)[0]
	header = f"Traceroute from this server (public IP {_public_ip()})\nTime: {frappe.utils.now()}\n\n"

	output = _traceroute_command(host)
	if output:
		return header + output

	lines = [f"traceroute to {host} ({target_ip}), {MAX_HOPS} hops max, {PROBES} probes per hop"]
	silent = 0
	for ttl in range(1, MAX_HOPS + 1):
		replies, reached = _hop(target_ip, ttl)
		lines.append(_format_hop(ttl, replies))
		if reached:
			break
		silent = 0 if any(replies) else silent + 1
		if silent >= STOP_AFTER_SILENT_HOPS:
			lines.append(f"... no reply from the next {STOP_AFTER_SILENT_HOPS} hops, stopped")
			break
	return header + "\n".join(lines)
