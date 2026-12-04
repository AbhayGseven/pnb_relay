"""
Client certificate files for mTLS.

requests needs real file paths for a client certificate, so each PNB Relay Certificate is
written to disk once per worker process (private key file created at 0600) and reused.
Keyed on the record's `modified`, so a certificate changed in the desk is picked up at once.
"""

import os

import frappe

DOCTYPE = "PNB Relay Certificate"
CERT_DIRNAME = "pnb_relay_certs"  # under the site folder, never web-served

# name -> (modified, cert_path, key_path)
_CACHE = {}


def _write(path, content):
	fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
	try:
		os.write(fd, content.encode())
	finally:
		os.close(fd)


def certificate_paths(name):
	"""(cert_path, key_path) for requests' cert=, or throws if the certificate is
	missing or disabled."""
	row = frappe.db.get_value(DOCTYPE, name, ["name", "enabled", "modified"], as_dict=True)
	if not row:
		raise frappe.ValidationError(f"PNB Relay Certificate {name} not found")
	if not row.enabled:
		raise frappe.ValidationError(f"PNB Relay Certificate {name} is disabled")

	cached = _CACHE.get(row.name)
	if cached and cached[0] == row.modified and os.path.exists(cached[1]) and os.path.exists(cached[2]):
		return cached[1], cached[2]

	doc = frappe.get_doc(DOCTYPE, row.name)
	key_pem = doc.get_password("client_key", raise_exception=False)
	if not (doc.client_cert and key_pem):
		raise frappe.ValidationError(f"PNB Relay Certificate {name} has no certificate or key")

	folder = frappe.get_site_path(CERT_DIRNAME)
	os.makedirs(folder, mode=0o700, exist_ok=True)
	safe = frappe.scrub(row.name)
	cert_path = os.path.join(folder, f"{safe}.crt")
	key_path = os.path.join(folder, f"{safe}.key")
	_write(cert_path, normalize_pem(doc.client_cert))
	_write(key_path, normalize_pem(key_pem))
	_CACHE[row.name] = (row.modified, cert_path, key_path)
	return cert_path, key_path


def normalize_pem(text):
	"""PEM text with proper line breaks, for one or more PEM blocks (a certificate chain).
	A single-line box (the Password field) drops the line breaks of a pasted key; rebuild
	them from the BEGIN/END markers."""
	import re
	import textwrap

	text = (text or "").strip()
	blocks = re.findall(r"(-----BEGIN ([A-Z0-9 ]+)-----)(.*?)(-----END \2-----)", text, re.S)
	if not blocks:
		return text
	out = []
	for begin, _label, body, end in blocks:
		body = re.sub(r"\s+", "", body)
		out.append("\n".join([begin, *textwrap.wrap(body, 64), end]))
	return "\n".join(out) + "\n"
