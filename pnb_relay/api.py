"""
PNB relay: forwards one PNB API call from a pay4done site, so PNB sees THIS site's IP.

pay4done builds the whole request itself (encrypted payload, JWT / auth header) and POSTs
it here as JSON:

    POST /api/method/pnb_relay.api.forward
    X-Relay-Key: <PNB Relay Settings > Relay Key>
    {
      "url":         "https://icorpplus.pnb.bank.in/...",   # https, host in Allowed PNB Hosts
      "body":        { ... },                               # sent to PNB as JSON, unchanged
      "headers":     {"Content-Type": ..., "Authorization": ...},
      "timeout":     90,                                    # capped at Max Timeout
      "certificate": "CLICKHORIZON"                         # PNB Relay Certificate, or empty
    }

Answer (HTTP 200 whenever PNB answered, whatever PNB's own status):
    {"status_code": <PNB status>, "text": <PNB body>, "content_type": ..., "elapsed_ms": ...}
Relay problems use the relay's own HTTP status: 401/403 refused, 400 bad request,
502 PNB unreachable, 504 PNB timed out.

Nothing about the call is stored except a PNB Relay Log row (no body, no headers: they
carry the PNB token and the encrypted payment data).
"""

import hmac
import time
from urllib.parse import urlparse

import frappe
import requests
from frappe.utils import cint, now_datetime

from pnb_relay.mtls import certificate_paths

SETTINGS = "PNB Relay Settings"
FORWARD_HEADERS = ("content-type", "authorization", "accept")
CONNECT_TIMEOUT = 10


def _lines(text):
	return [line.strip() for line in (text or "").splitlines() if line.strip()]


def _log(entry, **values):
	try:
		frappe.get_doc({"doctype": "PNB Relay Log", **entry, **values}).insert(ignore_permissions=True)
		frappe.db.commit()
	except Exception:
		frappe.db.rollback()
		frappe.log_error(frappe.get_traceback(), "PNB Relay Log failed")


def _answer(entry, status, error, result="Refused", **values):
	"""Relay-level error: own HTTP status, logged."""
	frappe.local.response["http_status_code"] = status
	_log(entry, result=result, error=error, **values)
	return {"success": False, "error": error}


@frappe.whitelist(allow_guest=True, methods=["POST"])
def forward():
	data = frappe.form_dict
	url = str(data.get("url") or "").strip()
	certificate = str(data.get("certificate") or "").strip() or None
	entry = {
		"request_time": now_datetime(),
		"caller_ip": frappe.local.request_ip,
		"url": url[:1000],
		"certificate": certificate if certificate and frappe.db.exists("PNB Relay Certificate", certificate) else None,
	}

	settings = frappe.get_single(SETTINGS)
	if not settings.enabled:
		return _answer(entry, 503, "Relay is disabled")
	key = settings.get_password("relay_key", raise_exception=False) or ""
	sent = frappe.get_request_header("X-Relay-Key") or ""
	if not key or not hmac.compare_digest(key, sent):
		return _answer(entry, 401, "Invalid relay key")
	allowed_ips = _lines(settings.allowed_caller_ips)
	if allowed_ips and frappe.local.request_ip not in allowed_ips:
		return _answer(entry, 403, "Caller IP not allowed")

	parsed = urlparse(url)
	if parsed.scheme != "https" or not parsed.hostname:
		return _answer(entry, 400, "url must be an https URL")
	if parsed.hostname.lower() not in [h.lower() for h in _lines(settings.allowed_hosts)]:
		return _answer(entry, 403, f"Host not allowed: {parsed.hostname}")

	body = data.get("body")
	headers = {k: str(v) for k, v in (data.get("headers") or {}).items() if str(k).lower() in FORWARD_HEADERS}
	max_timeout = cint(settings.max_timeout) or 100
	timeout = min(max(cint(data.get("timeout")) or max_timeout, 1), max_timeout)

	try:
		cert = certificate_paths(certificate) if certificate else None
	except frappe.ValidationError as e:
		frappe.clear_messages()
		return _answer(entry, 400, str(e))

	started = time.monotonic()
	try:
		response = requests.post(url, json=body, headers=headers, cert=cert,
			timeout=(CONNECT_TIMEOUT, timeout))
	except requests.Timeout as e:
		return _answer(entry, 504, f"PNB timed out: {e}", result="Failed",
			duration_ms=int((time.monotonic() - started) * 1000))
	except requests.RequestException as e:
		return _answer(entry, 502, f"PNB unreachable: {e}", result="Failed",
			duration_ms=int((time.monotonic() - started) * 1000))

	elapsed_ms = int((time.monotonic() - started) * 1000)
	_log(entry, result="Forwarded", http_status=response.status_code, duration_ms=elapsed_ms,
		request_bytes=len(response.request.body or b""), response_bytes=len(response.content or b""))
	return {
		"status_code": response.status_code,
		"text": response.text,
		"content_type": response.headers.get("Content-Type", ""),
		"elapsed_ms": elapsed_ms,
	}
