# Copyright (c) 2026, Click and contributors
# For license information, please see license.txt

import frappe
from frappe.model.document import Document


class PNBRelayCertificate(Document):
	def validate(self):
		"""The certificate must parse, and the private key must belong to it."""
		from cryptography import x509
		from cryptography.hazmat.primitives import serialization

		from pnb_relay.mtls import normalize_pem

		cert_pem = normalize_pem(self.client_cert).strip()
		try:
			cert = x509.load_pem_x509_certificate(cert_pem.encode())
		except Exception:
			frappe.throw("Client Certificate PEM is not a valid PEM certificate.")
		self.client_cert = cert_pem
		self.subject = cert.subject.rfc4514_string()[:140]
		self.valid_until = cert.not_valid_after_utc.replace(tzinfo=None)

		from pnb_relay.mtls import normalize_pem

		key_pem = self.client_key
		if not key_pem or set(key_pem) == {"*"}:  # unchanged Password field
			key_pem = self.get_password("client_key", raise_exception=False) if not self.is_new() else None
		else:
			# The Password box is one line: pasting drops the key's line breaks. Rebuild them.
			key_pem = normalize_pem(key_pem)
			self.client_key = key_pem
		if not key_pem:
			frappe.throw("Client Private Key PEM is required.")
		try:
			key = serialization.load_pem_private_key(key_pem.strip().encode(), password=None)
		except Exception:
			frappe.throw("Client Private Key PEM is not a valid, unencrypted PEM private key.")
		if key.public_key().public_numbers() != cert.public_key().public_numbers():
			frappe.throw("The private key does not belong to this certificate.")
