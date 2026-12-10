# Copyright (c) 2026, Click and contributors
# For license information, please see license.txt

from urllib.parse import urlparse

import frappe
from frappe.model.document import Document


class PNBRelaySettings(Document):
	def validate(self):
		hosts = []
		for line in (self.allowed_hosts or "").splitlines():
			host = line.strip().lower()
			if not host:
				continue
			if "://" in host or "/" in host:
				host = urlparse(host if "://" in host else "https://" + host).hostname or ""
			if host:
				hosts.append(host)
		self.allowed_hosts = "\n".join(dict.fromkeys(hosts))
		if self.max_timeout and not 5 <= self.max_timeout <= 300:
			frappe.throw("Max Timeout must be between 5 and 300 seconds.")
		if self.enabled and not self.get_password("relay_key", raise_exception=False):
			frappe.throw("Set a Relay Key before enabling the relay.")
