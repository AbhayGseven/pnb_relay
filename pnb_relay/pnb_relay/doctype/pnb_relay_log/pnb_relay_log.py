# Copyright (c) 2026, Click and contributors
# For license information, please see license.txt

import frappe
from frappe.model.document import Document


class PNBRelayLog(Document):
	"""Written only by the relay endpoint; never edited."""

	def validate(self):
		if not self.is_new():
			frappe.throw("PNB Relay Log records cannot be changed.")
