// Copyright (c) 2026, Click and contributors
// For license information, please see license.txt

frappe.ui.form.on("PNB Relay Settings", {
	refresh(frm) {
		if (!frappe.user.has_role("System Manager")) return;

		const run = (method, label) => {
			const hosts = (frm.doc.allowed_hosts || "")
				.split("\n")
				.map((h) => h.trim())
				.filter(Boolean);
			if (!hosts.length) {
				frappe.msgprint(__("Add a host in Allowed PNB Hosts and save first."));
				return;
			}
			frappe.prompt(
				{ fieldname: "host", label: __("Host"), fieldtype: "Select", options: hosts, default: hosts[0], reqd: 1 },
				(values) => {
					frappe.call({
						method: `pnb_relay.network_check.${method}`,
						args: { host: values.host },
						freeze: true,
						freeze_message: __("Running {0}... this can take up to a minute.", [label]),
						callback(r) {
							if (r.exc) return;
							frappe.msgprint({
								title: label,
								wide: true,
								message: `<pre style="white-space:pre;overflow:auto;font-size:12px">${frappe.utils.escape_html(r.message || "")}</pre>`,
							});
						},
					});
				},
				label,
				__("Run")
			);
		};

		frm.add_custom_button(__("Port Check (Telnet)"), () => run("port_check", __("Port Check (Telnet)")), __("Network Check"));
		frm.add_custom_button(__("Traceroute"), () => run("traceroute", __("Traceroute")), __("Network Check"));
	},
});
