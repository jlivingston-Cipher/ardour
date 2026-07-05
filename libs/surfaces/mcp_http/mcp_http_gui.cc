/*
 * Copyright (C) 2026 Frank Povazanj <frank.povazanj@gmail.com>
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License along
 * with this program; if not, write to the Free Software Foundation, Inc.,
 * 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.
 */

#include "mcp_http_gui.h"

#include "mcp_http.h"

#include "pbd/i18n.h"

using namespace ArdourSurface;

MCPHttpGUI::MCPHttpGUI (MCPHttp& cp)
	: Gtk::VBox ()
	, _cp (cp)
	, _table (12, 2, false)
	, _token_generate (_("Generate"))
	, _hint_label ("")
{
	set_border_width (12);
	set_spacing (10);
	set_size_request (560, 520);
	_table.set_row_spacings (6);
	_table.set_col_spacings (10);

	Gtk::Label* label = 0;
	int         row   = 0;

	/* helper-ish inline: attach a left-aligned caption in column 0 */
#define MCP_CAPTION(text)                                                                  \
	label = manage (new Gtk::Label (_ (text)));                                            \
	label->set_alignment (0.0f, 0.5f);                                                     \
	_table.attach (*label, 0, 1, row, row + 1, Gtk::FILL, Gtk::AttachOptions (0), 4, 2);

	/* ---- read-only connection info ---- */

	MCP_CAPTION ("MCP Protocol:");
	_protocol_label.set_alignment (0.0f, 0.5f);
	_protocol_label.set_text (_cp.protocol_name ());
	_table.attach (_protocol_label, 1, 2, row, row + 1, Gtk::FILL | Gtk::EXPAND, Gtk::AttachOptions (0), 4, 2);
	++row;

	MCP_CAPTION ("MCP URL:");
	_endpoint_label.set_alignment (0.0f, 0.5f);
	_endpoint_label.set_selectable (true);
	_endpoint_label.set_text (_cp.endpoint_url ());
	_table.attach (_endpoint_label, 1, 2, row, row + 1, Gtk::FILL | Gtk::EXPAND, Gtk::AttachOptions (0), 4, 2);
	++row;

	/* ---- network ---- */

	MCP_CAPTION ("Listen Port:");
	_port_entry.set_range (1.0, 65535.0);
	_port_entry.set_increments (1.0, 100.0);
	_port_entry.set_numeric (true);
	_port_entry.set_value ((double)_cp.port ());
	_table.attach (_port_entry, 1, 2, row, row + 1, Gtk::FILL, Gtk::AttachOptions (0), 4, 2);
	++row;

	MCP_CAPTION ("Bind Address:");
	_bind_entry.set_text (_cp.bind_address ());
	_table.attach (_bind_entry, 1, 2, row, row + 1, Gtk::FILL | Gtk::EXPAND, Gtk::AttachOptions (0), 4, 2);
	++row;

	/* ---- authentication ---- */

	MCP_CAPTION ("Auth Token:");
	_token_entry.set_text (_cp.auth_token ());
	_token_box.set_spacing (6);
	_token_box.pack_start (_token_entry, true, true, 0);
	_token_box.pack_start (_token_generate, false, false, 0);
	_table.attach (_token_box, 1, 2, row, row + 1, Gtk::FILL | Gtk::EXPAND, Gtk::AttachOptions (0), 4, 2);
	++row;

	/* ---- transport security (TLS) ---- */

	MCP_CAPTION ("TLS Certificate:");
	_tls_cert_entry.set_text (_cp.tls_cert ());
	_table.attach (_tls_cert_entry, 1, 2, row, row + 1, Gtk::FILL | Gtk::EXPAND, Gtk::AttachOptions (0), 4, 2);
	++row;

	MCP_CAPTION ("TLS Private Key:");
	_tls_key_entry.set_text (_cp.tls_key ());
	_table.attach (_tls_key_entry, 1, 2, row, row + 1, Gtk::FILL | Gtk::EXPAND, Gtk::AttachOptions (0), 4, 2);
	++row;

	/* ---- audit ---- */

	MCP_CAPTION ("Audit Log:");
	_audit_entry.set_text (_cp.audit_path ());
	_table.attach (_audit_entry, 1, 2, row, row + 1, Gtk::FILL | Gtk::EXPAND, Gtk::AttachOptions (0), 4, 2);
	++row;

	/* ---- destructive-op gating ---- */

	MCP_CAPTION ("Destructive Ops:");
	_gate_combo.append_text (_("Require confirmation (recommended)"));
	_gate_combo.append_text (_("Execute immediately (loopback only)"));
	_gate_combo.set_active (_cp.gate_mode () == MCPHttp::GateOff ? 1 : 0);
	_table.attach (_gate_combo, 1, 2, row, row + 1, Gtk::FILL | Gtk::EXPAND, Gtk::AttachOptions (0), 4, 2);
	++row;

	/* ---- rate limiting ---- */

	MCP_CAPTION ("Rate Burst:");
	_rate_burst_entry.set_range (0.0, 100000.0);
	_rate_burst_entry.set_increments (1.0, 10.0);
	_rate_burst_entry.set_numeric (true);
	_rate_burst_entry.set_value ((double)_cp.rate_burst ());
	_table.attach (_rate_burst_entry, 1, 2, row, row + 1, Gtk::FILL, Gtk::AttachOptions (0), 4, 2);
	++row;

	MCP_CAPTION ("Rate (req/sec):");
	_rate_rate_entry.set_range (0.0, 100000.0);
	_rate_rate_entry.set_increments (1.0, 10.0);
	_rate_rate_entry.set_numeric (true);
	_rate_rate_entry.set_value ((double)_cp.rate_per_sec ());
	_table.attach (_rate_rate_entry, 1, 2, row, row + 1, Gtk::FILL, Gtk::AttachOptions (0), 4, 2);
	++row;

	/* ---- debug ---- */

	MCP_CAPTION ("Debug:");
	_debug_combo.append_text (_("Off"));
	_debug_combo.append_text (_("Basic (requests/errors)"));
	_debug_combo.append_text (_("Verbose (payloads)"));
	_debug_combo.set_active (_cp.debug_level ());
	_table.attach (_debug_combo, 1, 2, row, row + 1, Gtk::FILL | Gtk::EXPAND, Gtk::AttachOptions (0), 4, 2);

#undef MCP_CAPTION

	_hint_label.set_alignment (0.0f, 0.5f);
	_hint_label.set_line_wrap (true);
	_hint_label.set_width_chars (90);
	_hint_label.set_max_width_chars (100);
	_hint_label.set_selectable (true);
	refresh_connection_info ();

	pack_start (_table, false, false, 0);
	pack_start (_hint_label, false, false, 0);

	_port_entry.signal_activate ().connect (sigc::mem_fun (*this, &MCPHttpGUI::port_activate));
	_port_entry.signal_focus_out_event ().connect (sigc::mem_fun (*this, &MCPHttpGUI::port_focus_out));
	_debug_combo.signal_changed ().connect (sigc::mem_fun (*this, &MCPHttpGUI::debug_changed));

	_bind_entry.signal_activate ().connect (sigc::mem_fun (*this, &MCPHttpGUI::bind_activate));
	_bind_entry.signal_focus_out_event ().connect (sigc::mem_fun (*this, &MCPHttpGUI::bind_focus_out));

	_token_entry.signal_activate ().connect (sigc::mem_fun (*this, &MCPHttpGUI::token_activate));
	_token_entry.signal_focus_out_event ().connect (sigc::mem_fun (*this, &MCPHttpGUI::token_focus_out));
	_token_generate.signal_clicked ().connect (sigc::mem_fun (*this, &MCPHttpGUI::generate_token_clicked));

	_tls_cert_entry.signal_activate ().connect (sigc::mem_fun (*this, &MCPHttpGUI::tls_activate));
	_tls_cert_entry.signal_focus_out_event ().connect (sigc::mem_fun (*this, &MCPHttpGUI::tls_focus_out));
	_tls_key_entry.signal_activate ().connect (sigc::mem_fun (*this, &MCPHttpGUI::tls_activate));
	_tls_key_entry.signal_focus_out_event ().connect (sigc::mem_fun (*this, &MCPHttpGUI::tls_focus_out));

	_audit_entry.signal_activate ().connect (sigc::mem_fun (*this, &MCPHttpGUI::audit_activate));
	_audit_entry.signal_focus_out_event ().connect (sigc::mem_fun (*this, &MCPHttpGUI::audit_focus_out));

	_gate_combo.signal_changed ().connect (sigc::mem_fun (*this, &MCPHttpGUI::gate_changed));

	_rate_burst_entry.signal_activate ().connect (sigc::mem_fun (*this, &MCPHttpGUI::rate_activate));
	_rate_burst_entry.signal_focus_out_event ().connect (sigc::mem_fun (*this, &MCPHttpGUI::rate_focus_out));
	_rate_rate_entry.signal_activate ().connect (sigc::mem_fun (*this, &MCPHttpGUI::rate_activate));
	_rate_rate_entry.signal_focus_out_event ().connect (sigc::mem_fun (*this, &MCPHttpGUI::rate_focus_out));
}

MCPHttpGUI::~MCPHttpGUI ()
{
}

void
MCPHttpGUI::refresh_connection_info ()
{
	_endpoint_label.set_text (_cp.endpoint_url ());

	std::string sec;
	if (_cp.auth_enabled ()) {
		sec += _("Authentication: ON (send \"Authorization: Bearer <token>\").");
	} else {
		sec += _("Authentication: OFF (loopback only; set a token to allow remote access).");
	}
	if (!_cp.is_loopback_bind () && !_cp.tls_enabled ()) {
		sec += _("\nWarning: non-loopback bind without TLS sends the token in cleartext.");
	}

	_hint_label.set_text (
	    _("Client setup:\n"
	       "Transport: HTTP (Streamable HTTP)\n"
	       "Endpoint: ") +
	    _cp.endpoint_url () + "\n" + _("[mcp_servers.ardour_http]\nurl = \"") + _cp.endpoint_url () + "\"\n\n" + sec);
}

void
MCPHttpGUI::commit_port ()
{
	_port_entry.update ();

	const int port = _port_entry.get_value_as_int ();
	if (port < 1 || port > 65535) {
		_port_entry.set_value ((double)_cp.port ());
		return;
	}

	_cp.set_port ((uint16_t)port);
	_port_entry.set_value ((double)_cp.port ());
	refresh_connection_info ();
}

void
MCPHttpGUI::port_activate ()
{
	commit_port ();
}

bool
MCPHttpGUI::port_focus_out (GdkEventFocus*)
{
	commit_port ();
	return false;
}

void
MCPHttpGUI::debug_changed ()
{
	const int level = _debug_combo.get_active_row_number ();
	if (level < 0) {
		return;
	}
	_cp.set_debug_level (level);
}

/* ---- P0.1 hardening controls ---- */

void
MCPHttpGUI::commit_bind ()
{
	_cp.set_bind_address (_bind_entry.get_text ());
	_bind_entry.set_text (_cp.bind_address ());
	refresh_connection_info ();
}

void
MCPHttpGUI::bind_activate ()
{
	commit_bind ();
}

bool
MCPHttpGUI::bind_focus_out (GdkEventFocus*)
{
	commit_bind ();
	return false;
}

void
MCPHttpGUI::commit_token ()
{
	_cp.set_auth_token (_token_entry.get_text ());
	refresh_connection_info ();
}

void
MCPHttpGUI::token_activate ()
{
	commit_token ();
}

bool
MCPHttpGUI::token_focus_out (GdkEventFocus*)
{
	commit_token ();
	return false;
}

void
MCPHttpGUI::generate_token_clicked ()
{
	const std::string tok = _cp.generate_token ();
	if (tok.empty ()) {
		return;
	}
	_token_entry.set_text (tok);
	_cp.set_auth_token (tok);
	refresh_connection_info ();
}

void
MCPHttpGUI::commit_tls ()
{
	_cp.set_tls (_tls_cert_entry.get_text (), _tls_key_entry.get_text ());
	_tls_cert_entry.set_text (_cp.tls_cert ());
	_tls_key_entry.set_text (_cp.tls_key ());
	refresh_connection_info ();
}

void
MCPHttpGUI::tls_activate ()
{
	commit_tls ();
}

bool
MCPHttpGUI::tls_focus_out (GdkEventFocus*)
{
	commit_tls ();
	return false;
}

void
MCPHttpGUI::commit_audit ()
{
	_cp.set_audit_path (_audit_entry.get_text ());
	_audit_entry.set_text (_cp.audit_path ());
}

void
MCPHttpGUI::audit_activate ()
{
	commit_audit ();
}

bool
MCPHttpGUI::audit_focus_out (GdkEventFocus*)
{
	commit_audit ();
	return false;
}

void
MCPHttpGUI::gate_changed ()
{
	const int idx = _gate_combo.get_active_row_number ();
	if (idx < 0) {
		return;
	}
	_cp.set_gate_mode (idx == 1 ? MCPHttp::GateOff : MCPHttp::GateConfirm);
}

void
MCPHttpGUI::commit_rate ()
{
	_rate_burst_entry.update ();
	_rate_rate_entry.update ();
	const uint32_t burst   = (uint32_t)_rate_burst_entry.get_value_as_int ();
	const uint32_t per_sec = (uint32_t)_rate_rate_entry.get_value_as_int ();
	_cp.set_rate_limit (burst, per_sec);
}

void
MCPHttpGUI::rate_activate ()
{
	commit_rate ();
}

bool
MCPHttpGUI::rate_focus_out (GdkEventFocus*)
{
	commit_rate ();
	return false;
}

void*
MCPHttp::get_gui () const
{
	if (!_gui) {
		const_cast<MCPHttp*> (this)->build_gui ();
	}
	static_cast<Gtk::VBox*> (_gui)->show_all ();
	return _gui;
}

void
MCPHttp::tear_down_gui ()
{
	if (_gui) {
		Gtk::Widget* w = static_cast<Gtk::VBox*> (_gui)->get_parent ();
		if (w) {
			w->hide ();
			delete w;
		}
		delete static_cast<MCPHttpGUI*> (_gui);
		_gui = 0;
	}
}

void
MCPHttp::build_gui ()
{
	_gui = (void*)new MCPHttpGUI (*this);
}
