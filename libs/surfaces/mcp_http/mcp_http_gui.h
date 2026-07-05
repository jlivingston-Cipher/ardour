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

#ifndef _ardour_surface_mcp_http_gui_h_
#define _ardour_surface_mcp_http_gui_h_

#include <ytkmm/box.h>
#include <ytkmm/button.h>
#include <ytkmm/comboboxtext.h>
#include <ytkmm/entry.h>
#include <ytkmm/label.h>
#include <ytkmm/spinbutton.h>
#include <ytkmm/table.h>

namespace ArdourSurface
{

class MCPHttp;

class MCPHttpGUI : public Gtk::VBox
{
public:
	explicit MCPHttpGUI (MCPHttp&);
	~MCPHttpGUI ();

private:
	MCPHttp&          _cp;
	Gtk::Table        _table;
	Gtk::Label        _protocol_label;
	Gtk::Label        _endpoint_label;
	Gtk::SpinButton   _port_entry;
	Gtk::ComboBoxText _debug_combo;

	/* P0.1 hardening controls */
	Gtk::Entry        _bind_entry;
	Gtk::Entry        _token_entry;
	Gtk::Button       _token_generate;
	Gtk::HBox         _token_box;
	Gtk::Entry        _tls_cert_entry;
	Gtk::Entry        _tls_key_entry;
	Gtk::Entry        _audit_entry;
	Gtk::ComboBoxText _gate_combo;
	Gtk::SpinButton   _rate_burst_entry;
	Gtk::SpinButton   _rate_rate_entry;

	Gtk::Label        _hint_label;

	void refresh_connection_info ();

	void commit_port ();
	void port_activate ();
	bool port_focus_out (GdkEventFocus*);
	void debug_changed ();

	/* P0.1 commit handlers */
	void commit_bind ();
	void bind_activate ();
	bool bind_focus_out (GdkEventFocus*);

	void commit_token ();
	void token_activate ();
	bool token_focus_out (GdkEventFocus*);
	void generate_token_clicked ();

	void commit_tls ();
	void tls_activate ();
	bool tls_focus_out (GdkEventFocus*);

	void commit_audit ();
	void audit_activate ();
	bool audit_focus_out (GdkEventFocus*);

	void gate_changed ();
	void commit_rate ();
	void rate_activate ();
	bool rate_focus_out (GdkEventFocus*);
};

} // namespace ArdourSurface

#endif // _ardour_surface_mcp_http_gui_h_
