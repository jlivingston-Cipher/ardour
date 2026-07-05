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

#include <cstdlib>

#include "pbd/error.h"
#include "pbd/event_loop.h"
#include "pbd/i18n.h"
#include "pbd/xml++.h"

#include "ardour/rc_configuration.h"
#include "ardour/session.h"

#include "mcp_auth.h"
#include "mcp_http.h"
#include "mcp_http_gui.h"
#include "mcp_http_server.h"

using namespace ARDOUR;
using namespace ArdourSurface;

namespace
{

template <typename T>
static bool
read_global_protocol_property (const char* key, T& value)
{
	if (!ARDOUR::Config) {
		return false;
	}

	XMLNode* cps = ARDOUR::Config->control_protocol_state ();
	if (!cps) {
		return false;
	}

	const XMLNodeList children = cps->children ();
	for (XMLNodeConstIterator it = children.begin (); it != children.end (); ++it) {
		const XMLNode* child = *it;
		if (child->name () != X_("Protocol")) {
			continue;
		}

		std::string name;
		if (!child->get_property (X_("name"), name) || name != ArdourSurface::mcp_http_surface_name) {
			continue;
		}

		return child->get_property (X_(key), value);
	}

	return false;
}

static bool
is_loopback_host (const std::string& h)
{
	return h.empty () || h == "127.0.0.1" || h == "::1" || h == "localhost";
}

} // namespace

const char* const ArdourSurface::mcp_http_surface_name = "MCP HTTP Server (Experimental)";
const char* const ArdourSurface::mcp_http_surface_id   = "uri://ardour.org/surfaces/mcp_http:0";

MCPHttp::MCPHttp (Session& s)
	: ControlProtocol (s, X_(mcp_http_surface_name))
	, _port (4820)
	, _debug_level (DebugOff)
	, _event_loop (PBD::EventLoop::get_event_loop_for_thread ())
	, _gui (0)
	, _bind_address ("127.0.0.1")
	, _gate_mode (GateConfirm)
	, _rate_burst (40)
	, _rate_per_sec (20)
{
}

MCPHttp::~MCPHttp ()
{
	tear_down_gui ();
	stop ();
}

XMLNode&
MCPHttp::get_state () const
{
	XMLNode& node (ControlProtocol::get_state ());
	node.set_property (X_("port"), (uint32_t)_port);
	node.set_property (X_("debug-level"), (int32_t)_debug_level);
	node.set_property (X_("bind-address"), _bind_address);
	node.set_property (X_("auth-token"), _auth_token);
	node.set_property (X_("tls-cert"), _tls_cert);
	node.set_property (X_("tls-key"), _tls_key);
	node.set_property (X_("audit-path"), _audit_path);
	node.set_property (X_("gate-mode"), (int32_t)_gate_mode);
	node.set_property (X_("rate-burst"), (uint32_t)_rate_burst);
	node.set_property (X_("rate-per-sec"), (uint32_t)_rate_per_sec);
	return node;
}

int
MCPHttp::set_state (const XMLNode& node, int version)
{
	if (node.name () == X_("Protocol") && ControlProtocol::set_state (node, version)) {
		return -1;
	}

	uint32_t port = _port;
	if (!node.get_property (X_("port"), port)) {
		read_global_protocol_property ("port", port);
	}
	if (port >= 1 && port <= 65535) {
		set_port ((uint16_t)port);
	}

	int32_t debug_level = _debug_level;
	if (!node.get_property (X_("debug-level"), debug_level)) {
		read_global_protocol_property ("debug-level", debug_level);
	}
	set_debug_level ((int)debug_level);

	std::string s;
	if (node.get_property (X_("bind-address"), s) || read_global_protocol_property ("bind-address", s)) {
		_bind_address = s;
	}
	if (node.get_property (X_("auth-token"), s) || read_global_protocol_property ("auth-token", s)) {
		_auth_token = s;
	}
	std::string cert, key;
	node.get_property (X_("tls-cert"), cert);
	node.get_property (X_("tls-key"), key);
	_tls_cert = cert;
	_tls_key  = key;
	node.get_property (X_("audit-path"), _audit_path);

	int32_t gm = _gate_mode;
	if (node.get_property (X_("gate-mode"), gm)) {
		_gate_mode = (gm == GateOff) ? GateOff : GateConfirm;
	}
	uint32_t rb = _rate_burst, rp = _rate_per_sec;
	node.get_property (X_("rate-burst"), rb);
	node.get_property (X_("rate-per-sec"), rp);
	_rate_burst   = rb;
	_rate_per_sec = rp;

	return 0;
}

int
MCPHttp::set_active (bool yn)
{
	if (yn != active ()) {
		if (yn) {
			if (start ()) {
				return -1;
			}
		} else {
			if (stop ()) {
				return -1;
			}
		}
	}

	return ControlProtocol::set_active (yn);
}

Session&
MCPHttp::ardour_session () const
{
	return *session;
}

void
MCPHttp::set_port (uint16_t port)
{
	if (port == _port || port == 0) {
		return;
	}

	_port = port;

	if (active ()) {
		stop ();
		if (start ()) {
			ControlProtocol::set_active (false);
		}
	}
}

void
MCPHttp::set_debug_level (int level)
{
	if (level < (int)DebugOff) {
		level = DebugOff;
	} else if (level > (int)DebugVerbose) {
		level = DebugVerbose;
	}

	_debug_level = level;
	if (_server) {
		_server->set_debug_level (_debug_level);
	}
}

/* Any change to a security-relevant setting must fully restart the
 * server, since bind address / TLS / auth are fixed at lws_context
 * creation time. */
void
MCPHttp::set_bind_address (const std::string& addr)
{
	if (addr == _bind_address) {
		return;
	}
	_bind_address = addr;
	if (active ()) {
		stop ();
		if (start ()) {
			ControlProtocol::set_active (false);
		}
	}
}

void
MCPHttp::set_auth_token (const std::string& tok)
{
	if (tok == _auth_token) {
		return;
	}
	_auth_token = tok;
	if (active ()) {
		stop ();
		if (start ()) {
			ControlProtocol::set_active (false);
		}
	}
}

bool
MCPHttp::auth_enabled () const
{
	if (!_auth_token.empty ()) {
		return true;
	}
	const char* env = ::getenv ("ARDOUR_MCP_TOKEN");
	return env && env[0] != '\0';
}

void
MCPHttp::set_tls (const std::string& cert_path, const std::string& key_path)
{
	if (cert_path == _tls_cert && key_path == _tls_key) {
		return;
	}
	_tls_cert = cert_path;
	_tls_key  = key_path;
	if (active ()) {
		stop ();
		if (start ()) {
			ControlProtocol::set_active (false);
		}
	}
}

void
MCPHttp::set_audit_path (const std::string& p)
{
	if (p == _audit_path) {
		return;
	}
	_audit_path = p;
	if (active ()) {
		stop ();
		if (start ()) {
			ControlProtocol::set_active (false);
		}
	}
}

void
MCPHttp::set_gate_mode (int m)
{
	_gate_mode = (m == GateOff) ? GateOff : GateConfirm;
	/* gating is evaluated per-request in the server; a restart is not
	 * strictly required, but we mirror the value on restart via Config. */
	if (active ()) {
		stop ();
		if (start ()) {
			ControlProtocol::set_active (false);
		}
	}
}

void
MCPHttp::set_rate_limit (uint32_t burst, uint32_t per_sec)
{
	_rate_burst   = burst;
	_rate_per_sec = per_sec;
	if (active ()) {
		stop ();
		if (start ()) {
			ControlProtocol::set_active (false);
		}
	}
}

std::string
MCPHttp::generate_token () const
{
	return McpAuth::generate_token ();
}

bool
MCPHttp::is_loopback_bind () const
{
	return is_loopback_host (_bind_address);
}

bool
MCPHttp::config_is_safe (std::string& why) const
{
	if ((_tls_cert.empty ()) != (_tls_key.empty ())) {
		why = _("TLS requires both a certificate and a private key");
		return false;
	}
	if (!is_loopback_bind () && !auth_enabled ()) {
		why = _("refusing to bind a non-loopback address without an authentication token");
		return false;
	}
	return true;
}

std::string
MCPHttp::endpoint_url () const
{
	const std::string scheme = tls_enabled () ? "https" : "http";
	const std::string host   = _bind_address.empty () ? std::string ("127.0.0.1") : _bind_address;
	return scheme + "://" + host + ":" + std::to_string (_port) + "/mcp";
}

std::string
MCPHttp::protocol_name () const
{
	return "Streamable HTTP";
}

int
MCPHttp::start ()
{
	if (_server) {
		return 0;
	}

	std::string why;
	if (!config_is_safe (why)) {
		PBD::error << "MCPHttp: " << why << endmsg;
		return -1;
	}

	if (!is_loopback_bind () && !tls_enabled ()) {
		PBD::warning << _("MCPHttp: serving a non-loopback address without TLS; "
		                  "the bearer token will traverse the network in cleartext")
		             << endmsg;
	}

	MCPHttpServer::Config cfg;
	cfg.port         = _port;
	cfg.debug_level  = _debug_level;
	cfg.bind_address = _bind_address;
	cfg.auth_token   = _auth_token;
	cfg.tls_cert     = _tls_cert;
	cfg.tls_key      = _tls_key;
	cfg.audit_path   = _audit_path;
	cfg.gate_confirm = (_gate_mode == GateConfirm);
	cfg.rate_burst   = _rate_burst;
	cfg.rate_per_sec = _rate_per_sec;

	_server.reset (new MCPHttpServer (*session, cfg, _event_loop));
	if (_server->start ()) {
		_server.reset ();
		PBD::error << "MCPHttp: failed to start server" << endmsg;
		return -1;
	}

	PBD::info << "MCPHttp: started on " << endpoint_url ()
	          << " (" << protocol_name ()
	          << (auth_enabled () ? ", authenticated" : ", NO AUTH")
	          << (tls_enabled () ? ", TLS" : "")
	          << ")" << endmsg;

	return 0;
}

int
MCPHttp::stop ()
{
	if (!_server) {
		return 0;
	}

	_server->stop ();
	_server.reset ();

	PBD::info << "MCPHttp: stopped" << endmsg;

	return 0;
}
