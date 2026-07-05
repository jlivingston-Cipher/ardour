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

#ifndef _ardour_surface_mcp_http_h_
#define _ardour_surface_mcp_http_h_

#include <memory>
#include <stdint.h>
#include <string>

#include "control_protocol/control_protocol.h"

namespace PBD
{
class EventLoop;
}

namespace ARDOUR
{
class Session;
}

namespace ArdourSurface
{

class MCPHttpServer;

extern const char* const mcp_http_surface_name;
extern const char* const mcp_http_surface_id;

class MCPHttp : public ARDOUR::ControlProtocol
{
public:
	enum DebugLevel {
		DebugOff     = 0,
		DebugBasic   = 1,
		DebugVerbose = 2
	};

	/* P0.1: how destructive tools are gated. */
	enum GateMode {
		GateConfirm = 0, /* destructive calls require confirm:true or dry_run:true (default) */
		GateOff     = 1  /* legacy behaviour: execute immediately (loopback-only, discouraged) */
	};

	MCPHttp (ARDOUR::Session&);
	virtual ~MCPHttp ();

	XMLNode& get_state () const override;
	int      set_state (const XMLNode&, int version) override;

	bool has_editor () const override
	{
		return true;
	}
	void* get_gui () const override;
	void  tear_down_gui () override;

	int  set_active (bool) override;
	void stripable_selection_changed () override {}

	ARDOUR::Session& ardour_session () const;

	void     set_port (uint16_t);
	uint16_t port () const
	{
		return _port;
	}

	void set_debug_level (int);
	int  debug_level () const
	{
		return _debug_level;
	}

	/* ---- P0.1 hardening configuration ---- */

	void               set_bind_address (const std::string&);
	const std::string& bind_address () const
	{
		return _bind_address;
	}

	/* Shared-secret bearer token. Empty means "fall back to
	 * ARDOUR_MCP_TOKEN env, else disabled". */
	void               set_auth_token (const std::string&);
	const std::string& auth_token () const
	{
		return _auth_token;
	}
	/* True when a token is configured OR present in the environment. */
	bool auth_enabled () const;

	void set_tls (const std::string& cert_path, const std::string& key_path);
	const std::string& tls_cert () const { return _tls_cert; }
	const std::string& tls_key () const { return _tls_key; }
	bool tls_enabled () const
	{
		return !_tls_cert.empty () && !_tls_key.empty ();
	}

	void               set_audit_path (const std::string&);
	const std::string& audit_path () const
	{
		return _audit_path;
	}

	void     set_gate_mode (int);
	int      gate_mode () const { return _gate_mode; }

	void     set_rate_limit (uint32_t burst, uint32_t per_sec);
	uint32_t rate_burst () const { return _rate_burst; }
	uint32_t rate_per_sec () const { return _rate_per_sec; }

	/* Mint a fresh cryptographically-random URL-safe bearer token for the
	 * GUI "Generate" button. Does not install it; the caller decides. */
	std::string generate_token () const;

	bool is_loopback_bind () const;

	std::string endpoint_url () const;
	std::string protocol_name () const;

private:
	int  start ();
	int  stop ();
	void build_gui ();

	/* Rebuild and hand the current configuration to a (re)started
	 * server. Returns false and logs if the configuration is unsafe
	 * (e.g. non-loopback bind without a token). */
	bool config_is_safe (std::string& why) const;

	std::unique_ptr<MCPHttpServer> _server;
	uint16_t                       _port;
	int                            _debug_level;
	PBD::EventLoop*                _event_loop;
	mutable void*                  _gui;

	/* P0.1 configuration */
	std::string _bind_address;
	std::string _auth_token;
	std::string _tls_cert;
	std::string _tls_key;
	std::string _audit_path;
	int         _gate_mode;
	uint32_t    _rate_burst;
	uint32_t    _rate_per_sec;
};

} // namespace ArdourSurface

#endif // _ardour_surface_mcp_http_h_
