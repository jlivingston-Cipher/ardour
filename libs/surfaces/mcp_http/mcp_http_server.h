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

#ifndef _ardour_surface_mcp_http_server_h_
#define _ardour_surface_mcp_http_server_h_

#include <atomic>
#include <stdint.h>
#include <string>
#include <thread>
#include <unordered_map>

#include <libwebsockets.h>

#include "mcp_auth.h"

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

class MCPHttpServer
{
public:
	/* All server-affecting configuration in one value, so the surface
	 * (MCPHttp) can pass a snapshot at start() and security-relevant
	 * fields are fixed for the lifetime of the lws_context. */
	struct Config {
		Config ()
			: port (4820)
			, debug_level (0)
			, bind_address ("127.0.0.1")
			, gate_confirm (true)
			, rate_burst (40)
			, rate_per_sec (20)
		{}

		uint16_t    port;
		int         debug_level;
		std::string bind_address;
		std::string auth_token;
		std::string tls_cert;
		std::string tls_key;
		std::string audit_path;
		bool        gate_confirm;
		uint32_t    rate_burst;
		uint32_t    rate_per_sec;
	};

	MCPHttpServer (ARDOUR::Session&, const Config&, PBD::EventLoop* event_loop);
	~MCPHttpServer ();

	int  start ();
	int  stop ();
	void set_debug_level (int);
	int  debug_level () const;

private:
	struct ClientContext {
		ClientContext ()
			: mcp_post (false)
			, have_response (false)
			, authorized (false)
			, is_loopback (true)
		{}

		bool        mcp_post;
		bool        have_response;
		bool        authorized;   /* set once per request after auth check */
		bool        is_loopback;  /* peer connected over loopback */
		std::string peer;         /* "ip:port" or "local" */
		std::string request_body;
		std::string response_body;
	};

	typedef std::unordered_map<struct lws*, ClientContext> ClientMap;

	ARDOUR::Session&                 _session;
	Config                           _config;
	uint16_t                         _port;
	std::atomic<int>                 _debug_level;
	PBD::EventLoop*                  _event_loop;
	struct lws_context*              _context;
	struct lws_protocols             _protocols[2];
	struct lws_context_creation_info _info;
	ClientMap                        _clients;
	std::thread                      _service_thread;
	bool                             _running;

	/* P0.1 hardening state. _audit is mutable because dispatch_jsonrpc()
	 * is const but must append audit records for gated/executed calls. */
	McpAuth              _auth;
	McpRateLimit         _rate;
	mutable McpAudit     _audit;

	void run ();

	ClientContext& client (struct lws*);
	void           erase_client (struct lws*);

	int callback (struct lws*, enum lws_callback_reasons, void*, void*, size_t);
	int handle_http (struct lws*, ClientContext&);
	int handle_http_body (struct lws*, ClientContext&, void*, size_t);
	int handle_http_body_completion (struct lws*, ClientContext&);
	int handle_http_writeable (struct lws*, ClientContext&);

	int send_json_headers (struct lws*, unsigned int status = 200);
	int send_http_status (struct lws*, unsigned int);
	int write_json_response (struct lws*, ClientContext&);

	/* P0.1 helpers */
	std::string peer_of (struct lws*) const;
	bool        peer_is_loopback (struct lws*) const;
	std::string authorization_header (struct lws*) const;
	/* Runs rate-limit + auth for a request; on failure fills ctx with a
	 * ready JSON-RPC error body + HTTP status and returns false. */
	bool        gate_request (struct lws*, ClientContext&, unsigned int& http_status);
	static double monotonic_seconds ();
	static std::string iso8601_now ();

	/* dispatch now receives the peer/authorized context so it can audit
	 * and enforce destructive-op confirmation. */
	std::string dispatch_jsonrpc (const std::string&, const ClientContext&) const;

	static int lws_callback (struct lws*, enum lws_callback_reasons, void*, void*, size_t);
};

} // namespace ArdourSurface

#endif // _ardour_surface_mcp_http_server_h_
