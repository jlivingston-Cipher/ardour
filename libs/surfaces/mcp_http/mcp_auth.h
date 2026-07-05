/*
 * Copyright (C) 2026 Ardour contributors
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

#ifndef _ardour_surface_mcp_auth_h_
#define _ardour_surface_mcp_auth_h_

#include <cstdint>
#include <deque>
#include <mutex>
#include <string>
#include <unordered_map>

/* P0.1 hardening support for the mcp_http surface.
 *
 * This unit is deliberately self-contained (no libardour / libwebsockets
 * types in its interface) so it can be unit-tested in isolation and so the
 * network code only has to call small, obvious functions.
 *
 * Three concerns, one per class:
 *   McpAuth       - shared-secret bearer-token verification (constant time)
 *   McpRateLimit  - per-peer token-bucket throttle
 *   McpAudit      - append-only JSON-lines audit trail of every request
 *
 * Plus a free function classifying a canonical tool name as destructive,
 * used by the dispatcher to enforce confirm / dry-run gating.
 */

namespace ArdourSurface
{

/* ------------------------------------------------------------------ */

class McpAuth
{
public:
	McpAuth ();

	/* The effective token is, in order of precedence:
	 *   1. the token configured on the surface (XML "auth-token")
	 *   2. the environment variable ARDOUR_MCP_TOKEN
	 * If both are empty, authentication is DISABLED (see require()).
	 */
	void        set_configured_token (const std::string&);
	std::string effective_token () const;

	/* True when a non-empty token is in force, i.e. requests must
	 * present a matching bearer credential. */
	bool enabled () const;

	/* Given the full value of an HTTP Authorization header (e.g.
	 * "Bearer abc123", possibly empty), return true iff it carries a
	 * bearer token that matches the effective token. Comparison is
	 * constant-time. When auth is disabled this always returns true
	 * for a loopback peer and is gated separately for non-loopback. */
	bool authorize (const std::string& authorization_header) const;

	/* Policy helper: is it safe to serve a peer at all?
	 *   - loopback peers are always allowed to reach the auth check
	 *   - non-loopback peers are refused outright unless a token is set
	 * This lets the server bind a non-local address only when a
	 * credential exists, closing the "open to the LAN, no password"
	 * hole that the current surface has. */
	static bool peer_permitted (bool is_loopback, bool token_enabled);

	/* Generate a cryptographically-random URL-safe token (used by the
	 * GUI "generate" button and by first-run auto-provisioning). */
	static std::string generate_token (size_t nbytes = 32);

	/* Constant-time equality for two byte strings. Public for testing. */
	static bool constant_time_equals (const std::string& a, const std::string& b);

	/* Extract the credential from an Authorization header value,
	 * case-insensitive on the "Bearer" scheme. Returns "" if absent
	 * or malformed. Public for testing. */
	static std::string parse_bearer (const std::string& authorization_header);

private:
	std::string        _configured_token;
	mutable std::mutex _lock;
};

/* ------------------------------------------------------------------ */

/* Token-bucket limiter keyed by an opaque peer id (typically the peer
 * IP string). Thread-safe; call allow() once per inbound request. */
class McpRateLimit
{
public:
	/* capacity = burst size; refill_per_sec = sustained request rate.
	 * A value of 0 for either disables limiting. now_monotonic_sec is
	 * injected so the class stays free of any clock dependency and is
	 * testable. */
	McpRateLimit (double capacity = 20.0, double refill_per_sec = 10.0);

	void configure (double capacity, double refill_per_sec);
	bool enabled () const;

	/* Returns true if the request is allowed (a token was available),
	 * false if the peer is over budget and should get HTTP 429. */
	bool allow (const std::string& peer_id, double now_monotonic_sec);

	/* Drop buckets untouched for longer than idle_sec, so a churn of
	 * peers does not leak memory. Call opportunistically. */
	void gc (double now_monotonic_sec, double idle_sec = 300.0);

private:
	struct Bucket {
		double tokens;
		double last_seen;
	};

	double                                _capacity;
	double                                _refill;
	std::unordered_map<std::string, Bucket> _buckets;
	std::mutex                            _lock;
};

/* ------------------------------------------------------------------ */

/* Append-only audit log. Each record is one JSON object on its own line
 * (JSONL), which is trivial to tail, grep and ingest. Writes are locked
 * and flushed per line so a crash loses at most the in-flight record. */
class McpAudit
{
public:
	McpAudit ();
	~McpAudit ();

	/* Empty path disables auditing. Returns false if the path could
	 * not be opened for append. */
	bool open (const std::string& path);
	bool enabled () const;

	/* Record one dispatched request. Values are JSON-escaped internally.
	 *   ts_iso8601 - caller-supplied timestamp (kept injectable for tests)
	 *   peer       - peer identity (ip:port or "local")
	 *   method     - JSON-RPC method ("tools/call", "initialize", ...)
	 *   tool       - canonical tool name for tools/call, else ""
	 *   outcome    - "ok" | "denied" | "error" | "dry-run" | "rate-limited"
	 *   detail     - short human string (error text, gate reason, ...)
	 */
	void record (const std::string& ts_iso8601,
	             const std::string& peer,
	             const std::string& method,
	             const std::string& tool,
	             const std::string& outcome,
	             const std::string& detail);

private:
	void*      _fp; /* FILE* kept opaque to avoid <cstdio> in the header */
	std::mutex _lock;
};

/* ------------------------------------------------------------------ */

/* Destructive-op classification for confirm / dry-run gating.
 *
 * A tool is "destructive" if executing it mutates session state in a way
 * the user would want to explicitly consent to (anything beyond a pure
 * read/query). The dispatcher requires such calls to carry either
 * confirm:true or dry_run:true in their arguments; otherwise it returns a
 * structured "confirmation required" result describing what would happen.
 *
 * Classification is by canonical tool name (post canonical_tool_name()).
 * Read/query tools (transport/state, tracks/list, session/tree, ...)
 * return false.
 */
bool mcp_tool_is_destructive (const std::string& canonical_tool_name);

} // namespace ArdourSurface

#endif // _ardour_surface_mcp_auth_h_
