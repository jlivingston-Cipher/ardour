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

#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <openssl/rand.h>

#include "mcp_auth.h"

using namespace ArdourSurface;

/* ============================ McpAuth ============================= */

McpAuth::McpAuth ()
{
}

void
McpAuth::set_configured_token (const std::string& t)
{
	std::lock_guard<std::mutex> lm (_lock);
	_configured_token = t;
}

std::string
McpAuth::effective_token () const
{
	std::lock_guard<std::mutex> lm (_lock);
	if (!_configured_token.empty ()) {
		return _configured_token;
	}
	const char* env = ::getenv ("ARDOUR_MCP_TOKEN");
	if (env && env[0] != '\0') {
		return std::string (env);
	}
	return std::string ();
}

bool
McpAuth::enabled () const
{
	return !effective_token ().empty ();
}

bool
McpAuth::constant_time_equals (const std::string& a, const std::string& b)
{
	/* Length is not secret for our tokens, but we still avoid an early
	 * return: fold the length difference into the accumulator and walk
	 * the longer of the two so timing does not reveal a prefix match. */
	const size_t   n   = a.size () > b.size () ? a.size () : b.size ();
	unsigned char  acc = (unsigned char) (a.size () ^ b.size ());

	for (size_t i = 0; i < n; ++i) {
		const unsigned char ca = i < a.size () ? (unsigned char) a[i] : 0;
		const unsigned char cb = i < b.size () ? (unsigned char) b[i] : 0;
		acc |= (unsigned char) (ca ^ cb);
	}

	return acc == 0;
}

std::string
McpAuth::parse_bearer (const std::string& header)
{
	/* Expected: optional leading whitespace, "Bearer" (any case), one or
	 * more spaces, then the token (to end of value, trimmed). */
	size_t i = 0;
	while (i < header.size () && std::isspace ((unsigned char) header[i])) {
		++i;
	}

	static const char scheme[] = "bearer";
	const size_t      slen      = sizeof (scheme) - 1;

	if (header.size () - i < slen) {
		return std::string ();
	}
	for (size_t k = 0; k < slen; ++k) {
		if (std::tolower ((unsigned char) header[i + k]) != scheme[k]) {
			return std::string ();
		}
	}
	i += slen;

	if (i >= header.size () || !std::isspace ((unsigned char) header[i])) {
		return std::string ();
	}
	while (i < header.size () && std::isspace ((unsigned char) header[i])) {
		++i;
	}

	size_t end = header.size ();
	while (end > i && std::isspace ((unsigned char) header[end - 1])) {
		--end;
	}

	return header.substr (i, end - i);
}

bool
McpAuth::authorize (const std::string& authorization_header) const
{
	const std::string tok = effective_token ();
	if (tok.empty ()) {
		/* Auth disabled. Whether the peer is allowed at all is decided
		 * by peer_permitted() at bind/accept time; here there is simply
		 * no credential to verify. */
		return true;
	}
	const std::string presented = parse_bearer (authorization_header);
	if (presented.empty ()) {
		return false;
	}
	return constant_time_equals (presented, tok);
}

bool
McpAuth::peer_permitted (bool is_loopback, bool token_enabled)
{
	if (is_loopback) {
		return true;
	}
	/* Off-box peers require a shared secret, no exceptions. */
	return token_enabled;
}

std::string
McpAuth::generate_token (size_t nbytes)
{
	if (nbytes == 0) {
		nbytes = 32;
	}
	std::string raw (nbytes, '\0');
	if (RAND_bytes ((unsigned char*) &raw[0], (int) nbytes) != 1) {
		/* RAND_bytes should not fail on a healthy system; refuse to
		 * emit a weak token rather than fall back to a poor PRNG. */
		return std::string ();
	}

	static const char b64url[] =
	    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
	std::string out;
	out.reserve (((nbytes + 2) / 3) * 4);

	size_t i = 0;
	while (i + 3 <= nbytes) {
		const unsigned v = ((unsigned char) raw[i] << 16) |
		                   ((unsigned char) raw[i + 1] << 8) |
		                   ((unsigned char) raw[i + 2]);
		out += b64url[(v >> 18) & 0x3f];
		out += b64url[(v >> 12) & 0x3f];
		out += b64url[(v >> 6) & 0x3f];
		out += b64url[v & 0x3f];
		i += 3;
	}
	if (nbytes - i == 1) {
		const unsigned v = ((unsigned char) raw[i] << 16);
		out += b64url[(v >> 18) & 0x3f];
		out += b64url[(v >> 12) & 0x3f];
	} else if (nbytes - i == 2) {
		const unsigned v = ((unsigned char) raw[i] << 16) |
		                   ((unsigned char) raw[i + 1] << 8);
		out += b64url[(v >> 18) & 0x3f];
		out += b64url[(v >> 12) & 0x3f];
		out += b64url[(v >> 6) & 0x3f];
	}
	return out;
}

/* ========================== McpRateLimit ========================== */

McpRateLimit::McpRateLimit (double capacity, double refill_per_sec)
	: _capacity (capacity)
	, _refill (refill_per_sec)
{
}

void
McpRateLimit::configure (double capacity, double refill_per_sec)
{
	std::lock_guard<std::mutex> lm (_lock);
	_capacity = capacity;
	_refill   = refill_per_sec;
}

bool
McpRateLimit::enabled () const
{
	return _capacity > 0.0 && _refill > 0.0;
}

bool
McpRateLimit::allow (const std::string& peer_id, double now)
{
	if (!enabled ()) {
		return true;
	}

	std::lock_guard<std::mutex> lm (_lock);

	Bucket& b = _buckets[peer_id];
	if (b.last_seen == 0.0) {
		b.tokens    = _capacity;
		b.last_seen = now;
	} else {
		const double elapsed = now - b.last_seen;
		if (elapsed > 0.0) {
			b.tokens += elapsed * _refill;
			if (b.tokens > _capacity) {
				b.tokens = _capacity;
			}
			b.last_seen = now;
		}
	}

	if (b.tokens >= 1.0) {
		b.tokens -= 1.0;
		return true;
	}
	return false;
}

void
McpRateLimit::gc (double now, double idle_sec)
{
	std::lock_guard<std::mutex> lm (_lock);
	for (std::unordered_map<std::string, Bucket>::iterator it = _buckets.begin (); it != _buckets.end ();) {
		if (now - it->second.last_seen > idle_sec) {
			it = _buckets.erase (it);
		} else {
			++it;
		}
	}
}

/* ============================ McpAudit ============================ */

McpAudit::McpAudit ()
	: _fp (0)
{
}

McpAudit::~McpAudit ()
{
	if (_fp) {
		::fclose ((FILE*) _fp);
		_fp = 0;
	}
}

bool
McpAudit::open (const std::string& path)
{
	std::lock_guard<std::mutex> lm (_lock);
	if (_fp) {
		::fclose ((FILE*) _fp);
		_fp = 0;
	}
	if (path.empty ()) {
		return true; /* auditing disabled, not an error */
	}
	_fp = (void*) ::fopen (path.c_str (), "ae"); /* append, close-on-exec */
	return _fp != 0;
}

bool
McpAudit::enabled () const
{
	return _fp != 0;
}

namespace
{
static std::string
json_escape (const std::string& s)
{
	std::string o;
	o.reserve (s.size () + 8);
	for (size_t i = 0; i < s.size (); ++i) {
		const unsigned char c = (unsigned char) s[i];
		switch (c) {
			case '"':  o += "\\\""; break;
			case '\\': o += "\\\\"; break;
			case '\n': o += "\\n"; break;
			case '\r': o += "\\r"; break;
			case '\t': o += "\\t"; break;
			default:
				if (c < 0x20) {
					char buf[8];
					::snprintf (buf, sizeof (buf), "\\u%04x", c);
					o += buf;
				} else {
					o += (char) c;
				}
		}
	}
	return o;
}
} // namespace

void
McpAudit::record (const std::string& ts,
                  const std::string& peer,
                  const std::string& method,
                  const std::string& tool,
                  const std::string& outcome,
                  const std::string& detail)
{
	std::lock_guard<std::mutex> lm (_lock);
	if (!_fp) {
		return;
	}
	::fprintf ((FILE*) _fp,
	           "{\"ts\":\"%s\",\"peer\":\"%s\",\"method\":\"%s\",\"tool\":\"%s\",\"outcome\":\"%s\",\"detail\":\"%s\"}\n",
	           json_escape (ts).c_str (),
	           json_escape (peer).c_str (),
	           json_escape (method).c_str (),
	           json_escape (tool).c_str (),
	           json_escape (outcome).c_str (),
	           json_escape (detail).c_str ());
	::fflush ((FILE*) _fp);
}

/* ===================== destructive classification ================= */

bool
ArdourSurface::mcp_tool_is_destructive (const std::string& tool)
{
	if (tool.empty ()) {
		return false;
	}

	/* Read/query families are never destructive regardless of verb. */
	if (tool.compare (0, 6, "query/") == 0) {
		return false;
	}

	/* Explicit read-only tools, keyed on the canonical (post
	 * canonical_tool_name) slash form. These are the concrete read/query
	 * tools in tools_json.inc, plus the P6 read resources to come. */
	static const char* read_only[] = {
		/* connectivity handshake: no side effects */
		"hello_world",
		/* current (tools_json.inc) */
		"session/get_info",
		"transport/get_state",
		"tracks/list",
		"track/get_info",
		"track/get_regions",
		"track/get_fader",
		"region/get_info",
		"markers/list",
		"plugin/get_description",
		"plugin/list_available",
		"midi_note/list",
		"midi_note/get_json",
		/* future P6 read resources */
		"session/tree",
		"spatial/scene",
		"meters/loudness",
		"plugins/params"
	};
	for (size_t i = 0; i < sizeof (read_only) / sizeof (read_only[0]); ++i) {
		if (tool == read_only[i]) {
			return false;
		}
	}

	/* Verb-prefix heuristic: get_* and list* are reads, as are the bare
	 * state/info/describe verbs. Note "list" must be a prefix test so
	 * that e.g. "list_available" is also treated as a read. */
	const size_t slash = tool.find ('/');
	const std::string verb = slash == std::string::npos ? tool : tool.substr (slash + 1);
	if (verb.compare (0, 4, "get_") == 0 ||
	    verb.compare (0, 4, "list") == 0 ||
	    verb == "state" ||
	    verb == "info" ||
	    verb == "describe") {
		return false;
	}

	/* Everything else mutates session state and must be gated. */
	return true;
}
