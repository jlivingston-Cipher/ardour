/*
 * Copyright (C) 2026 Ardour contributors
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * P0.2 — VST3 multi-bus / optional-bus support. See vst3_bus_arrangement.h.
 */

#include "vst3_bus_arrangement.h"

namespace ARDOUR {
namespace VST3Util {

uint64_t
arrangement_for_width (int32_t width, bool allow_kMono)
{
	if (width <= 0) {
		return 0;
	}
	if (width == 1 && allow_kMono) {
		return kSpeakerArrMono;
	}
	if (width > kMaxPackedChannels) {
		return 0xffffffffffffffffULL;
	}
	return ((uint64_t)1 << width) - 1;
}

std::vector<uint64_t>
build_bus_arrangements (std::vector<BusRequest> const& busses, bool allow_kMono)
{
	std::vector<uint64_t> out;
	out.reserve (busses.size ());
	for (std::vector<BusRequest>::const_iterator i = busses.begin (); i != busses.end (); ++i) {
		int32_t width = i->requested_chn;
		if (width < 0) {
			width = 0;
		}
		if (width > i->native_chn) {
			width = i->native_chn; /* never ask for more than the bus provides */
		}
		out.push_back (arrangement_for_width (width, allow_kMono));
	}
	return out;
}

std::vector<BusRequest>
distribute_bus_requests (int32_t main_budget,
                         std::vector<BusSpec> const& busses,
                         std::vector<int32_t> const& aux_want,
                         bool aux_default_native)
{
	std::vector<BusRequest> req;
	req.reserve (busses.size ());
	size_t aux_idx = 0;
	for (std::vector<BusSpec>::const_iterator i = busses.begin (); i != busses.end (); ++i) {
		int32_t want;
		if (i->is_aux) {
			if (aux_idx < aux_want.size ()) {
				want = aux_want[aux_idx];
			} else {
				want = aux_default_native ? i->native_chn : 0;
			}
			++aux_idx;
		} else {
			want = i->native_chn < main_budget ? i->native_chn : main_budget;
			if (want < 0) {
				want = 0;
			}
			main_budget -= want;
		}
		req.push_back (BusRequest (i->native_chn, want, i->is_aux));
	}
	return req;
}

int32_t
channel_count (uint64_t arrangement)
{
	if (arrangement == kSpeakerArrMono) {
		return 1;
	}
	int32_t n = 0;
	while (arrangement) {
		n += (int32_t) (arrangement & 1u);
		arrangement >>= 1;
	}
	return n;
}

/* -------------------------------------------------------------------------
 * Legacy reference: a faithful port of the CURRENT in-tree loops
 * (libs/ardour/vst3_plugin.cc VST3PI::request_bus_layout, ~2349-2399).
 * Used ONLY by the test harness to contrast old vs new behaviour.
 * ------------------------------------------------------------------------- */

std::vector<uint64_t>
legacy_input_arrangements (uint32_t in, uint32_t aux_in,
                           std::vector<int32_t> const& per_bus_native, bool allow_kMono)
{
	std::vector<uint64_t> sa_in;

	uint64_t sa = ((uint64_t)1 << in) - 1;
	if (in == 1 && allow_kMono) {
		sa = kSpeakerArrMono;
	} else if (in > 63) {
		sa = 0xffffffffffffffffULL;
	}

	while (sa_in.size () < per_bus_native.size ()) {
		size_t  const bn    = sa_in.size ();
		int32_t const n_chn = per_bus_native[bn];

		uint64_t s = sa;
		if (n_chn > 0) {
			s &= ((uint64_t)1 << n_chn) - 1;
		}
		sa_in.push_back (s);

		if (n_chn > 0) {
			sa = sa >> n_chn;
		}
		if (sa_in.size () == 1) {
			/* the whole aux budget is dumped in after bus 0 only */
			sa |= ((uint64_t)1 << aux_in) - 1;
		}
	}
	return sa_in;
}

std::vector<uint64_t>
legacy_output_arrangements (uint32_t out,
                            std::vector<int32_t> const& per_bus_native, bool allow_kMono)
{
	std::vector<uint64_t> sa_out;

	uint64_t sa = ((uint64_t)1 << out) - 1;
	if (out == 1 && allow_kMono) {
		sa = kSpeakerArrMono;
	} else if (out > 63) {
		sa = 0xffffffffffffffffULL;
	}

	while (sa_out.size () < per_bus_native.size ()) {
		size_t  const bn    = sa_out.size ();
		int32_t const n_chn = per_bus_native[bn];

		uint64_t s = sa;
		if (n_chn > 0) {
			s &= ((uint64_t)1 << n_chn) - 1;
		}
		sa_out.push_back (s);
		if (n_chn > 0) {
			sa = sa >> n_chn;
		}
		/* NB: no aux-output branch exists in the legacy path */
	}
	return sa_out;
}

} /* namespace VST3Util */
} /* namespace ARDOUR */
