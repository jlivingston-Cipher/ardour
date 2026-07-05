/*
 * Copyright (C) 2026 Ardour contributors
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * P0.2 — VST3 multi-bus / optional-bus support.
 *
 * Self-contained, dependency-free helper that turns a *per-bus* channel
 * request into one VST3 Vst::SpeakerArrangement bitmask per bus, on either
 * direction (input OR output) and for busses of either type (kMain OR kAux).
 *
 * This is the mechanism that the current in-tree VST3PI::request_bus_layout
 * open-codes for a single flattened aux-input and *no* aux-outputs
 * (libs/ardour/vst3_plugin.cc ~2332). Extracting and generalising it here lets
 * the negotiation honour N discrete optional busses on BOTH directions, and
 * lets the tricky bit math be unit-tested in isolation (no libardour / VST3 SDK
 * link needed) exactly as the P0.1 mcp_auth unit was.
 *
 * SpeakerArrangement here is the same uint64_t bitset the SDK uses
 * (pluginterfaces/vst/vstspeaker.h); each set bit is one speaker/channel.
 */

#ifndef _ardour_vst3_bus_arrangement_h_
#define _ardour_vst3_bus_arrangement_h_

#include <cstdint>
#include <vector>

namespace ARDOUR {
namespace VST3Util {

/* Mirrors Steinberg::Vst::SpeakerArr::kMono (1 << 19) from vstspeaker.h.
 * A single-channel bus is expressed as kMono rather than "bit 0" so that
 * plugins that special-case mono busses negotiate correctly. */
static const uint64_t kSpeakerArrMono = (uint64_t)1 << 19;

/* Beyond 63 channels the plain (1<<n)-1 packing overflows a uint64_t; the SDK
 * layouts only reach 11.2.6 (1 << 18) anyway, so we saturate. Matches the
 * `else if (in > 63) sa = 0xffff...` guard in the current code. */
static const int32_t kMaxPackedChannels = 63;

struct BusRequest {
	int32_t native_chn;    /* the plugin's native width for this bus (_bus_channel_cnt_*) */
	int32_t requested_chn; /* how many channels the host wants active on this bus       */
	bool    is_aux;        /* kAux (true) vs kMain (false) — informational / for policy  */

	BusRequest (int32_t native, int32_t requested, bool aux)
		: native_chn (native), requested_chn (requested), is_aux (aux) {}
};

/* Ordered description of one direction's busses as the plugin advertises them:
 * each entry is a native width and whether the bus is optional (kAux). */
struct BusSpec {
	int32_t native_chn;
	bool    is_aux;

	BusSpec (int32_t native, bool aux)
		: native_chn (native), is_aux (aux) {}
};

/* Turn a per-direction bus list into per-bus BusRequests.
 *
 * Main (kMain) busses share `main_budget` in order: each takes up to its native
 * width, then the remainder passes to the next main bus — the same distribution
 * the legacy scalar loop performed by right-shifting the packed budget. Each aux
 * (kAux) bus takes its own requested width from aux_want[k] (k = the aux bus's
 * ordinal among aux busses). If aux_want has no entry for an aux bus, it gets
 * its native width when aux_default_native is true (OUTPUT policy: offer the
 * bus at full width) or 0 otherwise (INPUT policy: don't feed an unrequested
 * bus). Requested widths are clamped to native by build_bus_arrangements. */
std::vector<BusRequest>
distribute_bus_requests (int32_t main_budget,
                         std::vector<BusSpec> const& busses,
                         std::vector<int32_t> const& aux_want,
                         bool aux_default_native);

/* Build one SpeakerArrangement per bus, in order.
 *
 * For each bus the active width is clamp(requested_chn, 0, native_chn); the
 * arrangement is the low `width` bits, with width==1 promoted to kMono when
 * allow_kMono is set, and width>63 saturated to all-ones.
 *
 * Unlike the legacy scalar path this treats every bus independently, so aux
 * busses on the input side beyond the first — and aux busses on the OUTPUT
 * side, which the legacy path cannot express at all — each receive a correct
 * arrangement. */
std::vector<uint64_t>
build_bus_arrangements (std::vector<BusRequest> const& busses, bool allow_kMono);

/* Convenience: arrangement for a single bus width (same rules as above). */
uint64_t arrangement_for_width (int32_t width, bool allow_kMono);

/* Number of channels described by an arrangement (popcount, with kMono==1). */
int32_t channel_count (uint64_t arrangement);

/* ---- Legacy reference implementations (for regression contrast in tests) ----
 * Faithful reproductions of the CURRENT in-tree algorithm, so a test can show
 * exactly where the new per-bus builder diverges (multi-aux-in, any-aux-out)
 * and, just as importantly, where it does NOT (single-aux, main-only). */

std::vector<uint64_t>
legacy_input_arrangements (uint32_t in, uint32_t aux_in,
                           std::vector<int32_t> const& per_bus_native, bool allow_kMono);

std::vector<uint64_t>
legacy_output_arrangements (uint32_t out,
                            std::vector<int32_t> const& per_bus_native, bool allow_kMono);

} /* namespace VST3Util */
} /* namespace ARDOUR */

#endif /* _ardour_vst3_bus_arrangement_h_ */
