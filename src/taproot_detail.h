#pragma once

// Internal helpers shared between library translation units. Not installed,
// not part of the public API.

#include "bitcoin_key_utils.h"

#include <array>
#include <span>

// Deliberately OUTSIDE namespace BitcoinKeyUtils: the shared-library export
// allowlist exports everything under BitcoinKeyUtils::*, so internal helpers
// must not live in that namespace.
namespace bitcoin_key_utils_detail {

// BIP-341 TapTweak: tagged_hash("TapTweak", xonly_internal_key || merkle_root).
// Single-key wallets (BIP-86) have no script tree, so the message is the
// x-only key alone. Delegates to the vendored Bitcoin Core TaggedHash()
// (src/hash.cpp), which primes a HashWriter with SHA256(tag) written twice;
// this file contains no hashing logic of its own.
[[nodiscard]] std::array<uint8_t, BitcoinKeyUtils::Constants::XOnlyPubKeySize>
ComputeTapTweak(std::span<const uint8_t> xonlyInternalKey);

}
