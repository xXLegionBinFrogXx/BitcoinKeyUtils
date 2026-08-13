#include <doctest/doctest.h>
#include "bitcoin_key_utils.h"
#include "bech32.h"
#include "util/strencodings.h"
#include <secp256k1_wrapper.h>

#include <algorithm>
#include <expected>
#include <span>
#include <string>
#include <vector>

// Duplicated from Wallet::verify() in src/wallet.cpp on purpose, so each
// failure branch can be hit directly with deliberately inconsistent inputs
// (Wallet's Impl is private; there's no other way to construct one).
// If verify() changes, update this to match.
std::expected<void, BitcoinKeyUtils::Error> TestVerifyArtifacts(
    std::span<const uint8_t> privateKey,
    std::span<const uint8_t> publicKey,
    std::span<const uint8_t> hash160,
    const BitcoinKeyUtils::SecretString& wif,
    const std::string& p2wpkhAddress) {
    using namespace BitcoinKeyUtils;

    std::vector<uint8_t> rederived(SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE);
    int rc = secp256k1_wrapper_derive_pubkey(privateKey.data(), rederived.data(),
                                             SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE, 1);
    if (rc != 0 || !std::ranges::equal(rederived, publicKey)) {
        return std::unexpected(Error{ErrorCode::SelfCheckFailed,
            "Wallet self-check failed: pubkey re-derivation mismatch"});
    }

    auto roundTrip = DecodeWIF(wif);
    const bool wifOk = roundTrip && std::ranges::equal(roundTrip->privateKey, privateKey);
    if (roundTrip) {
        secp256k1_wrapper_memzero(roundTrip->privateKey.data(), roundTrip->privateKey.size());
    }
    if (!wifOk) {
        return std::unexpected(Error{ErrorCode::SelfCheckFailed,
            "Wallet self-check failed: WIF round-trip mismatch"});
    }

    auto freshHash160 = HashRIPEMD160SHA256(publicKey);
    if (!freshHash160 || !std::ranges::equal(*freshHash160, hash160)) {
        return std::unexpected(Error{ErrorCode::SelfCheckFailed,
            "Wallet self-check failed: hash160 mismatch"});
    }

    auto dec = bech32::Decode(p2wpkhAddress);
    if (dec.encoding != bech32::Encoding::BECH32 || dec.hrp != Constants::Bech32MainnetHRP ||
        dec.data.empty() || dec.data[0] != Constants::WitnessVersion0) {
        return std::unexpected(Error{ErrorCode::SelfCheckFailed,
            "Wallet self-check failed: P2WPKH address decode mismatch"});
    }
    std::vector<uint8_t> program;
    if (!ConvertBits<5, 8, false>([&](int v) { program.push_back(static_cast<uint8_t>(v)); },
                                  dec.data.begin() + 1, dec.data.end()) ||
        program.size() != Constants::Hash160Size || !std::ranges::equal(program, hash160)) {
        return std::unexpected(Error{ErrorCode::SelfCheckFailed,
            "Wallet self-check failed: P2WPKH witness program mismatch"});
    }

    return {};
}

TEST_CASE("Wallet self-check catches each kind of tampering (white-box)") {
    using namespace BitcoinKeyUtils;

    auto wA = Wallet::generate();
    auto wB = Wallet::generate();
    REQUIRE(wA.has_value());
    REQUIRE(wB.has_value());

    // Sanity: A's own artifacts verify clean
    CHECK(TestVerifyArtifacts(wA->privateKey(), wA->publicKey(), wA->hash160(),
                              wA->wif(), wA->p2wpkhAddress()).has_value());

    // Pubkey doesn't match the private key
    auto r1 = TestVerifyArtifacts(wA->privateKey(), wB->publicKey(), wA->hash160(),
                                  wA->wif(), wA->p2wpkhAddress());
    REQUIRE(!r1.has_value());
    CHECK_EQ(r1.error().code, ErrorCode::SelfCheckFailed);

    // WIF decodes to a different key
    auto r2 = TestVerifyArtifacts(wA->privateKey(), wA->publicKey(), wA->hash160(),
                                  wB->wif(), wA->p2wpkhAddress());
    REQUIRE(!r2.has_value());
    CHECK_EQ(r2.error().code, ErrorCode::SelfCheckFailed);

    // hash160 doesn't match the pubkey
    auto r3 = TestVerifyArtifacts(wA->privateKey(), wA->publicKey(), wB->hash160(),
                                  wA->wif(), wA->p2wpkhAddress());
    REQUIRE(!r3.has_value());
    CHECK_EQ(r3.error().code, ErrorCode::SelfCheckFailed);

    // Valid address, but for a different wallet's witness program
    auto r4 = TestVerifyArtifacts(wA->privateKey(), wA->publicKey(), wA->hash160(),
                                  wA->wif(), wB->p2wpkhAddress());
    REQUIRE(!r4.has_value());
    CHECK_EQ(r4.error().code, ErrorCode::SelfCheckFailed);

    // Same payload, BECH32M instead of BECH32 (BIP-350 violation)
    auto realDecoded = bech32::Decode(wA->p2wpkhAddress());
    auto bech32m = bech32::Encode(bech32::Encoding::BECH32M, "bc", realDecoded.data);
    auto r5 = TestVerifyArtifacts(wA->privateKey(), wA->publicKey(), wA->hash160(),
                                  wA->wif(), bech32m);
    REQUIRE(!r5.has_value());
    CHECK_EQ(r5.error().code, ErrorCode::SelfCheckFailed);

    // Same payload, wrong HRP
    auto wrongHrp = bech32::Encode(bech32::Encoding::BECH32, "tb", realDecoded.data);
    auto r6 = TestVerifyArtifacts(wA->privateKey(), wA->publicKey(), wA->hash160(),
                                  wA->wif(), wrongHrp);
    REQUIRE(!r6.has_value());
    CHECK_EQ(r6.error().code, ErrorCode::SelfCheckFailed);

    // Garbage address string
    auto r7 = TestVerifyArtifacts(wA->privateKey(), wA->publicKey(), wA->hash160(),
                                  wA->wif(), std::string("not-an-address"));
    REQUIRE(!r7.has_value());
    CHECK_EQ(r7.error().code, ErrorCode::SelfCheckFailed);
}
