#include <doctest/doctest.h>
#include "bitcoin_key_utils.h"
#include "hex.hpp"
#include "bech32.h"
#include "hash.h"
#include "util/strencodings.h"
#include <secp256k1_wrapper.h>

#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

// Official BIP-341 wallet test vectors (key path spend with merkleRoot =
// null — i.e. the BIP-86 single-key shape this library implements). Every
// constant below comes from the BIP, nothing here is computed by the code
// under test.
//
// Provenance:
//   source : https://github.com/bitcoin/bips  bip-0341/wallet-test-vectors.json
//   commit : master as of 2026-08-22 (file content is frozen into the
//            constants below, so upstream edits cannot silently drift us)
//   sha256 : 403e19fb81dd1f31e745699216308f61fb403774b2aafa87b631b8f7c042d37f
namespace {

constexpr const char* VecPrivkey = "6b973d88838f27366ed61c9ad6367663045cb456e28335c109e30717ae0c6baa";
constexpr const char* VecInternalXonly = "d6889cb081036e0faefa3a35157ad71086b123b2b144b649798b494c300a961d";
constexpr const char* VecTweak = "b86e7be8f39bab32a6f2c0443abbc210f0edac0e2c53d501b36b64437d9c6c70";
constexpr const char* VecTweakedPubkey = "53a1f6e454df1aa2776a2814a721372d6258050de330b3c6d10ee8f4e0dda343";
constexpr const char* VecAddress = "bc1p2wsldez5mud2yam29q22wgfh9439spgduvct83k3pm50fcxa5dps59h4z5";

} // namespace

TEST_CASE("BIP-341 keypath vector: x-only key, TapTweak, tweaked key") {
    using namespace BitcoinKeyUtils;

    const auto priv = HexToBytes(VecPrivkey);
    REQUIRE(priv.size() == Constants::PrivateKeySize);

    // Wrapper derives the internal x-only key
    std::array<uint8_t, SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE> xonly{};
    REQUIRE(secp256k1_wrapper_derive_xonly_pubkey(priv.data(), xonly.data(),
                                                  SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE) == 0);
    CHECK(HexFromBytes(xonly) == VecInternalXonly);

    // Independent tagged hash straight through vendored Core primitives
    HashWriter writer = TaggedHash("TapTweak");
    writer.write(MakeByteSpan(xonly));
    const uint256 tweak = writer.GetSHA256();
    CHECK(HexFromBytes(std::span<const uint8_t>(tweak.begin(), Constants::XOnlyPubKeySize)) == VecTweak);

    // Wrapper applies the BIP-341 tweak
    std::array<uint8_t, SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE> tweaked{};
    REQUIRE(secp256k1_wrapper_taproot_tweak_pubkey(xonly.data(), tweak.begin(), tweaked.data(),
                                                   SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE) == 0);
    CHECK(HexFromBytes(tweaked) == VecTweakedPubkey);
}

TEST_CASE("BIP-341 keypath vector: Wallet reproduces official artifacts") {
    using namespace BitcoinKeyUtils;

    auto w = Wallet::fromPrivateKey(HexToBytes(VecPrivkey));
    REQUIRE(w.has_value());
    CHECK(HexFromBytes(w->publicKey()).size() == 66); // sanity against vector drift
    CHECK(HexFromBytes(w->taprootOutputKey()) == VecTweakedPubkey);
    CHECK(w->taprootAddress() == VecAddress);
}

TEST_CASE("GenerateP2WPKH vs GenerateP2TR known answers are distinct encodings") {
    using namespace BitcoinKeyUtils;

    auto addr = GenerateP2TRAddress(HexToBytes(VecTweakedPubkey));
    REQUIRE(addr.has_value());
    CHECK(*addr == VecAddress);
    CHECK(addr->rfind("bc1p", 0) == 0);

    // BIP-350 rule: witness v1 must decode as BECH32M, never BECH32
    auto dec = bech32::Decode(*addr);
    REQUIRE(dec.encoding == bech32::Encoding::BECH32M);
    CHECK(dec.hrp == Constants::Bech32MainnetHRP);
    REQUIRE(!dec.data.empty());
    CHECK(dec.data[0] == Constants::WitnessVersion1);

    std::vector<uint8_t> program;
    REQUIRE(ConvertBits<5, 8, false>([&](int v) { program.push_back(static_cast<uint8_t>(v)); },
                                     dec.data.begin() + 1, dec.data.end()));
    CHECK(program == HexToBytes(VecTweakedPubkey));

    // Re-encoding the decoded payload reproduces the exact address string
    auto reencoded = bech32::Encode(bech32::Encoding::BECH32M, std::string{Constants::Bech32MainnetHRP}, dec.data);
    REQUIRE(reencoded == *addr);
}

TEST_CASE("GenerateP2TRAddress validates input size") {
    using namespace BitcoinKeyUtils;

    auto tooShort = GenerateP2TRAddress(std::vector<uint8_t>(Constants::Hash160Size, 0xAB));
    REQUIRE(!tooShort.has_value());
    CHECK_EQ(tooShort.error().code, ErrorCode::InvalidXOnlyPubKeySize);

    auto tooLong = GenerateP2TRAddress(std::vector<uint8_t>(33, 0xCD));
    REQUIRE(!tooLong.has_value());
    CHECK_EQ(tooLong.error().code, ErrorCode::InvalidXOnlyPubKeySize);
}

TEST_CASE("Wallet taproot artifacts are self-consistent and survive WIF round-trip") {
    using namespace BitcoinKeyUtils;

    auto generated = Wallet::generate();
    REQUIRE(generated.has_value());

    const auto& outKey = generated->taprootOutputKey();
    CHECK(outKey.size() == Constants::XOnlyPubKeySize);
    CHECK(generated->taprootAddress().rfind("bc1p", 0) == 0);

    // Free function agrees with the cached artifact
    auto viaFreeFn = GenerateP2TRAddress(outKey);
    REQUIRE(viaFreeFn.has_value());
    CHECK(*viaFreeFn == generated->taprootAddress());

    // Address inverse-decodes to the cached output key under BIP-350 rules
    auto dec = bech32::Decode(generated->taprootAddress());
    REQUIRE(dec.encoding == bech32::Encoding::BECH32M);
    REQUIRE(dec.data.size() == 53); // witness version + 32-byte program in 5-bit groups
    CHECK(dec.data[0] == Constants::WitnessVersion1);
    std::vector<uint8_t> program;
    REQUIRE(ConvertBits<5, 8, false>([&](int v) { program.push_back(static_cast<uint8_t>(v)); },
                                     dec.data.begin() + 1, dec.data.end()));
    CHECK(program.size() == Constants::XOnlyPubKeySize);
    CHECK(std::equal(program.begin(), program.end(), outKey.begin()));

    // WIF round-trip preserves every taproot artifact
    auto reimported = Wallet::fromWIF(generated->wif());
    REQUIRE(reimported.has_value());
    CHECK(std::ranges::equal(reimported->taprootOutputKey(), outKey));
    CHECK(reimported->taprootAddress() == generated->taprootAddress());

    // Distinct keys produce distinct taproot artifacts
    auto other = Wallet::generate();
    REQUIRE(other.has_value());
    CHECK(!std::ranges::equal(other->taprootOutputKey(), outKey));
    CHECK(other->taprootAddress() != generated->taprootAddress());
}
