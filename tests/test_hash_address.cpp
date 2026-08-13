#include <doctest/doctest.h>
#include "bitcoin_key_utils.h"
#include "hex.hpp"
#include "bech32.h"

#include <algorithm>
#include <string>
#include <vector>

TEST_CASE("Full chain known vectors") {
    using namespace BitcoinKeyUtils;
    // Single reference key traced through every deterministic stage
    const std::string privHex = "d099dd038efe29a2c4ca92437ad04c5b928a95182b763974b80aba24f1a13011";
    const std::string pubHex  = "02b8f74d4822eedc52757fe9762e16a6101962644b9a8820c9e5df88edf29caa9e";
    const auto priv = HexToBytes(privHex);
    const auto pub  = HexToBytes(pubHex);

    auto wif = EncodeWIF(priv);
    REQUIRE(wif.has_value());
    CHECK_EQ(*wif, "L4DCnaqJ7Yghh86muSkgi5mFKgxQubUUK68DptFdRhchKDxKkcuU");
    auto dec = DecodeWIF(*wif);
    REQUIRE(dec.has_value());
    CHECK_EQ(HexFromBytes(dec->privateKey), privHex);

    auto h160 = HashRIPEMD160SHA256(pub);
    REQUIRE(h160.has_value());
    CHECK_EQ(HexFromBytes(*h160), "3d56ca5df90ee3145face039922ab5c72686a481");

    auto p2wpkh = GenerateP2WPKHAddress(*h160);
    REQUIRE(p2wpkh.has_value());
    CHECK_EQ(*p2wpkh, "bc1q84tv5h0epm33ghavuquey244cungdfypk09tkm");
}

TEST_CASE("Size and empty-input validation") {
    using namespace BitcoinKeyUtils;

    for (size_t badSize : {size_t{19}, size_t{21}}) {
        std::vector<uint8_t> h(badSize, 0x42);
        auto p2wpkh = GenerateP2WPKHAddress(h);
        REQUIRE(!p2wpkh.has_value());
        CHECK_EQ(p2wpkh.error().code, ErrorCode::InvalidPubKeyHashSize);
    }

    auto hash = HashRIPEMD160SHA256(std::vector<uint8_t>{});
    REQUIRE(!hash.has_value());
    CHECK_EQ(hash.error().code, ErrorCode::EmptyData);
}

TEST_CASE("HashRIPEMD160(SHA256) known vectors") {
    struct Vec { std::string pubkey_hex; std::string expected_hash160_hex; };
    const std::vector<Vec> cases = {
        {
            "0250813b74c125222305afc30d25a006062a6669dba9e798208dbf4ae816fdda14",
            "b6e4c3f1f275383cb68476e7fae11496aed97c7a"
        },
        {
            "02f09541e26ba48d52dee7010fe29f281de6588028cbc90d42a1a5d36a3a817d39",
            "a6bd6514b14a31373d1a85d6978ad6f349764d91"
        }
    };

    for (auto& v : cases) {
        auto pubkey = HexToBytes(v.pubkey_hex);
        auto expected = HexToBytes(v.expected_hash160_hex);

        auto result = BitcoinKeyUtils::HashRIPEMD160SHA256(pubkey);
        REQUIRE(result.has_value());
        CHECK(result->size() == expected.size());
        CHECK(std::equal(result->begin(), result->end(), expected.begin()));
    }
}

TEST_CASE("P2WPKH addresses from known pubkey hashes") {
    struct AddrVec { std::string hash160_hex; std::string expected_p2wpkh; };
    const std::vector<AddrVec> cases = {
        {
            "1eecd461605c6e927ab131bb19e2500ade0b9513",
            "bc1qrmkdgctqt3hfy743xxa3ncjspt0qh9gnmw8v5j"
        },
        {
            "99068a4c7a61976a2e52384eac2155e1bf859c8a",
            "bc1qnyrg5nr6vxtk5tjj8p82cg24uxlct8y2zkvhna"
        },
        {
            // Leading-zero hash160 (folded from the former P2PKH edge-case test)
            "006fa207c9ffb7a31c1735e359a7228b9224af65",
            "bc1qqph6yp7fl7m6x8qhxh34nfez3wfzftm9edsg2e"
        }
    };

    for (auto& v : cases) {
        auto h160 = HexToBytes(v.hash160_hex);
        auto p2wpkh = BitcoinKeyUtils::GenerateP2WPKHAddress(h160);
        REQUIRE(p2wpkh.has_value());
        CHECK_EQ(*p2wpkh, v.expected_p2wpkh);
    }
}

TEST_CASE("BIP-173: uppercase valid, mixed-case invalid (decoder behavior)") {
    // Valid: all-uppercase Segwit v0 P2WPKH (BIP-173 test vector)
    {
        const std::string addr = "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4";
        auto dec = bech32::Decode(addr);  // your bech32 lib may return an optional/struct/tuple
        // The following checks are indicative; adapt to your bech32 API.
        CHECK(dec.encoding == bech32::Encoding::BECH32);   // version 0 uses BECH32, not BECH32m
        CHECK(dec.hrp == "bc");                            // many decoders normalize HRP to lowercase
        CHECK_FALSE(dec.data.empty());
        // First data value is witness version (0..16); for this vector it's 0
        CHECK(dec.data.front() == 0);
    }

    // Invalid: mixed-case MUST be rejected (BIP-173 test vector)
    {
        const std::string mixed = "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sL5k7";
        auto dec = bech32::Decode(mixed);
        CHECK(dec.encoding == bech32::Encoding::INVALID);
    }
}
