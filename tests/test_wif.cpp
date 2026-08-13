#include <doctest/doctest.h>
#include "bitcoin_key_utils.h"
#include "hex.hpp"
#include "base58.h"

#include <random>
#include <string>
#include <vector>

TEST_CASE("EncodeWIF invalid size") {
  std::vector<uint8_t> pk(31, 0x00);
  auto w = BitcoinKeyUtils::EncodeWIF(pk);
  REQUIRE_FALSE(w.has_value());
  CHECK(w.error().code == BitcoinKeyUtils::ErrorCode::InvalidPrivateKeySize);
}

TEST_CASE("EncodeWIF known vectors") {
    auto pk1 = HexToBytes("9c58b927efdd901b4c592437acbf9d3129d6f00e80b3e91f76e5a8c8fbfd5fcb");
    auto wif1 = BitcoinKeyUtils::EncodeWIF(pk1);
    REQUIRE(wif1.has_value());
    CHECK_EQ(*wif1, "L2TdPVfgU96xSEEEu5iMe8Xe9zwk9q2iAWnBSrTygCTa8gaA8cZx");

    auto pk2 = HexToBytes("0f12ecac4f2dbc65ab6b6572d54e2d74f79896d1d53bd9282577a4f63ffdfae6");
    auto wif2 = BitcoinKeyUtils::EncodeWIF(pk2);
    REQUIRE(wif2.has_value());
    CHECK_EQ(*wif2, "Kwj1ghs3k5PRiGDAhNDn1dY623CULqvsnQSB4c3DcTgTfp7E9Hjw");

    // Zero key is structurally fine but cryptographically unusable: rejected
    auto pk3 = HexToBytes("0000000000000000000000000000000000000000000000000000000000000000");
    auto wif3 = BitcoinKeyUtils::EncodeWIF(pk3);
    REQUIRE(!wif3.has_value());
    CHECK_EQ(wif3.error().code, BitcoinKeyUtils::ErrorCode::InvalidPrivateKeyValue);

    auto pk4 = HexToBytes("4f60fb48b2419f2e52332d00ef86923c");
    auto wif4 = BitcoinKeyUtils::EncodeWIF(pk4);
    REQUIRE(!wif4.has_value());
    CHECK_EQ(wif4.error().code, BitcoinKeyUtils::ErrorCode::InvalidPrivateKeySize);
}

TEST_CASE("DecodeWIF know vectors"){

    auto wif1 = "L1VUUocWhhKU2cFaHw9JLjzpCbnMwPRmf3FvmCFb3TZhHEiBkmQf";
    auto result1 = BitcoinKeyUtils::DecodeWIF(wif1);
    REQUIRE(result1.has_value());
    CHECK_EQ(HexFromBytes(result1->privateKey), "7f7583a17e617ff534c245f38af4f67312628e8508da78201047473f39c9ebf3");

    // Uncompressed WIF (mainnet 5...): recognized, precisely rejected
    auto wif2 = "5KKvtwcZrMNjbJv9Q6YM5Wo78KKdvn32tvx2kqz5oATFSLMvqCc";
    auto result2 = BitcoinKeyUtils::DecodeWIF(wif2);
    REQUIRE(!result2.has_value());
    CHECK_EQ(result2.error().code, BitcoinKeyUtils::ErrorCode::UncompressedWIFNotSupported);

    // Testnet WIF: rejected as an unknown version byte
    auto wif3 = "91dfcpRP4MS9jebKKaqLwVTM9xa3SK93stmvYPkSKej4DymAXXK";
    auto result3 = BitcoinKeyUtils::DecodeWIF(wif3);
    REQUIRE(!result3.has_value());
    CHECK_EQ(result3.error().code, BitcoinKeyUtils::ErrorCode::InvalidNetworkPrefix);

    //incorrect wif
    auto wif4 = "5Hs335bqU9N1mb62hEwS4tuPWJDLH9brXwuyTmPvyuz1StBzsBD";
    auto result4 = BitcoinKeyUtils::DecodeWIF(wif4);
    REQUIRE(!result4.has_value());
    CHECK_EQ(result4.error().code, BitcoinKeyUtils::ErrorCode::Base58CheckDecodingFailed);

    auto wif5 = "KwDiBf89QgGbjEhKnhX";
    auto result5 = BitcoinKeyUtils::DecodeWIF(wif5);
    REQUIRE(!result5.has_value());
    CHECK_EQ(result5.error().code, BitcoinKeyUtils::ErrorCode::Base58CheckDecodingFailed);

    auto wif6 = "L1VUUocWhhKU2cFaHw9JLjzpCbnMwPRmf3FvmCFb3TZhHEiBkmQf=";
    auto result6 = BitcoinKeyUtils::DecodeWIF(wif6);
    REQUIRE(!result6.has_value());
    CHECK_EQ(result6.error().code, BitcoinKeyUtils::ErrorCode::Base58CheckDecodingFailed);

    // version byte matching no supported network
    std::vector<uint8_t> unknownPrefix;
    unknownPrefix.push_back(0x42);
    auto key = HexToBytes("7f7583a17e617ff534c245f38af4f67312628e8508da78201047473f39c9ebf3");
    unknownPrefix.insert(unknownPrefix.end(), key.begin(), key.end());
    unknownPrefix.push_back(0x01);
    auto unknownWif = EncodeBase58Check(unknownPrefix);
    auto result7 = BitcoinKeyUtils::DecodeWIF(unknownWif);
    REQUIRE(!result7.has_value());
    CHECK_EQ(result7.error().code, BitcoinKeyUtils::ErrorCode::InvalidNetworkPrefix);
}

TEST_CASE("DecodeWIF rejects embedded NUL") {
    // A valid WIF followed by '\0' and trailing garbage must not decode:
    // truncating at the NUL (the old .c_str() behavior) would accept it.
    std::string evil = "L1VUUocWhhKU2cFaHw9JLjzpCbnMwPRmf3FvmCFb3TZhHEiBkmQf";
    evil += '\0';
    evil += "garbage";

    auto r1 = BitcoinKeyUtils::DecodeWIF(evil);
    REQUIRE(!r1.has_value());
    CHECK_EQ(r1.error().code, BitcoinKeyUtils::ErrorCode::Base58CheckDecodingFailed);
}

TEST_CASE("Curve-order boundary: n-1 round-trips, n and 0 rejected") {
    using namespace BitcoinKeyUtils;
    const std::string nm1Hex = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140";
    const std::string nHex   = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";

    // n-1 is the largest usable key: must encode and round-trip
    auto wifNm1 = EncodeWIF(HexToBytes(nm1Hex));
    REQUIRE(wifNm1.has_value());
    CHECK_EQ(*wifNm1, "L5oLkpV3aqBjhki6LmvChTCV6odsp4SXM6FfU2Gppt5kFLaHLuZ9");
    auto decNm1 = DecodeWIF(*wifNm1);
    REQUIRE(decNm1.has_value());
    CHECK_EQ(HexFromBytes(decNm1->privateKey), nm1Hex);

    // n itself must be rejected on encode
    auto wifN = EncodeWIF(HexToBytes(nHex));
    REQUIRE(!wifN.has_value());
    CHECK_EQ(wifN.error().code, ErrorCode::InvalidPrivateKeyValue);

    // ... and on decode of a well-formed WIF carrying it
    std::vector<uint8_t> nPayload;
    nPayload.push_back(Constants::WIFVersionMainnet);
    auto nBytes = HexToBytes(nHex);
    nPayload.insert(nPayload.end(), nBytes.begin(), nBytes.end());
    nPayload.push_back(Constants::CompressMagic);
    auto nWif = EncodeBase58Check(nPayload);
    auto decN = DecodeWIF(nWif);
    REQUIRE(!decN.has_value());
    CHECK_EQ(decN.error().code, ErrorCode::InvalidPrivateKeyValue);

    // The known zero-key WIF: valid Base58Check, unusable key
    auto decZero = DecodeWIF("KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73Nd2Mcv1");
    REQUIRE(!decZero.has_value());
    CHECK_EQ(decZero.error().code, ErrorCode::InvalidPrivateKeyValue);
}

TEST_CASE("DecodeWIF rejects bad compression flag and oversized payload") {
    using namespace BitcoinKeyUtils;
    const auto key = HexToBytes("d099dd038efe29a2c4ca92437ad04c5b928a95182b763974b80aba24f1a13011");

    // 34-byte payload with a flag byte that isn't CompressMagic
    std::vector<uint8_t> badFlag;
    badFlag.push_back(Constants::WIFVersionMainnet);
    badFlag.insert(badFlag.end(), key.begin(), key.end());
    badFlag.push_back(0x02);
    auto badFlagWif = EncodeBase58Check(badFlag);
    auto r1 = DecodeWIF(badFlagWif);
    REQUIRE(!r1.has_value());
    CHECK_EQ(r1.error().code, ErrorCode::InvalidCompressionFlag);

    // 35-byte payload with a valid checksum must die at the Base58 layer:
    // max_ret_len (WIFPayloadCompressed) caps the decode (regression for B1)
    std::vector<uint8_t> oversized = badFlag;
    oversized.back() = Constants::CompressMagic;
    oversized.push_back(0xAB);
    auto oversizedWif = EncodeBase58Check(oversized);
    auto r2 = DecodeWIF(oversizedWif);
    REQUIRE(!r2.has_value());
    CHECK_EQ(r2.error().code, ErrorCode::Base58CheckDecodingFailed);
}

TEST_CASE("DecodeWIF rejects short-but-checksummed payload with InvalidWIFLength") {
    using namespace BitcoinKeyUtils;
    // 11-byte payload (0x80 + 10 bytes) with a valid checksum: passes the
    // Base58 layer, dies at the minimum-length check — the one reachable
    // error code no other test produces
    std::vector<uint8_t> shortPayload;
    shortPayload.push_back(Constants::WIFVersionMainnet);
    for (uint8_t i = 0; i < 10; ++i) shortPayload.push_back(i);
    auto shortWif = EncodeBase58Check(shortPayload);
    auto r = DecodeWIF(shortWif);
    REQUIRE(!r.has_value());
    CHECK_EQ(r.error().code, ErrorCode::InvalidWIFLength);
}

TEST_CASE("WIF mutation sweep: every single-char substitution and truncation fails") {
    using namespace BitcoinKeyUtils;
    const std::string wif = "L1VUUocWhhKU2cFaHw9JLjzpCbnMwPRmf3FvmCFb3TZhHEiBkmQf";
    REQUIRE(DecodeWIF(wif).has_value());

    // Base58Check's 4-byte double-SHA256 checksum detects all single-character
    // errors; deterministic vectors, so 2^-32 collision odds are not flakiness
    const std::string charset = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    size_t mutationsTried = 0;
    for (size_t pos = 0; pos < wif.size(); ++pos) {
        for (char c : {charset[0], charset[28], charset[57]}) {
            if (c == wif[pos]) continue;
            std::string mutated = wif;
            mutated[pos] = c;
            ++mutationsTried;
            REQUIRE_FALSE(DecodeWIF(mutated).has_value());
        }
    }
    CHECK_GT(mutationsTried, 100);

    // Every truncated prefix must also fail
    for (size_t len = 0; len < wif.size(); ++len) {
        REQUIRE_FALSE(DecodeWIF(wif.substr(0, len)).has_value());
    }
}

TEST_CASE("Property: random keys round-trip through EncodeWIF/DecodeWIF") {
    using namespace BitcoinKeyUtils;
    // Deterministic seed: same keys every run, no flakiness
    std::mt19937_64 rng(0xB17C01Ful);
    std::uniform_int_distribution<int> byte(0, 255);

    for (int i = 0; i < 100; ++i) {
        std::vector<uint8_t> key(Constants::PrivateKeySize);
        for (auto& b : key) b = static_cast<uint8_t>(byte(rng));

        auto wif = EncodeWIF(key);
        if (!wif.has_value()) {
            // Only possible for a draw outside [1, n-1]: ~2^-128, effectively
            // unreachable, but not a test failure if it ever happens
            CHECK_EQ(wif.error().code, ErrorCode::InvalidPrivateKeyValue);
            continue;
        }
        auto dec = DecodeWIF(*wif);
        REQUIRE(dec.has_value());
        CHECK(dec->privateKey == key);
    }
}

TEST_CASE("DecodeWIF whitespace: surrounding accepted, interior rejected (matches Bitcoin Core)") {
    using namespace BitcoinKeyUtils;
    const std::string wif = "L1VUUocWhhKU2cFaHw9JLjzpCbnMwPRmf3FvmCFb3TZhHEiBkmQf";

    auto padded = DecodeWIF("  " + wif + " \t\n");
    REQUIRE(padded.has_value());
    CHECK_EQ(HexFromBytes(padded->privateKey), "7f7583a17e617ff534c245f38af4f67312628e8508da78201047473f39c9ebf3");

    std::string interior = wif;
    interior.insert(interior.size() / 2, 1, ' ');
    auto broken = DecodeWIF(interior);
    REQUIRE(!broken.has_value());
    CHECK_EQ(broken.error().code, ErrorCode::Base58CheckDecodingFailed);
}
