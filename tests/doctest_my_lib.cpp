#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest/doctest.h>
#include "bitcoin_key_utils.h"
#include "base58.h"
#include "bech32.h"
#include "util/strencodings.h"
#include <secp256k1_wrapper.h>
#include <algorithm>
#include <random>
#include <set>
#include <thread>

std::vector<uint8_t> HexToBytes(const std::string& hex) {
    if (hex.size() % 2 != 0) {
        throw std::invalid_argument("Hex string must have even length");
    }

    auto hexVal = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
        if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
        throw std::invalid_argument("Invalid hex character");
    };

    std::vector<uint8_t> bytes;
    bytes.reserve(hex.size() / 2);

    for (size_t i = 0; i < hex.size(); i += 2) {
        int hi = hexVal(hex[i]);
        int lo = hexVal(hex[i + 1]);
        bytes.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }

    return bytes;
}

std::string HexFromBytes(const std::vector<unsigned char>& bytes) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (unsigned char byte : bytes) {
        oss << std::setw(2) << static_cast<int>(byte);
    }
    return oss.str();
}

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

    auto wif6 = "L1VUUocWhhKU2cFaHw9JLjzpCbnMwPRmf3FvmCFb3TZhHEiBkmQ=";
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

TEST_CASE("Wallet cached artifacts match the public free functions") {
    using namespace BitcoinKeyUtils;
    for (int i = 0; i < 5; ++i) {
        auto w = Wallet::generate();
        REQUIRE(w.has_value());

        auto wif = EncodeWIF(w->privateKey());
        REQUIRE(wif.has_value());
        CHECK_EQ(*wif, w->wif());

        auto h160 = HashRIPEMD160SHA256(w->publicKey());
        REQUIRE(h160.has_value());
        CHECK(std::equal(h160->begin(), h160->end(), w->hash160().begin()));

        auto addr = GenerateP2WPKHAddress(w->hash160());
        REQUIRE(addr.has_value());
        CHECK_EQ(*addr, w->p2wpkhAddress());
    }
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

TEST_CASE("Concurrency smoke: parallel generate, all unique") {
    using namespace BitcoinKeyUtils;
    // doctest assertions are not thread-safe: worker threads only record,
    // the main thread asserts
    constexpr size_t kThreads = 4;
    constexpr size_t kPerThread = 250;
    std::vector<std::vector<std::vector<uint8_t>>> results(kThreads);
    std::vector<size_t> failures(kThreads, 0);

    std::vector<std::thread> threads;
    for (size_t t = 0; t < kThreads; ++t) {
        threads.emplace_back([&, t] {
            results[t].reserve(kPerThread);
            for (size_t i = 0; i < kPerThread; ++i) {
                auto w = Wallet::generate();
                if (!w.has_value()) { ++failures[t]; continue; }
                auto h = w->hash160();
                results[t].emplace_back(h.begin(), h.end());
            }
        });
    }
    for (auto& th : threads) th.join();

    std::set<std::vector<uint8_t>> seen;
    for (size_t t = 0; t < kThreads; ++t) {
        CHECK_EQ(failures[t], 0);
        for (auto& h : results[t]) seen.insert(std::move(h));
    }
    CHECK_EQ(seen.size(), kThreads * kPerThread);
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

TEST_CASE("Wallet::fromPrivateKey known vectors") {
    using namespace BitcoinKeyUtils;
    const std::string privHex = "d099dd038efe29a2c4ca92437ad04c5b928a95182b763974b80aba24f1a13011";
    const auto priv = HexToBytes(privHex);
    auto spanHex = [](std::span<const uint8_t> s) {
        return HexFromBytes(std::vector<uint8_t>(s.begin(), s.end()));
    };

    // Every cached artifact against independent vectors
    auto w = Wallet::fromPrivateKey(priv);
    REQUIRE(w.has_value());
    CHECK_EQ(spanHex(w->privateKey()), privHex);
    CHECK_EQ(spanHex(w->publicKey()), "02b8f74d4822eedc52757fe9762e16a6101962644b9a8820c9e5df88edf29caa9e");
    CHECK_EQ(spanHex(w->hash160()), "3d56ca5df90ee3145face039922ab5c72686a481");
    CHECK_EQ(w->wif(), "L4DCnaqJ7Yghh86muSkgi5mFKgxQubUUK68DptFdRhchKDxKkcuU");
    CHECK_EQ(w->p2wpkhAddress(), "bc1q84tv5h0epm33ghavuquey244cungdfypk09tkm");
    CHECK(w->verify().has_value());

    // Rejections
    auto zero = Wallet::fromPrivateKey(std::vector<uint8_t>(32, 0x00));
    REQUIRE(!zero.has_value());
    CHECK_EQ(zero.error().code, ErrorCode::InvalidPrivateKeyValue);

    auto shortKey = Wallet::fromPrivateKey(std::vector<uint8_t>(31, 0x01));
    REQUIRE(!shortKey.has_value());
    CHECK_EQ(shortKey.error().code, ErrorCode::InvalidPrivateKeySize);
}

TEST_CASE("Wallet::fromWIF") {
    using namespace BitcoinKeyUtils;
    auto spanHex = [](std::span<const uint8_t> s) {
        return HexFromBytes(std::vector<uint8_t>(s.begin(), s.end()));
    };

    auto w = Wallet::fromWIF("L4DCnaqJ7Yghh86muSkgi5mFKgxQubUUK68DptFdRhchKDxKkcuU");
    REQUIRE(w.has_value());
    CHECK_EQ(spanHex(w->privateKey()), "d099dd038efe29a2c4ca92437ad04c5b928a95182b763974b80aba24f1a13011");
    CHECK_EQ(w->p2wpkhAddress(), "bc1q84tv5h0epm33ghavuquey244cungdfypk09tkm");
    CHECK(w->verify().has_value());

    // Uncompressed WIF (mainnet 5...): precise rejection
    auto uncompressed = Wallet::fromWIF("5KQA1p63yK473kJAiniAT5FZFCmj7w2hAzMDRSfCsuhiJq2kXZD");
    REQUIRE(!uncompressed.has_value());
    CHECK_EQ(uncompressed.error().code, ErrorCode::UncompressedWIFNotSupported);

    // Testnet WIF: rejected as unknown version byte
    auto testnet = Wallet::fromWIF("cUaCFVq9YcNxrZa3HrZp5QGJwvFpa3aAP8GgwJi8vpGhZy5YiWfz");
    REQUIRE(!testnet.has_value());
    CHECK_EQ(testnet.error().code, ErrorCode::InvalidNetworkPrefix);

    auto bad = Wallet::fromWIF("not-a-wif");
    REQUIRE(!bad.has_value());
    CHECK_EQ(bad.error().code, ErrorCode::Base58CheckDecodingFailed);

    auto zeroKey = Wallet::fromWIF("KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73Nd2Mcv1");
    REQUIRE(!zeroKey.has_value());
    CHECK_EQ(zeroKey.error().code, ErrorCode::InvalidPrivateKeyValue);
}

TEST_CASE("Wallet generate") {
    using namespace BitcoinKeyUtils;

    auto w = Wallet::generate();
    REQUIRE(w.has_value());

    CHECK_EQ(w->privateKey().size(), Constants::PrivateKeySize);

    auto pub = w->publicKey();
    REQUIRE_EQ(pub.size(), 33);
    CHECK((pub[0] == 0x02 || pub[0] == 0x03));

    // WIF must round-trip to the same key
    auto dec = DecodeWIF(w->wif());
    REQUIRE(dec.has_value());
    CHECK(std::equal(dec->privateKey.begin(), dec->privateKey.end(), w->privateKey().begin()));

    // Cached hash160 must equal a fresh hash of the cached pubkey
    auto h160 = HashRIPEMD160SHA256(w->publicKey());
    REQUIRE(h160.has_value());
    REQUIRE_EQ(w->hash160().size(), Constants::Hash160Size);
    CHECK(std::equal(h160->begin(), h160->end(), w->hash160().begin()));

    CHECK_EQ(w->p2wpkhAddress().substr(0, 3), "bc1");

    // The pre-print gate must pass on a fresh wallet
    CHECK(w->verify().has_value());

    // Two generates must not repeat
    auto w2 = Wallet::generate();
    REQUIRE(w2.has_value());
    CHECK_FALSE(std::equal(w->privateKey().begin(), w->privateKey().end(),
                           w2->privateKey().begin()));

    // Move-only: destination stays fully usable
    Wallet moved = std::move(*w);
    CHECK_EQ(moved.privateKey().size(), BitcoinKeyUtils::Constants::PrivateKeySize);
    CHECK_FALSE(moved.wif().empty());
}

TEST_CASE("generate -> wif -> fromWIF round-trips every artifact") {
    using namespace BitcoinKeyUtils;

    auto original = Wallet::generate();
    REQUIRE(original.has_value());

    auto reimported = Wallet::fromWIF(original->wif());
    REQUIRE(reimported.has_value());

    auto equalSpans = [](std::span<const uint8_t> a, std::span<const uint8_t> b) {
        return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin());
    };
    CHECK(equalSpans(original->privateKey(), reimported->privateKey()));
    CHECK(equalSpans(original->publicKey(), reimported->publicKey()));
    CHECK(equalSpans(original->hash160(), reimported->hash160()));
    CHECK_EQ(original->wif(), reimported->wif());
    CHECK_EQ(original->p2wpkhAddress(), reimported->p2wpkhAddress());
}

TEST_CASE("Stage 3 gate: mass generate, unique hash160s") {
    using namespace BitcoinKeyUtils;
    // A stuck or repeating RNG is invisible to per-wallet verification: every
    // wallet self-checks green individually. Only cross-wallet comparison
    // catches it.
    constexpr size_t kCount = 2000;
    std::set<std::vector<uint8_t>> seen;
    for (size_t i = 0; i < kCount; ++i) {
        auto w = Wallet::generate();
        REQUIRE(w.has_value());
        auto h = w->hash160();
        REQUIRE(seen.insert(std::vector<uint8_t>(h.begin(), h.end())).second);
    }
    CHECK_EQ(seen.size(), kCount);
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
