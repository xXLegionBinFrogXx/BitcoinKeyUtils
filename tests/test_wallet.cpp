#include <doctest/doctest.h>
#include "bitcoin_key_utils.h"
#include "hex.hpp"

#include <algorithm>
#include <set>
#include <thread>
#include <vector>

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
