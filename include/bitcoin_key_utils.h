#pragma once

#include <algorithm>
#include <expected>
#include <memory>
#include <ranges>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>
#include <cstdint>
#include <cstddef>

namespace BitcoinKeyUtils {

// Move-only owned secret material. The destructor wipes data()..size()
// (SSO inline bytes included). Not wiped: capacity past size(), compiler
// copies/registers, and vendored Core Encode/DecodeBase58Check temporaries.
// Growth past capacity reallocates and orphans the old buffer unwiped —
// reserve() the final size up front.

class SecretBytes {
public:
    SecretBytes() = default;
    template <typename It>
    SecretBytes(It first, It last) : v_(first, last) {}
    explicit SecretBytes(std::span<const uint8_t> s) : v_(s.begin(), s.end()) {}
    explicit SecretBytes(std::vector<uint8_t>&& v) : v_(std::move(v)) {}

    SecretBytes(const SecretBytes&) = delete;
    SecretBytes& operator=(const SecretBytes&) = delete;
    SecretBytes(SecretBytes&& other) noexcept { v_.swap(other.v_); }
    SecretBytes& operator=(SecretBytes&& other) noexcept {
        if (this != &other) {
            wipe();
            v_.clear();
            v_.swap(other.v_);
        }
        return *this;
    }
    ~SecretBytes();

    void reserve(size_t n) { v_.reserve(n); }
    void resize(size_t n) { v_.resize(n); }
    void push_back(uint8_t b) { v_.push_back(b); }
    void append(std::span<const uint8_t> s) { v_.insert(v_.end(), s.begin(), s.end()); }
    void assign(std::span<const uint8_t> s) { v_.assign(s.begin(), s.end()); }

    [[nodiscard]] uint8_t* data() noexcept { return v_.data(); }
    [[nodiscard]] const uint8_t* data() const noexcept { return v_.data(); }
    [[nodiscard]] size_t size() const noexcept { return v_.size(); }
    [[nodiscard]] bool empty() const noexcept { return v_.empty(); }
    [[nodiscard]] uint8_t* begin() noexcept { return v_.data(); }
    [[nodiscard]] uint8_t* end() noexcept { return v_.data() + v_.size(); }
    [[nodiscard]] const uint8_t* begin() const noexcept { return v_.data(); }
    [[nodiscard]] const uint8_t* end() const noexcept { return v_.data() + v_.size(); }

    [[nodiscard]] operator std::span<const uint8_t>() const noexcept {
        return std::span<const uint8_t>(v_.data(), v_.size());
    }

    // Exact-match overload: without it, SecretBytes == SecretBytes goes
    // through the span conversion below and becomes an ambiguous
    // reversed-candidate comparison under C++20 rules (GCC 13 errors).
    friend bool operator==(const SecretBytes& a, const SecretBytes& b) noexcept {
        return std::ranges::equal(std::span<const uint8_t>(a), std::span<const uint8_t>(b));
    }

    friend bool operator==(const SecretBytes& a, std::span<const uint8_t> b) noexcept {
        return std::ranges::equal(std::span<const uint8_t>(a), b);
    }

private:
    void wipe() noexcept;
    friend void test_wipe(SecretBytes& b) noexcept;
    std::vector<uint8_t> v_;
};

class SecretString {
public:
    SecretString() = default;
    SecretString(const char* s) : s_(s ? s : "") {}
    SecretString(std::string_view sv) : s_(sv) {}
    SecretString(const std::string& s) : s_(s) {}
    // Steals the heap buffer. WIF is ~51 chars (past libstdc++ SSO), so
    // no copy is left behind; an SSO-sized source would still copy.
    explicit SecretString(std::string&& s) : s_(std::move(s)) {}

    SecretString(const SecretString&) = delete;
    SecretString& operator=(const SecretString&) = delete;
    SecretString(SecretString&& other) noexcept { s_.swap(other.s_); }
    SecretString& operator=(SecretString&& other) noexcept {
        if (this != &other) {
            wipe();
            s_.clear();
            s_.swap(other.s_);
        }
        return *this;
    }
    ~SecretString();

    [[nodiscard]] const char* data() const noexcept { return s_.data(); }
    [[nodiscard]] const char* c_str() const noexcept { return s_.c_str(); }
    [[nodiscard]] size_t size() const noexcept { return s_.size(); }
    [[nodiscard]] bool empty() const noexcept { return s_.empty(); }

    [[nodiscard]] operator std::string_view() const noexcept {
        return std::string_view(s_.data(), s_.size());
    }

    friend bool operator==(const SecretString& a, const SecretString& b) noexcept {
        return std::string_view(a) == std::string_view(b);
    }
    friend bool operator==(const SecretString& a, const char* b) noexcept {
        return std::string_view(a) == std::string_view(b ? b : "");
    }

private:
    void wipe() noexcept;
    friend void test_wipe(SecretString& s) noexcept;
    std::string s_;
};

namespace Constants {
    inline constexpr uint8_t WIFVersionMainnet = 0x80;
    inline constexpr uint8_t CompressMagic = 0x01;
    inline constexpr uint8_t WitnessVersion0 = 0x00;
    // P2TR (BIP-341) outputs are witness version 1, encoded per BIP-350
    // (Bech32m, not Bech32).
    inline constexpr uint8_t WitnessVersion1 = 0x01;
    inline constexpr size_t PrivateKeySize = 32;
    inline constexpr size_t Hash160Size = 20;
    // BIP-340 x-only public key: the 32-byte X coordinate of an even-Y point.
    inline constexpr size_t XOnlyPubKeySize = 32;
    // Recognized only to reject uncompressed WIFs with a precise error —
    // not latent support; do not re-enable acceptance.
    inline constexpr size_t WIFPayloadUncompressed = 33;  // version + key
    inline constexpr size_t WIFPayloadCompressed = 34;    // version + key + compression flag
    inline constexpr size_t Base58ChecksumSize = 4;
    inline constexpr std::string_view Bech32MainnetHRP = "bc";
}

enum class ErrorCode {
    InvalidPrivateKeySize,
    Base58CheckEncodingFailed,
    Base58CheckDecodingFailed,
    EmptyData,
    InvalidPubKeyHashSize,
    InvalidXOnlyPubKeySize,
    Bech32BitConversionFailed,
    InvalidWIFLength,
    InvalidCompressionFlag,
    InvalidNetworkPrefix,
    KeyGenerationFailed,
    InvalidPrivateKeyValue,
    SelfCheckFailed,
    UncompressedWIFNotSupported,
    TaprootTweakFailed
};

struct Error {
    ErrorCode code;
    std::string message;
};


/**
 * @brief Encode a private key into Wallet Import Format (WIF).
 *        Mainnet, compressed — this library expresses nothing else.
 * @param privateKey 32-byte private key in [1, n-1].
 * @return WIF string on success, otherwise an Error.
 */
[[nodiscard]] std::expected<SecretString, Error> EncodeWIF(std::span<const uint8_t> privateKey);

/** @brief Result of decoding a WIF string. */
struct DecodedWIF {
    SecretBytes privateKey;
};

/**
 * @brief Decode a mainnet compressed Wallet Import Format (WIF) string.
 *
 * Non-mainnet version bytes fail with InvalidNetworkPrefix; the uncompressed
 * form is recognized but rejected with UncompressedWIFNotSupported.
 *
 * @param wifString The WIF-encoded string to decode.
 * @return DecodedWIF on success, otherwise an Error.
 */
[[nodiscard]] std::expected<DecodedWIF, Error> DecodeWIF(const SecretString& wifString);

/**
 * @brief Compute SHA256 followed by RIPEMD160 hash of input data.
 * @param data Input data vector.
 * @return The 20-byte Hash160 if succesful, otherwise Error.
 */
[[nodiscard]] std::expected<std::vector<uint8_t>, Error> HashRIPEMD160SHA256(std::span<const uint8_t> data);

/**
 * @brief Generate a mainnet P2WPKH (SegWit) Bitcoin address from a public key hash.
 * @param pubKeyHash 20-byte public key hash.
 * @return The Bech32 encoded address string if succesfull, otherwise Error.
 */
[[nodiscard]] std::expected<std::string, Error> GenerateP2WPKHAddress(std::span<const uint8_t> pubKeyHash);

/**
 * @brief Generate a mainnet P2TR (Taproot) address from a BIP-341 output key.
 *
 * Accepts any 32-byte x-only output key — the tweaked key of a single-key
 * (BIP-86) wallet, a MuSig2 aggregate, or anything else. Encoded per BIP-350
 * as Bech32m with witness version 1.
 * @param outputXOnlyKey 32-byte x-only Taproot output key.
 * @return The Bech32m encoded bc1p... address string if succesfull, otherwise Error.
 */
[[nodiscard]] std::expected<std::string, Error> GenerateP2TRAddress(std::span<const uint8_t> outputXOnlyKey);


/**
 * @brief A mainnet, compressed key pair with all derived artifacts. Move-only.
 *
 * Obtained via generate, fromPrivateKey, or fromWIF. All derived artifacts
 * (pubkey, hash160, WIF, P2WPKH address, Taproot output key, P2TR address)
 * are computed and self-checked once at construction; accessors return those
 * exact cached bytes, and verify() re-runs the full self-check on demand.
 * Accessors must not be called on a moved-from Wallet.
 *
 * The Taproot artifacts follow BIP-86: the internal x-only key of the
 * wallet's own private key, tweaked with tagged_hash("TapTweak", xonly)
 * and no script tree. The tweaked *private* key is deliberately not
 * computed or stored — this library performs no signing.
 */
class Wallet {
public:
    /**
     * @brief Generate a new random key pair.
     * @return A Wallet on success, otherwise an Error.
     */
    [[nodiscard]] static std::expected<Wallet, Error> generate();

    /**
     * @brief Build a Wallet from an existing 32-byte private key.
     * @param privateKey 32-byte private key in [1, n-1].
     * @return A Wallet on success, otherwise an Error.
     */
    [[nodiscard]] static std::expected<Wallet, Error> fromPrivateKey(std::span<const uint8_t> privateKey);

    /**
     * @brief Build a Wallet from a mainnet compressed WIF string.
     * @param wifString The WIF-encoded private key.
     * @return A Wallet on success, otherwise an Error.
     */
    [[nodiscard]] static std::expected<Wallet, Error> fromWIF(const SecretString& wifString);

    Wallet(Wallet&&) noexcept;
    Wallet& operator=(Wallet&&) noexcept;
    Wallet(const Wallet&) = delete;
    Wallet& operator=(const Wallet&) = delete;
    ~Wallet();

    /**
     * @brief Re-run the full self-check on the cached artifacts (pubkey
     *        re-derivation, WIF round-trip, hash160 recompute, inverse decode
     *        of the address). Intended as a pre-print gate.
     * @return Nothing on success, otherwise an Error (SelfCheckFailed).
     */
    // Not noexcept: calls DecodeWIF and HashRIPEMD160SHA256, both of which
    // allocate. Do not add noexcept for symmetry with the accessors below.
    [[nodiscard("the self-check result must be examined before printing or using this wallet")]]
    std::expected<void, Error> verify() const;

    // Accessors are noexcept: each is a plain read through impl_ with no
    // allocation. On a moved-from Wallet impl_ is null and these are UB, not
    // throwing — see the class note above.
    /** @brief 32-byte private key. */
    [[nodiscard]] std::span<const uint8_t> privateKey() const noexcept;
    /** @brief 33-byte compressed public key. */
    [[nodiscard]] std::span<const uint8_t> publicKey() const noexcept;
    /** @brief 20-byte HASH160 of publicKey(). */
    [[nodiscard]] std::span<const uint8_t> hash160() const noexcept;
    /** @brief Mainnet compressed WIF. */
    [[nodiscard]] const SecretString& wif() const noexcept;
    /** @brief Mainnet P2WPKH (bech32) address. */
    [[nodiscard]] const std::string& p2wpkhAddress() const noexcept;
    /** @brief 32-byte BIP-341 tweaked output key (BIP-86 tweak, no script tree). */
    [[nodiscard]] std::span<const uint8_t> taprootOutputKey() const noexcept;
    /** @brief Mainnet P2TR (bech32m) address of taprootOutputKey(). */
    [[nodiscard]] const std::string& taprootAddress() const noexcept;

private:
    struct Impl;
    explicit Wallet(std::unique_ptr<Impl> impl);
    static std::expected<Wallet, Error> deriveAndFinish(std::unique_ptr<Impl> impl);
    static std::expected<Wallet, Error> finishConstruction(std::unique_ptr<Impl> impl);
    std::unique_ptr<Impl> impl_;
};

}

