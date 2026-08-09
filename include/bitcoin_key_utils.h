#pragma once

#include <expected>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>
#include <cstdint>
#include <cstddef>

namespace BitcoinKeyUtils {

// Owned secret material (private keys, WIF strings) always uses these aliases,
// so they can later be swapped for wiping/locking types in one place.
using SecretBytes = std::vector<uint8_t>;
using SecretString = std::string;

namespace Constants {
    inline constexpr uint8_t WIFVersionMainnet = 0x80;
    inline constexpr uint8_t CompressMagic = 0x01;
    inline constexpr uint8_t WitnessVersion0 = 0x00;
    inline constexpr size_t PrivateKeySize = 32;
    inline constexpr size_t Hash160Size = 20;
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
    Bech32BitConversionFailed,
    InvalidWIFLength,
    InvalidCompressionFlag,
    InvalidNetworkPrefix,
    KeyGenerationFailed,
    InvalidPrivateKeyValue,
    SelfCheckFailed,
    UncompressedWIFNotSupported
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
 * @brief A mainnet, compressed key pair with all derived artifacts. Move-only.
 *
 * Obtained via generate, fromPrivateKey, or fromWIF. All derived artifacts
 * (pubkey, hash160, WIF, P2WPKH address) are computed and self-checked once
 * at construction; accessors return those exact cached bytes, and verify()
 * re-runs the full self-check on demand. Accessors must not be called on a
 * moved-from Wallet.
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

private:
    struct Impl;
    explicit Wallet(std::unique_ptr<Impl> impl);
    static std::expected<Wallet, Error> finishConstruction(std::unique_ptr<Impl> impl);
    std::unique_ptr<Impl> impl_;
};

}

