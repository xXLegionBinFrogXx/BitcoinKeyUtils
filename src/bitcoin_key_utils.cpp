#include "bitcoin_key_utils.h"
#include "taproot_detail.h"
#include <secp256k1_wrapper.h>
#include <array>
#include <cassert>
#include <string>
#include "base58.h"
#include "bech32.h"
#include "hash.h"
#include "crypto/sha256.h"
#include "crypto/ripemd160.h"
#include "util/strencodings.h"

// Defined before the project namespace opens so it lands at global scope,
// matching the declaration in taproot_detail.h.
namespace bitcoin_key_utils_detail {

std::array<uint8_t, BitcoinKeyUtils::Constants::XOnlyPubKeySize>
ComputeTapTweak(std::span<const uint8_t> xonlyInternalKey) {
    HashWriter writer = TaggedHash("TapTweak");
    writer.write(MakeByteSpan(xonlyInternalKey));
    const uint256 digest = writer.GetSHA256();
    std::array<uint8_t, BitcoinKeyUtils::Constants::XOnlyPubKeySize> tweak;
    std::ranges::copy(digest.begin(), digest.end(), tweak.begin());
    return tweak;
}

}

namespace BitcoinKeyUtils {

namespace {
// Valid iff non-zero and < curve order n; callers guarantee key.size() == 32
bool IsValidPrivateKey(std::span<const uint8_t> key) {
    return secp256k1_wrapper_verify_privkey(key.data()) == 0;
}

// Vendored DecodeBase58Check writes into a std::vector it does not wipe.
// Guard that interop buffer only. SecretBytes/SecretString wipe themselves.
// Growth reallocations of this vector still orphan unwiped memory; Core's
// own Encode/DecodeBase58Check scratch is never scrubbed.
struct SecretWiper {
    std::vector<uint8_t>& buf;
    explicit SecretWiper(std::vector<uint8_t>& b) : buf(b) {}
    SecretWiper(const SecretWiper&) = delete;
    SecretWiper& operator=(const SecretWiper&) = delete;
    ~SecretWiper() {
        if (!buf.empty()) secp256k1_wrapper_memzero(buf.data(), buf.size());
    }
};

struct StringWiper {
    std::string& buf;
    explicit StringWiper(std::string& b) : buf(b) {}
    StringWiper(const StringWiper&) = delete;
    StringWiper& operator=(const StringWiper&) = delete;
    ~StringWiper() {
        if (!buf.empty()) secp256k1_wrapper_memzero(buf.data(), buf.size());
    }
};
}

std::expected<SecretString, Error> EncodeWIF(std::span<const uint8_t> privateKey) {
    if (privateKey.size() != Constants::PrivateKeySize) {
        return std::unexpected(Error{ErrorCode::InvalidPrivateKeySize,
            "Invalid private key size for WIF encoding: " + std::to_string(privateKey.size()) +
                ", expected: " + std::to_string(Constants::PrivateKeySize)});
    }

    if (!IsValidPrivateKey(privateKey)) {
        return std::unexpected(Error{ErrorCode::InvalidPrivateKeyValue, "Private key out of range: must be in [1, n-1]"});
    }

    SecretBytes data;
    data.reserve(Constants::WIFPayloadCompressed);
    data.push_back(Constants::WIFVersionMainnet);
    data.append(privateKey);
    data.push_back(Constants::CompressMagic);

    // WIF ≈ 51 chars, past libstdc++ SSO: this steals the heap buffer.
    SecretString wifString{EncodeBase58Check(data)};
    if (wifString.empty()) {
        return std::unexpected(Error{ErrorCode::Base58CheckEncodingFailed, "Base58Check encoding fail !"});
    }

    return wifString;
}

std::expected<DecodedWIF, Error> DecodeWIF(const SecretString& wifString) {
    // DecodeBase58Check takes const std::string& (pinned Core). A string_view
    // parameter would force an unwiped temporary; keep SecretString and copy
    // into a local we wipe after the call.
    std::string wifTmp(wifString.data(), wifString.size());
    StringWiper wifTmpWiper{wifTmp};
    // No reserve: DecodeBase58Check sizes the buffer internally, so the guard
    // covers the final buffer only
    std::vector<uint8_t> decoded;
    SecretWiper decodedWiper{decoded};
    // Cap on the payload after DecodeBase58Check strips the checksum
    constexpr int max_ret_len = Constants::WIFPayloadCompressed;

    if (!DecodeBase58Check(wifTmp, decoded, max_ret_len)) {
        return std::unexpected(Error{ErrorCode::Base58CheckDecodingFailed, "Base58Check decoding failed"});
    }

    if (decoded.size() < Constants::WIFPayloadUncompressed) {
        return std::unexpected(Error{ErrorCode::InvalidWIFLength,
            "Invalid WIF decoded length: " + std::to_string(decoded.size()) +
                ", expected at least: " + std::to_string(Constants::WIFPayloadUncompressed)});
    }

    if (decoded[0] != Constants::WIFVersionMainnet) {
        // static_cast: uint8_t is a char type, which std::to_string would
        // render as a character rather than the number we want here
        return std::unexpected(Error{ErrorCode::InvalidNetworkPrefix,
            "Unknown WIF version byte: " + std::to_string(static_cast<int>(decoded[0]))});
    }

    // Recognize the uncompressed form to reject it precisely
    if (decoded.size() == Constants::WIFPayloadUncompressed) {
        return std::unexpected(Error{ErrorCode::UncompressedWIFNotSupported,
            "Uncompressed WIF not supported: this library is compressed-only"});
    }
    if (decoded.size() != Constants::WIFPayloadCompressed) {
        return std::unexpected(Error{ErrorCode::InvalidWIFLength,
            "Invalid WIF decoded length: " + std::to_string(decoded.size()) +
                ", expected: " + std::to_string(Constants::WIFPayloadCompressed)});
    }
    if (decoded.back() != Constants::CompressMagic) {
        return std::unexpected(Error{ErrorCode::InvalidCompressionFlag,
            "Invalid compression flag: " + std::to_string(static_cast<int>(decoded.back()))});
    }

    // Validate in place before copying: the span points into guarded memory,
    // so the copy only exists on the success path where it's moved out
    std::span<const uint8_t> keySpan(decoded.data() + 1, Constants::PrivateKeySize);
    if (!IsValidPrivateKey(keySpan)) {
        return std::unexpected(Error{ErrorCode::InvalidPrivateKeyValue, "Private key out of range: must be in [1, n-1]"});
    }

    return DecodedWIF{SecretBytes(keySpan.begin(), keySpan.end())};
}


// The output size is fixed by the vendored implementation, so a runtime check
// could never fire. This catches the only thing that could change it — a
// vendored-source update altering the constant — at compile time instead.
static_assert(CRIPEMD160::OUTPUT_SIZE == Constants::Hash160Size,
              "Vendored RIPEMD160 output size no longer matches Constants::Hash160Size");

std::expected<std::vector<uint8_t>, Error> HashRIPEMD160SHA256(std::span<const uint8_t> data) {

    if (data.empty()) {
        return std::unexpected(Error{ErrorCode::EmptyData, "Cannot hash empty data"});
    }

    CSHA256 sha256;
    sha256.Write(data.data(), data.size());
    std::array<uint8_t, CSHA256::OUTPUT_SIZE> sha256_result{};
    sha256.Finalize(sha256_result.data());

    CRIPEMD160 ripemd160;
    ripemd160.Write(sha256_result.data(), sha256_result.size());
    std::vector<uint8_t> ripemd160_result(CRIPEMD160::OUTPUT_SIZE);
    ripemd160.Finalize(ripemd160_result.data());

    return ripemd160_result;
}

std::expected<std::string, Error> GenerateP2WPKHAddress(std::span<const uint8_t> pubKeyHash) {
    if (pubKeyHash.size() != Constants::Hash160Size) {
        return std::unexpected(Error{ErrorCode::InvalidPubKeyHashSize,
            "Invalid pubKeyHash size: " + std::to_string(pubKeyHash.size()) +
                ", expected: " + std::to_string(Constants::Hash160Size)});
    }

    // 160 bits / 5 bits per value = 32 values, plus the witness version byte
    constexpr size_t WitnessProgram5Bit = 32;

    std::vector<uint8_t> conv_data;
    conv_data.reserve(WitnessProgram5Bit);
    const auto success = ConvertBits<8, 5, true>([&](int v) { conv_data.push_back(static_cast<uint8_t>(v)); }, pubKeyHash.begin(), pubKeyHash.end());
    if (!success) {
        return std::unexpected(Error{ErrorCode::Bech32BitConversionFailed,"Failed to convert bits for Bech32 encoding"});
    }

    if (conv_data.size() != WitnessProgram5Bit) {
        return std::unexpected(Error{ErrorCode::Bech32BitConversionFailed,
            "Invalid number of 5-bit values after conversion: " + std::to_string(conv_data.size()) +
                ", expected: " + std::to_string(WitnessProgram5Bit)});
    }

    std::vector<uint8_t> data;
    data.reserve(WitnessProgram5Bit + 1);
    data.push_back(Constants::WitnessVersion0); // must be integer 0, not '0'
    data.insert(data.end(), conv_data.begin(), conv_data.end());

    // bech32::Encode indexes its charset with each data value unchecked; this
    // is safe only because ConvertBits masks every value to 5 bits and
    // WitnessVersion0 is 0. Anything appended to `data` must stay < 32.
    const std::string hrp{Constants::Bech32MainnetHRP};
    std::string address = bech32::Encode(bech32::Encoding::BECH32, hrp, data);
    // bech32::Encode returns empty only when its precondition is violated, and
    // by here the HRP is the "bc" constant and data is 33 validated 5-bit
    // values. An empty result would mean the vendored bech32 implementation is
    // broken — a bug to fail on, not an error a caller could handle.
    assert(!address.empty());

    return address;
}

std::expected<std::string, Error> GenerateP2TRAddress(std::span<const uint8_t> outputXOnlyKey) {
    if (outputXOnlyKey.size() != Constants::XOnlyPubKeySize) {
        return std::unexpected(Error{ErrorCode::InvalidXOnlyPubKeySize,
            "Invalid x-only output key size: " + std::to_string(outputXOnlyKey.size()) +
                ", expected: " + std::to_string(Constants::XOnlyPubKeySize)});
    }

    // 256 bits / 5 bits per value = 51.2 -> 52 values, plus the witness
    // version byte (unlike the 20-byte P2WPKH path, this is not exact)
    constexpr size_t WitnessProgram5Bit = 52;

    std::vector<uint8_t> conv_data;
    conv_data.reserve(WitnessProgram5Bit);
    const auto success = ConvertBits<8, 5, true>([&](int v) { conv_data.push_back(static_cast<uint8_t>(v)); }, outputXOnlyKey.begin(), outputXOnlyKey.end());
    if (!success) {
        return std::unexpected(Error{ErrorCode::Bech32BitConversionFailed,"Failed to convert bits for Bech32m encoding"});
    }

    if (conv_data.size() != WitnessProgram5Bit) {
        return std::unexpected(Error{ErrorCode::Bech32BitConversionFailed,
            "Invalid number of 5-bit values after conversion: " + std::to_string(conv_data.size()) +
                ", expected: " + std::to_string(WitnessProgram5Bit)});
    }

    std::vector<uint8_t> data;
    data.reserve(WitnessProgram5Bit + 1);
    data.push_back(Constants::WitnessVersion1); // must be integer 1, not '1'
    data.insert(data.end(), conv_data.begin(), conv_data.end());

    // Same unchecked-charset reasoning as the P2WPKH path above: ConvertBits
    // masks every value to 5 bits and WitnessVersion1 is 1 (< 32).
    const std::string hrp{Constants::Bech32MainnetHRP};
    std::string address = bech32::Encode(bech32::Encoding::BECH32M, hrp, data);
    assert(!address.empty());

    return address;
}

}

