#include "bitcoin_key_utils.h"
#include <secp256k1_wrapper.h>
#include <cstring>
#include <stdexcept>
#include "base58.h"
#include "bech32.h"
#include "crypto/sha256.h"
#include "crypto/ripemd160.h"
#include "util/strencodings.h"

namespace BitcoinKeyUtils {

namespace {
// Valid iff non-zero and < curve order n; callers guarantee key.size() == 32
bool IsValidPrivateKey(std::span<const uint8_t> key) {
    return secp256k1_wrapper_verify_privkey(key.data()) == 0;
}

// Wipes the guarded buffer on scope exit, including early error returns.
// Covers only the buffer the reference names at destruction time: growth
// reallocations orphan unwiped memory (reserve up front where the size is
// known), and callee-internal buffers (DecodeBase58Check, EncodeBase58Check,
// bech32::Encode) are not scrubbed.
struct SecretWiper {
    SecretBytes& buf;
    explicit SecretWiper(SecretBytes& b) : buf(b) {}
    SecretWiper(const SecretWiper&) = delete;
    SecretWiper& operator=(const SecretWiper&) = delete;
    ~SecretWiper() {
        if (!buf.empty()) secp256k1_wrapper_memzero(buf.data(), buf.size());
    }
};
}

std::expected<SecretString, Error> EncodeWIF(std::span<const uint8_t> privateKey) {
    if (privateKey.size() != Constants::PrivateKeySize) {
        return std::unexpected(Error{ErrorCode::InvalidPrivateKeySize, "Invalid private key size for WIF encoding: " + std::to_string(privateKey.size()) +", expected: " + std::to_string(Constants::PrivateKeySize)});
    }

    if (!IsValidPrivateKey(privateKey)) {
        return std::unexpected(Error{ErrorCode::InvalidPrivateKeyValue, "Private key out of range: must be in [1, n-1]"});
    }

    SecretBytes data;
    data.reserve(Constants::WIFPayloadCompressed);
    SecretWiper dataWiper{data};
    data.push_back(Constants::WIFVersionMainnet);
    data.insert(data.end(), privateKey.begin(), privateKey.end());
    data.push_back(Constants::CompressMagic);

    SecretString wifString = EncodeBase58Check(data);
    if (wifString.empty()) {
        return std::unexpected(Error{ErrorCode::Base58CheckEncodingFailed, "Base58Check encoding fail !"});
    }

    return wifString;
}

std::expected<DecodedWIF, Error> DecodeWIF(const SecretString& wifString) {
    // No reserve: DecodeBase58Check sizes the buffer internally, so the guard
    // covers the final buffer only
    SecretBytes decoded;
    SecretWiper decodedWiper{decoded};
    // Cap on the payload after DecodeBase58Check strips the checksum
    constexpr int max_ret_len = Constants::WIFPayloadCompressed;

    if (!DecodeBase58Check(wifString, decoded, max_ret_len)) {
        return std::unexpected(Error{ErrorCode::Base58CheckDecodingFailed, "Base58Check decoding failed"});
    }

    if (decoded.size() < Constants::WIFPayloadUncompressed) {
        return std::unexpected(Error{ErrorCode::InvalidWIFLength,
            "Invalid WIF decoded length: " + std::to_string(decoded.size()) +
            ", expected at least: " + std::to_string(Constants::WIFPayloadUncompressed)});
    }

    if (decoded[0] != Constants::WIFVersionMainnet) {
        return std::unexpected(Error{ErrorCode::InvalidNetworkPrefix,
            "Unknown WIF version byte: " + std::to_string(decoded[0])});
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
            "Invalid compression flag: " + std::to_string(decoded.back())});
    }

    // Validate in place before copying: the span points into guarded memory,
    // so the copy only exists on the success path where it's moved out
    std::span<const uint8_t> keySpan(decoded.data() + 1, Constants::PrivateKeySize);
    if (!IsValidPrivateKey(keySpan)) {
        return std::unexpected(Error{ErrorCode::InvalidPrivateKeyValue, "Private key out of range: must be in [1, n-1]"});
    }

    return DecodedWIF{SecretBytes(keySpan.begin(), keySpan.end())};
}


std::expected<std::vector<uint8_t>, Error> HashRIPEMD160SHA256(std::span<const uint8_t> data) {

    if (data.empty()) {
        return std::unexpected(Error{ErrorCode::EmptyData, "Cannot hash empty data"});
    }

    CSHA256 sha256;
    sha256.Write(data.data(), data.size());
    std::vector<uint8_t> sha256_result(CSHA256::OUTPUT_SIZE);
    sha256.Finalize(sha256_result.data());

    CRIPEMD160 ripemd160;
    ripemd160.Write(sha256_result.data(), CSHA256::OUTPUT_SIZE);
    std::vector<uint8_t> ripemd160_result(CRIPEMD160::OUTPUT_SIZE);
    ripemd160.Finalize(ripemd160_result.data());

    if (ripemd160_result.size() != Constants::Hash160Size) {
        return std::unexpected(Error{ErrorCode::Hash160SizeMismatch, "Hash160 result size mismatch: " + std::to_string(ripemd160_result.size()) +", expected: " + std::to_string(Constants::Hash160Size)});
    }
    
    return ripemd160_result;
}

std::expected<std::string, Error> GenerateP2WPKHAddress(std::span<const uint8_t> pubKeyHash) {
    if (pubKeyHash.size() != Constants::Hash160Size) {
        return std::unexpected(Error{ErrorCode::InvalidPubKeyHashSize, "Invalid pubKeyHash size: " + std::to_string(pubKeyHash.size()) +", expected: " + std::to_string(Constants::Hash160Size)});
    }

    std::vector<uint8_t> conv_data;
    bool success = ConvertBits<8, 5, true>([&](int v) { conv_data.push_back(static_cast<uint8_t>(v)); }, pubKeyHash.begin(), pubKeyHash.end());
    if (!success) {
        return std::unexpected(Error{ErrorCode::Bech32BitConversionFailed,"Failed to convert bits for Bech32 encoding"});
    }

    if (conv_data.size() != 32) { // 160 bits / 5 bits per value = 32 values
        return std::unexpected(Error{ErrorCode::Bech32BitConversionFailed, "Invalid number of 5-bit values after conversion: " + std::to_string(conv_data.size()) + ", expected: 32"});
    }

    std::vector<uint8_t> data;
    data.push_back(Constants::WitnessVersion0); // must be integer 0, not '0'
    data.insert(data.end(), conv_data.begin(), conv_data.end());

    const std::string hrp{Constants::Bech32MainnetHRP};
    std::string address = bech32::Encode(bech32::Encoding::BECH32, hrp, data);
    if (address.empty()) {
        return std::unexpected(Error{ErrorCode::Bech32EncodingFailed, "Bech32 encoding failed"});
    }

    return address;
}

}

