#include "bitcoin_key_utils.h"
#include "taproot_detail.h"

#include "bech32.h"
#include "util/strencodings.h"
#include <secp256k1_wrapper.h>

#include <algorithm>
#include <string>
#include <utility>

namespace BitcoinKeyUtils {

struct Wallet::Impl {
    SecretBytes priv;
    std::vector<uint8_t> pub;
    std::vector<uint8_t> hash160;
    SecretString wif;
    std::string p2wpkh;
    // Taproot artifacts (BIP-86 key path): all public data, no secrets.
    std::vector<uint8_t> xonly;
    std::vector<uint8_t> tapOut;
    std::string p2tr;
};

// Derives all remaining artifacts from the key pair, then runs the same
// self-check every construction path shares.
std::expected<Wallet, Error> Wallet::finishConstruction(std::unique_ptr<Impl> impl) {
    auto wif = EncodeWIF(impl->priv);
    if (!wif) {
        return std::unexpected(wif.error());
    }
    impl->wif = std::move(*wif);

    auto hash160 = HashRIPEMD160SHA256(impl->pub);
    if (!hash160) {
        return std::unexpected(hash160.error());
    }
    impl->hash160 = std::move(*hash160);

    auto p2wpkh = GenerateP2WPKHAddress(impl->hash160);
    if (!p2wpkh) {
        return std::unexpected(p2wpkh.error());
    }
    impl->p2wpkh = std::move(*p2wpkh);

    // Taproot, BIP-86 key path: internal x-only key -> TapTweak -> output key.
    impl->xonly.resize(SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE);
    int rc = secp256k1_wrapper_derive_xonly_pubkey(impl->priv.data(), impl->xonly.data(),
                                                   SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE);
    if (rc == -7) {
        return std::unexpected(Error{ErrorCode::InvalidPrivateKeyValue,
            "Private key out of range: must be in [1, n-1]"});
    }
    if (rc != 0) {
        return std::unexpected(Error{ErrorCode::KeyGenerationFailed,
            "secp256k1_wrapper_derive_xonly_pubkey failed with code " + std::to_string(rc)});
    }

    const auto tweak = bitcoin_key_utils_detail::ComputeTapTweak(impl->xonly);
    impl->tapOut.resize(SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE);
    rc = secp256k1_wrapper_taproot_tweak_pubkey(impl->xonly.data(), tweak.data(),
                                                impl->tapOut.data(), SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE);
    if (rc != 0) {
        return std::unexpected(Error{ErrorCode::TaprootTweakFailed,
            "secp256k1_wrapper_taproot_tweak_pubkey failed with code " + std::to_string(rc)});
    }

    auto p2tr = GenerateP2TRAddress(impl->tapOut);
    if (!p2tr) {
        return std::unexpected(p2tr.error());
    }
    impl->p2tr = std::move(*p2tr);

    Wallet wallet(std::move(impl));
    if (auto ok = wallet.verify(); !ok) {
        return std::unexpected(ok.error());
    }
    return wallet;
}

// impl->priv already set. Derives the compressed pubkey, then finishConstruction.
std::expected<Wallet, Error> Wallet::deriveAndFinish(std::unique_ptr<Impl> impl) {
    impl->pub.resize(SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE);

    int rc = secp256k1_wrapper_derive_pubkey(impl->priv.data(), impl->pub.data(),
                                             SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE, 1);
    if (rc == -7) {
        return std::unexpected(Error{ErrorCode::InvalidPrivateKeyValue,
            "Private key out of range: must be in [1, n-1]"});
    }
    if (rc != 0) {
        return std::unexpected(Error{ErrorCode::KeyGenerationFailed,
            "secp256k1_wrapper_derive_pubkey failed with code " + std::to_string(rc)});
    }

    return finishConstruction(std::move(impl));
}

std::expected<Wallet, Error> Wallet::generate() {
    auto impl = std::make_unique<Impl>();
    impl->priv.resize(SECP256K1_WRAPPER_PRIVKEY_SIZE);
    impl->pub.resize(SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE);

    // v2 signature: (privkey_out, pubkey_out, pubkey_out_len, compressed).
    // Compressed-only by construction, hence the hardcoded 1.
    int rc = secp256k1_wrapper_generate_keys(impl->priv.data(), impl->pub.data(),
                                             SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE, 1);
    if (rc != 0) {
        return std::unexpected(Error{ErrorCode::KeyGenerationFailed,
            "secp256k1_wrapper_generate_keys failed with code " + std::to_string(rc)});
    }

    return finishConstruction(std::move(impl));
}

std::expected<Wallet, Error> Wallet::fromPrivateKey(std::span<const uint8_t> privateKey) {
    if (privateKey.size() != Constants::PrivateKeySize) {
        return std::unexpected(Error{ErrorCode::InvalidPrivateKeySize,
            "Invalid private key size: " + std::to_string(privateKey.size()) +
                ", expected: " + std::to_string(Constants::PrivateKeySize)});
    }

    auto impl = std::make_unique<Impl>();
    impl->priv.assign(privateKey);
    return deriveAndFinish(std::move(impl));
}

std::expected<Wallet, Error> Wallet::fromWIF(const SecretString& wifString) {
    auto decoded = DecodeWIF(wifString);
    if (!decoded) {
        return std::unexpected(decoded.error());
    }

    auto impl = std::make_unique<Impl>();
    impl->priv = std::move(decoded->privateKey);
    return deriveAndFinish(std::move(impl));
}

std::expected<void, Error> Wallet::verify() const {
    const Impl& impl = *impl_;

    // Re-derive the pubkey independently (also range-verifies the private key)
    std::vector<uint8_t> rederived(SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE);
    int rc = secp256k1_wrapper_derive_pubkey(impl.priv.data(), rederived.data(),
                                             SECP256K1_WRAPPER_PUBKEY_COMPRESSION_SIZE, 1);
    if (rc != 0 || rederived != impl.pub) {
        return std::unexpected(Error{ErrorCode::SelfCheckFailed,
            "Wallet self-check failed: pubkey re-derivation mismatch"});
    }

    // WIF round-trip
    auto roundTrip = DecodeWIF(impl.wif);
    const bool wifOk = roundTrip && roundTrip->privateKey == impl.priv;
    if (!wifOk) {
        return std::unexpected(Error{ErrorCode::SelfCheckFailed,
            "Wallet self-check failed: WIF round-trip mismatch"});
    }

    // hash160 must equal a fresh hash of the cached pubkey
    auto hash160 = HashRIPEMD160SHA256(impl.pub);
    if (!hash160 || *hash160 != impl.hash160) {
        return std::unexpected(Error{ErrorCode::SelfCheckFailed,
            "Wallet self-check failed: hash160 mismatch"});
    }

    // P2WPKH inverse: witness v0 programs must be BECH32, never BECH32M
    // (BIP-350). The failure checks stay even though generate() cannot hit
    // them: they are reachable through fromWIF on corrupted input.
    auto dec = bech32::Decode(impl.p2wpkh);
    if (dec.encoding != bech32::Encoding::BECH32 || dec.hrp != Constants::Bech32MainnetHRP ||
        dec.data.empty() || dec.data[0] != Constants::WitnessVersion0) {
        return std::unexpected(Error{ErrorCode::SelfCheckFailed,
            "Wallet self-check failed: P2WPKH address decode mismatch"});
    }
    // false: padding must not be permitted converting 5-bit groups back to bytes
    std::vector<uint8_t> program;
    if (!ConvertBits<5, 8, false>([&](int v) { program.push_back(static_cast<uint8_t>(v)); },
                                  dec.data.begin() + 1, dec.data.end()) ||
        program.size() != Constants::Hash160Size || program != impl.hash160) {
        return std::unexpected(Error{ErrorCode::SelfCheckFailed,
            "Wallet self-check failed: P2WPKH witness program mismatch"});
    }

    // Taproot: re-derive the x-only internal key, recompute the tweak, and
    // re-apply it; every artifact must reproduce from the private key alone.
    std::vector<uint8_t> reXonly(SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE);
    if (secp256k1_wrapper_derive_xonly_pubkey(impl.priv.data(), reXonly.data(),
                                              SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE) != 0 ||
        reXonly != impl.xonly) {
        return std::unexpected(Error{ErrorCode::SelfCheckFailed,
            "Wallet self-check failed: x-only pubkey re-derivation mismatch"});
    }

    const auto reTweak = bitcoin_key_utils_detail::ComputeTapTweak(reXonly);
    std::vector<uint8_t> reTapOut(SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE);
    if (secp256k1_wrapper_taproot_tweak_pubkey(reXonly.data(), reTweak.data(),
                                               reTapOut.data(),
                                               SECP256K1_WRAPPER_XONLY_PUBKEY_SIZE) != 0 ||
        reTapOut != impl.tapOut) {
        return std::unexpected(Error{ErrorCode::SelfCheckFailed,
            "Wallet self-check failed: Taproot output key mismatch"});
    }

    // P2TR inverse: witness v1 programs must be BECH32M, never BECH32
    // (BIP-350) — the mirror image of the P2WPKH check above.
    auto trDec = bech32::Decode(impl.p2tr);
    if (trDec.encoding != bech32::Encoding::BECH32M || trDec.hrp != Constants::Bech32MainnetHRP ||
        trDec.data.empty() || trDec.data[0] != Constants::WitnessVersion1) {
        return std::unexpected(Error{ErrorCode::SelfCheckFailed,
            "Wallet self-check failed: P2TR address decode mismatch"});
    }
    // false: padding must not be permitted converting 5-bit groups back to bytes
    std::vector<uint8_t> trProgram;
    if (!ConvertBits<5, 8, false>([&](int v) { trProgram.push_back(static_cast<uint8_t>(v)); },
                                  trDec.data.begin() + 1, trDec.data.end()) ||
        trProgram.size() != Constants::XOnlyPubKeySize || trProgram != impl.tapOut) {
        return std::unexpected(Error{ErrorCode::SelfCheckFailed,
            "Wallet self-check failed: P2TR witness program mismatch"});
    }

    return {};
}

Wallet::Wallet(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
Wallet::Wallet(Wallet&&) noexcept = default;
Wallet& Wallet::operator=(Wallet&&) noexcept = default;
Wallet::~Wallet() = default;

std::span<const uint8_t> Wallet::privateKey() const noexcept { return impl_->priv; }
std::span<const uint8_t> Wallet::publicKey() const noexcept { return impl_->pub; }
std::span<const uint8_t> Wallet::hash160() const noexcept { return impl_->hash160; }
const SecretString& Wallet::wif() const noexcept { return impl_->wif; }
const std::string& Wallet::p2wpkhAddress() const noexcept { return impl_->p2wpkh; }
std::span<const uint8_t> Wallet::taprootOutputKey() const noexcept { return impl_->tapOut; }
const std::string& Wallet::taprootAddress() const noexcept { return impl_->p2tr; }

}
