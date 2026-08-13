#include "bitcoin_key_utils.h"
#include <secp256k1_wrapper.h>

namespace BitcoinKeyUtils {

void SecretBytes::wipe() noexcept {
    if (!v_.empty()) secp256k1_wrapper_memzero(v_.data(), v_.size());
}

SecretBytes::~SecretBytes() { wipe(); }

void test_wipe(SecretBytes& b) noexcept { b.wipe(); }

void SecretString::wipe() noexcept {
    if (!s_.empty()) secp256k1_wrapper_memzero(s_.data(), s_.size());
}

SecretString::~SecretString() { wipe(); }

void test_wipe(SecretString& s) noexcept { s.wipe(); }

}
