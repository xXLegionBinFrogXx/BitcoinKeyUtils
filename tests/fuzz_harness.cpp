// File-driver fuzz smoke target. Feeds every file given on the command line
// through the library's parsing surfaces (DecodeWIF / Wallet::fromWIF /
// hash / both address generators). Deliberately ignores results: the goal is
// "no crash, no sanitizer finding", not verdict correctness — the verdicts
// are covered by the unit suite. CI runs this over the checked-in corpus in
// tests/fuzz_corpus/.
//
// This is a smoke driver, not a coverage-guided fuzzer; wire the same entry
// point into libFuzzer/AFL when deeper fuzzing is wanted.
#include "bitcoin_key_utils.h"

#include <cstdint>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>

using namespace BitcoinKeyUtils;

namespace {

void FeedBytes(const std::string& bytes) {
    const SecretString wif{std::string_view(bytes)};
    if (auto decoded = DecodeWIF(wif)) {
        (void)decoded;
    }
    if (auto wallet = Wallet::fromWIF(wif)) {
        (void)wallet->verify();
    }

    const auto* data = reinterpret_cast<const uint8_t*>(bytes.data());
    const std::span<const uint8_t> span{data, bytes.size()};
    (void)HashRIPEMD160SHA256(span);

    if (span.size() >= Constants::XOnlyPubKeySize) {
        (void)GenerateP2TRAddress(span.first(Constants::XOnlyPubKeySize));
    }
    if (span.size() >= Constants::Hash160Size) {
        (void)GenerateP2WPKHAddress(span.first(Constants::Hash160Size));
    }
}

} // namespace

int main(int argc, char* argv[]) {
    int fed = 0;
    for (int i = 1; i < argc; ++i) {
        std::ifstream in(argv[i], std::ios::binary);
        if (!in) {
            std::cerr << "cannot open " << argv[i] << "\n";
            return 1;
        }
        std::ostringstream ss;
        ss << in.rdbuf();
        FeedBytes(ss.str());
        ++fed;
    }
    std::cout << "fuzz smoke: fed " << fed << " inputs, no crashes\n";
    return 0;
}
