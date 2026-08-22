#include <iostream>
#include <iomanip>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>
#include "bitcoin_key_utils.h"
using namespace BitcoinKeyUtils;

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

std::string BytesToHex(std::span<const uint8_t> data) {
    std::ostringstream oss;
    for (auto b : data) {
        oss << std::hex << std::setw(2) << std::setfill('0') << (int)b;
    }
    return oss.str();
}

void PrintWallet(const Wallet& wallet) {
    const int labelWidth = 40;
    std::cout << std::left;
    std::cout << std::setw(labelWidth) << "Private Key (Hex):"
              << BytesToHex(wallet.privateKey()) << std::endl;
    std::cout << std::setw(labelWidth) << "Public Key (Compressed, Hex):"
              << BytesToHex(wallet.publicKey()) << std::endl;
    std::cout << std::setw(labelWidth) << "Public Key Hash (RIPEMD160-SHA256):"
              << BytesToHex(wallet.hash160()) << std::endl;
    std::cout << std::setw(labelWidth) << "WIF (Compressed):"
              << std::string_view(wallet.wif()) << std::endl;
    std::cout << std::setw(labelWidth) << "P2WPKH Address (Bech32):"
              << wallet.p2wpkhAddress() << std::endl;
    std::cout << std::setw(labelWidth) << "Taproot Output Key (x-only, Hex):"
              << BytesToHex(wallet.taprootOutputKey()) << std::endl;
    std::cout << std::setw(labelWidth) << "P2TR Address (Bech32m):"
              << wallet.taprootAddress() << std::endl;
    std::cout << std::setw(labelWidth) << "Self-check:"
              << (wallet.verify() ? "OK" : "FAILED") << std::endl;
}

int main(int argc, char* argv[]) {
    // Default: a well-known reference key. Pass a 64-char hex key to override.
    std::string privHex = "0C28FCA386C7A227600B2FE50B7CAE11EC86D3BF1FBE471BE89827E19D72AA1D";
    if (argc > 1 && std::string(argv[1]).length() > 0) {
        privHex = argv[1];
    }

    std::vector<uint8_t> privateKey;
    try {
        privateKey = HexToBytes(privHex);
    } catch (const std::invalid_argument& e) {
        std::cerr << "Error: " << e.what() << std::endl;
        return 1;
    }

    std::cout << "\n=== Wallet from private key ===\n";
    auto imported = Wallet::fromPrivateKey(privateKey);
    if (!imported) {
        std::cerr << "Error: " << imported.error().message << std::endl;
        return 1;
    }
    PrintWallet(*imported);

    std::cout << "\n=== Freshly generated wallet ===\n";
    auto generated = Wallet::generate();
    if (!generated) {
        std::cerr << "Error: " << generated.error().message << std::endl;
        return 1;
    }
    PrintWallet(*generated);

    return 0;
}
