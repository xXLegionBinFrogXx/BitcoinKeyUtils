[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![CMake](https://img.shields.io/badge/CMake-3.24+-blue.svg)](https://cmake.org/)
[![C++23](https://img.shields.io/badge/C++-23-blue?logo=cplusplus)](https://en.wikipedia.org/wiki/C%2B%2B23)
[![Build](https://github.com/xXLegionBinFrogXx/bitcoin-key-utils/actions/workflows/build.yml/badge.svg)](https://github.com/xXLegionBinFrogXx/bitcoin-key-utils/actions/workflows/build.yml)

# bitcoin-key-utils

C++23 library for Bitcoin key material. Deliberately narrow: mainnet only,
compressed keys only, P2WPKH (bech32) and P2TR (bech32m, BIP-86 key path)
addresses. Anything else (testnet WIFs, uncompressed WIFs) is recognized and
rejected with a precise error.

Built on curated Bitcoin Core sources (Base58, Bech32, SHA256, RIPEMD160) and
[secp256k1-wrapper](https://github.com/xXLegionBinFrogXx/secp256k1-wrapper)
v2.1.0 for EC operations and secure memory wiping.

## Build

Requires CMake 3.24+ and a C++23 compiler. Updating vendored Bitcoin Core
(`scripts/update_bitcoin_core.sh`) additionally needs bash and git.

```bash
cmake -S . -B build          # -DBUILD_TESTS=ON -DBUILD_EXAMPLES=ON as needed
cmake --build build
ctest --test-dir build       # if tests enabled
cmake --install build        # optional
```

`BUILD_SHARED` / `BUILD_STATIC` control which library types are built (both ON
by default).

## Usage

```cmake
find_package(BitcoinKeyUtils REQUIRED)
target_link_libraries(your_target PRIVATE bitcoin_key_utils::static) # or ::shared
```

```cpp
#include <bitcoin_key_utils.h>
using namespace BitcoinKeyUtils;

auto w = Wallet::generate();               // or fromPrivateKey(bytes) / fromWIF(str)
if (w) {
    w->privateKey();      // 32-byte span
    w->publicKey();       // 33-byte compressed span
    w->hash160();         // 20-byte span
    w->wif();             // mainnet compressed WIF
    w->p2wpkhAddress();   // bc1q... address
    w->taprootOutputKey();// 32-byte BIP-341 output key (BIP-86 tweak)
    w->taprootAddress();  // bc1p... address (bech32m)
    w->verify();          // re-runs the full self-check (pre-print gate)
}
```

All artifacts are derived and self-checked at construction; a `Wallet` that
fails its self-check is never handed out. Lower-level pieces (`EncodeWIF`,
`DecodeWIF`, `HashRIPEMD160SHA256`, `GenerateP2WPKHAddress`,
`GenerateP2TRAddress`) are also public. `GenerateP2TRAddress` accepts any
32-byte x-only output key — BIP-86 wallets, MuSig2 aggregates, or your own
tweaks.

All fallible functions return `std::expected<T, Error>`; `Error::code` is an
`ErrorCode` enum (see `include/bitcoin_key_utils.h`) and `Error::message`
explains the failure.

## Layout

- `include/` public header
- `src/` library sources
- `external/bitcoin-core/` committed Bitcoin Core snapshot (do not edit;
  refresh with `cmake --build <build> --target update_bitcoin_core`)
- `external/config/bitcoin-config.h` stub for that snapshot only
- `examples/demo.cpp` usage demo
- `tests/` doctest suite (`test_wif`, `test_hash_address`, `test_wallet`, `test_verify`)

## Failure behavior

All fallible operations return `std::expected<T, Error>` — no exceptions cross
the public API, and no partial output is produced: a `Wallet` that fails any
self-check is never returned, and failed address/WIF operations yield no
string. Out-of-memory surfaces as `std::bad_alloc` (allocation is not
handled specially). A handful of impossible states (e.g. the vendored bech32
encoder returning empty for validated input) fail fast via `assert()` —
reaching one means a broken build, not a recoverable condition.

## License

MIT. Incorporates MIT-licensed code from Bitcoin Core.
