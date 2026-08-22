cmake_minimum_required(VERSION 3.24)

include(FetchContent)
FetchContent_Declare(
  doctest
  URL https://github.com/doctest/doctest/archive/refs/tags/v2.4.12.zip
)
FetchContent_MakeAvailable(doctest)

# Make doctest's CMake helpers visible (provides doctest_discover_tests)
list(APPEND CMAKE_MODULE_PATH "${doctest_SOURCE_DIR}/scripts/cmake")
include(doctest)  # defines doctest_discover_tests()

add_executable(bitcoin_key_utils_tests
  main.cpp
  test_wif.cpp
  test_hash_address.cpp
  test_wallet.cpp
  test_verify.cpp
  test_secret_types.cpp
  test_taproot.cpp
)

# Link against your static lib (keeps tests hermetic); secp256k1-wrapper too,
# for the white-box self-check test.
target_link_libraries(bitcoin_key_utils_tests PRIVATE bitcoin_key_utils_static secp256k1-wrapper)

# Include paths if tests include project headers directly
target_include_directories(bitcoin_key_utils_tests PRIVATE
  ${doctest_SOURCE_DIR}
  ${CMAKE_CURRENT_SOURCE_DIR}
  ${CMAKE_CURRENT_SOURCE_DIR}/../include
  ${CMAKE_CURRENT_SOURCE_DIR}/../src
  ${CMAKE_CURRENT_SOURCE_DIR}/../external/bitcoin-core
)

# Auto-register tests with CTest (enumerates [doctest] cases at build time)
doctest_discover_tests(bitcoin_key_utils_tests
  WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
  PROPERTIES VS_DEBUGGER_WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
)
