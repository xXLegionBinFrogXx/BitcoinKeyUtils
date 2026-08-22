# Minimum CMake version required
cmake_minimum_required(VERSION 3.24)

# Project definition
project(bitcoin_key_utils VERSION 3.1.0 LANGUAGES CXX)

include(GNUInstallDirs)
include(FetchContent)
include(CTest)

# Build options
option(BUILD_TESTS "Build tests" OFF)
option(BUILD_EXAMPLES "Build example program" ON)
option(BUILD_SHARED "Build shared library" ON)
option(BUILD_STATIC "Build static library" ON)
option(WARNINGS_AS_ERRORS "Compile this project's sources with -Werror" ON)

# Set C++ standard
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(BITCOIN_CORE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/external/bitcoin-core")
set(UPDATE_SCRIPT   "${CMAKE_CURRENT_SOURCE_DIR}/scripts/update_bitcoin_core.sh")

# Sanitized builds get special linkage treatment below: clang links its
# sanitizer runtimes statically into executables only, so a sanitized shared
# library legitimately has undefined __asan_*/__ubsan_* references.
string(FIND "${CMAKE_CXX_FLAGS} ${CMAKE_C_FLAGS}" "-fsanitize" _sanitizer_flag_pos)
if(_sanitizer_flag_pos EQUAL -1)
  set(SANITIZED_BUILD FALSE)
else()
  set(SANITIZED_BUILD TRUE)
  message(STATUS "Sanitizer flags detected: relaxing shared-library link checks")
endif()

# Add the secp256k1-wrapper library
# Pinned to the full SHA of tag v3.0.0 (x-only keys, BIP-341 tweak).
FetchContent_Declare(
    secp256k1-wrapper
    GIT_REPOSITORY https://github.com/xXLegionBinFrogXx/secp256k1-wrapper.git
    GIT_TAG 67358d71c0a874aac82c27d212f274b93a8a4b1c
)

# Wrapper options are namespaced (SECP256K1_WRAPPER_*) and its library type
# follows BUILD_SHARED_LIBS, which we leave unset — so it builds static only.
FetchContent_MakeAvailable(secp256k1-wrapper)

# Vendored Core is committed. Do not fetch at configure time.
if(NOT EXISTS "${BITCOIN_CORE_DIR}/crypto/sha256.cpp")
  message(FATAL_ERROR
    "Curated Bitcoin Core sources missing at ${BITCOIN_CORE_DIR}. "
    "Run: bash ${UPDATE_SCRIPT}")
endif()

# Manual only: cmake --build <build> --target update_bitcoin_core
add_custom_target(update_bitcoin_core
  COMMAND bash "${UPDATE_SCRIPT}"
  WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
  COMMENT "Syncing curated Bitcoin Core sources"
  VERBATIM
)

# Private object lib: Core sources + Core include graph stay off the public interface.
add_library(bitcoin_core_vendored OBJECT
    external/bitcoin-core/base58.cpp
    external/bitcoin-core/bech32.cpp
    external/bitcoin-core/crypto/sha256.cpp
    external/bitcoin-core/crypto/sha256_sse4.cpp
    external/bitcoin-core/crypto/hex_base.cpp
    external/bitcoin-core/crypto/ripemd160.cpp
    external/bitcoin-core/util/strencodings.cpp
    # Taproot: Core's TaggedHash() plus its HMAC-SHA512/SHA-512 dependencies.
    external/bitcoin-core/hash.cpp
    external/bitcoin-core/crypto/hmac_sha512.cpp
    external/bitcoin-core/crypto/sha512.cpp
)
set_target_properties(bitcoin_core_vendored PROPERTIES
    POSITION_INDEPENDENT_CODE ON
)
# bitcoin-core for its own headers; external/ for <config/bitcoin-config.h>
target_include_directories(bitcoin_core_vendored PRIVATE
    "${BITCOIN_CORE_DIR}"
    "${CMAKE_CURRENT_SOURCE_DIR}/external"
)

set(LIB_SOURCES
    src/bitcoin_key_utils.cpp
    src/wallet.cpp
    src/secret_types.cpp
)

set(PUBLIC_HEADERS
    include/bitcoin_key_utils.h
)

function(add_bitcoin_key_utils_library name type)
  add_library(${name} ${type} ${LIB_SOURCES})

  string(TOLOWER ${type} export_name)
  set_target_properties(${name} PROPERTIES
      OUTPUT_NAME bitcoin_key_utils
      EXPORT_NAME ${export_name}
  )
  if(type STREQUAL "SHARED")
    set_target_properties(${name} PROPERTIES
        VERSION ${PROJECT_VERSION}
        SOVERSION ${PROJECT_VERSION_MAJOR}
    )
  endif()

  # PUBLIC: only this project's header. A separate SYSTEM PRIVATE call keeps
  # vendored Core header noise out of our -Werror.
  target_include_directories(${name}
    PUBLIC
        "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>"
        "$<INSTALL_INTERFACE:include>"
  )
  target_include_directories(${name} SYSTEM PRIVATE
      "${BITCOIN_CORE_DIR}"
  )

  # Strict warnings for this project's own sources only.
  if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(${name} PRIVATE
        -Wall -Wextra -Wpedantic
        $<$<BOOL:${WARNINGS_AS_ERRORS}>:-Werror>
    )
  endif()

  # Shared builds export exactly the BitcoinKeyUtils namespace (linker-level
  # allowlist); everything else — vendored Core, wrapper internals — stays
  # local. --no-undefined keeps the DSO self-contained, but only makes sense
  # outside sanitized builds (see SANITIZED_BUILD above).
  if(type STREQUAL "SHARED" AND UNIX AND NOT APPLE)
    target_link_options(${name} PRIVATE
        "-Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/cmake/export.map"
    )
    if(NOT SANITIZED_BUILD)
      target_link_options(${name} PRIVATE "-Wl,--no-undefined")
    endif()
  endif()

  target_sources(${name}
      PUBLIC
          FILE_SET public_headers
          TYPE HEADERS
          BASE_DIRS ${CMAKE_CURRENT_SOURCE_DIR}/include
          FILES ${PUBLIC_HEADERS}
  )

  # TARGET_OBJECTS (not target_link_libraries): Core stays internal and is
  # not required in the install export set.
  target_sources(${name} PRIVATE $<TARGET_OBJECTS:bitcoin_core_vendored>)
  target_link_libraries(${name} PRIVATE secp256k1-wrapper)
  add_library(bitcoin_key_utils::${export_name} ALIAS ${name})
endfunction()

if(BUILD_SHARED)
  add_bitcoin_key_utils_library(bitcoin_key_utils_shared SHARED)
endif()

if(BUILD_STATIC)
  add_bitcoin_key_utils_library(bitcoin_key_utils_static STATIC)
endif()

if(BUILD_EXAMPLES)
  # Prefer the static lib for demos, fall back to shared
  if(BUILD_STATIC)
    set(DEMO_LIB bitcoin_key_utils_static)
  elseif(BUILD_SHARED)
    set(DEMO_LIB bitcoin_key_utils_shared)
  else()
    message(FATAL_ERROR "BUILD_EXAMPLES requires BUILD_STATIC or BUILD_SHARED")
  endif()

  add_executable(demo examples/demo.cpp)
  target_link_libraries(demo PRIVATE ${DEMO_LIB})
  if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(demo PRIVATE
        -Wall -Wextra -Wpedantic
        $<$<BOOL:${WARNINGS_AS_ERRORS}>:-Werror>
    )
  endif()
  set_target_properties(demo PROPERTIES
      RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}"
  )
endif()

if (BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()

# Installation rules
set(INSTALL_TARGETS)
if(BUILD_STATIC)
    list(APPEND INSTALL_TARGETS bitcoin_key_utils_static)
endif()
if(BUILD_SHARED)
    list(APPEND INSTALL_TARGETS bitcoin_key_utils_shared)
endif()

if(INSTALL_TARGETS)

install(TARGETS ${INSTALL_TARGETS}
    EXPORT BitcoinKeyUtilsTargets
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    FILE_SET public_headers DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/bitcoin_key_utils
)

install(
    EXPORT BitcoinKeyUtilsTargets
    FILE BitcoinKeyUtilsTargets.cmake
    NAMESPACE bitcoin_key_utils::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/bitcoin_key_utils
)

# Licenses: ours plus the vendored Bitcoin Core snapshot's.
install(FILES LICENSE DESTINATION ${CMAKE_INSTALL_DOCDIR})
install(FILES external/bitcoin-core/COPYING
        DESTINATION ${CMAKE_INSTALL_DOCDIR}
        RENAME LICENSE-bitcoin-core)

include(CMakePackageConfigHelpers)
write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/BitcoinKeyUtilsConfigVersion.cmake"
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion
)

configure_package_config_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/BitcoinKeyUtilsConfig.cmake.in"
    "${CMAKE_CURRENT_BINARY_DIR}/BitcoinKeyUtilsConfig.cmake"
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/bitcoin_key_utils
)

install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/BitcoinKeyUtilsConfig.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/BitcoinKeyUtilsConfigVersion.cmake"
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/bitcoin_key_utils
)

endif()
