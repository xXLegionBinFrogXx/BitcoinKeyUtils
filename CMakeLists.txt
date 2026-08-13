# Minimum CMake version required
cmake_minimum_required(VERSION 3.24)

# Project definition
project(bitcoin_key_utils VERSION 2.1.1 LANGUAGES CXX)

include(GNUInstallDirs)
include(FetchContent)
include(CTest)

# Build options
option(BUILD_TESTS "Build tests" OFF)
option(BUILD_EXAMPLES "Build example program" ON)
option(BUILD_SHARED "Build shared library" ON)
option(BUILD_STATIC "Build static library" ON)

# Set C++ standard
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(BITCOIN_CORE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/external/bitcoin-core")
set(UPDATE_SCRIPT   "${CMAKE_CURRENT_SOURCE_DIR}/scripts/update_bitcoin_core.sh")

# Add the secp256k1-wrapper library
FetchContent_Declare(
    secp256k1-wrapper
    GIT_REPOSITORY https://github.com/xXLegionBinFrogXx/secp256k1-wrapper.git
    GIT_TAG v2.1.0
)

# Wrapper options are namespaced (SECP256K1_WRAPPER_*) and its library type
# follows BUILD_SHARED_LIBS, which we leave unset — so it builds static only.
FetchContent_MakeAvailable(secp256k1-wrapper)

# Curated bitcoin core list logic  
if(NOT EXISTS "${BITCOIN_CORE_DIR}/crypto/sha256.cpp")
  message(STATUS "Curated Bitcoin Core not found — running ${UPDATE_SCRIPT}")
  execute_process(
    COMMAND bash "${UPDATE_SCRIPT}"
    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
    RESULT_VARIABLE _upd_rv
  )
  if(NOT _upd_rv EQUAL 0)
    message(FATAL_ERROR "Failed to fetch curated Bitcoin Core sources (exit ${_upd_rv}).")
  endif()
endif()

set(BITCOIN_CORE_STAMP "${BITCOIN_CORE_DIR}/VERSION.txt")

add_custom_command(
  OUTPUT  "${BITCOIN_CORE_STAMP}"
  COMMAND bash "${UPDATE_SCRIPT}"
  WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
  COMMENT "Syncing curated Bitcoin Core sources"
  VERBATIM
)

add_custom_target(update_bitcoin_core DEPENDS "${BITCOIN_CORE_STAMP}")

# Common sources for both libraries
set(LIB_SOURCES
    src/bitcoin_key_utils.cpp
    src/wallet.cpp
    external/bitcoin-core/base58.cpp
    external/bitcoin-core/bech32.cpp
    external/bitcoin-core/crypto/sha256.cpp
    external/bitcoin-core/crypto/sha256_sse4.cpp
    external/bitcoin-core/crypto/hex_base.cpp
    external/bitcoin-core/crypto/ripemd160.cpp
    external/bitcoin-core/util/strencodings.cpp
  
)

set(PUBLIC_HEADERS
    include/bitcoin_key_utils.h
)

set(BITCOIN_CORE_HEADERS
    external/bitcoin-core/base58.h
    external/bitcoin-core/bech32.h
    external/bitcoin-core/crypto/sha256.h
    external/bitcoin-core/crypto/ripemd160.h
    external/bitcoin-core/util/strencodings.h
    external/bitcoin-core/span.h
    external/bitcoin-core/util/string.h
    external/bitcoin-core/crypto/hex_base.h
    external/bitcoin-core/crypto/common.h
    external/bitcoin-core/compat/endian.h
    external/bitcoin-core/compat/byteswap.h
    external/bitcoin-core/attributes.h
)


# Create shared library target  
if(BUILD_SHARED)

  add_library(bitcoin_key_utils_shared SHARED ${LIB_SOURCES})

  set_target_properties(bitcoin_key_utils_shared PROPERTIES
      OUTPUT_NAME bitcoin_key_utils
      EXPORT_NAME shared
      VERSION ${PROJECT_VERSION}
      SOVERSION ${PROJECT_VERSION_MAJOR}  
  )

  target_include_directories(bitcoin_key_utils_shared
    PUBLIC
        "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>"
        "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/external/bitcoin-core>"
        "$<INSTALL_INTERFACE:include>"
  )
  
  target_sources(bitcoin_key_utils_shared
      PUBLIC
          FILE_SET public_headers
          TYPE HEADERS
          BASE_DIRS ${CMAKE_CURRENT_SOURCE_DIR}/include
          FILES ${PUBLIC_HEADERS}
      PUBLIC
          FILE_SET bitcoin_headers
         TYPE HEADERS
         BASE_DIRS ${CMAKE_CURRENT_SOURCE_DIR}/external/bitcoin-core
         FILES ${BITCOIN_CORE_HEADERS}
  )

    
    target_link_libraries(bitcoin_key_utils_shared PRIVATE secp256k1-wrapper)

    add_library(bitcoin_key_utils::shared ALIAS bitcoin_key_utils_shared)
    add_dependencies(bitcoin_key_utils_shared update_bitcoin_core)

endif()


# Create static library target  

if(BUILD_STATIC)

add_library(bitcoin_key_utils_static STATIC ${LIB_SOURCES})
set_target_properties(bitcoin_key_utils_static PROPERTIES
    OUTPUT_NAME bitcoin_key_utils
    EXPORT_NAME static
)
target_include_directories(bitcoin_key_utils_static
    PUBLIC
        "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>"
        "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/external/bitcoin-core>"
        "$<INSTALL_INTERFACE:include>"
)
target_sources(bitcoin_key_utils_static
    PUBLIC
        FILE_SET public_headers
        TYPE HEADERS
        BASE_DIRS ${CMAKE_CURRENT_SOURCE_DIR}/include
        FILES ${PUBLIC_HEADERS}
    PUBLIC
        FILE_SET bitcoin_headers
        TYPE HEADERS
        BASE_DIRS ${CMAKE_CURRENT_SOURCE_DIR}/external/bitcoin-core
        FILES ${BITCOIN_CORE_HEADERS}
)


    target_link_libraries(bitcoin_key_utils_static PRIVATE secp256k1-wrapper)

    add_library(bitcoin_key_utils::static ALIAS bitcoin_key_utils_static)
    add_dependencies(bitcoin_key_utils_static update_bitcoin_core)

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
    FILE_SET bitcoin_headers DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/bitcoin_core
)


install(
    EXPORT BitcoinKeyUtilsTargets
    FILE BitcoinKeyUtilsTargets.cmake
    NAMESPACE bitcoin_key_utils::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/bitcoin_key_utils
)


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
