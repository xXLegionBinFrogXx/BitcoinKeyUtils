#include <doctest/doctest.h>
#include "bitcoin_key_utils.h"

#include <cstdint>
#include <string>
#include <type_traits>
#include <vector>

TEST_CASE("SecretBytes and SecretString are move-only") {
    using namespace BitcoinKeyUtils;
    static_assert(!std::is_copy_constructible_v<SecretBytes>);
    static_assert(!std::is_copy_assignable_v<SecretBytes>);
    static_assert(std::is_move_constructible_v<SecretBytes>);
    static_assert(std::is_move_assignable_v<SecretBytes>);
    static_assert(!std::is_copy_constructible_v<SecretString>);
    static_assert(!std::is_copy_assignable_v<SecretString>);
    static_assert(std::is_move_constructible_v<SecretString>);
    static_assert(std::is_move_assignable_v<SecretString>);
}

TEST_CASE("SecretBytes move transfers contents, source is empty") {
    using namespace BitcoinKeyUtils;
    const std::vector<uint8_t> raw{0x01, 0x02, 0x03, 0x04};
    SecretBytes src{std::span<const uint8_t>(raw)};
    REQUIRE_EQ(src.size(), 4);
    SecretBytes dst = std::move(src);
    CHECK(src.empty());
    CHECK_EQ(dst.size(), 4);
    CHECK(dst == std::span<const uint8_t>(raw));
}

TEST_CASE("SecretString move transfers contents, source is empty") {
    using namespace BitcoinKeyUtils;
    SecretString src{std::string("L1VUUocWhhKU2cFaHw9JLjzpCbnMwPRmf3FvmCFb3TZhHEiBkmQf")};
    REQUIRE_FALSE(src.empty());
    SecretString dst = std::move(src);
    CHECK(src.empty());
    CHECK_EQ(dst, "L1VUUocWhhKU2cFaHw9JLjzpCbnMwPRmf3FvmCFb3TZhHEiBkmQf");
}

namespace BitcoinKeyUtils {
void test_wipe(SecretBytes& b) noexcept;
void test_wipe(SecretString& s) noexcept;
}

TEST_CASE("SecretBytes wipe zeros data()..size() (white-box)") {
    using namespace BitcoinKeyUtils;
    // Observe wipe on a live buffer. Checking after the destructor would
    // be use-after-free (the allocator has already released the block).
    const std::vector<uint8_t> raw(32, 0xAB);
    SecretBytes buf{std::span<const uint8_t>(raw)};
    uint8_t* p = buf.data();
    const size_t n = buf.size();
    REQUIRE_EQ(n, 32);
    REQUIRE_EQ(p[0], 0xAB);
    test_wipe(buf);
    size_t nonzero = 0;
    for (size_t i = 0; i < n; ++i) {
        if (p[i] != 0) ++nonzero;
    }
    CHECK_EQ(nonzero, 0);
}

TEST_CASE("SecretString wipe zeros data()..size() (white-box)") {
    using namespace BitcoinKeyUtils;
    const char payload[] = "wipe-me-secret-string-past-sso-xxxxxxxx";
    SecretString buf{std::string(payload)};
    char* p = const_cast<char*>(buf.data());
    const size_t n = buf.size();
    REQUIRE_EQ(n, sizeof(payload) - 1);
    REQUIRE_EQ(p[0], 'w');
    test_wipe(buf);
    size_t nonzero = 0;
    for (size_t i = 0; i < n; ++i) {
        if (p[i] != 0) ++nonzero;
    }
    CHECK_EQ(nonzero, 0);
}
