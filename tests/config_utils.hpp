#pragma once

#include <algorithm>
#include <catch2/catch_test_macros.hpp>
#include <cstddef>
#include <span>

// Checks that a config just loaded from `dump` came out exactly as it was stored: loading must
// never dirty a config or change what it serializes to, even where the loader reinterprets a stored
// value (such as a timestamp that an old client wrote in milliseconds).
template <typename Config>
void check_loaded_clean(const Config& conf, std::span<const std::byte> dump) {
    CHECK_FALSE(conf.needs_push());
    CHECK_FALSE(conf.needs_dump());
    CHECK(std::ranges::equal(conf.make_dump(), dump));
}
