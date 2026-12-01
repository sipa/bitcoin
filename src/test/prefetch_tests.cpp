// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <compat/prefetch.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <cstdint>
#include <vector>

BOOST_AUTO_TEST_SUITE(prefetch_tests)

BOOST_AUTO_TEST_CASE(prefetch_has_no_effect)
{
    // Prefetching does not change the memory it is asked for, and does not need that memory to
    // be accessible.
    constexpr uint64_t VALUE{0x0123456789abcdef};
    std::vector<uint64_t> data(1000, VALUE);
    for (const uint64_t& value : data) {
        PrefetchRead(&value);
        PrefetchWrite(&value);
    }
    PrefetchRead(data.data() + data.size());
    PrefetchWrite(data.data() + data.size());
    PrefetchRead(nullptr);
    PrefetchWrite(nullptr);
    BOOST_CHECK(std::ranges::all_of(data, [](uint64_t value) { return value == VALUE; }));
}

BOOST_AUTO_TEST_SUITE_END()
