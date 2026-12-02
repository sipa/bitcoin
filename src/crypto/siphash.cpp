// Copyright (c) 2016-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/siphash.h>

#include <crypto/common.h>
#include <uint256.h>

#include <cassert>
#include <cstddef>
#include <span>

CSipHasher::CSipHasher(uint64_t k0, uint64_t k1) : m_state{k0, k1} {}

CSipHasher& CSipHasher::Write(uint64_t data)
{
    assert(m_count % 8 == 0);
    m_state.Compress2(data);
    m_count += 8;
    return *this;
}

CSipHasher& CSipHasher::Write(std::span<const unsigned char> data)
{
    SipHashState state{m_state.Copy()};
    uint64_t t{m_tmp};
    uint8_t c{m_count};

    while (data.size() > 0) {
        t |= uint64_t{data.front()} << (8 * (c % 8));
        c++;
        if ((c & 7) == 0) {
            state.Compress2(t);
            t = 0;
        }
        data = data.subspan(1);
    }

    m_state = state;
    m_count = c;
    m_tmp = t;

    return *this;
}

uint64_t CSipHasher::Finalize() const
{
    return m_state.Copy()
                  .Compress2(m_tmp | (uint64_t{m_count} << 56))
                  .Finalize4();
}

SipHasher13UJ& SipHasher13UJ::Write(uint64_t data) noexcept
{
    m_state.Compress1(data);
    return *this;
}

SipHasher13UJ& SipHasher13UJ::WriteJumbo(const uint256& hash) noexcept
{
    m_state.Compress1Jumbo(hash);
    return *this;
}

uint64_t SipHasher13UJ::Finalize() const noexcept
{
    return m_state.Copy().Finalize3U();
}

uint64_t SipHash13::operator()(std::span<const unsigned char> data) const noexcept
{
    SipHashState state{m_state.Copy()};
    // The last block consists of the up to 7 bytes that do not fill a block, and the low 8 bits
    // of the input size as its top byte.
    uint64_t last{uint64_t{uint8_t(data.size())} << 56};
    while (data.size() >= 8) {
        state.Compress1(ReadLE64(data.data()));
        data = data.subspan(8);
    }
    for (size_t i = 0; i < data.size(); ++i) {
        last |= uint64_t{data[i]} << (8 * i);
    }
    return state.Compress1(last).Finalize3();
}

uint64_t PresaltedSipHasher::operator()(const uint256& val) const noexcept
{
    return m_state.Copy()
                  .Compress2(val.GetUint64(0))
                  .Compress2(val.GetUint64(1))
                  .Compress2(val.GetUint64(2))
                  .Compress2(val.GetUint64(3))
                  .Compress2(uint64_t{32} << 56)
                  .Finalize4();
}

uint64_t PresaltedSipHasher::operator()(const uint256& val, uint32_t extra) const noexcept
{
    return m_state.Copy()
                  .Compress2(val.GetUint64(0))
                  .Compress2(val.GetUint64(1))
                  .Compress2(val.GetUint64(2))
                  .Compress2(val.GetUint64(3))
                  .Compress2((uint64_t{36} << 56) | extra)
                  .Finalize4();
}
