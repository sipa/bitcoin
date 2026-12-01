// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_COMPAT_PREFETCH_H
#define BITCOIN_COMPAT_PREFETCH_H

#include <attributes.h>

// Hints for the CPU that memory will be accessed soon, so that it can start loading it into its
// cache. They do not change what a program computes, and do nothing with compilers that cannot
// express them.
//
// A hint helps when code is about to access several places in memory that are likely not in the
// cache, and the CPU cannot overlap those accesses by itself, for example because each one is
// followed by work that depends on what was loaded. It costs a little when the memory is in the
// cache already.

#if defined(__has_builtin)
#  if __has_builtin(__builtin_prefetch)
#    define BITCOIN_HAVE_BUILTIN_PREFETCH
#  endif
#endif

/** Hint that the memory at addr will be read soon. An invalid address is allowed, and ignored. */
ALWAYS_INLINE void PrefetchRead(const void* addr) noexcept
{
#ifdef BITCOIN_HAVE_BUILTIN_PREFETCH
    __builtin_prefetch(addr, /*rw=*/0);
#else
    (void)addr;
#endif
}

/** Hint that the memory at addr will be written soon. An invalid address is allowed, and ignored. */
ALWAYS_INLINE void PrefetchWrite(const void* addr) noexcept
{
#ifdef BITCOIN_HAVE_BUILTIN_PREFETCH
    __builtin_prefetch(addr, /*rw=*/1);
#else
    (void)addr;
#endif
}

#endif // BITCOIN_COMPAT_PREFETCH_H
