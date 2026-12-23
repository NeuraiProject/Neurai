// Copyright (c) 2026 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "wallet/unicode_nfkd.h"

#include "wallet/unicode_nfkd_data.h"

#include <boost/locale/utf.hpp>

#include <algorithm>
#include <iterator>
#include <vector>

namespace {

uint8_t CombiningClass(uint32_t c)
{
    const auto range = std::lower_bound(std::begin(COMBINING_CLASSES), std::end(COMBINING_CLASSES), c,
        [](const CombiningRange& entry, uint32_t value) { return entry.last < value; });
    return range != std::end(COMBINING_CLASSES) && c >= range->first ? range->value : 0;
}

} // namespace

bool NormalizeNFKD(const SecureString& text, SecureString& result)
{
    using namespace boost::locale::utf;
    using Utf8 = utf_traits<char>;

    result.clear();
    std::vector<uint32_t, secure_allocator<uint32_t>> decomposed;
    for (auto pos = text.begin(); pos != text.end();) {
        const code_point c = Utf8::decode(pos, text.end());
        if (c == illegal || c == incomplete) return false;
        // Hangul syllables: leading, vowel and optional trailing Jamo (19 x 21 x 28)
        if (c >= 0xac00 && c <= 0xd7a3) {
            const uint32_t index = c - 0xac00;
            decomposed.push_back(0x1100 + index / 588);
            decomposed.push_back(0x1161 + index / 28 % 21);
            if (index % 28) decomposed.push_back(0x11a7 + index % 28);
            continue;
        }
        const auto mapping = std::lower_bound(std::begin(NFKD_MAPPINGS), std::end(NFKD_MAPPINGS), c,
            [](const NfkdMapping& entry, uint32_t value) { return entry.from < value; });
        if (mapping != std::end(NFKD_MAPPINGS) && mapping->from == c) {
            decomposed.insert(decomposed.end(), NFKD_DATA + mapping->offset, NFKD_DATA + mapping->offset + mapping->length);
        } else {
            decomposed.push_back(c);
        }
    }

    // Canonical ordering: each run of combining marks is sorted by class,
    // keeping the order of the marks of the same class.
    for (auto it = decomposed.begin(); it != decomposed.end();) {
        if (!CombiningClass(*it)) {
            ++it;
            continue;
        }
        const auto end = std::find_if(it, decomposed.end(), [](uint32_t c) { return !CombiningClass(c); });
        // Insertion sort: std::stable_sort would copy to ordinary memory.
        for (auto next = it + 1; next < end; ++next) {
            for (auto mark = next; mark > it && CombiningClass(*(mark - 1)) > CombiningClass(*mark); --mark) {
                std::iter_swap(mark - 1, mark);
            }
        }
        it = end;
    }

    for (const uint32_t c : decomposed) Utf8::encode(c, std::back_inserter(result));
    return true;
}
