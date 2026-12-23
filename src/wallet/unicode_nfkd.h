// Copyright (c) 2026 The Neurai developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef NEURAI_WALLET_UNICODE_NFKD_H
#define NEURAI_WALLET_UNICODE_NFKD_H

#include "support/allocators/secure.h"

/** Unicode NFKD form of a UTF-8 text: the same text gives the same bytes
 *  however it was typed ("ñ" as one character or as "n" plus a tilde).
 *  Returns false, with an empty result, if the text is not valid UTF-8.
 *  Every intermediate copy stays in secure memory. */
bool NormalizeNFKD(const SecureString& text, SecureString& result);

#endif // NEURAI_WALLET_UNICODE_NFKD_H
