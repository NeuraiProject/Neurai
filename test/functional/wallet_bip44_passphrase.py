#!/usr/bin/env python3
# Copyright (c) 2026 The Neurai developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""BIP39 passphrases with accents and other special characters.

BIP39 uses the NFKD form of the passphrase, so it opens the same wallet
however it was typed and in any BIP39 software. Earlier versions of the node
used the bytes as typed: -mnemonicpassphraselegacy restores their wallets.
"""

import hashlib
import os
import re
import unicodedata

from test_framework.test_framework import NeuraiTestFramework
from test_framework.util import assert_equal

WORDS = 'climb imitate repair vacant moral analyst barely night enemy fault report funny'
COMPOSED = 'Contrase\u00f1a 1\u00ba \uac01'
NFKD = 'Contrasen\u0303a 1o \u1100\u1161\u11a8'


def bip39_seed(passphrase):
    return hashlib.pbkdf2_hmac('sha512', WORDS.encode(), b'mnemonic' + os.fsencode(passphrase), 2048).hex()


class Bip44PassphraseTest(NeuraiTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.wallets = 0

    def open_wallet(self, *args, name=None):
        """Start the node on a new wallet (or on `name`); return its name, master key, seed and whether the dump warns."""
        if name is None:
            self.wallets += 1
            name = 'w%d.dat' % self.wallets
        self.stop_node(0)
        self.start_node(0, extra_args=['-wallet=' + name, '-keypool=1', *args])
        node = self.nodes[0]
        path = os.path.join(self.options.tmpdir, 'dump%d.txt' % self.wallets)
        if os.path.exists(path):
            os.remove(path)
        node.dumpwallet(path)
        with open(path, 'rb') as f:
            dump = f.read()
        seed = re.search(rb'# HD seed: ([0-9a-f]+)', dump).group(1).decode()
        master = node.getmasterkeyinfo()['bip32_root_private']
        return name, master, seed, b'# mnemonic passphrase warning: ' in dump

    def run_test(self):
        assert_equal(unicodedata.normalize('NFKD', COMPOSED), NFKD)
        words = '-mnemonic=' + WORDS
        legacy = '-mnemonicpassphraselegacy'

        self.log.info("Every spelling of the passphrase opens the BIP39 wallet")
        masters = set()
        for typed in (COMPOSED, unicodedata.normalize('NFD', COMPOSED), NFKD):
            _, master, seed, warned = self.open_wallet(words, '-mnemonicpassphrase=' + typed)
            assert_equal(seed, bip39_seed(NFKD))
            assert not warned
            assert_equal(self.nodes[0].getmywords(), {'word_list': WORDS, 'passphrase': NFKD})
            masters.add(master)
        assert_equal(len(masters), 1)

        self.log.info("The legacy option restores the wallet of an earlier version")
        name, master, seed, warned = self.open_wallet(words, '-mnemonicpassphrase=' + COMPOSED, legacy)
        assert_equal(seed, bip39_seed(COMPOSED))
        assert master not in masters
        assert warned
        info = self.nodes[0].getmywords()
        assert_equal((info['word_list'], info['passphrase']), (WORDS, COMPOSED))
        assert legacy in info['warning']
        # The wallet file keeps its seed: the option is not needed again, and
        # adding it to a standard wallet changes nothing.
        assert_equal(self.open_wallet(name=name), (name, master, seed, True))
        name, master, seed, _ = self.open_wallet(words, '-mnemonicpassphrase=' + COMPOSED)
        assert_equal(self.open_wallet(legacy, name=name), (name, master, seed, False))

        self.log.info("An encrypted legacy wallet still unlocks")
        name, master, seed, _ = self.open_wallet(words, '-mnemonicpassphrase=' + COMPOSED, legacy)
        self.nodes[0].encryptwallet('synthetic')
        self.nodes[0].wait_until_stopped()
        self.nodes[0].running = False
        self.start_node(0, extra_args=['-wallet=' + name, '-keypool=1'])
        self.nodes[0].walletpassphrase('synthetic', 60)
        assert_equal(self.nodes[0].getmasterkeyinfo()['bip32_root_private'], master)
        assert legacy in self.nodes[0].getmywords()['warning']

        self.log.info("New wallets always follow BIP39")
        self.open_wallet('-mnemonicpassphrase=' + COMPOSED, legacy)
        info = self.nodes[0].getmywords()
        assert_equal(info['passphrase'], NFKD)
        assert 'warning' not in info

        self.log.info("Without special characters the option makes no difference")
        plain = [self.open_wallet(words, '-mnemonicpassphrase= Test 0', *extra)[1:] for extra in ([], [legacy])]
        assert_equal(plain[0], plain[1])
        assert_equal(plain[0][1:], (bip39_seed(' Test 0'), False))

        self.log.info("A passphrase that is not UTF-8 is refused, except to restore an earlier wallet")
        latin1 = 'Contrase\udcf1a'  # byte 0xf1
        self.stop_node(0)
        for _ in range(2):
            self.assert_start_raises_init_error(
                0, ['-wallet=invalid.dat', words, '-mnemonicpassphrase=' + latin1],
                "The passphrase of the recovery words is not valid UTF-8 text.")
        self.start_node(0)
        _, _, seed, warned = self.open_wallet(words, '-mnemonicpassphrase=' + latin1, legacy)
        assert_equal(seed, bip39_seed(latin1))
        assert warned


if __name__ == '__main__':
    Bip44PassphraseTest().main()
