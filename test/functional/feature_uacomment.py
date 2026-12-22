#!/usr/bin/env python3
# Copyright (c) 2017 The Bitcoin Core developers
# Copyright (c) 2017-2020 The Neurai developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Test the -uacomment option."""

from test_framework.test_framework import NeuraiTestFramework
from test_framework.util import assert_equal

class UacommentTest(NeuraiTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def run_test(self):
        self.log.info("test multiple -uacomment")
        base_subversion = self.nodes[0].getnetworkinfo()["subversion"]
        # Builds can add a label before the user-supplied comments.
        comments = base_subversion.split("(", 1)[1]
        assert_equal(comments.split("; ")[-1], "testnode0)/")

        self.restart_node(0, ["-uacomment=foo"])
        foo_subversion = self.nodes[0].getnetworkinfo()["subversion"]
        assert_equal(foo_subversion, base_subversion[:-2] + "; foo)/")

        self.log.info("test -uacomment max length")
        self.stop_node(0)
        # The user agent length depends on the client version and on the
        # optional build tag, so derive it from the running node: the extra
        # comment adds "; " plus 256 characters.
        expected = "Total length of network version string (%d) exceeds maximum length (256). Reduce the number or size of uacomments." % (len(base_subversion) + 2 + 256)
        self.assert_start_raises_init_error(0, ["-uacomment=" + 'a' * 256], expected)

        self.log.info("test -uacomment unsafe characters")
        for unsafe_char in ['/', ':', '(', ')']:
            expected = "User Agent comment (" + unsafe_char + ") contains unsafe characters"
            self.assert_start_raises_init_error(0, ["-uacomment=" + unsafe_char], expected)

if __name__ == '__main__':
    UacommentTest().main()
