#!/usr/bin/env python3
# Distributed under the MIT software license, see the accompanying file COPYING.
"""Rehearse Positronic independently of Seldon without changing a public network."""

from test_framework.test_framework import NeuraiTestFramework, SkipTest
from test_framework.util import assert_equal


class SeldonScheduleTest(NeuraiTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1

    def run_test(self):
        miner = self.nodes[0]
        if not any(line.startswith("getseldonstate ") for line in miner.help().splitlines()):
            raise SkipTest("Seldon verifier not compiled")
        # Independent boundaries. The Positronic aggregate excludes Seldon.
        self.restart_node(0, ["-forkheight=1", "-seldonheight=-1"])
        miner.generate(1)
        info = miner.getblockchaininfo()
        assert info["positronic"]["active_at_tip"] and info["positronic"]["unified"]
        assert_equal(info["seldon"]["activation_height"], None)
        assert_equal(info["positronic"]["heights"]["seldon_v1"], None)
        assert info["seldon"]["active_for_next_block"] is False
        self.restart_node(0, ["-forkheight=1", "-seldonheight=3"])
        miner.generate(1)
        info = miner.getblockchaininfo()
        assert_equal(info["positronic"]["activation_height"], 1)
        assert_equal(info["seldon"]["activation_height"], 3)
        assert info["seldon"]["active_at_tip"] is False
        assert info["seldon"]["active_for_next_block"] is True
        miner.generate(1)
        assert miner.getseldonstate()["active"]
        assert miner.getblockchaininfo()["seldon"]["active_at_tip"] is True


if __name__ == "__main__":
    SeldonScheduleTest().main()
