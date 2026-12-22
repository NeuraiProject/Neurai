#!/usr/bin/env python3
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/licenses/MIT.

"""Check the public Seldon verifier at a unified, regtest-only fork."""

import os
from decimal import Decimal

from test_framework.test_framework import NeuraiTestFramework, SkipTest
from test_framework.util import assert_equal, connect_nodes_bi, wait_until

H = 500
PROFILE = "f73c7cb9dd489949ec009b174446a114ef0baae13654684758b68378dbef5976"


class SeldonForkTest(NeuraiTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [["-forkheight=%d" % H], ["-forkheight=%d" % H, "-addressindex", "-disablewallet"]]

    def check_tip(self, node, height):
        status = node.getblockchaininfo()["positronic"]
        assert_equal(status["unified"], True)
        assert_equal(status["activation_height"], H)
        assert_equal(len(status["heights"]), 21)
        assert_equal(set(status["heights"].values()), {H})
        assert_equal(status["heights"]["seldon_v1"], H)
        assert_equal(status["active_at_tip"], height >= H)
        assert_equal(status["active_for_next_block"], height + 1 >= H)
        pool = node.getseldonstate(PROFILE)
        assert_equal(pool["height"], height)
        assert_equal(pool["blockhash"], node.getbestblockhash())
        assert_equal(pool["active"], height >= H)
        assert_equal(pool["balance"], pool["deposited"], "100000000" if height >= H else "0")
        assert_equal(pool["outflow"], "0")
        assert_equal(pool["leaves"], int(height >= H))
        assert_equal(pool["spent"], 0)
        return pool

    def run_test(self):
        miner, indexed = self.nodes
        if not any(line.startswith("getseldonstate ") for line in miner.help().splitlines()):
            if os.environ.get("NEURAI_REQUIRE_SELDON") == "1":
                raise AssertionError("Release build missing the Seldon verifier")
            raise SkipTest("Seldon verifier not compiled")
        self.extra_args[0].append("-seldonwallet=1")
        self.restart_node(0, self.extra_args[0])
        connect_nodes_bi(self.nodes, 0, 1)
        miner.generate(H - 2)
        address = miner.getnewaddress("", "legacy")
        txid = miner.sendtoaddress(address, Decimal("1.1"))
        miner.generate(1)
        self.sync_all()
        coin = next(u for u in miner.listunspent() if u["txid"] == txid and u["address"] == address)
        first_address = miner.getnewprivateaddress()
        deposit = miner.privatedeposit(txid, coin["vout"], 100000000, 10000000)
        self.sync_all()
        assert deposit in miner.getrawmempool()
        assert deposit in indexed.getrawmempool()
        for node in self.nodes:
            self.check_tip(node, H - 1)
        first = miner.generate(1)[0]
        assert deposit in miner.getblock(first)["tx"]
        self.sync_all()
        assert_equal(self.check_tip(miner, H), self.check_tip(indexed, H))
        miner.generate(1)
        self.sync_all()
        expected = self.check_tip(miner, H + 1)
        assert_equal(self.check_tip(indexed, H + 1), expected)
        indexed.invalidateblock(first)
        self.check_tip(indexed, H - 1)
        indexed.reconsiderblock(first)
        assert_equal(self.check_tip(indexed, H + 1), expected)
        self.restart_node(0, self.extra_args[0])
        assert_equal(self.check_tip(miner, H + 1), expected)
        self.restart_node(1, self.extra_args[1] + ["-reindex"])
        wait_until(lambda: indexed.getblockcount() == H + 1, err_msg="Seldon reindex", timeout=120)
        assert_equal(self.check_tip(indexed, H + 1), expected)

        connect_nodes_bi(self.nodes, 0, 1)
        assert_equal(miner.getprivatebalance()["confirmed"], "100000000")
        second_address = miner.getnewprivateaddress()
        fee = 10000000

        def confirm(txid, balance, leaves, spent):
            block = miner.generate(1)[0]
            assert txid in miner.getblock(block)["tx"]
            self.sync_all()
            pool = miner.getseldonstate(PROFILE)
            assert_equal(indexed.getseldonstate(PROFILE), pool)
            assert_equal(pool["blockhash"], block)
            assert_equal(pool["deposited"], "100000000")
            assert_equal(pool["outflow"], str(100000000 - balance))
            assert_equal(pool["leaves"], leaves)
            assert_equal(pool["spent"], spent)
            assert_equal(pool["balance"], miner.getprivatebalance()["confirmed"], str(balance))

        # One note splits into two. Join them, send an exact note to a
        # second account, then withdraw the remaining balance including fee.
        confirm(miner.privatesend(30000000, fee, first_address), 90000000, 3, 1)
        confirm(miner.privatesend(80000000, fee, first_address), 80000000, 4, 3)
        confirm(miner.privatesend(70000000, fee, second_address), 70000000, 5, 4)
        destination = miner.getnewaddress("", "legacy")
        confirm(miner.privatewithdraw(60000000, fee, destination, 1), 0, 5, 5)
        assert_equal(miner.getreceivedbyaddress(destination), Decimal("0.6"))
        assert_equal(miner.rescanprivatewallet("start")["confirmed"], "0")


if __name__ == "__main__":
    SeldonForkTest().main()
