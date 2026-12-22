#!/usr/bin/env python3
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/licenses/MIT.

"""Recover a receiving address after an abrupt stop during the fork transition."""

import time

from test_framework.test_framework import NeuraiTestFramework
from test_framework.util import assert_equal, connect_nodes_bi, sync_blocks, sync_mempools


class WalletForkKeypoolTest(NeuraiTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [["-forkheight=500"], ["-forkheight=500", "-addresstype=legacy"]]

    def run_test(self):
        miner, receiver = self.nodes
        miner.generate(499)
        sync_blocks(self.nodes)
        start = time.monotonic()
        address = receiver.getnewaddress("", "ecdsa")
        elapsed = time.monotonic() - start

        # Stop just this disposable regtest node without a normal wallet flush.
        receiver.process.kill()
        receiver.process.wait(timeout=60)
        receiver.running = False
        receiver.process = None
        receiver.rpc_connected = False
        self.log.info("First receiving address at H-1 took %.3f s", elapsed)

        self.start_node(1, self.extra_args[1])
        connect_nodes_bi(self.nodes, 0, 1)
        sync_blocks(self.nodes)
        assert receiver.validateaddress(address)["ismine"]
        assert receiver.getnewaddress("", "ecdsa") != address
        payment = miner.sendtoaddress(address, 2)
        block = miner.generate(1)[0]
        sync_blocks(self.nodes)
        assert payment in miner.getblock(block)["tx"]
        assert_equal(receiver.getreceivedbyaddress(address), 2)

        # The receiver has no other funds. Spending proves the recovered
        # metadata is enough to sign for the previously returned address.
        spend = receiver.sendtoaddress(miner.getnewaddress(), 1)
        sync_mempools(self.nodes)
        assert spend in miner.getblock(miner.generate(1)[0])["tx"]


if __name__ == "__main__":
    WalletForkKeypoolTest().main()
