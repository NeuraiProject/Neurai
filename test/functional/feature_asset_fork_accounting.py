#!/usr/bin/env python3
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/licenses/MIT.

"""Check balances and ownership on both sides of the unified regtest fork."""

from test_framework.test_framework import NeuraiTestFramework
from test_framework.util import assert_equal, sync_blocks, wait_until

H = 500
ASSET = "FORKBALANCE"
OWNER = ASSET + "!"


class AssetForkAccountingTest(NeuraiTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [["-forkheight=%d" % H, "-assetindex=%d" % flag] for flag in (1, 0)]

    def check_balances(self, tip, received, *, pending=False):
        snapshots = []
        for node in self.nodes:
            assert_equal(node.getbestblockhash(), tip)
            assert_equal(node.getassetdata(ASSET)["amount"], 100)
            snapshots.append(node.gettxoutsetinfo()["hash_serialized_2"])
        assert_equal(*snapshots)
        indexed = self.nodes[0]
        balances = indexed.listaddressesbyasset(ASSET)
        owners = indexed.listaddressesbyasset(OWNER)
        assert_equal(sum(balances.values()), 100)
        assert_equal(sum(owners.values()), 1)
        assert_equal(balances.get(self.holder, 0), received)
        assert_equal(owners.get(self.holder, 0), int(received != 0))
        if pending:
            # Disconnected transfers can be back in the mempool. A wallet
            # reserves those inputs even with a minimum depth of one.
            return
        sender, recipient = (node.listmyassets(ASSET + "*", False, 100, 0, 1)
                             for node in self.nodes)
        assert_equal(sender.get(ASSET, 0), 100 - received)
        assert_equal(recipient.get(ASSET, 0), received)
        assert_equal(sender.get(OWNER, 0), int(received == 0))
        assert_equal(recipient.get(OWNER, 0), int(received != 0))

    def run_test(self):
        sender, recipient = self.nodes
        self.holder = recipient.getnewaddress()
        sender.generate(H - 2)
        sync_blocks(self.nodes)
        sender.issue(ASSET, 100)
        before = sender.generate(1)[0]
        sync_blocks(self.nodes)
        self.check_balances(before, 0)

        # Both inputs were created under the old rules. Include both ordinary
        # transfers in the first block with the new marker.
        transfers = [sender.transfer(name, quantity, self.holder)[0]
                     for name, quantity in ((ASSET, 25), (OWNER, 1))]
        after = sender.generate(1)[0]
        sync_blocks(self.nodes)
        assert_equal(sender.getblockcount(), H)
        for txid in transfers:
            assert txid in sender.getblock(after)["tx"]
        self.check_balances(after, 25)

        for node in self.nodes:
            node.invalidateblock(after)
        self.check_balances(before, 0, pending=True)
        for node in self.nodes:
            node.reconsiderblock(after)
        self.check_balances(after, 25)

        for i, node in enumerate(self.nodes):
            self.restart_node(i, self.extra_args[i] + ["-reindex"])
            wait_until(lambda: node.getblockcount() == H, timeout=60,
                       err_msg="reindex did not reach the fork block")
            assert node.verifychain(4, 10)
        self.check_balances(after, 25)


if __name__ == "__main__":
    AssetForkAccountingTest().main()
