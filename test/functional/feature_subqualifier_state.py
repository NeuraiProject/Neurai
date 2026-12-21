#!/usr/bin/env python3
# Copyright (c) The Neurai developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Compare tag views, legacy undo, candidate heights and the issuance cutoff."""

from decimal import Decimal

from feature_raw_restricted_assets import get_tx_issue_qualifier_hex, get_tx_tag_address_hex, get_tx_transfer_hex
from feature_unified_fork_boundary import UnifiedForkBoundaryTest
from test_framework.messages import CTransaction, from_hex
from test_framework.util import (
    assert_equal, assert_raises_rpc_error, connect_nodes_bi, sync_blocks, sync_mempools,
)

ROOT = "#KYC"
CHILD = "#KYC/#SUB"
NEW = "#KYC/#NEW"
H = 470
FAILED = "bad-txns-null-verifier-address-failed-verification"
RETIRED = "bad-txns-null-data-retired-subqualifier"
ABSENT = "bad-txns-null-data-removing-qualifier-when-not-assigned"
POLICY = "nonstandard-inherited-qualifier-removal"


class SubqualifierStateTest(UnifiedForkBoundaryTest):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 4

    def add_options(self, parser):
        parser.add_option("--unified", action="store_true", default=False)
        parser.add_option("--swap-index", action="store_true", default=False)

    def setup_network(self):
        flag = "-forkheight" if self.options.unified else "-qualifierremoveexactheight"
        self.indexed = [int(bool(i % 2) != self.options.swap_index) for i in range(4)]
        self.extra_args = [["%s=%d" % (flag, H), "-assetindex=%d" % i, "-par=1"] for i in self.indexed]
        self.setup_nodes()
        connect_nodes_bi(self.nodes, 0, 1)
        self.node = self.nodes[0]
        self.live = self.nodes[:2]
        self.extra_nonce = 0

    def mine(self, count=1):
        sync_mempools(self.live)
        tip = self.node.generate(count)[-1]
        sync_blocks(self.live)
        assert_equal(self.node.gettxoutsetinfo()["bestblock"], tip)
        return tip

    def effective(self, address, name, value):
        for node in self.live:
            assert_equal(node.checkaddresstag(address, name), value)

    def exact(self, address, tags):
        for i, node in enumerate(self.live):
            assert_equal(node.getbestblockhash(), self.node.getbestblockhash())
            assert_equal(sorted(node.listtagsforaddress(address)), sorted(tags))
            if self.indexed[i]:
                for tag in {ROOT, CHILD} | set(tags):
                    assert_equal(address in node.listaddressesfortag(tag), tag in tags)

    def removal(self, name, address):
        return get_tx_tag_address_hex(self.node, "untag", name, [address], self.node.getnewaddress())

    def denied(self, raw, reason, block=True):
        for node in self.live:
            result = node.testmempoolaccept([raw])[0]
            assert not result["allowed"] and reason in result["reject-reason"], result
        if block:
            self.assert_block_rejected([from_hex(CTransaction(), raw)], reason)

    def submit_txs(self, *raw):
        block = self.build_block([from_hex(CTransaction(), x) for x in raw])
        assert_equal(self.submit(block), None)
        sync_blocks(self.live)
        return self.node.getbestblockhash()

    def undo(self, block):
        for node in self.live:
            node.invalidateblock(block)
        sync_blocks(self.live)

    def prepare_assets(self):
        n = self.node
        self.mine(432)
        self.owner = n.getnewaddress()
        n.issue("TOK")
        n.issue("PERMITS")
        n.issue("FRESH")
        n.sendtoaddress(self.nodes[2].getnewaddress(), 5)
        self.mine()
        n.issuequalifierasset(ROOT)
        self.mine()
        n.issuequalifierasset(CHILD)
        self.mine()
        n.addtagtoaddress(ROOT, self.owner)
        self.mine()
        n.issuerestrictedasset("$TOK", 100, "KYC", self.owner)
        n.issuerestrictedasset("$PERMITS", 100, "KYC", self.owner)
        n.issuerestrictedasset("$FRESH", 100, "KYC", self.owner)
        self.mine()
        # Start the two write schedules at a common, persisted checkpoint.
        self.exact(self.owner, {ROOT})
        for node in self.live:
            assert_equal(node.getblockchaininfo()["positronic"]["heights"]["qualifier_remove_exact"], H)
            assert "effective" in node.help("checkaddresstag")
            assert "directly assigned" in node.help("removetagfromaddress")

    def test_flush_schedules(self):
        n = self.node
        for flush in [False, True]:
            target = n.getnewaddress()
            n.addtagtoaddress(CHILD, target)
            self.mine()
            self.effective(target, ROOT, True)
            if flush:
                self.exact(target, {CHILD})
            n.removetagfromaddress(CHILD, target)
            self.mine()
            self.effective(target, ROOT, False)
            self.effective(target, CHILD, False)
            raw = get_tx_transfer_hex(n, target, "$TOK", 100)
            self.denied(raw, FAILED)
            self.exact(target, set())
            self.mine()

        both = n.getnewaddress()
        n.addtagtoaddress(ROOT, both)
        self.mine()
        n.addtagtoaddress(CHILD, both)
        self.mine()
        self.exact(both, {ROOT, CHILD})
        n.removetagfromaddress(ROOT, both)
        removed = self.mine()
        self.effective(both, ROOT, True)
        self.exact(both, {CHILD})
        self.undo(removed)
        self.exact(both, {ROOT, CHILD})
        for node in self.live:
            node.reconsiderblock(removed)
        sync_blocks(self.live)
        self.effective(both, ROOT, True)
        # A transfer and removal in one block both see the parent. Undo
        # and repeat in reverse order with the same signed transactions.
        payment = get_tx_transfer_hex(n, both, "$TOK", 100)
        pay = n.sendrawtransaction(payment)
        remove = self.removal(CHILD, both)
        assert_equal(n.testmempoolaccept([remove])[0]["allowed"], True)
        tip = self.submit_txs(remove, payment)
        self.effective(both, ROOT, False)
        self.undo(tip)
        self.effective(both, ROOT, True)
        tip = self.submit_txs(payment, remove)
        self.undo(tip)
        self.submit_txs(remove)
        for node in self.live:
            assert pay not in node.getrawmempool()
        self.exact(both, set())
        n.getblocktemplate({"rules": ["segwit"]})

    def test_changed_pairs(self):
        n = self.node
        target = n.getnewaddress()

        def pending_add(tag):
            raw = get_tx_tag_address_hex(n, "tag", tag, [target], n.getnewaddress())
            parent = n.sendrawtransaction(raw)
            change = max(n.decoderawtransaction(raw)["vout"], key=lambda out: out["value"])
            child = n.createrawtransaction([{"txid": parent, "vout": change["n"]}],
                                           {n.getnewaddress(): change["value"] - Decimal("0.01")})
            return raw, parent, n.sendrawtransaction(n.signrawtransaction(child)["hex"])

        # Each grant spends independent inputs. Connecting the child's grant
        # makes the pending root grant redundant, including its descendants.
        root_raw, root_id, stale = pending_add(ROOT)
        child_raw, child_id, keep = pending_add(CHILD)
        sync_mempools(self.live)
        assert_equal(set(n.getrawmempool()), {root_id, stale, child_id, keep})
        self.submit_txs(child_raw)
        for node in self.live:
            assert_equal(set(node.getrawmempool()), {keep})
        self.denied(root_raw, "bad-txns-null-data-add-qualifier-when-already-assigned")
        template = n.getblocktemplate({"rules": ["segwit"]})
        assert keep in [tx["txid"] for tx in template["transactions"]]
        n.abandontransaction(root_id)
        self.mine()
        n.removetagfromaddress(CHILD, target)
        self.mine()
        self.effective(target, ROOT, False)
        for peer in self.live:
            assert_equal(peer.sendrawtransaction(root_raw), root_id)
        self.mine()
        self.exact(target, {ROOT})

    def test_legacy_undo(self):
        n = self.node
        target = self.legacy = n.getnewaddress()
        n.addtagtoaddress(CHILD, target)
        self.mine()
        self.exact(target, {CHILD})
        assert_raises_rpc_error(-32600, "directly assigned", n.removetagfromaddress, ROOT, target)
        removal = self.removal(ROOT, target)
        self.denied(removal, POLICY, block=False)
        self.mine(H-2-n.getblockcount())
        # The branch control never sees the legacy removal.
        connect_nodes_bi(self.nodes, 0, 2)
        sync_blocks(self.nodes[:3])
        self.stop_node(2)
        tip = self.submit_txs(removal)
        assert_equal(n.getblockcount(), H-1)
        self.exact(target, {CHILD})
        for node in self.live:
            assert node.verifychain(4, 8)
        self.restart_node(1, self.extra_args[1])
        connect_nodes_bi(self.nodes, 0, 1)
        self.exact(target, {CHILD})
        self.undo(tip)
        self.exact(target, {CHILD})
        self.denied(removal, POLICY, block=False)
        for node in self.live:
            node.reconsiderblock(tip)
        sync_blocks(self.live)
        self.undo(tip)
        self.exact(target, {CHILD})
        for node in self.live:
            assert_equal(node.getrawmempool(), [])

        # A disconnected wallet transaction retains its inputs until abandoned.
        n.abandontransaction(n.decoderawtransaction(removal)["txid"])

    def test_boundary(self):
        n = self.node
        target = self.legacy
        # Give the branch control an issuance at H-1. It will switch to the
        # longer branch with a different issuance of the same name at H.
        self.start_node(2, self.extra_args[2])
        branch = self.nodes[2]
        raw = get_tx_issue_qualifier_hex(n, branch.getnewaddress(), NEW, root_change_address=n.getnewaddress())
        block = self.build_block([from_hex(CTransaction(), raw)])
        assert_equal(branch.submitblock(block.serialize(with_witness=True).hex()), None)
        assert_equal(branch.listassets(NEW, True)[NEW]["block_height"], H-1)
        assert_raises_rpc_error(-32600, RETIRED, branch.addtagtoaddress, NEW, target)
        self.stop_node(2)
        assert_equal(n.listassets(NEW), [])

        # No assignments change in the block which makes H the next candidate.
        payment = get_tx_transfer_hex(n, target, "$PERMITS", 100)
        txid = n.sendrawtransaction(payment)
        removing = self.removal(CHILD, target)
        removeid = n.sendrawtransaction(removing)
        control = n.sendtoaddress(n.getnewaddress(), 1)
        sync_mempools(self.live)
        before = self.submit_txs()
        assert_equal(n.getblockcount(), H-1)
        for node in self.live:
            assert_equal(set(node.getrawmempool()), {control})
        self.effective(target, ROOT, True)  # tip view
        n.getblocktemplate({"rules": ["segwit"]})
        if not self.options.unified:
            self.denied(payment, FAILED)
            self.denied(removing, RETIRED)
        self.undo(before)
        self.effective(target, CHILD, True)
        # Peers may remember the original inventory announcement. Resubmit
        # on each node to test admission independently of relay timing.
        for peer in self.live:
            assert_equal(peer.sendrawtransaction(payment), txid)
            assert_equal(peer.sendrawtransaction(removing), removeid)
        sync_mempools(self.live)
        self.submit_txs()
        assert_equal(set(n.getrawmempool()), {control})
        for evicted in [txid, removeid]:
            n.abandontransaction(evicted)
        self.denied(self.removal(ROOT, target), ABSENT)
        self.denied(self.removal(CHILD, target), RETIRED)
        assert_raises_rpc_error(-32600, RETIRED, n.addtagtoaddress, CHILD, n.getnewaddress())
        n.issuequalifierasset(NEW)
        activation = self.mine()
        assert_equal(n.getblockcount(), H)
        assert_equal(n.listassets(NEW, True)[NEW]["block_height"], H)
        self.effective(target, ROOT, False)
        self.effective(target, CHILD, False)
        self.effective(self.owner, ROOT, True)
        self.exact(target, {CHILD})
        self.undo(activation)
        self.effective(target, ROOT, True)
        self.effective(target, CHILD, True)
        for node in self.live:
            node.reconsiderblock(activation)
        sync_blocks(self.live)
        self.effective(target, ROOT, False)
        n.issuequalifierasset("#KYC/#LATER")
        self.mine()
        n.addtagtoaddress(NEW, target)
        self.mine()
        self.effective(target, ROOT, True)
        self.denied(self.removal(ROOT, target), ABSENT)
        self.exact(target, {CHILD, NEW})
        n.removetagfromaddress(NEW, target)
        self.mine()
        self.effective(target, ROOT, False)
        n.addtagtoaddress("#KYC/#LATER", target)
        self.mine()
        self.effective(target, ROOT, True)
        # Old units remain transferable. Their first issue height does not move.
        n.transferqualifier(CHILD, 1, n.getnewaddress())
        self.mine()
        assert_raises_rpc_error(-32600, RETIRED, n.removetagfromaddress, CHILD, target)
        self.exact(target, {CHILD, "#KYC/#LATER"})

    def test_issue_and_assign(self):
        # A first assignment may spend a new child in its issuance block.
        # Only the following block can use the newly granted permission.
        n = self.node
        name, target = "#KYC/#PAIR", n.getnewaddress()
        issue = get_tx_issue_qualifier_hex(n, n.getnewaddress(), name, root_change_address=n.getnewaddress())
        temporary = self.submit_txs(issue)
        assign = get_tx_tag_address_hex(n, "tag", name, [target], n.getnewaddress())
        # Refresh the template at the temporary tip. Returning to the
        # parent must invalidate it even within the five-second cache window.
        assert_equal(n.getblocktemplate({"rules": ["segwit"]})["previousblockhash"], temporary)
        self.undo(temporary)
        issue_id = n.decoderawtransaction(issue)["txid"]
        for node in self.live:
            if issue_id not in node.getrawmempool():
                assert_equal(node.sendrawtransaction(issue), issue_id)
            assert node.testmempoolaccept([assign])[0]["allowed"]
        assign_id = n.sendrawtransaction(assign)
        sync_mempools(self.live)
        template = n.getblocktemplate({"rules": ["segwit"]})
        ids = [tx["txid"] for tx in template["transactions"]]
        assert ids.index(issue_id) < ids.index(assign_id)
        payment = get_tx_transfer_hex(n, target, "$FRESH", 100)
        self.assert_block_rejected([from_hex(CTransaction(), x) for x in (issue, assign, payment)], FAILED)
        self.submit_txs(issue, assign)
        self.effective(target, ROOT, True)
        self.exact(target, {name})
        self.submit_txs(payment)

    def run_test(self):
        self.log.info("Independent caches, exact listings and parent block semantics")
        self.prepare_assets()
        self.test_flush_schedules()
        self.log.info("Revalidating pending grants, descendants and confirmed parents")
        self.test_changed_pairs()
        self.log.info("Legacy removal, disconnect, restart and reconsideration")
        self.test_legacy_undo()
        self.log.info("Crossing H without tag commands in H-1")
        self.test_boundary()
        self.log.info("Spending a new subqualifier in its issuance block")
        self.test_issue_and_assign()
        self.start_node(2, self.extra_args[2])
        for i in [2, 3]:
            connect_nodes_bi(self.nodes, 0, i)
        self.live = self.nodes
        sync_blocks(self.live)
        for node in self.live:
            assert_equal(node.listassets(NEW, True)[NEW]["block_height"], H)
        self.effective(self.legacy, ROOT, True)
        self.effective(self.legacy, CHILD, False)
        self.exact(self.legacy, {CHILD, "#KYC/#LATER"})
        for node in self.live:
            assert node.verifychain(4, 48)


if __name__ == "__main__":
    SubqualifierStateTest().main()
