#!/usr/bin/env python3
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/licenses/MIT.

"""Check the public Seldon verifier at a unified, regtest-only fork."""

import hashlib
import os
from decimal import Decimal

from test_framework.address import bech32m_address
from test_framework.messages import COutPoint, CTransaction, CTxInWitness, from_hex, to_hex
from test_framework.test_framework import NeuraiTestFramework, SkipTest
from test_framework.util import assert_equal, assert_raises_rpc_error, connect_nodes_bi, wait_until

H = 500
PROFILE = "e468453a7ce3124840362e08179105522e863beec1622da0ad572583154837a2"


class SeldonForkTest(NeuraiTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [["-forkheight=%d" % H], ["-forkheight=%d" % H, "-addressindex", "-disablewallet"]]

    def check_supply(self, node, pool):
        stats = node.gettxoutsetinfo()
        assert_equal(stats["bestblock"], pool["blockhash"])
        assert_equal(stats["seldon_amount"], Decimal(pool["balance"]) / 100000000)
        assert_equal(stats["burned_amount"], 0)
        height = pool["height"]
        issued = min(height, H - 1) * 50000 + max(0, height - H + 1) * 1000
        assert_equal(stats["circulating_amount"], issued)
        assert_equal(stats["total_amount"], issued - stats["seldon_amount"])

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
        self.check_supply(node, pool)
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
        # Strict outputs cannot be funded below the fork. P2SH can fund
        # the very first Seldon deposit, and still exercises scriptSig.
        address = miner.addmultisigaddress(1, [miner.getnewaddress("", "legacy")])
        legacy = miner.getnewaddress("", "legacy")
        txid = miner.sendtoaddress(address, Decimal("1.1"))
        legacy_txid = miner.sendtoaddress(legacy, Decimal("1.1"))
        miner.generate(1)
        self.sync_all()
        coin = next(u for u in miner.listunspent() if u["txid"] == txid and u["address"] == address)
        first_address = miner.getnewprivateaddress()
        assert_equal(len(first_address), 2596)
        assert first_address.startswith("xsel534c4131")
        # The account and the encoded address use the same network scope.
        genesis = bytes.fromhex(miner.getblockhash(0))[::-1]
        scope = hashlib.sha256(b"Neurai/Seldon/public/address/v1" + genesis + b"SLA1").digest()
        payload = bytes.fromhex(first_address[4:-16])
        assert_equal(payload[4:36], scope)
        assert_equal(first_address[-16:], hashlib.sha256(payload).hexdigest()[:16])
        # Reject the wrong format or network even with a matching checksum,
        # before the wallet has any private funds to spend.
        wrong_version = payload[:3] + bytes([payload[3] + 1]) + payload[4:]
        wrong_network = payload[:4] + bytes(32) + payload[36:]
        for changed in (wrong_version, wrong_network):
            recipient = "xsel" + (changed + hashlib.sha256(changed).digest()[:8]).hex()
            assert_raises_rpc_error(-5, "valid SLA1", miner.privatesend, 30000000, 10000000, recipient)
        legacy_coin = next(u for u in miner.listunspent() if u["txid"] == legacy_txid and u["address"] == legacy)
        for method in (miner.privatedeposit, miner.prepareprivatedeposit):
            assert_raises_rpc_error(-4, "P2SH or AuthScript", method, legacy_txid, legacy_coin["vout"], 100000000, 10000000)
        deposit = miner.privatedeposit(txid, coin["vout"], 100000000, 10000000)
        self.sync_all()
        assert deposit in miner.getrawmempool()
        assert deposit in indexed.getrawmempool()
        # Exercise the node independently of the deposit RPC. Update the
        # carrier's funding hash so that it passes Row() and reaches CheckReserve.
        bad = from_hex(CTransaction(), miner.getrawtransaction(deposit))
        prevout = COutPoint(int(legacy_txid, 16), legacy_coin["vout"])
        bad.vin[0].prevout = prevout
        bad.vin[0].scriptSig = b""
        script = bad.vout[0].scriptPubKey
        bad.vout[0].scriptPubKey = script[:17] + hashlib.sha256(prevout.serialize()).digest() + script[49:]
        signed = miner.signrawtransaction(to_hex(bad))
        assert signed["complete"]
        assert_raises_rpc_error(-26, "bad-seldon-reserve", indexed.sendrawtransaction, signed["hex"])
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
            self.check_supply(indexed, pool)

        # One note splits into two. Join them, send an exact note to a
        # second account, then withdraw the remaining balance including fee.
        confirm(miner.privatesend(30000000, fee, first_address), 90000000, 3, 1)
        joined = miner.privatesend(80000000, fee, first_address)
        confirm(joined, 80000000, 4, 3)
        height = miner.getblockcount()
        proof = miner.getprivatepaymentproof(joined, height)
        assert indexed.verifyprivatepaymentproof(joined, height, first_address, 80000000, proof["proof"])["valid"]
        session = indexed.importprivateviewkey(miner.exportprivateauditkey(), first_address)
        report = indexed.exportprivateauditreport(session["handle"])
        assert_equal(report["partial_events"], 0)
        assert_equal(report["closing_balance"], "80000000")
        assert_equal(len(report["events"][-1]["spent_notes"]), 2)
        assert_equal(report["events"][-1]["sent"], "80000000")
        assert indexed.forgetprivateviewkey(session["handle"])
        confirm(miner.privatesend(70000000, fee, second_address), 70000000, 5, 4)
        assert_raises_rpc_error(-5, "P2SH or AuthScript", miner.privatewithdraw, 60000000, fee, legacy, 1)
        destination = miner.getnewaddress("", "ecdsa")
        withdrawal = miner.privatewithdraw(60000000, fee, destination, 1)
        # Even with a matching payout hash, P2PKH is invalid at the format layer.
        bad = from_hex(CTransaction(), miner.getrawtransaction(withdrawal))
        payout = bytes.fromhex(miner.validateaddress(legacy)["scriptPubKey"])
        script = bad.vout[0].scriptPubKey
        bad.vout[0].scriptPubKey = script[:81] + hashlib.sha256(payout).digest() + script[113:]
        bad.vout[1].scriptPubKey = payout
        assert_raises_rpc_error(-26, "bad-seldon-form", indexed.sendrawtransaction, to_hex(bad))
        confirm(withdrawal, 0, 5, 5)
        assert_equal(miner.getreceivedbyaddress(destination), Decimal("0.6"))
        assert_equal(miner.rescanprivatewallet("start")["confirmed"], "0")
        self.check_public_scripts(address, destination)

    def check_public_scripts(self, p2sh, ecdsa):
        miner, pq = self.nodes
        pq_args = ["-forkheight=%d" % H, "-addressindex", "-addresstype=pq", "-seldonwallet=1"]
        self.restart_node(1, pq_args)
        connect_nodes_bi(self.nodes, 0, 1)
        pq.getnewprivateaddress()
        # A minimal authType 0 contract. Supply its witness externally.
        witness_script = b"\x51"
        tag = hashlib.sha256(b"NeuraiAuthScript").digest()
        program = hashlib.sha256(tag + tag + b"\x01\x00" + hashlib.sha256(witness_script).digest()).digest()
        contract = bech32m_address("tnc", 1, program)
        for wallet, address in [(miner, ecdsa), (pq, pq.getnewaddress("", "pq")), (miner, contract), (miner, p2sh)]:
            self.log.info("Seldon round trip for %s", address)
            txid = miner.sendtoaddress(address, Decimal("1.1"))
            funding = miner.getrawtransaction(txid, True)
            vout = next(o["n"] for o in funding["vout"] if address in o["scriptPubKey"].get("addresses", []))
            miner.generate(1)
            self.sync_all()
            args = [txid, vout, 100000000, 10000000]
            if address == contract:
                assert_raises_rpc_error(-4, "P2SH or AuthScript", wallet.privatedeposit, *args)
                unsigned = wallet.prepareprivatedeposit(*args)
                template = from_hex(CTransaction(), unsigned)
                assert not template.vin[0].scriptSig and template.wit.is_null()
                assert_equal(wallet.getrawmempool(), [])
                assert_raises_rpc_error(-26, None, wallet.sendrawtransaction, unsigned)
                template.wit.vtxinwit = [CTxInWitness()]
                template.wit.vtxinwit[0].scriptWitness.stack = [b"\x00", witness_script]
                deposit = wallet.sendrawtransaction(template.serialize_with_witness().hex())
            else:
                deposit = wallet.privatedeposit(*args)
            self.sync_all()
            raw = miner.getrawtransaction(deposit, True)
            assert_equal(bool(raw["vin"][0].get("txinwitness")), address != p2sh)
            assert deposit in miner.getblock(miner.generate(1)[0])["tx"]
            self.sync_all()
            assert_equal(wallet.getprivatebalance()["confirmed"], "100000000")
            payment = wallet.privatewithdraw(90000000, 10000000, address)
            self.sync_all()
            paid = miner.getrawtransaction(payment, True)["vout"][1]
            assert_equal(paid["value"], Decimal("0.9"))
            assert_equal(paid["scriptPubKey"]["addresses"], [address])
            assert payment in miner.getblock(miner.generate(1)[0])["tx"]
            self.sync_all()
            assert_equal(wallet.getprivatebalance()["confirmed"], "0")
            assert_equal(miner.getseldonstate(), pq.getseldonstate())

        # Rebuild from blocks containing both scriptSig and witness deposits.
        expected = miner.getseldonstate()
        assert_equal(expected["deposited"], expected["outflow"], "500000000")
        self.restart_node(1, pq_args + ["-reindex"])
        wait_until(lambda: pq.getbestblockhash() == expected["blockhash"], err_msg="Seldon witness reindex", timeout=120)
        assert_equal(pq.getseldonstate(), expected)
        for node in self.nodes:
            assert_equal(node.rescanprivatewallet("start")["confirmed"], "0")


if __name__ == "__main__":
    SeldonForkTest().main()
