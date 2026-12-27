#!/usr/bin/env python3
# Distributed under the MIT software license, see the accompanying file COPYING.
"""Independent Seldon audit and single-payment disclosure using disposable accounts."""
import json
from decimal import Decimal

from test_framework.test_framework import NeuraiTestFramework, SkipTest
from test_framework.util import assert_equal, assert_raises_rpc_error, connect_nodes_bi


class SeldonAuditTest(NeuraiTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 3
        self.extra_args = [["-forkheight=400", "-seldonheight=410"] for _ in range(3)]
        self.extra_args[2].append("-disablewallet")

    def run_test(self):
        alice, bob, reader = self.nodes
        if not any(line.startswith("getseldonstate ") for line in reader.help().splitlines()):
            raise SkipTest("Seldon verifier not compiled")
        for i in (0, 1):
            self.extra_args[i].append("-seldonwallet=1")
            self.restart_node(i, self.extra_args[i])
        connect_nodes_bi(self.nodes, 0, 1)
        connect_nodes_bi(self.nodes, 1, 2)
        alice.generate(410)
        self.sync_all()
        fee = 10000000

        def confirm(txid):
            self.sync_all()
            block = alice.generate(1)[0]
            self.sync_all()
            assert txid in reader.getblock(block)["tx"]
            return reader.getblockcount()

        a = alice.getnewprivateaddress()
        b = bob.getnewprivateaddress()
        other = alice.getnewprivateaddress()
        incoming = alice.exportprivateviewkey()
        audit = alice.exportprivateauditkey()
        assert incoming.startswith("xsview1") and audit.startswith("xsaudit1")
        assert_raises_rpc_error(-8, "Unknown Seldon account", alice.exportprivateauditkey, 2)
        assert_raises_rpc_error(-8, "expected Seldon address", reader.importprivateviewkey, audit, other)
        assert_raises_rpc_error(-8, "Invalid Seldon read key", reader.importprivateviewkey, incoming[:-2])
        view = reader.importprivateviewkey(incoming, a)
        full = reader.importprivateviewkey(audit, a)
        bv = reader.importprivateviewkey(bob.exportprivateauditkey(), b)
        assert_equal(view["address"], a)
        assert_equal(full["address"], a)
        assert_equal(bv["address"], b)
        assert_equal(view["access"], "incoming")
        assert_raises_rpc_error(-8, "Invalid Seldon report interval", reader.scanprivateaudit, view["handle"], 411, 410)
        assert_equal(full["access"], "audit")
        assert_raises_rpc_error(-8, "audit key", reader.exportprivateauditreport, view["handle"])
        assert_equal(reader.scanprivateaudit(full["handle"])["events"], [])
        destination = alice.getnewaddress("", "ecdsa")
        funding = alice.sendtoaddress(destination, Decimal("1.1"))
        confirm(funding)
        source = next(u for u in alice.listunspent() if u["txid"] == funding and u["address"] == destination)
        deposit = alice.privatedeposit(funding, source["vout"], 100000000, fee)
        h = confirm(deposit)
        assert_equal(reader.getseldonstate()["updates_max_blocks"], 4096)
        assert_raises_rpc_error(-8, "confirmed height", reader.getseldonupdates, 409, h)
        assert_raises_rpc_error(-8, "4096", reader.getseldonupdates, h, h + 4096)
        assert_raises_rpc_error(-8, "4096", reader.getseldonupdates, h, h - 1)
        assert_raises_rpc_error(-8, "not active", reader.getseldonupdates, h, h + 1)
        empty = reader.getseldonupdates(410, h - 1)
        assert_equal(empty["blocks"], [])
        assert_equal(empty["blockhash"], reader.getblockhash(h - 1))
        assert_equal(empty["leaves"], 0)
        assert_raises_rpc_error(-8, "confirmed private payment", alice.getprivatepaymentproof, deposit, h)
        payment = alice.privatesend(30000000, fee, b)
        assert_equal(reader.scanprivateaudit(full["handle"])["closing_balance"], "100000000")
        height = confirm(payment)
        page = reader.getseldonupdates(410, height)
        assert_equal(page["previousblockhash"], reader.getblockhash(409))
        assert_equal(page["blockhash"], reader.getblockhash(height))
        assert_equal(page["endheight"], height)
        assert_equal(page["leaves"], reader.getseldonstate()["leaves"])
        assert_equal(page["spent"], reader.getseldonstate()["spent"])
        assert_equal([b["height"] for b in page["blocks"]], [h, height])
        for change, txid in zip(page["blocks"], [deposit, payment]):
            tx = next(tx for tx in alice.getblock(change["hash"], 2)["tx"] if tx["txid"] == txid)
            assert_equal(change["tx"], [{"txid": txid, "hex": tx["hex"]}])
            assert_equal(change["hash"], reader.getblockhash(change["height"]))
        assert_equal(reader.getseldonupdates(height, height)["blocks"], page["blocks"][1:])
        proof = alice.getprivatepaymentproof(payment, height)
        assert_equal(proof["amount"], "30000000")
        assert_equal(proof["destination"], b)
        assert_raises_rpc_error(-4, "sender copy", bob.getprivatepaymentproof, payment, height)
        assert_raises_rpc_error(-4, "sender copy", alice.getprivatepaymentproof, payment, height, 1)
        assert_raises_rpc_error(-8, "confirmed private payment", alice.getprivatepaymentproof, payment, height-1)

        def verify(recipient=b, value=30000000, token=proof["proof"]):
            result = reader.verifyprivatepaymentproof(payment, height, recipient, value, token)
            assert_equal(result["blockhash"], proof["blockhash"])
            return result["valid"]

        assert verify() is True
        assert verify(value=30000001) is False
        assert not verify(recipient=other)
        assert not verify(token="00"*32)
        assert_raises_rpc_error(-8, "Invalid Seldon proof", verify, b, 30000000, "abc")
        incoming_report = reader.scanprivateaudit(view["handle"])
        assert_equal(incoming_report["received_including_change"], "160000000")
        assert "closing_balance" not in incoming_report
        assert all("spent_notes" not in event and "destination" not in event for event in incoming_report["events"])
        report = reader.exportprivateauditreport(full["handle"], height, height)
        assert_equal(report["address"], a)
        assert_equal(report["opening_balance"], "100000000")
        assert_equal(report["closing_balance"], "60000000")
        assert_equal(report["partial_events"], 0)
        assert_equal(report["scope"], "one_account_confirmed_only")
        assert_equal(report["spent_notes_total"], "100000000")
        assert_equal(report["received_including_change"], "60000000")
        assert_equal(report["events"][0]["spent_notes"][0]["txid"], deposit)
        assert_equal(report["events"][0]["receipts"], [{"slot": 1, "amount": "60000000"}])
        assert_equal(report["events"][0]["destination"], b)
        assert_equal(report["events"][0]["sent"], "30000000")
        for private in [audit, incoming, full["handle"], proof["proof"]]:
            assert private not in json.dumps(report)
        assert_equal(reader.scanprivateaudit(bv["handle"])["closing_balance"], "30000000")
        payout = bob.getnewaddress("", "ecdsa")
        withdrawal = bob.privatewithdraw(20000000, fee, payout)
        confirm(withdrawal)
        spent = reader.scanprivateaudit(bv["handle"])
        assert_equal(spent["closing_balance"], "0")
        assert_equal(spent["events"][-1]["withdrawn"], "20000000")
        assert_equal(spent["events"][-1]["spent_notes"][0]["txid"], payment)

        # Full-balance send and a new scan after removing the confirmed branch.
        exact = alice.privatesend(50000000, fee, b)
        last = confirm(exact)
        token = alice.getprivatepaymentproof(exact, last)["proof"]
        assert not verify(token=token)
        assert reader.verifyprivatepaymentproof(exact, last, b, 50000000, token)["valid"]
        assert_equal(reader.scanprivateaudit(full["handle"])["closing_balance"], "0")
        tip = reader.getbestblockhash()
        reader.invalidateblock(tip)
        assert_raises_rpc_error(-8, "not active", reader.verifyprivatepaymentproof, exact, last, b, 50000000, token)
        assert_equal(reader.scanprivateaudit(full["handle"])["closing_balance"], "60000000")
        reader.reconsiderblock(tip)
        assert_equal(reader.scanprivateaudit(full["handle"])["closing_balance"], "0")
        assert reader.forgetprivateviewkey(full["handle"])
        assert_raises_rpc_error(-8, "expired", reader.scanprivateaudit, full["handle"])
        self.restart_node(2, self.extra_args[2])
        assert_raises_rpc_error(-8, "expired", reader.scanprivateaudit, view["handle"])
        fresh = reader.importprivateviewkey(audit, a)
        assert_equal(reader.exportprivateauditreport(fresh["handle"], height, height), report)


if __name__ == "__main__":
    SeldonAuditTest().main()
