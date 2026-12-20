#!/usr/bin/env python3
# Copyright (c) 2016 The Bitcoin Core developers
# Copyright (c) 2017-2020 The Neurai developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Test using named arguments for RPCs."""

import json
import shlex

from test_framework.test_framework import NeuraiTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


# noinspection PyTypeChecker
class NamedArgumentTest(NeuraiTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True

    def run_test(self):
        node = self.nodes[0]
        h = node.help(command='getinfo')
        assert(h.startswith('getinfo\n'))

        assert_raises_rpc_error(-8, 'Unknown named parameter', node.help, random='getinfo')

        h = node.getblockhash(height=0)
        node.getblock(blockhash=h)

        assert_equal(node.echo(), [])
        assert_equal(node.echo(arg0=0,arg9=9), [0] + [None]*8 + [9])
        assert_equal(node.echo(arg1=1), [None, 1])
        assert_equal(node.echo(arg9=None), [None]*10)

        source = node.getnewaddress()
        node.generatetoaddress(110, source)
        destination = node.getnewaddress()
        txid = node.sendfromaddress(from_address=source, to_address=destination, amount=1,
                                    comment="invoice", comment_to="recipient",
                                    subtractfeefromamount=True, conf_target=6, estimate_mode="ECONOMICAL")
        tx = node.gettransaction(txid)
        assert_equal(tx["comment"], "invoice")
        assert_equal(tx["to"], "recipient")
        outputs = node.decoderawtransaction(tx["hex"])["vout"]
        assert_equal(sum(v["value"] for v in outputs if destination in v["scriptPubKey"]["addresses"]), 1 + tx["fee"])
        node.sendfromaddress(from_address=source, address=destination, amount=1, estimate_mode="CONSERVATIVE")
        assert_raises_rpc_error(-8, "Unknown named parameter", node.sendfromaddress,
                                from_address=source, to_address=destination, address=destination, amount=1)
        node.sendtoaddress(address=destination, amount=1, conf_target=6)
        node.sendmany(fromaccount="", amounts={destination: 1}, estimate_mode="ECONOMICAL")
        assert_raises_rpc_error(-8, "Invalid estimate_mode", node.sendtoaddress,
                                address=destination, amount=1, estimate_mode="invalid")

        # Help must remain discoverable without indexes, including methods sharing a handler.
        commands = {line.split()[0] for line in node.help().splitlines() if line and not line.startswith("==")}
        for name in ("getblockdeltas", "listassetbalancesbyaddress", "listaddressesbyasset",
                     "listdepinaddresses", "listdepinholders", "depinchallenge", "depinmcpstatus",
                     "depinreceiveseq", "depinreceivemsg", "depinsubmitmsg", "depingetmsginfo",
                     "depinpoolstats", "depingetancestorrecipients", "depinlistsections",
                     "depinclearmsg", "depingetkemkeys"):
            assert name in commands, name
        assert node.help("depinchallenge").startswith("depinchallenge request\n")
        for name in sorted(commands):
            for line in node.help(name).splitlines():
                if line.startswith("> curl "):
                    argv = shlex.split(line[2:])
                    body = json.loads(argv[argv.index("--data-binary") + 1])
                    assert isinstance(body["params"], list), name
        assert_equal(node.echo(arg0=0,arg3=3,arg9=9), [0] + [None]*2 + [3] + [None]*5 + [9])

if __name__ == '__main__':
    NamedArgumentTest().main()
