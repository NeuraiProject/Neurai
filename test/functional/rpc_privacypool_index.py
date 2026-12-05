#!/usr/bin/env python3
# Copyright (c) 2026 The Neurai developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Privacy-pool cursors on a long state thread, with and without -privacypoolindex.

A cursor is checked against the pool birth on every call. Without the index the
node walks at most 10000 states to do so, and a longer thread loses its saved
cursors when the node restarts. With the index every followed state is on disk.

The thread is synthetic: only the transport is under test.
"""
import copy
import os
import struct

from rpc_privacypool import COIN, compact, output, program
from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import NeuraiTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

BASE = ['-txindex=1', '-spentindex=1', '-bypassdownload=1']
# Longer than the validation walk of pools that are not indexed.
COUNT = 10040
PER_BLOCK = 40
FEE = COIN // 100
LEAF = b'\x51'
SCRIPT = program(LEAF)
WITNESS = compact(2) + compact(1) + b'\x00' + compact(len(LEAF)) + LEAF


class PrivacyPoolIndexTest(NeuraiTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [BASE]

    def fund(self, value):
        node = self.nodes[0]
        empty = struct.pack('<I', 2) + b'\x00\x01' + output(value, SCRIPT) + bytes(4)
        funded = node.fundrawtransaction(empty.hex(), {'changePosition': 1})
        signed = node.signrawtransaction(funded['hex'])
        assert signed['complete']
        return {'txid': node.sendrawtransaction(signed['hex'], True), 'vout': 0}

    def spend(self, txid, value):
        """One transition: spends the state at output 0 and creates the next one there."""
        raw = (struct.pack('<I', 3) + b'\x00\x01\x01' + bytes.fromhex(txid)[::-1] + bytes(4) + b'\x00' + b'\xff' * 4 +
               b'\x01' + output(value, SCRIPT) + WITNESS + bytes(4))
        return self.nodes[0].sendrawtransaction(raw.hex(), True)

    def restart(self, args):
        self.stop_node(0)
        self.start_node(0, args)
        return self.nodes[0]

    def run_test(self):
        node = self.nodes[0]
        miner = node.getnewaddress('', 'legacy')
        node.generatetoaddress(110, miner)
        value = 2 * COUNT * FEE + COIN
        pool = self.fund(value)
        other = self.fund(COIN)
        node.generatetoaddress(1, miner)
        other_block = node.getbestblockhash()

        txids = [pool['txid']]  # txids[sequence] created the state of that sequence
        for sequence in range(1, COUNT + 1):
            value -= FEE
            txids.append(self.spend(txids[-1], value))
            if sequence % PER_BLOCK == 0:
                node.generatetoaddress(1, miner)
        assert_equal(node.getrawmempool(), [])

        self.log.info('Read the whole thread and keep three cursors')
        cursors = {}
        cursor, sequence = None, 0
        while True:
            page = node.getprivacypoolupdates(pool, cursor, 20 if sequence == 10000 else 1000)
            assert_equal([row['txid'] for row in page['updates']], txids[sequence + 1:sequence + 1 + len(page['updates'])])
            sequence += len(page['updates'])
            cursor = page['next_cursor']
            assert_equal(cursor['sequence'], sequence)
            cursors[sequence] = cursor
            if not page['has_more']:
                break
        assert_equal(sequence, COUNT)
        shallow, deep, end = cursors[5000], cursors[10020], cursors[COUNT]
        assert not deep['complete'] and end['complete']

        self.log.info('Without the index, a restart loses every cursor beyond the validation walk')
        node = self.restart(BASE)
        assert_equal(node.getprivacypoolupdates(pool, shallow, 3)['updates'][0]['sequence'], 5001)
        assert_raises_rpc_error(-8, 'validation limit', node.getprivacypoolupdates, pool, deep)
        assert_raises_rpc_error(-8, 'validation limit', node.getprivacypoolupdates, pool, end)

        self.log.info('Invalid uses of the option stop the node at startup')
        self.stop_node(0)
        listed = '-privacypoolindex=%s:%d' % (pool['txid'], pool['vout'])
        self.assert_start_raises_init_error(0, BASE + ['-privacypoolindex=1'], "Invalid -privacypoolindex value '1'")
        self.assert_start_raises_init_error(0, BASE + ['-privacypoolindex=' + pool['txid']], 'expected <txid>:<vout>')
        self.assert_start_raises_init_error(0, ['-txindex=1', listed], '-privacypoolindex requires -txindex and -spentindex')
        self.assert_start_raises_init_error(0, ['-spentindex=1', listed], '-privacypoolindex requires -txindex and -spentindex')

        self.log.info('With the index, the same cursors are accepted')
        indexed = BASE + [listed]
        self.start_node(0, indexed)
        node = self.nodes[0]
        page = node.getprivacypoolupdates(pool, deep, 1000)
        assert_equal([row['txid'] for row in page['updates']], txids[10021:])
        assert page['history_complete']
        assert_equal(node.getprivacypoolupdates(pool, end)['updates'], [])
        assert_equal(node.getprivacypoolupdates(pool, shallow, 3)['updates'][0]['sequence'], 5001)
        assert os.path.isdir(os.path.join(node.datadir, 'regtest', 'indexes', 'privacypool'))

        self.log.info('The index does not make a foreign or altered cursor acceptable')
        wrong_sequence = copy.deepcopy(deep)
        wrong_sequence['sequence'] += 1
        assert_raises_rpc_error(-8, 'sequence', node.getprivacypoolupdates, pool, wrong_sequence)
        wrong_anchor = copy.deepcopy(deep)
        wrong_anchor['anchor']['hash'] = '11' * 32
        assert_raises_rpc_error(-8, 'anchor', node.getprivacypoolupdates, pool, wrong_anchor)
        # A confirmed output with the pool's own script that this thread never produced.
        foreign = copy.deepcopy(deep)
        foreign['position'] = other
        foreign['anchor'] = {'height': node.getblock(other_block)['height'], 'hash': other_block}
        assert_raises_rpc_error(-8, 'descendant', node.getprivacypoolupdates, pool, foreign)
        foreign['sequence'] = 0
        assert_raises_rpc_error(-8, 'descendant', node.getprivacypoolupdates, pool, foreign)

        self.log.info('A pool that is not listed keeps working from memory')
        unlisted = node.getprivacypoolupdates(other)
        assert unlisted['history_complete'] and unlisted['updates'] == []
        assert_equal(node.getprivacypoolupdates(other, unlisted['next_cursor'])['updates'], [])

        self.log.info('The records are read back after a restart')
        node = self.restart(indexed)
        assert_equal([row['txid'] for row in node.getprivacypoolupdates(pool, deep, 1000)['updates']], txids[10021:])
        assert_equal(node.getprivacypoolupdates(pool, end)['updates'], [])

        self.log.info('The thread grows: only the new states are followed')
        grown = list(txids)
        for _ in range(3):
            value -= FEE
            grown.append(self.spend(grown[-1], value))
        node.generatetoaddress(1, miner)
        growth_block = node.getbestblockhash()
        page = node.getprivacypoolupdates(pool, end)
        assert_equal([row['txid'] for row in page['updates']], grown[COUNT + 1:])
        grown_end = page['next_cursor']
        assert_equal(grown_end['sequence'], COUNT + 3)
        # The page above left the new states in memory only. After a restart the
        # node has to follow them from the last state it had recorded.
        node = self.restart(indexed)
        assert_equal(node.getprivacypoolupdates(pool, grown_end)['updates'], [])
        assert_equal(node.getprivacypoolupdates(pool, end)['next_cursor']['sequence'], COUNT + 3)

        self.log.info('A reorganisation replaces the newest states')
        node.invalidateblock(growth_block)
        assert_raises_rpc_error(-8, 'reorganized', node.getprivacypoolupdates, pool, grown_end)
        # Start with an empty mempool so that the same state can be spent differently.
        node = self.restart(indexed + ['-persistmempool=0'])
        assert_equal(node.getrawmempool(), [])
        value += 3 * FEE
        replaced = list(txids)
        for _ in range(2):
            value -= 2 * FEE
            replaced.append(self.spend(replaced[-1], value))
        node.generatetoaddress(2, miner)
        assert replaced[COUNT + 1] != grown[COUNT + 1]
        page = node.getprivacypoolupdates(pool, end)
        assert_equal([row['txid'] for row in page['updates']], replaced[COUNT + 1:])
        replaced_end = page['next_cursor']
        # The last state on disk is the abandoned one, so after this restart the
        # node resumes from an older one and records the replacement.
        node = self.restart(indexed + ['-persistmempool=0'])
        assert_equal(node.getprivacypoolupdates(pool, replaced_end)['updates'], [])
        assert_equal(node.getprivacypoolupdates(pool, replaced_end)['current_state']['txid'], replaced[-1])
        # An unfinished cursor keeps reading at the snapshot it was pinned to.
        assert_equal([row['txid'] for row in node.getprivacypoolupdates(pool, deep, 1000)['updates']], txids[10021:])

        # A record of an abandoned state is still on disk and must not be usable.
        abandoned = copy.deepcopy(replaced_end)
        abandoned['position'] = {'txid': grown[COUNT + 1], 'vout': 0}
        abandoned['sequence'] = COUNT + 1
        try:
            node.getprivacypoolupdates(pool, abandoned)
        except JSONRPCException as e:
            # Unknown to the node, or known in a block that is no longer active.
            assert e.error['code'] in (-5, -8), e.error
            assert 'descendant' not in e.error['message'] and 'sequence' not in e.error['message'], e.error
        else:
            raise AssertionError('A cursor on an abandoned state was accepted')


if __name__ == '__main__':
    PrivacyPoolIndexTest().main()
