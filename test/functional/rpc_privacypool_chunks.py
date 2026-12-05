#!/usr/bin/env python3
# Copyright (c) 2026 The Neurai developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Sealed chunks of the compact rows of a note pool (getprivacypoolchunks, getprivacypoolchunk).

A chunk holds the rows of 1024 consecutive transitions and is sealed when the
last of them has 150 confirmations. The threads are the synthetic ones of
rpc_privacypool_rows.py. Every chunk is compared with the bytes this test
builds from the transitions it sent, and with the pages of rows of the same
transitions. A chunk must keep its hash across restarts and after the index is
deleted, and must be taken back when a reorganisation reaches its rows. A
transition without a row ends the chunks of its thread.
"""
import hashlib
import os
import shutil
import struct

from rpc_privacypool import COIN, compact, output
from rpc_privacypool_rows import BASE, COMPACT, FORMAT, FORMS, SCRIPT, row, stack, transition
from test_framework.test_framework import NeuraiTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

ROWS = 1024
SEAL = 150
FEE = COIN // 5
PER_BLOCK = 40


def chunk(pool_id, index, previous, entries):
    """The bytes of a chunk. The pool id and the txids are stored as the node serializes them."""
    out = b'NPC1' + bytes([len(FORMAT)]) + FORMAT.encode() + bytes.fromhex(pool_id)[::-1]
    out += struct.pack('<I', index) + previous + struct.pack('<I', len(entries))
    for height, txid, payload in entries:
        out += struct.pack('<I', height) + bytes.fromhex(txid)[::-1] + struct.pack('<H', len(payload)) + payload
    return out


class PrivacyPoolChunksTest(NeuraiTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [BASE]

    def restart(self, args):
        self.stop_node(0)
        self.start_node(0, args)
        return self.nodes[0]

    def fund(self, value):
        """A thread: what the test knows of each of its states, by sequence."""
        node = self.nodes[0]
        empty = struct.pack('<I', 2) + b'\x00\x01' + output(value, SCRIPT) + bytes(4)
        signed = node.signrawtransaction(node.fundrawtransaction(empty.hex(), {'changePosition': 1})['hex'])
        assert signed['complete']
        txid = node.sendrawtransaction(signed['hex'], True)
        return {'birth': {'txid': txid, 'vout': 0}, 'txids': [txid], 'funded': value, 'rows': [None], 'heights': [None], 'blocks': [None]}

    def extend(self, thread, last, label, broken=()):
        """Confirms transitions up to sequence `last`, PER_BLOCK in each block. The ones in `broken` have no row."""
        node = self.nodes[0]
        pending = 0
        for sequence in range(len(thread['txids']), last + 1):
            t = transition('%s/%d' % (label, sequence), FORMS[(7 * sequence) % len(FORMS)], root_index=sequence - 1)
            items = stack(t)
            if sequence in broken:
                # A transfer whose publication is not padded with zeros.
                items = stack(transition('%s/%d' % (label, sequence), 'T2'))
                items[9] = items[9][:-1] + b'\x01'
            witness = compact(len(items)) + b''.join(compact(len(item)) + item for item in items)
            raw = (struct.pack('<I', 3) + b'\x00\x01\x01' + bytes.fromhex(thread['txids'][-1])[::-1] + bytes(4) + b'\x00' + b'\xff' * 4 +
                   b'\x01' + output(thread['funded'] - FEE * sequence, SCRIPT) + witness + bytes(4))
            thread['txids'].append(node.sendrawtransaction(raw.hex(), True))
            thread['rows'].append(None if sequence in broken else row(t))
            pending += 1
            if pending == PER_BLOCK or sequence == last:
                block = node.generatetoaddress(1, self.miner)[0]
                height = node.getblockcount()
                thread['heights'] += [height] * pending
                thread['blocks'] += [block] * pending
                pending = 0

    def cut(self, thread, height):
        """Forgets the states confirmed at this height or above."""
        last = max(s for s in range(1, len(thread['txids'])) if thread['heights'][s] < height)
        for member in ('txids', 'rows', 'heights', 'blocks'):
            del thread[member][last + 1:]

    def bury(self, thread, sequence, confirmations):
        """Mines until the transition has this many confirmations."""
        node = self.nodes[0]
        missing = thread['heights'][sequence] + confirmations - 1 - node.getblockcount()
        assert missing >= 0
        if missing:
            node.generatetoaddress(missing, self.miner)

    def expected(self, thread, index, previous):
        entries = [(thread['heights'][s], thread['txids'][s], thread['rows'][s]) for s in range(index * ROWS + 1, (index + 1) * ROWS + 1)]
        return chunk(thread['id'], index, previous, entries)

    def listing(self, thread, *args, sealed=None, refused=None):
        """The list of chunks. `sealed` is the range of chunks the node must seal while it answers, None for none, and
        `refused` what it must say of a chunk it cannot seal."""
        node = self.nodes[0]
        log = os.path.join(node.datadir, 'regtest', 'debug.log')
        before = os.path.getsize(log)
        found = node.getprivacypoolchunks(thread['birth'], *args)
        with open(log, errors='replace') as f:
            f.seek(before)
            lines = [line.split('Privacy pool chunks: ')[1].split(' at height')[0].strip() for line in f if 'Privacy pool chunks: ' in line]
        said = ([] if refused is None else [refused]) + ([] if sealed is None else ['sealed %d to %d' % sealed])
        assert_equal(lines, ['%s:0, %s' % (thread['birth']['txid'], line) for line in said])
        assert_equal(list(found), ['pool_id', 'format', 'rows_per_chunk', 'confirmations', 'snapshot', 'chunks', 'first', 'hashes', 'tail_cursor'])
        assert_equal([found['pool_id'], found['format'], found['rows_per_chunk'], found['confirmations']], [thread['id'], FORMAT, ROWS, SEAL])
        assert_equal(found['snapshot'], {'height': node.getblockcount(), 'hash': node.getbestblockhash()})
        assert_equal(found['first'], (args[0] if args and args[0] is not None else 0) // ROWS)
        assert_equal(len(found['hashes']), max(0, found['chunks'] - found['first']))
        return found

    def check_chunks(self, thread, count):
        """Every sealed chunk has the bytes of its transitions and follows the one before; the rest is the tail."""
        node = self.nodes[0]
        found = self.listing(thread)
        assert_equal(found['chunks'], count)
        previous = bytes(32)
        for index, name in enumerate(found['hashes']):
            data = self.expected(thread, index, previous)
            assert_equal(node.getprivacypoolchunk(thread['birth'], index),
                         {'index': index, 'hash': name, 'first_sequence': index * ROWS + 1, 'rows': ROWS, 'data': data.hex()})
            previous = hashlib.sha256(data).digest()
            assert_equal(previous.hex(), name)
        assert_raises_rpc_error(-8, 'Chunk %d is not sealed: the pool has %d sealed chunks' % (count, count),
                                node.getprivacypoolchunk, thread['birth'], count)
        # The rows after the last sealed chunk are read as pages, from the cursor of the list.
        cursor, tail = found['tail_cursor'], []
        if count:
            last = count * ROWS
            assert_equal(cursor, {'version': 1, 'pool_id': thread['id'], 'position': {'txid': thread['txids'][last], 'vout': 0}, 'sequence': last,
                                  'anchor': {'height': thread['heights'][last], 'hash': thread['blocks'][last]},
                                  'snapshot': {'height': thread['heights'][last], 'hash': thread['blocks'][last]}, 'complete': True})
        else:
            assert cursor is None
        while True:
            page = node.getprivacypoolupdates(thread['birth'], cursor, 1000, COMPACT)
            tail += page['updates']
            cursor = page['next_cursor']
            if not page['has_more']:
                break
        end = len(thread['txids']) - 1
        assert_equal(tail, [{'sequence': s, 'txid': thread['txids'][s], 'height': thread['heights'][s], 'row': thread['rows'][s].hex()}
                            for s in range(count * ROWS + 1, end + 1)])
        return found['hashes']

    def run_test(self):
        node = self.nodes[0]
        self.miner = node.getnewaddress('', 'legacy')
        node.generatetoaddress(110, self.miner)
        pool = self.fund(600 * COIN)
        odd = self.fund(600 * COIN)
        unlisted = self.fund(5 * COIN)
        threads = [pool, odd, unlisted]
        node.generatetoaddress(1, self.miner)
        for thread in threads:
            thread['id'] = node.getprivacypoolinfo(thread['birth'])['pool_id']
        listed = BASE + ['-privacypoolindex=%s:0' % thread['birth']['txid'] for thread in (pool, odd)]
        index = os.path.join(node.datadir, 'regtest', 'indexes', 'privacypool')

        self.log.info('Chunks are kept for listed pools only')
        refusal = 'Chunks are kept for the pools listed with -privacypoolindex'
        assert_raises_rpc_error(-1, refusal, node.getprivacypoolchunks, pool['birth'])
        assert_raises_rpc_error(-1, refusal, node.getprivacypoolchunk, pool['birth'], 0)
        node = self.restart(listed)
        assert_raises_rpc_error(-1, refusal, node.getprivacypoolchunks, unlisted['birth'])
        assert_raises_rpc_error(-1, refusal, node.getprivacypoolchunk, unlisted['birth'], 0)

        self.log.info('A thread shorter than a chunk is all tail')
        assert_equal(self.check_chunks(pool, 0), [])
        self.extend(pool, 30, 'pool')
        assert_equal(self.check_chunks(pool, 0), [])

        self.log.info('A chunk is sealed when its last transition has %d confirmations' % SEAL)
        self.extend(pool, ROWS + 10, 'pool')
        self.bury(pool, ROWS, SEAL - 1)
        assert_equal(self.listing(pool)['chunks'], 0)
        self.bury(pool, ROWS, SEAL)
        assert_equal(self.listing(pool, sealed=(0, 0))['chunks'], 1)
        first, = self.check_chunks(pool, 1)

        self.log.info('The second chunk says which one it follows')
        self.extend(pool, 2 * ROWS + 52, 'pool')
        # The last transition of the chunk and the one after it are in the same block.
        assert_equal(pool['heights'][2 * ROWS], pool['heights'][2 * ROWS + 1])
        self.bury(pool, 2 * ROWS, SEAL - 1)
        assert_equal(self.listing(pool)['hashes'], [first])
        self.bury(pool, 2 * ROWS, SEAL)
        assert_equal(self.listing(pool, sealed=(1, 1))['hashes'][0], first)
        hashes = self.check_chunks(pool, 2)
        assert_equal(hashes[0], first)
        second = bytes.fromhex(node.getprivacypoolchunk(pool['birth'], 1)['data'])
        header = 5 + len(FORMAT) + 32
        assert_equal(struct.unpack('<I', second[header:header + 4])[0], 1)
        assert_equal(second[header + 4:header + 36].hex(), first)

        self.log.info('A caller that has part of the history lists the chunks it lacks')
        # The chunk that holds the next transition of the caller is the first one listed.
        for have in (None, 0, 1, ROWS - 1):
            assert_equal(self.listing(pool, have)['hashes'], hashes)
        for have in (ROWS, ROWS + 1, 2 * ROWS - 1):
            assert_equal(self.listing(pool, have)['hashes'], hashes[1:])
        for have in (2 * ROWS, 2 * ROWS + 52, 3 * ROWS, 2 ** 62):
            late = self.listing(pool, have)
            assert_equal([late['chunks'], late['hashes']], [2, []])
            assert_equal(late['tail_cursor']['sequence'], 2 * ROWS)
        for wrong in (-1, 2 ** 63, 1.5, '1', True):
            assert_raises_rpc_error(-8, None, node.getprivacypoolchunks, pool['birth'], wrong)
        for wrong in (-1, 4294967296, 1.5, '1', True):
            assert_raises_rpc_error(-8, None, node.getprivacypoolchunk, pool['birth'], wrong)
        assert_raises_rpc_error(-1, None, node.getprivacypoolchunk, pool['birth'])
        assert_raises_rpc_error(-8, 'Birth vout does not exist', node.getprivacypoolchunks, {'txid': pool['birth']['txid'], 'vout': 9})

        self.log.info('Sealed chunks are on disk; a deleted index gives the same chunks')
        node = self.restart(listed)
        assert_equal(self.listing(pool)['hashes'], hashes)
        assert_equal(self.check_chunks(pool, 2), hashes)
        self.stop_node(0)
        shutil.rmtree(index)
        self.start_node(0, listed)
        node = self.nodes[0]
        # A chunk can be asked for before the list.
        assert_equal(node.getprivacypoolchunk(pool['birth'], 1)['hash'], hashes[1])
        assert_equal(self.check_chunks(pool, 2), hashes)
        self.stop_node(0)
        shutil.rmtree(index)
        self.start_node(0, listed)
        node = self.nodes[0]
        assert_equal(self.listing(pool, sealed=(0, 1))['hashes'], hashes)

        self.log.info('A reorganisation deeper than the seal takes back the chunks it reaches')
        gone = pool['heights'][2 * ROWS - 300]
        node.invalidateblock(node.getblockhash(gone))
        # Start with an empty mempool so that the same state can be spent differently.
        node = self.restart(listed + ['-persistmempool=0'])
        assert_equal(node.getrawmempool(), [])
        self.cut(pool, gone)
        assert ROWS < len(pool['txids']) - 1 < 2 * ROWS - 300
        assert_equal(self.check_chunks(pool, 1), [first])
        self.extend(pool, 2 * ROWS + 20, 'replaced')
        assert_equal(self.listing(pool)['hashes'], [first])
        self.bury(pool, 2 * ROWS, SEAL)
        replaced = self.listing(pool, sealed=(1, 1))['hashes']
        assert_equal(replaced[0], first)
        assert replaced[1] != hashes[1]
        assert_equal(self.check_chunks(pool, 2), replaced)
        node = self.restart(listed)
        assert_equal(self.check_chunks(pool, 2), replaced)

        self.log.info('A transition without a row ends the chunks of its pool: the ones before it are served')
        bad = ROWS + 700
        self.extend(odd, 2 * ROWS + 3, 'odd', broken=(bad,))
        self.bury(odd, 2 * ROWS, SEAL)
        refused = 'chunk 1 is not sealed: transition %d has no compact row (publication padding)' % bad
        only = self.expected(odd, 0, bytes(32))
        found = self.listing(odd, sealed=(0, 0), refused=refused)
        assert_equal([found['chunks'], found['hashes']], [1, [hashlib.sha256(only).hexdigest()]])
        assert_equal(found['tail_cursor']['sequence'], ROWS)
        # The node tries again at every call, and the chunk before stays as it was.
        assert_equal(self.listing(odd, refused=refused)['hashes'], found['hashes'])
        assert_equal(node.getprivacypoolchunk(odd['birth'], 0)['data'], only.hex())
        assert_raises_rpc_error(-8, 'Chunk 1 is not sealed: the pool has 1 sealed chunks', node.getprivacypoolchunk, odd['birth'], 1)
        # After the chunk the rows reach that transition, and the pages of transactions go past it.
        tail = found['tail_cursor']
        page = node.getprivacypoolupdates(odd['birth'], tail, bad - ROWS - 1, COMPACT)
        assert_equal([u['sequence'] for u in page['updates']], list(range(ROWS + 1, bad)))
        no_row = 'Transition %d has no compact row (publication padding); read this pool in the raw format' % bad
        assert_raises_rpc_error(-1, no_row, node.getprivacypoolupdates, odd['birth'], page['next_cursor'], 5, COMPACT)
        assert_raises_rpc_error(-1, no_row, node.getprivacypoolupdates, odd['birth'], tail, 1000, COMPACT)
        assert_equal([u['sequence'] for u in node.getprivacypoolupdates(odd['birth'], page['next_cursor'], 5)['updates']], list(range(bad, bad + 5)))
        assert_equal(self.check_chunks(pool, 2), replaced)

if __name__ == '__main__':
    PrivacyPoolChunksTest().main()
