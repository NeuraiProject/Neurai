#!/usr/bin/env python3
# Copyright (c) 2026 The Neurai developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Sealed chunks of the compact rows of a note pool (getprivacypoolchunks, getprivacypoolchunk).

A chunk holds the rows of 1024 consecutive transitions and is sealed when the
last of them has 150 confirmations. It has two parts, each named by its
SHA-256: the state part (the state before the chunk and the rows without their
records) and the records part (height, txid and records of each transition).
The threads are the synthetic ones of rpc_privacypool_rows.py. Both parts of
every chunk are compared with the bytes this test builds from the transitions
it sent, and with the pages of rows of the same transitions. A chunk must keep
its names across restarts and after the index is deleted, and must be taken
back when a reorganisation reaches its rows; the same transitions confirmed at
other heights keep the name of the state part. A transition without a row ends
the chunks of its thread.
"""
import hashlib
import os
import shutil
import struct

from rpc_privacypool import COIN, compact, output
from rpc_privacypool_rows import BASE, COMPACT, FORMAT, FORMS, SCRIPT, created, row, stack, transition
from test_framework.test_framework import NeuraiTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

ROWS = 1024
SEAL = 150
FEE = COIN // 5
PER_BLOCK = 40
RECORD = 148
DESCRIPTOR = ['index', 'state', 'records', 'first_height', 'last_height', 'last_block']


def split(payload):
    """The values of a row (everything before its records) and its records."""
    cut = len(payload) - RECORD * created(FORMS[payload[0]])
    return payload[:cut], payload[cut:]


def state_part(pool_id, index, previous, opening, payloads):
    """The state part of a chunk. The pool id is stored as the node serializes it."""
    out = b'NPS2' + bytes([len(FORMAT)]) + FORMAT.encode() + bytes.fromhex(pool_id)[::-1]
    out += struct.pack('<I', index) + previous + opening + struct.pack('<I', len(payloads))
    return out + b''.join(split(payload)[0] for payload in payloads)


def records_part(pool_id, index, state, entries):
    """The records part of a chunk; `state` is the SHA-256 of its state part. The txids are stored as the node
    serializes them."""
    out = b'NPR2' + bytes.fromhex(pool_id)[::-1] + struct.pack('<I', index) + state + struct.pack('<I', len(entries))
    for height, txid, payload in entries:
        records = split(payload)[1]
        out += struct.pack('<I', height) + bytes.fromhex(txid)[::-1] + bytes([len(records) // RECORD]) + records
    return out


def parts(pool_id, index, previous, opening, entries):
    """Both parts of a chunk from (height, txid, row) of its transitions."""
    state = state_part(pool_id, index, previous, opening, [payload for _, _, payload in entries])
    return state, records_part(pool_id, index, hashlib.sha256(state).digest(), entries)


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
        return {'birth': {'txid': txid, 'vout': 0}, 'txids': [txid], 'funded': value, 'rows': [None], 'heights': [None], 'blocks': [None],
                'openings': [None], 'raws': [None]}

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
            # The state the transition starts from, as its transcript has it.
            thread['openings'].append(t['openings'][:145])
            thread['raws'].append(raw.hex())
            pending += 1
            if pending == PER_BLOCK or sequence == last:
                self.confirm(thread, pending)
                pending = 0

    def confirm(self, thread, pending):
        """Mines a block with the `pending` newest transitions of the thread."""
        node = self.nodes[0]
        block = node.generatetoaddress(1, self.miner)[0]
        thread['heights'] += [node.getblockcount()] * pending
        thread['blocks'] += [block] * pending

    def cut(self, thread, height):
        """Forgets the states confirmed at this height or above."""
        last = max(s for s in range(1, len(thread['txids'])) if thread['heights'][s] < height)
        for member in ('txids', 'rows', 'heights', 'blocks', 'openings', 'raws'):
            del thread[member][last + 1:]

    def bury(self, thread, sequence, confirmations):
        """Mines until the transition has this many confirmations."""
        node = self.nodes[0]
        missing = thread['heights'][sequence] + confirmations - 1 - node.getblockcount()
        assert missing >= 0
        if missing:
            node.generatetoaddress(missing, self.miner)

    def expected(self, thread, index, previous):
        """Both parts of a chunk, from the transitions the test sent."""
        first = index * ROWS + 1
        entries = [(thread['heights'][s], thread['txids'][s], thread['rows'][s]) for s in range(first, first + ROWS)]
        return parts(thread['id'], index, previous, thread['openings'][first], entries)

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
        assert_equal(list(found), ['pool_id', 'format', 'rows_per_chunk', 'confirmations', 'snapshot', 'sealed', 'first', 'chunks', 'tail_cursor'])
        assert_equal([found['pool_id'], found['format'], found['rows_per_chunk'], found['confirmations']], [thread['id'], FORMAT, ROWS, SEAL])
        assert_equal(found['snapshot'], {'height': node.getblockcount(), 'hash': node.getbestblockhash()})
        assert_equal(found['first'], (args[0] if args and args[0] is not None else 0) // ROWS)
        assert_equal([list(descriptor) for descriptor in found['chunks']], [DESCRIPTOR] * max(0, found['sealed'] - found['first']))
        assert_equal([descriptor['index'] for descriptor in found['chunks']], list(range(found['first'], found['sealed'])))
        return found

    def check_chunks(self, thread, count):
        """Every sealed chunk has the bytes of its transitions and follows the one before; the rest is the tail."""
        node = self.nodes[0]
        found = self.listing(thread)
        assert_equal(found['sealed'], count)
        previous = bytes(32)
        for index, descriptor in enumerate(found['chunks']):
            state, records = self.expected(thread, index, previous)
            first, last = index * ROWS + 1, (index + 1) * ROWS
            assert_equal(descriptor, {'index': index, 'state': hashlib.sha256(state).hexdigest(), 'records': hashlib.sha256(records).hexdigest(),
                                      'first_height': thread['heights'][first], 'last_height': thread['heights'][last],
                                      'last_block': thread['blocks'][last]})
            for part, data in (('state', state), ('records', records)):
                assert_equal(node.getprivacypoolchunk(thread['birth'], index, part),
                             {'index': index, 'part': part, 'hash': descriptor[part], 'first_sequence': first, 'rows': ROWS, 'data': data.hex()})
            previous = hashlib.sha256(state).digest()
        for part in ('state', 'records'):
            assert_raises_rpc_error(-8, 'Chunk %d is not sealed: the pool has %d sealed chunks' % (count, count),
                                    node.getprivacypoolchunk, thread['birth'], count, part)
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
        assert_equal(tail, [{'sequence': s, 'txid': thread['txids'][s], 'height': thread['heights'][s], 'blockhash': thread['blocks'][s],
                             'row': thread['rows'][s].hex()} for s in range(count * ROWS + 1, end + 1)])
        # Every update names the block at its height in the active chain.
        blocks = {height: node.getblockhash(height) for height in {u['height'] for u in tail}}
        assert all(u['blockhash'] == blocks[u['height']] for u in tail)
        return found['chunks']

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
        assert_raises_rpc_error(-1, refusal, node.getprivacypoolchunk, pool['birth'], 0, 'state')
        node = self.restart(listed)
        assert_raises_rpc_error(-1, refusal, node.getprivacypoolchunks, unlisted['birth'])
        assert_raises_rpc_error(-1, refusal, node.getprivacypoolchunk, unlisted['birth'], 0, 'records')

        self.log.info('A thread shorter than a chunk is all tail')
        assert_equal(self.check_chunks(pool, 0), [])
        self.extend(pool, 30, 'pool')
        assert_equal(self.check_chunks(pool, 0), [])

        self.log.info('A chunk is sealed when its last transition has %d confirmations' % SEAL)
        self.extend(pool, ROWS + 10, 'pool')
        self.bury(pool, ROWS, SEAL - 1)
        assert_equal(self.listing(pool)['sealed'], 0)
        self.bury(pool, ROWS, SEAL)
        assert_equal(self.listing(pool, sealed=(0, 0))['sealed'], 1)
        first, = self.check_chunks(pool, 1)
        # Every row of the chunk is in one of its parts, and nothing else.
        state = bytes.fromhex(node.getprivacypoolchunk(pool['birth'], 0, 'state')['data'])
        records = bytes.fromhex(node.getprivacypoolchunk(pool['birth'], 0, 'records')['data'])
        header = 5 + len(FORMAT) + 32 + 4 + 32 + 145 + 4
        assert_equal(len(state) + len(records), header + 76 + sum(len(pool['rows'][s]) + 37 for s in range(1, ROWS + 1)))

        self.log.info('The second chunk says which one it follows')
        self.extend(pool, 2 * ROWS + 52, 'pool')
        # The last transition of the chunk and the one after it are in the same block.
        assert_equal(pool['heights'][2 * ROWS], pool['heights'][2 * ROWS + 1])
        self.bury(pool, 2 * ROWS, SEAL - 1)
        assert_equal(self.listing(pool)['chunks'], [first])
        self.bury(pool, 2 * ROWS, SEAL)
        assert_equal(self.listing(pool, sealed=(1, 1))['chunks'][0], first)
        chunks = self.check_chunks(pool, 2)
        assert_equal(chunks[0], first)
        second = bytes.fromhex(node.getprivacypoolchunk(pool['birth'], 1, 'state')['data'])
        at = 5 + len(FORMAT) + 32
        assert_equal(struct.unpack('<I', second[at:at + 4])[0], 1)
        assert_equal(second[at + 4:at + 36].hex(), first['state'])
        # The state before the chunk is the one its first transition starts from.
        assert_equal(second[at + 36:at + 181], pool['openings'][ROWS + 1])
        # The records part names the state part it goes with.
        records = bytes.fromhex(node.getprivacypoolchunk(pool['birth'], 1, 'records')['data'])
        assert_equal(records[40:72].hex(), chunks[1]['state'])

        self.log.info('A caller that has part of the history lists the chunks it lacks')
        # The chunk that holds the next transition of the caller is the first one listed.
        for have in (None, 0, 1, ROWS - 1):
            assert_equal(self.listing(pool, have)['chunks'], chunks)
        for have in (ROWS, ROWS + 1, 2 * ROWS - 1):
            assert_equal(self.listing(pool, have)['chunks'], chunks[1:])
        for have in (2 * ROWS, 2 * ROWS + 52, 3 * ROWS, 2 ** 62):
            late = self.listing(pool, have)
            assert_equal([late['sealed'], late['chunks']], [2, []])
            assert_equal(late['tail_cursor']['sequence'], 2 * ROWS)
        for wrong in (-1, 2 ** 63, 1.5, '1', True):
            assert_raises_rpc_error(-8, None, node.getprivacypoolchunks, pool['birth'], wrong)
        for wrong in (-1, 4294967296, 1.5, '1', True):
            assert_raises_rpc_error(-8, None, node.getprivacypoolchunk, pool['birth'], wrong, 'state')
        for wrong in ('State', 'rows', '', 1, True, None, ['state']):
            assert_raises_rpc_error(-8, 'part must be "state" or "records"', node.getprivacypoolchunk, pool['birth'], 0, wrong)
        assert_raises_rpc_error(-1, None, node.getprivacypoolchunk, pool['birth'])
        assert_raises_rpc_error(-1, None, node.getprivacypoolchunk, pool['birth'], 0)
        assert_raises_rpc_error(-1, None, node.getprivacypoolchunk, pool['birth'], 0, 'state', 'records')
        assert_raises_rpc_error(-8, 'Birth vout does not exist', node.getprivacypoolchunks, {'txid': pool['birth']['txid'], 'vout': 9})

        self.log.info('Sealed chunks are on disk; a deleted index gives the same chunks')
        node = self.restart(listed)
        assert_equal(self.listing(pool)['chunks'], chunks)
        assert_equal(self.check_chunks(pool, 2), chunks)
        self.stop_node(0)
        shutil.rmtree(index)
        self.start_node(0, listed)
        node = self.nodes[0]
        # A part can be asked for before the list.
        assert_equal(node.getprivacypoolchunk(pool['birth'], 1, 'records')['hash'], chunks[1]['records'])
        assert_equal(self.check_chunks(pool, 2), chunks)
        self.stop_node(0)
        shutil.rmtree(index)
        self.start_node(0, listed)
        node = self.nodes[0]
        assert_equal(self.listing(pool, sealed=(0, 1))['chunks'], chunks)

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
        assert_equal(self.listing(pool)['chunks'], [first])
        self.bury(pool, 2 * ROWS, SEAL)
        replaced = self.listing(pool, sealed=(1, 1))['chunks']
        assert_equal(replaced[0], first)
        assert replaced[1]['state'] != chunks[1]['state'] and replaced[1]['records'] != chunks[1]['records']
        assert_equal(self.check_chunks(pool, 2), replaced)
        node = self.restart(listed)
        assert_equal(self.check_chunks(pool, 2), replaced)

        self.log.info('A transition without a row ends the chunks of its pool: the ones before it are served')
        bad = ROWS + 700
        self.extend(odd, 2 * ROWS + 3, 'odd', broken=(bad,))
        self.bury(odd, 2 * ROWS, SEAL)
        refused = 'chunk 1 is not sealed: transition %d has no compact row (publication padding)' % bad
        only_state, only_records = self.expected(odd, 0, bytes(32))
        found = self.listing(odd, sealed=(0, 0), refused=refused)
        assert_equal([found['sealed'], [(c['state'], c['records']) for c in found['chunks']]],
                     [1, [(hashlib.sha256(only_state).hexdigest(), hashlib.sha256(only_records).hexdigest())]])
        assert_equal(found['tail_cursor']['sequence'], ROWS)
        # The node tries again at every call, and the chunk before stays as it was.
        assert_equal(self.listing(odd, refused=refused)['chunks'], found['chunks'])
        assert_equal(node.getprivacypoolchunk(odd['birth'], 0, 'state')['data'], only_state.hex())
        assert_equal(node.getprivacypoolchunk(odd['birth'], 0, 'records')['data'], only_records.hex())
        assert_raises_rpc_error(-8, 'Chunk 1 is not sealed: the pool has 1 sealed chunks', node.getprivacypoolchunk, odd['birth'], 1, 'state')
        # After the chunk the rows reach that transition, and the pages of transactions go past it.
        tail = found['tail_cursor']
        page = node.getprivacypoolupdates(odd['birth'], tail, bad - ROWS - 1, COMPACT)
        assert_equal([u['sequence'] for u in page['updates']], list(range(ROWS + 1, bad)))
        no_row = 'Transition %d has no compact row (publication padding); read this pool in the raw format' % bad
        assert_raises_rpc_error(-1, no_row, node.getprivacypoolupdates, odd['birth'], page['next_cursor'], 5, COMPACT)
        assert_raises_rpc_error(-1, no_row, node.getprivacypoolupdates, odd['birth'], tail, 1000, COMPACT)
        assert_equal([u['sequence'] for u in node.getprivacypoolupdates(odd['birth'], page['next_cursor'], 5)['updates']], list(range(bad, bad + 5)))
        assert_equal(self.check_chunks(pool, 2), replaced)

        self.log.info('The same transitions confirmed one block later keep the name of the state part')
        gone = pool['heights'][2 * ROWS - 300]
        sent = [(s, pool['raws'][s], pool['heights'][s], pool['rows'][s], pool['openings'][s])
                for s in range(1, len(pool['txids'])) if pool['heights'][s] >= gone]
        node.invalidateblock(node.getblockhash(gone))
        node = self.restart(listed + ['-persistmempool=0'])
        assert_equal(node.getrawmempool(), [])
        self.cut(pool, gone)
        assert_equal(self.check_chunks(pool, 1), [first])
        # An empty block, then each block of transitions again, in the same order.
        node.generatetoaddress(1, self.miner)
        for at, (sequence, raw, height, payload, opening) in enumerate(sent):
            assert_equal(sequence, len(pool['txids']))
            pool['txids'].append(node.sendrawtransaction(raw, True))
            pool['rows'].append(payload)
            pool['openings'].append(opening)
            pool['raws'].append(raw)
            if at + 1 == len(sent) or sent[at + 1][2] != height:
                self.confirm(pool, sum(1 for entry in sent if entry[2] == height))
        assert_equal([pool['heights'][entry[0]] for entry in sent], [entry[2] + 1 for entry in sent])
        self.bury(pool, 2 * ROWS, SEAL)
        moved = self.listing(pool, sealed=(1, 1))['chunks']
        assert_equal(moved[0], first)
        assert_equal(moved[1]['state'], replaced[1]['state'])
        assert moved[1]['records'] != replaced[1]['records']
        assert_equal([moved[1]['first_height'], moved[1]['last_height']], [replaced[1]['first_height'], replaced[1]['last_height'] + 1])
        assert_equal(self.check_chunks(pool, 2), moved)
        node = self.restart(listed)
        assert_equal(self.check_chunks(pool, 2), moved)

        self.log.info('A tip that goes back above the last block of a chunk leaves the chunk out until it is buried again')
        # The last transition of chunk 1 has exactly the confirmations of the seal: one block less leaves its block in
        # the chain, one confirmation short.
        assert_equal(node.getblockcount() - pool['heights'][2 * ROWS] + 1, SEAL)
        top = node.getbestblockhash()
        node.invalidateblock(top)
        assert_equal(node.getblockhash(pool['heights'][2 * ROWS]), pool['blocks'][2 * ROWS])
        short = self.listing(pool)
        assert_equal([short['sealed'], short['chunks']], [1, [first]])
        assert_equal(short['tail_cursor']['sequence'], ROWS)
        for part in ('state', 'records'):
            assert_raises_rpc_error(-8, 'Chunk 1 is not sealed: the pool has 1 sealed chunks', node.getprivacypoolchunk, pool['birth'], 1, part)
        # The block comes back: the chunk is listed again as it was, without being sealed again.
        node.reconsiderblock(top)
        assert_equal(self.listing(pool)['chunks'], moved)
        assert_equal(self.check_chunks(pool, 2), moved)


if __name__ == '__main__':
    PrivacyPoolChunksTest().main()
