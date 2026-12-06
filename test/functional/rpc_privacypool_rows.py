#!/usr/bin/env python3
# Copyright (c) 2026 The Neurai developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Compact rows of a note pool's state thread (getprivacypoolupdates, format "compact").

The threads are synthetic. Their witnesses have the layout of the XNA note pool
contract and carry public values chosen by the test, and their leaves accept
any arguments. The transport is under test: a row must be the one of its
transition whether the node reads it from the transaction or from the disk
index, across restarts, growth and reorganisations. Every page of rows is
compared with the same page of transactions.
"""
import hashlib
import json
import os
import shutil
import struct

from rpc_privacypool import COIN, compact, output, program
from test_framework.test_framework import NeuraiTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

BASE = ['-txindex=1', '-spentindex=1', '-bypassdownload=1']
COMPACT = {'format': 'compact'}
FORMAT = 'c7-compact-v2'
FORMS = ['D0', 'D1', 'T1', 'T2', 'T3', 'W_partial_no_change', 'W_partial_change', 'W_full_no_change', 'J2']
VECTORS = os.path.join(os.path.dirname(os.path.realpath(__file__)), '..', '..', 'src', 'test', 'data', 'privacy_pool_rows.json')
FEE = COIN // 2
PLAIN_LEAF = b'\x51'


def tagged(tag, data):
    t = hashlib.sha256(tag).digest()
    return hashlib.sha256(t + t + data).digest()


def leaf_hash(script):
    return tagged(b'NeuraiAuthLeaf', b'\x01' + compact(len(script)) + script)


# Two leaves that drop the arguments of the contract's forms: eleven when the
# transition creates notes, ten when it does not.
WITH_NOTES = b'\x75' * 11 + b'\x51'
WITHOUT_NOTES = b'\x75' * 10 + b'\x51'
TREE = tagged(b'NeuraiAuthBranch', b''.join(sorted([leaf_hash(WITH_NOTES), leaf_hash(WITHOUT_NOTES)])))
SCRIPT = b'\x51\x20' + tagged(b'NeuraiAuthScript', b'\x04\x00' + TREE)


def filler(label, size):
    return hashlib.shake_256(label.encode()).digest(size)


def created(form):
    if form in ('D0', 'D1', 'T1', 'W_partial_change', 'J2'):
        return 1
    return {'T2': 2, 'T3': 3}.get(form, 0)


def spent(form):
    return 0 if form in ('D0', 'D1') else 2 if form == 'J2' else 1


def transition(label, form, root_index=7):
    """Public values of a transition of this form. The label makes them unique."""
    return {
        'form': form,
        'root_index': root_index if spent(form) else None,
        'nullifiers': [filler('%s/nf/%d' % (label, i), 32) for i in range(spent(form))],
        'commitments': [filler('%s/cm/%d' % (label, i), 32) for i in range(created(form))],
        'records': [b'\x02' + filler('%s/record/%d' % (label, i), 229) for i in range(created(form))],
        # The state openings before and after the transition, 145 bytes each.
        'openings': filler('%s/openings' % label, 290),
        'label': label,
    }


def row(t):
    out = bytes([FORMS.index(t['form'])])
    if t['nullifiers']:
        out += struct.pack('<I', t['root_index'])
    out += b''.join(t['nullifiers']) + b''.join(t['commitments'])
    # The root of the note tree after the transition, the first value of the opening after it.
    if t['commitments']:
        out += t['openings'][145:177]
    # View tag and ephemeral key, then bytes 65..180 of the ciphertext.
    return out + b''.join(r[1:34] + r[99:214] for r in t['records'])


def stack(t):
    """Witness of the state input, as the contract lays it out."""
    join = t['form'] == 'J2'
    nullifiers, commitments, label = t['nullifiers'], t['commitments'], t['label']
    # Profile, form, the state opening before and after, the public values and the tree paths.
    transcript = bytes([3 if join else 2, FORMS.index(t['form'])]) + t['openings']
    transcript += b''.join(nullifiers) or bytes(32)
    transcript += b''.join(commitments)
    if nullifiers:
        transcript += struct.pack('<I', t['root_index']) + filler(label + '/history', 1024)
    transcript += filler(label + '/paths', 2120 * len(nullifiers) + 3144 * len(commitments) + (1024 if commitments else 0))
    items = [b'\x10'] + [transcript[at:at + 3072] for at in range(0, 5 * 3072, 3072)]
    items += [filler(label + '/proof', 128), filler(label + '/key', 296)]
    if commitments:
        publication = b'\x03\x01' if join else bytes([2, len(commitments)])
        publication += (b''.join(nullifiers) or bytes(32)) + b''.join(commitments) + b''.join(t['records'])
        publication += bytes(4096 - len(publication))
        items += [publication[:2048], publication[2048:], filler(label + '/amount', 32)]
        leaf, sibling = WITH_NOTES, WITHOUT_NOTES
    else:
        items += [nullifiers[0], filler(label + '/root', 32)]
        leaf, sibling = WITHOUT_NOTES, WITH_NOTES
    return items + [filler(label + '/prevouts', 36), leaf, b'\x01' + leaf_hash(sibling)]


class PrivacyPoolRowsTest(NeuraiTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [BASE]

    def restart(self, args):
        self.stop_node(0)
        self.start_node(0, args)
        return self.nodes[0]

    def fund(self, script, value):
        """A thread: what the test knows of each of its states, by sequence."""
        node = self.nodes[0]
        empty = struct.pack('<I', 2) + b'\x00\x01' + output(value, script) + bytes(4)
        funded = node.fundrawtransaction(empty.hex(), {'changePosition': 1})
        signed = node.signrawtransaction(funded['hex'])
        assert signed['complete']
        txid = node.sendrawtransaction(signed['hex'], True)
        return {'birth': {'txid': txid, 'vout': 0}, 'script': script, 'txids': [txid], 'values': [value], 'rows': [None], 'blocks': []}

    def spend(self, thread, items, second_input=False):
        """One transition: spends the newest state and creates the next one at output 0."""
        node = self.nodes[0]
        value = thread['values'][-1] - FEE
        points = [(thread['txids'][-1], 0)]
        witness = compact(len(items)) + b''.join(compact(len(item)) + item for item in items)
        if second_input:
            coin = next(c for c in node.listunspent() if c['amount'] > 2)
            points.insert(0, (coin['txid'], coin['vout']))
            value += int(coin['amount'] * COIN)
            witness = b'\x00' + witness
        raw = (struct.pack('<I', 3) + b'\x00\x01' + compact(len(points)) +
               b''.join(bytes.fromhex(txid)[::-1] + struct.pack('<I', n) + b'\x00' + b'\xff' * 4 for txid, n in points) +
               b'\x01' + output(value, thread['script']) + witness + bytes(4))
        if second_input:
            raw = bytes.fromhex(node.signrawtransaction(raw.hex())['hex'])
        thread['txids'].append(node.sendrawtransaction(raw.hex(), True))
        thread['values'].append(value)

    def mine(self, *threads):
        node = self.nodes[0]
        block = node.generatetoaddress(1, self.miner)[0]
        height = node.getblockcount()
        for thread in threads:
            thread['blocks'] += [(height, block)] * (len(thread['txids']) - len(thread['blocks']))
        return block

    def extend(self, thread, transitions, per_block=3, second_input=()):
        for count, t in enumerate(transitions, 1):
            self.spend(thread, stack(t), second_input=len(thread['txids']) in second_input)
            thread['rows'].append(row(t).hex())
            if count % per_block == 0 or count == len(transitions):
                self.mine(thread)

    def cut(self, thread, sequence):
        """Forgets the states after this one."""
        for member in ('txids', 'values', 'rows', 'blocks'):
            del thread[member][sequence + 1:]

    def cursor(self, thread, sequence):
        """An unfinished cursor at a state of the thread, pinned to the tip."""
        node = self.nodes[0]
        height, block = thread['blocks'][sequence]
        return {'version': 1, 'pool_id': thread['id'], 'position': {'txid': thread['txids'][sequence], 'vout': 0},
                'sequence': sequence, 'anchor': {'height': height, 'hash': block},
                'snapshot': {'height': node.getblockcount(), 'hash': node.getbestblockhash()}, 'complete': False}

    def page(self, thread, cursor=None, limit=1000):
        """A page of rows, checked against the same page of transactions."""
        node = self.nodes[0]
        raw = node.getprivacypoolupdates(thread['birth'], cursor, limit)
        rows = node.getprivacypoolupdates(thread['birth'], cursor, limit, COMPACT)
        assert_equal(list(rows)[-2:], ['format', 'updates'])
        assert_equal(rows['format'], FORMAT)
        assert 'format' not in raw
        assert_equal({k: v for k, v in rows.items() if k not in ('format', 'updates')}, {k: v for k, v in raw.items() if k != 'updates'})
        # Every update names the block at its height in the active chain.
        blocks = {height: node.getblockhash(height) for height in {u['height'] for u in raw['updates']}}
        for update in raw['updates']:
            assert_equal(update['txid'], thread['txids'][update['sequence']])
            assert_equal(update['height'], thread['blocks'][update['sequence']][0])
            assert_equal(update['blockhash'], blocks[update['height']])
        assert_equal(rows['updates'], [{'sequence': u['sequence'], 'txid': u['txid'], 'height': u['height'], 'blockhash': blocks[u['height']],
                                        'row': thread['rows'][u['sequence']]} for u in raw['updates']])
        return rows

    def sequences(self, thread, cursor=None, limit=1000, indexed=None):
        """Sequences of a page of rows. `indexed` is how many of them the node must take from its index."""
        log = os.path.join(self.nodes[0].datadir, 'regtest', 'debug.log')
        before = os.path.getsize(log)
        found = [update['sequence'] for update in self.page(thread, cursor, limit)['updates']]
        if indexed is not None:
            with open(log, errors='replace') as f:
                f.seek(before)
                pages = [line.split('Privacy pool rows: ')[1].strip() for line in f if 'Privacy pool rows: ' in line]
            first = (cursor['sequence'] if cursor else 0) + 1
            assert_equal(pages, ['%s:0, %d from sequence %d, %d of them from the index' % (thread['birth']['txid'], len(found), first, indexed)])
        return found

    def run_test(self):
        node = self.nodes[0]
        self.miner = node.getnewaddress('', 'legacy')
        node.generatetoaddress(110, self.miner)
        pool = self.fund(SCRIPT, 200 * COIN)
        odd = self.fund(SCRIPT, 20 * COIN)
        small = self.fund(SCRIPT, 20 * COIN)
        plain = self.fund(program(PLAIN_LEAF), 20 * COIN)
        threads = [pool, odd, small, plain]
        self.mine(*threads)
        for thread in threads:
            thread['id'] = node.getprivacypoolinfo(thread['birth'])['pool_id']

        self.log.info('A thread without transitions has no rows')
        assert_equal(self.sequences(pool), [])

        self.log.info('One transition per form, with the values of the shared vectors')
        with open(VECTORS) as f:
            vectors = json.load(f)
        assert_equal(vectors['format'], FORMAT)
        assert_equal([v['form'] for v in vectors['rows']], FORMS)
        shared = []
        for v in vectors['rows']:
            label = 'vector/' + v['form']
            openings = filler(label + '/openings', 290)
            if v['note_root']:
                openings = openings[:145] + bytes.fromhex(v['note_root']) + openings[177:]
            t = {'form': v['form'], 'root_index': v['root_index'], 'label': label, 'openings': openings,
                 **{name: [bytes.fromhex(item) for item in v[name]] for name in ('nullifiers', 'commitments', 'records')}}
            assert_equal(row(t).hex(), v['row'])
            shared.append(t)
        self.extend(pool, shared, per_block=4)
        assert_equal(self.sequences(pool, indexed=0), list(range(1, 10)))
        assert_equal(pool['rows'][1:], [v['row'] for v in vectors['rows']])

        self.log.info('A longer thread; in one transition the state is the second input')
        self.extend(pool, [transition('pool/%d' % n, FORMS[(5 * n) % len(FORMS)], root_index=n * n) for n in range(10, 25)],
                    per_block=5, second_input=(12,))
        whole = self.page(pool)
        assert_equal([update['sequence'] for update in whole['updates']], list(range(1, 25)))
        assert whole['history_complete'] and not whole['has_more']
        assert_equal(whole['current_state']['txid'], pool['txids'][24])
        end = whole['next_cursor']
        assert_equal(node.getrawtransaction(pool['txids'][12], True)['vin'][1]['txid'], pool['txids'][11])

        self.log.info('Pages of rows and pages of transactions share their cursors')
        cursor, read, compact_page = None, 0, True
        while True:
            options = [COMPACT] if compact_page else []
            page = node.getprivacypoolupdates(pool['birth'], cursor, 7, *options)
            assert_equal([update['sequence'] for update in page['updates']], list(range(read + 1, min(read + 7, 24) + 1)))
            assert_equal(list(page['updates'][0]), ['sequence', 'txid', 'height', 'blockhash', 'row'] if compact_page else
                         ['sequence', 'txid', 'wtxid', 'height', 'blockhash', 'input_index', 'spent', 'state', 'raw', 'witness'])
            read += len(page['updates'])
            cursor = page['next_cursor']
            compact_page = not compact_page
            if not page['has_more']:
                break
        assert_equal(read, 24)
        assert_equal(cursor, end)
        for sequence in (0, 1, 23):
            page = self.page(pool, self.cursor(pool, sequence), 1)
            assert_equal([update['sequence'] for update in page['updates']], [sequence + 1])
            assert_equal(page['has_more'], sequence != 23)
        assert_equal(self.sequences(pool, end), [])

        self.log.info('The format option')
        assert_equal(node.getprivacypoolupdates(pool['birth'], None, 5, {'format': 'raw'}), node.getprivacypoolupdates(pool['birth'], None, 5))
        # Rows have no witness to leave out.
        assert_equal(node.getprivacypoolupdates(pool['birth'], None, 5, {'format': 'compact', 'witness': False}),
                     node.getprivacypoolupdates(pool['birth'], None, 5, COMPACT))
        for wrong in ('rows', 'Compact', '', 1, True, ['compact']):
            assert_raises_rpc_error(-8, 'options format must be', node.getprivacypoolupdates, pool['birth'], None, 5, {'format': wrong})
        assert_raises_rpc_error(-8, 'out of range', node.getprivacypoolupdates, pool['birth'], None, 1001, COMPACT)
        assert 'format' not in node.getprivacypoolinfo(pool['birth'])

        self.log.info('A thread of another contract has no rows')
        assert_equal(self.sequences(plain), [])
        for _ in range(2):
            self.spend(plain, [b'\x00', PLAIN_LEAF])
        self.mine(plain)
        assert_raises_rpc_error(-1, 'Transition 1 has no compact row (state input is not a MAST spend); read this pool in the raw format',
                                node.getprivacypoolupdates, plain['birth'], None, 5, COMPACT)
        assert_equal(len(node.getprivacypoolupdates(plain['birth'])['updates']), 2)

        self.log.info('A transition with another layout stops the rows, not the transactions')
        broken = stack(transition('odd/2', 'T2'))
        broken[9] = broken[9][:-1] + b'\x01'  # the publication is not padded with zeros
        self.extend(odd, [transition('odd/1', 'T1')])
        self.spend(odd, broken)
        odd['rows'].append(None)
        self.mine(odd)
        self.extend(odd, [transition('odd/3', 'W_full_no_change')])
        refusal = 'Transition 2 has no compact row (publication padding)'

        def check_odd():
            first = self.page(odd, None, 1)
            assert_equal([update['sequence'] for update in first['updates']], [1])
            assert first['has_more']
            assert_raises_rpc_error(-1, refusal, node.getprivacypoolupdates, odd['birth'], first['next_cursor'], 1, COMPACT)
            assert_raises_rpc_error(-1, refusal, node.getprivacypoolupdates, odd['birth'], None, 1000, COMPACT)
            second = node.getprivacypoolupdates(odd['birth'], first['next_cursor'], 1)
            assert_equal(second['updates'][0]['txid'], odd['txids'][2])
            assert_equal(self.sequences(odd, second['next_cursor']), [3])
        check_odd()

        self.log.info('With the index, the first page records the rows it reads')
        listed = BASE + ['-privacypoolindex=%s:0' % thread['birth']['txid'] for thread in (pool, odd)]
        index = os.path.join(node.datadir, 'regtest', 'indexes', 'privacypool')
        node = self.restart(listed)
        assert_equal(self.sequences(pool, None, 5, indexed=0), [1, 2, 3, 4, 5])
        assert_equal(self.sequences(pool, indexed=5), list(range(1, 25)))
        assert_equal(self.sequences(pool, indexed=24), list(range(1, 25)))
        assert_equal(self.sequences(pool, end, indexed=0), [])
        assert os.path.isdir(index)

        self.log.info('A saved cursor makes the node follow the thread and record every row')
        saved = self.cursor(pool, 20)
        for fresh in (False, True):
            self.stop_node(0)
            if fresh:
                shutil.rmtree(index)
            self.start_node(0, listed)
            node = self.nodes[0]
            assert_equal(self.sequences(pool, saved, 2, indexed=2), [21, 22])
            assert_equal(self.sequences(pool, indexed=24), list(range(1, 25)))
            assert_equal(self.sequences(pool, self.cursor(pool, 9), 4, indexed=4), [10, 11, 12, 13])
        check_odd()
        node = self.restart(listed)
        # Following a thread records the rows it can and passes over the transition that has none.
        assert_equal(self.sequences(odd, self.cursor(odd, 2), indexed=1), [3])
        assert_equal(self.sequences(odd, None, 1, indexed=1), [1])
        check_odd()

        self.log.info('A pool that is not listed is read from its transactions')
        self.extend(small, [transition('small/%d' % n, form) for n, form in enumerate(('D1', 'J2'), 1)])
        for _ in range(2):
            assert_equal(self.sequences(small, indexed=0), [1, 2])
        assert_equal(self.sequences(small, self.cursor(small, 1), indexed=0), [2])

        self.log.info('The thread grows: a cursor keeps the chain it was taken on')
        pinned = self.page(pool, None, 3)['next_cursor']
        assert not pinned['complete']
        self.extend(pool, [transition('pool/%d' % n, FORMS[n % len(FORMS)], root_index=n) for n in range(25, 31)])
        assert_equal(self.sequences(pool, end, indexed=0), list(range(25, 31)))
        grown = self.page(pool, end)['next_cursor']
        node = self.restart(listed)
        # The cursor of the new end is not on disk yet, so this call follows the growth.
        assert_equal(self.sequences(pool, grown, indexed=0), [])
        assert_equal(self.sequences(pool, end, indexed=6), list(range(25, 31)))
        # The newer rows are on disk, but their blocks are above the cursor's chain.
        assert_equal(self.sequences(pool, pinned, indexed=21), list(range(4, 25)))
        page = self.page(pool, pinned)
        assert_equal([update['sequence'] for update in page['updates']], list(range(4, 25)))
        assert page['history_complete']
        assert_equal(page['snapshot'], pinned['snapshot'])
        assert_equal(self.sequences(pool, page['next_cursor']), list(range(25, 31)))

        self.log.info('A reorganisation replaces the newest transitions')
        assert_equal(self.sequences(pool, indexed=30), list(range(1, 31)))
        abandoned = pool['rows'][28:]
        node.invalidateblock(pool['blocks'][28][1])
        assert_raises_rpc_error(-8, 'reorganized', node.getprivacypoolupdates, pool['birth'], grown, 5, COMPACT)
        # Start with an empty mempool so that the same state can be spent differently.
        node = self.restart(listed + ['-persistmempool=0'])
        assert_equal(node.getrawmempool(), [])
        self.cut(pool, 27)
        assert_equal(self.sequences(pool, self.cursor(pool, 20), indexed=7), list(range(21, 28)))
        # Two transitions where there were three: the third row on disk belongs to no chain.
        self.extend(pool, [transition('pool/replaced/%d' % n, form) for n, form in ((28, 'T3'), (29, 'D0'))], per_block=1)
        assert pool['rows'][28] != abandoned[0] and pool['rows'][29] != abandoned[1]
        # The rows on disk name blocks that left the chain: they are read again and replaced.
        assert_equal(self.sequences(pool, self.cursor(pool, 27), indexed=0), [28, 29])
        assert_equal(self.sequences(pool, self.cursor(pool, 27), indexed=2), [28, 29])
        node = self.restart(listed + ['-persistmempool=0'])
        assert_equal(self.sequences(pool, self.cursor(pool, 27), indexed=2), [28, 29])
        assert_equal(self.sequences(pool, indexed=29), list(range(1, 30)))
        self.extend(pool, [transition('pool/replaced/30', 'W_partial_change')])
        assert pool['rows'][30] != abandoned[2]
        assert_equal(self.sequences(pool, self.cursor(pool, 29), indexed=0), [30])
        node = self.restart(listed)
        assert_equal(self.sequences(pool, indexed=30), list(range(1, 31)))


if __name__ == '__main__':
    PrivacyPoolRowsTest().main()
