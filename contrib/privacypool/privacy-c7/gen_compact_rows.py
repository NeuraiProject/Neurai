#!/usr/bin/env python3
# Copyright (c) 2026 The Neurai developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test vectors of the compact rows served by getprivacypoolupdates (c7-compact-v2)
and of the chunks served by getprivacypoolchunk.

src/test/data/privacy_pool_rows.json:

"rows" has one vector per form of the pool contract. Each gives the public
values of a transition and the row that stands for it. The layout is described
in src/privacypoolrows.h and in doc/covenants.md; this file is an independent
implementation of it, used by the node tests and by the wallet library.

"records" has the note records of the C7 vectors (privacy_c7_vectors.json) as a
row carries them, in 148 bytes, with what each scanner of the reference
(c7_ref.py) makes of them. The negative records are there too, except the two
that a row cannot carry: a record of another length or version.

src/test/data/privacy_pool_chunks.json:

"chunks" has three consecutive chunks, each in its two parts (the state part
and the records part) with the values they are made of. The node makes chunks
of 1024 rows; these have four, and between them every form. Each opening is the
state that the rows before it leave: note root, tree sizes and mode.

    gen_compact_rows.py            compare with both files
    gen_compact_rows.py --write    rewrite them
"""
import hashlib
import json
import struct
import sys
from pathlib import Path

import c7_ref as c
import gen_c7_vectors as g

FORMAT = 'c7-compact-v2'
FORMS = ['D0', 'D1', 'T1', 'T2', 'T3', 'W_partial_no_change', 'W_partial_change', 'W_full_no_change', 'J2']
RECORD_BYTES = 230
COMPACT_RECORD_BYTES = 148
OPENING_BYTES = 145
STATE_MAGIC, RECORDS_MAGIC = b'NPS2', b'NPR2'
CHUNK_ROWS = 1024
DATA = Path(__file__).resolve().parents[3] / 'src/test/data'
VECTORS = DATA / 'privacy_pool_rows.json'
CHUNKS = DATA / 'privacy_pool_chunks.json'


def created(form):
    """Notes a transition of this form creates."""
    if form in ('D0', 'D1', 'T1', 'W_partial_change', 'J2'):
        return 1
    return {'T2': 2, 'T3': 3}.get(form, 0)


def spent(form):
    """Nullifiers a transition of this form reveals."""
    return 0 if form in ('D0', 'D1') else 2 if form == 'J2' else 1


def compact_record(record):
    """View tag, ephemeral key and bytes 65..180 of the ciphertext of a 230-byte record."""
    assert len(record) == RECORD_BYTES and record[0] == 2
    return record[1:34] + record[34 + 65:34 + 180]


def row(form, root_index, nullifiers, commitments, note_root, records):
    """The row of a transition. `note_root` is the root of the note tree after it; None when it creates no note."""
    assert len(nullifiers) == spent(form) and len(commitments) == len(records) == created(form)
    assert (root_index is None) == (spent(form) == 0)
    assert (note_root is None) == (created(form) == 0)
    out = bytes([FORMS.index(form)])
    if root_index is not None:
        out += struct.pack('<I', root_index)
    out += b''.join(nullifiers) + b''.join(commitments) + (note_root or b'')
    return out + b''.join(compact_record(r) for r in records)


def values_length(code):
    """Bytes of a row before its records: form, root index, nullifiers, commitments and note root."""
    form = FORMS[code]
    return 1 + (4 if spent(form) else 0) + 32 * (spent(form) + created(form)) + (32 if created(form) else 0)


def split(payload):
    """The values of a row and its records, or ValueError when the row does not have the length of its form."""
    if not payload or payload[0] >= len(FORMS):
        raise ValueError('unknown form')
    values, count = values_length(payload[0]), created(FORMS[payload[0]])
    if len(payload) != values + COMPACT_RECORD_BYTES * count:
        raise ValueError('row length')
    return payload[:values], [payload[values + COMPACT_RECORD_BYTES * i:values + COMPACT_RECORD_BYTES * (i + 1)]
                              for i in range(count)]


def state_part(pool_id, index, previous, opening, payloads, layout=FORMAT):
    """The state part of a chunk: the opening, then each row without its records. The pool id is given as the RPC
    prints it and stored as the node serializes it, byte-reversed. `previous` is the SHA-256 of the state part of
    the chunk before, zeros for the first."""
    assert len(previous) == 32 and len(opening) == OPENING_BYTES and len(layout) < 256
    out = STATE_MAGIC + bytes([len(layout)]) + layout.encode() + bytes.fromhex(pool_id)[::-1]
    out += struct.pack('<I', index) + previous + opening + struct.pack('<I', len(payloads))
    return out + b''.join(split(p)[0] for p in payloads)


def records_part(pool_id, index, state, entries):
    """The records part of a chunk. `entries` are (height, txid, row), with txids as the RPC prints them; `state`
    is the SHA-256 of the state part of the same chunk."""
    assert len(state) == 32
    out = RECORDS_MAGIC + bytes.fromhex(pool_id)[::-1] + struct.pack('<I', index) + state
    out += struct.pack('<I', len(entries))
    for height, txid, payload in entries:
        records = split(payload)[1]
        out += struct.pack('<I', height) + bytes.fromhex(txid)[::-1] + bytes([len(records)]) + b''.join(records)
    return out


class _Reader:
    def __init__(self, data, what):
        self.data, self.at, self.what = data, 0, what

    def take(self, size):
        if self.at + size > len(self.data):
            raise ValueError(self.what + ' is cut short')
        self.at += size
        return self.data[self.at - size:self.at]

    def number(self):
        return struct.unpack('<I', self.take(4))[0]

    def end(self):
        if self.at != len(self.data):
            raise ValueError('bytes after the last row')


def read_state_part(data):
    """The members of a state part, each row without its records, or ValueError when it is not one."""
    r = _Reader(data, 'state part')
    if r.take(4) != STATE_MAGIC:
        raise ValueError('not a state part')
    layout = r.take(r.take(1)[0]).decode('ascii', 'replace')
    if layout != FORMAT:
        raise ValueError('row layout ' + layout)
    pool_id = r.take(32)[::-1].hex()
    index = r.number()
    previous = r.take(32)
    opening = r.take(OPENING_BYTES)
    rows = []
    for _ in range(r.number()):
        code = r.take(1)[0]
        if code >= len(FORMS):
            raise ValueError('unknown form')
        rows.append(bytes([code]) + r.take(values_length(code) - 1))
    r.end()
    return {'layout': layout, 'pool_id': pool_id, 'index': index, 'previous': previous, 'opening': opening, 'rows': rows}


def read_records_part(data):
    """The members of a records part, or ValueError when it is not one."""
    r = _Reader(data, 'records part')
    if r.take(4) != RECORDS_MAGIC:
        raise ValueError('not a records part')
    pool_id = r.take(32)[::-1].hex()
    index = r.number()
    state = r.take(32)
    rows = []
    for _ in range(r.number()):
        height = r.number()
        txid = r.take(32)[::-1].hex()
        rows.append((height, txid, [r.take(COMPACT_RECORD_BYTES) for _ in range(r.take(1)[0])]))
    r.end()
    return {'pool_id': pool_id, 'index': index, 'state': state, 'rows': rows}


def read_chunk(state, records):
    """The rows of a chunk from its two parts, as (height, txid, row), or ValueError when they do not go together."""
    s, r = read_state_part(state), read_records_part(records)
    if r['state'] != hashlib.sha256(state).digest():
        raise ValueError('records of another state part')
    if (r['pool_id'], r['index'], len(r['rows'])) != (s['pool_id'], s['index'], len(s['rows'])):
        raise ValueError('records of another chunk')
    out = []
    for values, (height, txid, kept) in zip(s['rows'], r['rows']):
        if len(kept) != created(FORMS[values[0]]):
            raise ValueError('record count')
        out.append((height, txid, values + b''.join(kept)))
    return out


def field(label):
    """A nonzero value below the BN254 scalar modulus in either byte order."""
    return b'\x00' + hashlib.sha256(label.encode()).digest()[1:31] + b'\x00'


def record(label):
    stream = b''.join(hashlib.sha256(('%s/%d' % (label, i)).encode()).digest() for i in range(8))
    return b'\x02' + stream[:RECORD_BYTES - 1]


def outcome(scan):
    """The result of a scanner, or the reason it gives for a record that is not a note of the account."""
    try:
        return scan()
    except c.C7Error as e:
        return e.reason


def scanned(name, account, record, cm):
    """A record of the C7 vectors as a row carries it, read by both scanners."""
    compact = c.compact_record(record)
    out = {'name': name, 'account': account, 'cm': cm.hex(), 'compact': compact.hex()}
    owner = g.accounts()[account]
    for scanner, scan in (('receive', lambda: c.scan_receive(compact, cm, owner.view_key())),
                          ('full', lambda: c.scan_full(compact, cm, owner))):
        found = outcome(scan)
        if isinstance(found, str):
            out[scanner] = found
            continue
        out[scanner] = found['status']
        out.update(branch=found['branch'], index=found['index'], amount=str(found['amount']))
        if 'nf' in found:
            out['nf'] = found['nf'].hex()
    return out


def note_records():
    source = json.loads(g.OUT.read_text())
    out = [scanned(n['name'], n['to']['account'], bytes.fromhex(n['record']), bytes.fromhex(n['cm'])) for n in source['notes']]
    for n in source['negatives']:
        record = bytes.fromhex(n['record'])
        if len(record) == RECORD_BYTES and record[0] == c.RECORD_VERSION:
            out.append(scanned(n['name'], n['account'], record, bytes.fromhex(n['cm'])))
    return out


def vectors():
    rows = []
    root_indexes = iter([0, 1, 258, 0x01020304, 77, 0xfffffffe, 3])
    for form in FORMS:
        nullifiers = [field('%s/nf/%d' % (form, i)) for i in range(spent(form))]
        commitments = [field('%s/cm/%d' % (form, i)) for i in range(created(form))]
        records = [record('%s/record/%d' % (form, i)) for i in range(created(form))]
        root_index = next(root_indexes) if spent(form) else None
        note_root = field('%s/note_root' % form) if created(form) else None
        rows.append({
            'form': form,
            'root_index': root_index,
            'nullifiers': [v.hex() for v in nullifiers],
            'commitments': [v.hex() for v in commitments],
            'note_root': note_root.hex() if note_root else None,
            'records': [v.hex() for v in records],
            'row': row(form, root_index, nullifiers, commitments, note_root, records).hex(),
        })
    return {'format': FORMAT, 'rows': rows, 'records': note_records()}


def opening(state):
    """A state opening: the roots of the note, nullifier and commitment trees, their sizes, the mode, and the root
    and size of the tree of historical note roots."""
    return (state['notes_root'] + state['nfs_root'] + state['cms_root'] +
            struct.pack('<III', state['notes'], state['nfs'], state['cms']) + bytes([state['mode']]) +
            state['history_root'] + struct.pack('<I', state['roots']))


def chunk_vectors():
    """Three chunks of four rows, one after the other. Heights, txids and the roots of the trees other than the
    note tree are arbitrary; the sizes, the mode and the note root follow the rows. One height uses its four bytes."""
    pool_id = hashlib.sha256(b'pool').hexdigest()
    forms = ['D0', 'D1', 'T1', 'T2', 'T3', 'W_partial_no_change', 'W_partial_change', 'J2', 'T2', 'D1',
             'W_full_no_change', 'D0']
    heights = [1, 1, 258, 258, 70000, 70000, 70001, 0x01020304, 0x01020304, 0x01020305, 0x7ffffffe, 0x7fffffff]
    per_chunk = 4
    state = {'notes_root': field('empty/notes'), 'nfs_root': field('empty/nfs'), 'cms_root': field('empty/cms'),
             'notes': 0, 'nfs': 0, 'cms': 0, 'mode': 0, 'history_root': field('empty/history'), 'roots': 0}
    openings, entries = [], []
    for n, form in enumerate(forms):
        if n % per_chunk == 0:
            openings.append(opening(state))
        label = 'chunks/%d' % n
        nullifiers = [field('%s/nf/%d' % (label, i)) for i in range(spent(form))]
        commitments = [field('%s/cm/%d' % (label, i)) for i in range(created(form))]
        records = [record('%s/record/%d' % (label, i)) for i in range(created(form))]
        root_index = n % state['roots'] if spent(form) else None
        note_root = field(label + '/note_root') if created(form) else None
        assert (form == 'D0') == (state['mode'] == 0)
        if spent(form):
            state.update(nfs=state['nfs'] + spent(form), nfs_root=field(label + '/nfs_root'))
        if created(form):
            state.update(notes=state['notes'] + created(form), cms=state['cms'] + created(form), notes_root=note_root,
                         cms_root=field(label + '/cms_root'), roots=state['roots'] + 1,
                         history_root=field(label + '/history_root'))
        state['mode'] = 0 if form == 'W_full_no_change' else 1
        payload = row(form, root_index, nullifiers, commitments, note_root, records)
        entries.append((heights[n], hashlib.sha256(b'txid/%d' % n).hexdigest(), payload))
    out, previous = [], bytes(32)
    for index, at in enumerate(range(0, len(entries), per_chunk)):
        rows = entries[at:at + per_chunk]
        state_data = state_part(pool_id, index, previous, openings[index], [p for _, _, p in rows])
        state_hash = hashlib.sha256(state_data).digest()
        records_data = records_part(pool_id, index, state_hash, rows)
        out.append({
            'pool_id': pool_id,
            'index': index,
            'previous': previous.hex(),
            'opening': openings[index].hex(),
            'rows': [{'height': h, 'txid': t, 'row': p.hex()} for h, t, p in rows],
            'state': state_hash.hex(),
            'records': hashlib.sha256(records_data).hexdigest(),
            'state_data': state_data.hex(),
            'records_data': records_data.hex(),
        })
        previous = state_hash
    return {'format': FORMAT, 'rows_per_chunk': per_chunk, 'chunks': out}


def render(data):
    return json.dumps(data, indent=1) + '\n'


def main():
    files = ((VECTORS, render(vectors())), (CHUNKS, render(chunk_vectors())))
    if '--write' in sys.argv:
        for path, data in files:
            path.write_text(data)
            print(f'wrote {path} ({len(data)} bytes)')
        return 0
    differ = [path for path, data in files if not path.exists() or path.read_text() != data]
    for path in differ:
        print(f'vectors differ from {path}')
    if not differ:
        print('vectors match ' + ' and '.join(str(path) for path, _ in files))
    return 1 if differ else 0


if __name__ == '__main__':
    sys.exit(main())
