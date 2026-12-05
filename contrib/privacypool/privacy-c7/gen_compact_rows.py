#!/usr/bin/env python3
# Copyright (c) 2026 The Neurai developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test vectors of the compact rows served by getprivacypoolupdates (c7-compact-v1).

"rows" has one vector per form of the pool contract. Each gives the public
values of a transition and the row that stands for it. The layout is described
in src/privacypoolrows.h and in doc/covenants.md; this file is an independent
implementation of it, used by the node tests and by the wallet library.

"records" has the note records of the C7 vectors (privacy_c7_vectors.json) as a
row carries them, in 148 bytes, with what each scanner of the reference
(c7_ref.py) makes of them. The negative records are there too, except the two
that a row cannot carry: a record of another length or version.

"chunks" has two chunks of rows as getprivacypoolchunk returns them, the
second following the first. The node makes chunks of 1024 rows; these are
shorter and have the same form.

    gen_compact_rows.py            compare with src/test/data/privacy_pool_rows.json
    gen_compact_rows.py --write    rewrite that file
"""
import hashlib
import json
import struct
import sys
from pathlib import Path

import c7_ref as c
import gen_c7_vectors as g

FORMAT = 'c7-compact-v1'
FORMS = ['D0', 'D1', 'T1', 'T2', 'T3', 'W_partial_no_change', 'W_partial_change', 'W_full_no_change', 'J2']
RECORD_BYTES = 230
CHUNK_MAGIC = b'NPC1'
CHUNK_ROWS = 1024
VECTORS = Path(__file__).resolve().parents[3] / 'src/test/data/privacy_pool_rows.json'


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


def row(form, root_index, nullifiers, commitments, records):
    assert len(nullifiers) == spent(form) and len(commitments) == len(records) == created(form)
    assert (root_index is None) == (spent(form) == 0)
    out = bytes([FORMS.index(form)])
    if root_index is not None:
        out += struct.pack('<I', root_index)
    return out + b''.join(nullifiers) + b''.join(commitments) + b''.join(compact_record(r) for r in records)


def chunk(pool_id, index, previous, entries, layout=FORMAT):
    """A chunk of rows. `entries` are (height, txid, row); the pool id and the txids are given as the RPC prints
    them and stored as the node serializes them, byte-reversed. `previous` is the SHA-256 of the chunk before."""
    assert len(previous) == 32 and len(layout) < 256
    out = CHUNK_MAGIC + bytes([len(layout)]) + layout.encode() + bytes.fromhex(pool_id)[::-1]
    out += struct.pack('<I', index) + previous + struct.pack('<I', len(entries))
    for height, txid, payload in entries:
        out += struct.pack('<I', height) + bytes.fromhex(txid)[::-1] + struct.pack('<H', len(payload)) + payload
    return out


def read_chunk(data):
    """The members of a chunk, or ValueError when it is not one."""
    def take(size):
        nonlocal at
        if at + size > len(data):
            raise ValueError('chunk is cut short')
        at += size
        return data[at - size:at]

    at = 0
    if take(4) != CHUNK_MAGIC:
        raise ValueError('not a chunk')
    layout = take(take(1)[0]).decode('ascii')
    pool_id = take(32)[::-1].hex()
    index, = struct.unpack('<I', take(4))
    previous = take(32)
    count, = struct.unpack('<I', take(4))
    entries = []
    for _ in range(count):
        height, = struct.unpack('<I', take(4))
        txid = take(32)[::-1].hex()
        length, = struct.unpack('<H', take(2))
        entries.append((height, txid, take(length)))
    if at != len(data):
        raise ValueError('bytes after the last row')
    return {'layout': layout, 'pool_id': pool_id, 'index': index, 'previous': previous, 'rows': entries}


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
        rows.append({
            'form': form,
            'root_index': root_index,
            'nullifiers': [v.hex() for v in nullifiers],
            'commitments': [v.hex() for v in commitments],
            'records': [v.hex() for v in records],
            'row': row(form, root_index, nullifiers, commitments, records).hex(),
        })
    return {'format': FORMAT, 'rows': rows, 'records': note_records(), 'chunks': chunks([bytes.fromhex(v['row']) for v in rows])}


def chunks(payloads):
    """Two chunks in a row. Heights and txids are arbitrary; one height uses its four bytes."""
    pool_id = hashlib.sha256(b'pool').hexdigest()
    heights = [1, 1, 258, 258, 70000, 70000, 0x01020304, 0x01020304, 0x7fffffff]
    out, previous = [], bytes(32)
    for index, (first, last) in enumerate(((0, 6), (6, 9))):
        entries = [(heights[n], hashlib.sha256(b'txid/%d' % n).hexdigest(), payloads[n]) for n in range(first, last)]
        data = chunk(pool_id, index, previous, entries)
        out.append({
            'pool_id': pool_id,
            'index': index,
            'previous': previous.hex(),
            'rows': [{'height': h, 'txid': t, 'row': p.hex()} for h, t, p in entries],
            'chunk': data.hex(),
            'hash': hashlib.sha256(data).hexdigest(),
        })
        previous = hashlib.sha256(data).digest()
    return out


def render():
    return json.dumps(vectors(), indent=1) + '\n'


def main():
    data = render()
    if '--write' in sys.argv:
        VECTORS.write_text(data)
        print(f'wrote {VECTORS} ({len(data)} bytes)')
        return 0
    if not VECTORS.exists() or VECTORS.read_text() != data:
        print(f'vectors differ from {VECTORS}')
        return 1
    print(f'vectors match {VECTORS}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
