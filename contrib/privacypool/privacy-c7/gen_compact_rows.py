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
    return {'format': FORMAT, 'rows': rows, 'records': note_records()}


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
