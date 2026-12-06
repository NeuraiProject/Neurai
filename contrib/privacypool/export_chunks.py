#!/usr/bin/env python3
# Copyright (c) 2026 The Neurai developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Write the sealed chunks of a privacy pool's history to a directory of static files.

A node that lists a pool with -privacypoolindex packs the compact rows of its
history in chunks of 1024 transitions (getprivacypoolchunks). A chunk is sealed
when its last transition has 150 confirmations and never changes afterwards, so
any web server or CDN can hand it out. A chunk has two parts: the state part,
which every wallet keeps, and the records part, which a wallet reads once to
find its notes. A wallet takes the list of chunks, with the names of both
parts, from a node it trusts and checks every file against it.

Each part is written to <out>/<hash>.bin, where <hash> is the SHA-256 of the
file. Parts that are already there are not asked for again, so the script can
run after every block or from a timer. The records part of a chunk that a
reorganisation moved to other heights has a new name; its state part keeps
the one it had.

    export_chunks.py <txid>:<vout> --out <dir> --port <rpc port> --cookie <datadir>/.cookie
    export_chunks.py <txid>:<vout> --out <dir> --rpc-config rpc.json

rpc.json holds {"url": "http://host:port", "user": "...", "password": "..."} or
{"port": n, "user": "...", "password": "..."} for a local node.
"""
import argparse
import base64
import hashlib
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path


class RPC:
    def __init__(self, url, auth):
        self.url = url
        self.headers = {'Authorization': 'Basic ' + base64.b64encode(auth.encode()).decode(), 'Content-Type': 'application/json'}

    def call(self, method, *params):
        body = json.dumps({'id': 'export-chunks', 'method': method, 'params': params}).encode()
        try:
            response = urllib.request.urlopen(urllib.request.Request(self.url, body, self.headers), timeout=300)
        except urllib.error.HTTPError as e:
            response = e
        with response:
            reply = json.load(response)
        if reply.get('error'):
            raise RuntimeError('%s: %s' % (method, reply['error'].get('message', reply['error'])))
        return reply['result']


def connect(args):
    if args.rpc_config:
        s = json.loads(Path(args.rpc_config).read_text())
        return RPC(s['url'] if 'url' in s else 'http://127.0.0.1:%d' % s['port'], s['user'] + ':' + s['password'])
    if not args.port or not args.cookie:
        raise SystemExit('give --rpc-config, or --port and --cookie')
    return RPC('http://127.0.0.1:%d' % args.port, Path(args.cookie).read_text().strip())


def previous_of(state):
    """The name of the state part of the chunk before, as a state part carries it."""
    if state[:4] != b'NPS2' or len(state) < 5 or len(state) < 5 + state[4] + 32 + 4 + 32:
        raise RuntimeError('not a state part')
    at = 5 + state[4] + 32 + 4
    return state[at:at + 32].hex()


def state_of(records):
    """The name of the state part of the same chunk, as a records part carries it."""
    if records[:4] != b'NPR2' or len(records) < 72:
        raise RuntimeError('not a records part')
    return records[40:72].hex()


def main():
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('pool', help='birth outpoint of the pool, <txid>:<vout>')
    parser.add_argument('--out', required=True, help='directory of the chunk files')
    parser.add_argument('--port', type=int, help='RPC port of a local node')
    parser.add_argument('--cookie', help='cookie file of that node')
    parser.add_argument('--rpc-config', help='JSON file with the RPC endpoint and credentials')
    args = parser.parse_args()
    txid, _, vout = args.pool.partition(':')
    if len(txid) != 64 or not vout.isdigit():
        raise SystemExit('pool must be <txid>:<vout>')
    pool = {'txid': txid, 'vout': int(vout)}
    node = connect(args)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    listed = node.call('getprivacypoolchunks', pool)
    chunks = listed['chunks']
    written = {'state': 0, 'records': 0}
    size = 0
    for at, chunk in enumerate(chunks):
        index = chunk['index']
        if index != at:
            raise RuntimeError('the list does not start at chunk 0')
        for part in ('state', 'records'):
            name = chunk[part]
            target = out / (name + '.bin')
            if target.exists() and hashlib.sha256(target.read_bytes()).hexdigest() == name:
                continue
            reply = node.call('getprivacypoolchunk', pool, index, part)
            data = bytes.fromhex(reply['data'])
            if [reply['index'], reply['part'], reply['hash']] != [index, part, name] or hashlib.sha256(data).hexdigest() != name:
                raise RuntimeError('the %s part of chunk %d does not have the name that was listed; run again' % (part, index))
            if part == 'state' and previous_of(data) != (chunks[at - 1]['state'] if at else '00' * 32):
                raise RuntimeError('chunk %d does not follow chunk %d' % (index, index - 1))
            if part == 'records' and state_of(data) != chunk['state']:
                raise RuntimeError('the records part of chunk %d names another state part' % index)
            # A reader never sees a file that is half written.
            partial = out / (name + '.partial')
            partial.write_bytes(data)
            os.replace(partial, target)
            written[part] += 1
            size += len(data)
    known = {chunk[part] + '.bin' for chunk in chunks for part in ('state', 'records')}
    other = sorted(f.name for f in out.iterdir() if f.name.endswith('.bin') and f.name not in known)
    print(json.dumps({'pool_id': listed['pool_id'], 'format': listed['format'], 'height': listed['snapshot']['height'],
                      'chunks': len(chunks), 'written': written, 'written_bytes': size, 'not_listed': other}))
    return 0


if __name__ == '__main__':
    sys.exit(main())
