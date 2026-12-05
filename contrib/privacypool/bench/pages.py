"""Measure confirmed history pages over a persistent local HTTP connection."""
import argparse
import base64
import hashlib
import http.client
import json
import statistics
import time
from pathlib import Path


def walk(port, auth, pool, limit, cursor=None):
    connection = http.client.HTTPConnection('127.0.0.1', port, timeout=60)
    headers = {'Authorization': 'Basic ' + base64.b64encode(auth.encode()).decode()}
    sequence = cursor['sequence'] if cursor else 0
    start_sequence = sequence
    order = hashlib.sha256()
    pages = body_bytes = witness_bytes = raw_bytes = rpc_seconds = 0
    snapshot = None
    try:
        while True:
            request = json.dumps({'id': 1, 'method': 'getprivacypoolupdates', 'params': [pool, cursor, limit]})
            start = time.perf_counter()
            connection.request('POST', '/', request, headers)
            reply = connection.getresponse().read()
            rpc_seconds += time.perf_counter() - start
            envelope = json.loads(reply)
            if envelope['error']:
                raise RuntimeError(envelope['error'])
            page = envelope['result']
            if snapshot is None:
                snapshot = page['snapshot']
            assert snapshot == page['snapshot']
            pages += 1
            body_bytes += len(reply)
            for row in page['updates']:
                sequence += 1
                assert row['sequence'] == sequence
                raw = bytes.fromhex(row['raw'])
                order.update(hashlib.sha256(raw).digest())
                raw_bytes += len(raw)
                # Serialized member plus the comma preceding it in compact UniValue JSON.
                member = json.dumps(row['witness'], separators=(',', ':')).encode()
                witness_bytes += len(b',"witness":') + len(member)
            cursor = page['next_cursor']
            assert cursor['sequence'] == sequence
            if not page['has_more']:
                assert page['history_complete']
                break
            assert page['updates']
    finally:
        connection.close()
    return dict(limit=limit, pages=pages, transitions=sequence-start_sequence, bytes=body_bytes,
                witness_bytes=witness_bytes, raw_bytes=raw_bytes, rpc_ms=round(1000*rpc_seconds, 2),
                digest=order.hexdigest(), height=snapshot['height']), cursor


def measure(port, auth, pool, limits, repeats=3):
    previous = None
    for limit in limits:
        samples = []
        for _ in range(repeats):
            result, cursor = walk(port, auth, pool, limit)
            identity = (cursor['snapshot']['hash'], result['transitions'], result['digest'])
            if previous is not None and identity != previous:
                raise ValueError('History changed between measurements')
            previous = identity
            samples.append(result['rpc_ms'])
        result['median_rpc_ms'] = statistics.median(samples)
        del result['rpc_ms']
        print(json.dumps(result), flush=True)
    suffix, _ = walk(port, auth, pool, limits[-1], cursor)
    print(json.dumps({'refresh': suffix}), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('deployment', type=Path, help='C7 configuration file from deploy_c7.py')
    parser.add_argument('--port', type=int, required=True)
    parser.add_argument('--cookie', type=Path, required=True)
    args = parser.parse_args()
    deployment = json.loads(args.deployment.read_text())['config']['deployment']
    txid, vout = deployment['anchor']['outpoint'].split(':')
    measure(args.port, args.cookie.read_text().strip(), {'txid': txid, 'vout': int(vout)}, [1, 5, 20, 100])
