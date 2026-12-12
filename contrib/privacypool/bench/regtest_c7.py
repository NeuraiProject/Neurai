#!/usr/bin/env python3
"""Measure real C7 births on isolated regtest and synthetic sealed history separately."""
import base64
import hashlib
import http.client
import json
import os
import statistics
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
C7 = HERE.parent / 'privacy-c7'
sys.path.insert(0, str(HERE.parents[2] / 'test/functional'))
from rpc_privacypool_chunks import BASE, COIN, ROWS, SEAL, PrivacyPoolChunksTest
from test_framework.util import get_auth_cookie, rpc_port


class ServiceBench(PrivacyPoolChunksTest):
    def run_test(self):
        args = BASE + ['-assetindex=1', '-forkheight=400']
        node = self.restart(args)
        self.miner = node.getnewaddress('', 'legacy')
        node.generatetoaddress(500, self.miner)
        with tempfile.TemporaryDirectory() as tmp:
            rpc = Path(tmp) / 'rpc.json'
            user, password = get_auth_cookie(node.datadir)
            rpc.write_text(json.dumps(dict(user=user, password=password, port=rpc_port(0))))
            times = []
            for index in range(5):
                out = Path(tmp) / str(index)
                height = node.getblockcount()
                cmd = [sys.executable, str(C7 / 'deploy_c7.py'), '--rpc-config', str(rpc),
                       '--leaf-template', str(C7 / 'c7-testnet.json'), '--name', 'C7TEST%05d' % index]
                if index == 0:
                    before = (node.getblockcount(), node.getrawmempool(), node.getbalance())
                    preflight = Path(tmp) / 'preflight'
                    files = ['--artifacts-dir', str(C7)] if (C7 / 'D.wasm').exists() else []
                    subprocess.run(cmd + ['--preflight-only', '--out', str(preflight)] + files, check=True)
                    assert not json.loads((preflight / 'report.json').read_text())['transactions']
                    # Inconsistent metadata must stop a normal deployment before the first send.
                    altered = json.loads((C7 / 'c7-testnet.json').read_text())
                    altered['config']['deployment']['leaves'][0]['args'][0] = 'wrong'
                    bad = Path(tmp) / 'bad.json'
                    bad.write_text(json.dumps(altered))
                    refused = Path(tmp) / 'refused'
                    result = subprocess.run(cmd + ['--leaf-template', str(bad), '--out', str(refused)],
                                            capture_output=True, text=True)
                    assert result.returncode and 'not the published C7 test template' in result.stderr
                    assert not json.loads((refused / 'report.json').read_text())['transactions']
                    assert before == (node.getblockcount(), node.getrawmempool(), node.getbalance())
                start = time.perf_counter()
                subprocess.run(cmd + ['--out', str(out)], check=True)
                times.append((time.perf_counter() - start) * 1000)
                report = json.loads((out / 'report.json').read_text())
                assert report['success']
                assert report['pin']['provingBundle'] == '7879caf5ce2bb1cbad9bd714b41cda0ba05aca2c4d9ba6dc07a5da4a99a5abb1'
                assert report['pin']['birth'] == report['birth'] + ':0'
                assert report['funding'] == 'issuance-change' and len(report['transactions']) == 3
                birth = {'txid': report['birth'], 'vout': 0}
                assert node.getprivacypoolinfo(birth)['pool_id']
                index_flags = ['-' + flag for flag in (out / 'pool-index.conf').read_text().splitlines()]
                assert index_flags[-1] == '-privacypoolindex=%s:0' % report['birth']
                print('BIRTH', index, len(report['transactions']), node.getblockcount() - height, round(times[-1], 2))
            print('BIRTH median ms', round(statistics.median(times), 2))

            node = self.restart(index_flags + ['-assetindex=1', '-forkheight=400', '-bypassdownload=1'])
            assert node.getprivacypoolchunks(birth)['sealed'] == 0
            assert node.getprivacypoolupdates(birth, None, 1000, {'format': 'compact'})['updates'] == []

        # A separate synthetic thread, not simulated activity on the pools above.
        pool = self.fund(600 * COIN)
        node.generatetoaddress(1, self.miner)
        birth = pool['birth']
        pool['id'] = node.getprivacypoolinfo(birth)['pool_id']
        self.extend(pool, ROWS, 'service')
        self.bury(pool, ROWS, SEAL)
        node = self.restart(args + ['-privacypoolindex=%s:0' % birth['txid']])
        start = time.perf_counter()
        descriptor, = node.getprivacypoolchunks(birth)['chunks']
        print('SEAL ms', round((time.perf_counter() - start) * 1000, 2))
        expected = self.expected(pool, 0, bytes(32))
        for part, payload in zip(('state', 'records'), expected):
            times = []
            for _ in range(51):
                start = time.perf_counter()
                result = node.getprivacypoolchunk(birth, 0, part)
                times.append((time.perf_counter() - start) * 1000)
                assert bytes.fromhex(result['data']) == payload
                assert result['hash'] == descriptor[part] == hashlib.sha256(payload).hexdigest()
            print('PART', part, len(payload), 'first/median/p95 ms',
                  *(round(t, 3) for t in (times[0], statistics.median(times[1:]), sorted(times[1:])[47])))
        # Re-read a public immutable response over independent connections.
        # Compare bytes with the first verified response outside the timed loop.
        auth = ':'.join(get_auth_cookie(node.datadir))
        headers = {'Authorization': 'Basic ' + base64.b64encode(auth.encode()).decode()}
        port = rpc_port(0)
        requests = [json.dumps(dict(id=1, method='getprivacypoolchunk', params=[birth, 0, part]))
                    for part in ('state', 'records')]

        def read_parts():
            conn = http.client.HTTPConnection('127.0.0.1', port, timeout=60)
            try:
                first = []
                for i in range(100):
                    conn.request('POST', '/', requests[i % 2], headers)
                    reply = conn.getresponse().read()
                    if i < 2:
                        assert bytes.fromhex(json.loads(reply)['result']['data']) == expected[i]
                        first.append(reply)
                    else:
                        assert reply == first[i % 2]
            finally:
                conn.close()

        def cpu_seconds():
            fields = Path('/proc/%d/stat' % node.process.pid).read_text().split()
            return (int(fields[13]) + int(fields[14])) / os.sysconf('SC_CLK_TCK')

        for workers in (1, 4):
            cpu = cpu_seconds()
            start = time.perf_counter()
            with ThreadPoolExecutor(max_workers=workers) as executor:
                futures = [executor.submit(read_parts) for _ in range(4)]
                for future in futures:
                    future.result()
            print('READS 400 workers', workers, 'wall/daemon CPU ms', round((time.perf_counter() - start) * 1000),
                  round((cpu_seconds() - cpu) * 1000))
        for options in ({}, {'witness': False}, {'format': 'compact'}):
            cursor = None
            count = size = pages = 0
            start = time.perf_counter()
            while True:
                result = node.getprivacypoolupdates(birth, cursor, 1000, options)
                size += len(json.dumps(result, separators=(',', ':'), default=str))
                pages += 1
                count += len(result['updates'])
                if result['history_complete']:
                    break
                cursor = result['next_cursor']
            assert count == ROWS
            print('PAGES', options, pages, 'JSON bytes (approx)', size, 'ms', round((time.perf_counter() - start) * 1000, 2))
        with open('/proc/%d/status' % node.process.pid) as status:
            print(next(line for line in status if line.startswith('VmHWM:')).strip())


if __name__ == '__main__':
    ServiceBench().main()
