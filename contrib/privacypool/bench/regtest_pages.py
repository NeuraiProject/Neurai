"""Build a synthetic thread to measure RPC paging independently of C7 proving."""
import hashlib
import struct
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'test/functional'))
from rpc_privacypool import COIN, compact, output, program
from test_framework.test_framework import NeuraiTestFramework
from test_framework.util import get_auth_cookie, rpc_port
from pages import measure, walk


class HistoryLoad(NeuraiTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [['-txindex=1', '-spentindex=1', '-bypassdownload=1']]

    def run_test(self):
        node = self.nodes[0]
        address = node.getnewaddress('', 'legacy')
        node.generatetoaddress(110, address)
        leaf = b'\x75' * 8 + b'\x51'
        script = program(leaf)
        value = 500 * COIN
        empty = struct.pack('<I', 2) + b'\x00\x01' + output(value, script) + bytes(4)
        funded = node.fundrawtransaction(empty.hex(), {'changePosition': 1})
        signed = node.signrawtransaction(funded['hex'])
        assert signed['complete']
        txid = node.sendrawtransaction(signed['hex'], True)
        pool = {'txid': txid, 'vout': 0}
        node.generatetoaddress(1, address)
        count = 2000
        def append(seq):
            nonlocal value, txid
            value -= COIN // 5
            # A fixed 16 KiB witness; only the transport is under test.
            payload = hashlib.sha256(struct.pack('<I', seq)).digest() * 64
            stack = [b'\x00'] + [payload] * 8 + [leaf]
            witness = compact(len(stack)) + b''.join(compact(len(item)) + item for item in stack)
            prevout = bytes.fromhex(txid)[::-1] + bytes(4)
            raw = (struct.pack('<I', 3) + b'\x00\x01\x01' + prevout + b'\x00' + b'\xff' * 4 +
                   b'\x01' + output(value, script) + witness + bytes(4))
            txid = node.sendrawtransaction(raw.hex(), True)
            return raw

        expected = hashlib.sha256()
        for seq in range(1, count + 1):
            raw = append(seq)
            expected.update(hashlib.sha256(raw).digest())
            if seq % 10 == 0:
                node.generatetoaddress(1, address)
        port = rpc_port(0)
        auth = ':'.join(get_auth_cookie(node.datadir))
        result, cursor = walk(port, auth, pool, 20)
        assert result['transitions'] == count and result['digest'] == expected.hexdigest()
        measure(port, auth, pool, [20, 100, 1000])
        for workers in [1, 4]:
            start = time.perf_counter()
            with ThreadPoolExecutor(max_workers=workers) as executor:
                reads = [executor.submit(walk, port, auth, pool, 100) for _ in range(4)]
                for read in reads:
                    result, _ = read.result()
                    assert result['digest'] == expected.hexdigest()
            self.log.info('Four full reads, %d concurrent: %.2f s wall time', workers, time.perf_counter() - start)
        self.restart_node(0)
        auth = ':'.join(get_auth_cookie(node.datadir))
        refresh, _ = walk(port, auth, pool, 20, cursor)
        assert refresh['transitions'] == 0
        self.log.info('Refresh after restart: %s', refresh)
        raw = append(count + 1)
        node.generatetoaddress(1, address)
        suffix, _ = walk(port, auth, pool, 20, cursor)
        assert suffix['transitions'] == 1 and suffix['digest'] == hashlib.sha256(hashlib.sha256(raw).digest()).hexdigest()
        self.log.info('Refresh after one new transition: %s', suffix)


if __name__ == '__main__':
    HistoryLoad().main()
