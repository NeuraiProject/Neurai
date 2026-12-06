#!/usr/bin/env python3
# Copyright (c) 2026 The Neurai developers
# Distributed under the MIT software license, see COPYING.
"""DePIN reception keys (NKEM): publication from the wallet, the index, getpubkey
and the relay policy of 1,600-byte data outputs (doc/depin-pq-mode.md)."""
import hashlib
import os
import shutil
from decimal import Decimal

from test_framework import mlkem
from test_framework.test_framework import NeuraiTestFramework
from test_framework.util import (assert_equal, assert_raises_rpc_error, connect_nodes_bi, sync_blocks, wait_until,
                                 sync_mempools)

TWELVE = ' '.join(['abandon'] * 11 + ['about'])
TWENTY_FOUR = ' '.join(['abandon'] * 23 + ['art'])
NKEM_PREFIX = '4e4b454d0102'


def destination_id(node, address):
    """dest_id from the script of the address: 00 || hash160, or 02/03 || commitment."""
    script = bytes.fromhex(node.validateaddress(address)['scriptPubKey'])
    if script[:3] == b'\x76\xa9\x14':
        return b'\x00' + script[3:23]
    assert script[0] in (0x52, 0x53) and script[1] == 0x20, script.hex()
    return bytes([script[0] - 0x50]) + script[2:34]


class DepinKemRegistrationTest(NeuraiTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 3
        index = ['-assetindex', '-pubkeyindex', '-bip44=1', '-fallbackfee=0.01']
        self.extra_args = [index + ['-addresstype=legacy', '-mnemonic=' + TWELVE],
                           index + ['-addresstype=ecdsa'],
                           index + ['-addresstype=pq', '-mnemonic=' + TWENTY_FOUR]]

    def mine(self, count=1):
        sync_mempools(self.nodes)
        blocks = self.nodes[0].generate(count)
        sync_blocks(self.nodes)
        return blocks[-1]

    def fund(self, address, amount=10, outputs=1):
        for _ in range(outputs):
            self.nodes[0].sendtoaddress(address, amount)
        self.mine()

    def expected_key_id(self, node, address):
        words = node.getmywords()
        seed = mlkem.bip39_seed(words['word_list'], words.get('passphrase', ''))
        network = bytes.fromhex(node.getblockhash(0))
        ek, _ = mlkem.receive_keys(seed, network, destination_id(node, address))
        return hashlib.sha256(ek).hexdigest(), ek

    def raw_registration(self, node, txid, vout, outputs, ek_hex, version='0102', sighash='ALL', extra_inputs=()):
        inputs = [{'txid': txid, 'vout': vout}] + list(extra_inputs)
        data = '4e4b454d' + version + ek_hex
        raw = node.createrawtransaction(inputs, dict(list(outputs.items()) + [('data', data)]))
        signed = node.signrawtransaction(raw, None, None, sighash)
        assert signed['complete'], signed
        return node.sendrawtransaction(signed['hex'])

    def utxo(self, node, address, minimum=Decimal('1')):
        for coin in node.listunspent(1, 9999999, [address]):
            if coin['amount'] >= minimum:
                return coin
        raise AssertionError('no output for %s: %s %s' % (address, node.listunspent(0, 9999999, [address]),
                                                             node.validateaddress(address)))

    def run_test(self):
        n0, n1, n2 = self.nodes
        assert mlkem.self_test()
        self.mine(150)

        self.log.info('Each family publishes the key the wallet derives from its seed')
        legacy, ecdsa, pq = n0.getnewaddress(), n1.getnewaddress(), n2.getnewaddress()
        assert ecdsa.startswith('tnq1') and pq.startswith('tpq1'), (ecdsa, pq)
        for node, address in ((n0, legacy), (n1, ecdsa), (n2, pq)):
            self.fund(address)
            info = node.depinkeminfo(address)
            assert_equal(info['state'], 'none')
            key_id, ek = self.expected_key_id(node, address)
            assert_equal(info['key_id'], key_id)
            assert_equal(info['pubkey'], ek.hex())
        assert_equal(n0.depinkeminfo(legacy)['mnemonic_words'], 12)
        assert 'warning' in n0.depinkeminfo(legacy)
        assert_equal(n1.depinkeminfo(ecdsa)['mnemonic_words'], 24)
        assert 'warning' not in n2.depinkeminfo(pq)

        sent = {}
        for node, address in ((n0, legacy), (n1, ecdsa), (n2, pq)):
            result = node.depinpublishkemkey(address)
            assert result['sent'] and result['state'] == 'pending', result
            sent[address] = result['txid']
            again = node.depinpublishkemkey(address)
            assert not again['sent'] and again['pending_txid'] == result['txid']
            tx = node.decoderawtransaction(node.getrawtransaction(result['txid']))
            assert_equal(len(tx['vin']), 1)
            assert_equal(len(tx['vout']), 2)
            assert_equal(tx['vout'][1]['scriptPubKey']['hex'][:20], '6a4da604' + NKEM_PREFIX)
            assert_equal(len(tx['vout'][1]['scriptPubKey']['hex']), 2 * 1194)
        block = self.mine()
        for node, address in ((n0, legacy), (n1, ecdsa), (n2, pq)):
            info = node.depinkeminfo(address)
            assert_equal(info['state'], 'confirmed')
            keys = n0.getpubkey(address)['kem_keys']
            assert_equal(len(keys), 1)
            assert_equal(keys[0]['suite'], 'ML-KEM-768')
            assert_equal(keys[0]['key_id'], info['key_id'])
            assert_equal(keys[0]['pubkey'], info['pubkey'])
            assert_equal(keys[0]['txid'], sent[address])
            assert_equal(keys[0]['blockhash'], block)
            assert_equal(keys[0]['height'], n0.getblockcount())
            assert_equal(hashlib.sha256(bytes.fromhex(keys[0]['pubkey'])).hexdigest(), keys[0]['key_id'])
            assert not node.depinpublishkemkey(address)['sent']
        # The registration revealed the signing key of each family, ML-DSA-44 for v2
        assert n0.getpubkey(pq)['revealed']
        assert len(n0.getpubkey(pq)['pubkey']) > 2 * 1300
        assert_equal(len(n0.getpubkey(ecdsa)['pubkey']), 66)

        self.log.info('A plain spend reveals the signing key and registers nothing')
        plain = n0.getnewaddress()
        self.fund(plain)
        coin = self.utxo(n0, plain)
        raw = n0.createrawtransaction([{'txid': coin['txid'], 'vout': coin['vout']}],
                                      {n0.getnewaddress(): coin['amount'] - Decimal('0.01')})
        n0.sendrawtransaction(n0.signrawtransaction(raw)['hex'])
        self.mine()
        result = n0.getpubkey(plain)
        assert result['revealed']
        assert_equal(result['kem_keys'], [])

        self.log.info('Registrations that break the template are mined but not indexed')
        target = n0.getnewaddress()
        self.fund(target, 5, outputs=9)
        _, ek = self.expected_key_id(n0, target)
        other = n0.getnewaddress()
        fee = Decimal('0.05')
        coins = n0.listunspent(1, 9999999, [target])
        assert len(coins) >= 9
        c = iter(coins)

        def spend(coin, outputs, **kwargs):
            return self.raw_registration(n0, coin['txid'], coin['vout'], outputs, ek.hex(), **kwargs)

        coin = next(c)
        spend(coin, {other: coin['amount'] - fee})                                  # back to another address
        coin = next(c)
        spend(coin, {target: coin['amount'] - fee - 1, other: 1})                  # a third output
        coin, second = next(c), next(c)
        spend(coin, {target: coin['amount'] + second['amount'] - fee},
              extra_inputs=[{'txid': second['txid'], 'vout': second['vout']}])     # two inputs
        for sighash in ('NONE', 'SINGLE', 'ALL|ANYONECANPAY'):
            coin = next(c)
            spend(coin, {target: coin['amount'] - fee}, sighash=sighash)
        coin = next(c)
        bad = bytes([0xff, 0xff]) + ek[2:]
        self.raw_registration(n0, coin['txid'], coin['vout'], {target: coin['amount'] - fee}, bad.hex())  # modulus
        coin = next(c)
        self.raw_registration(n0, coin['txid'], coin['vout'], {target: coin['amount'] - fee}, ek.hex(),
                              version='0103')                                       # another suite
        self.mine()
        assert_equal(n0.getpubkey(target)['kem_keys'], [])
        assert_equal(n0.depinkeminfo(target)['state'], 'none')

        self.log.info('A second registration is ignored, with the same key or another one')
        self.fund(legacy)
        coin = self.utxo(n0, legacy)
        assert not n0.depinpublishkemkey(legacy)['sent']
        first = n0.getpubkey(legacy)['kem_keys'][0]
        other_key = mlkem.keypair_from_seed(bytes(64))[0]
        self.raw_registration(n0, coin['txid'], coin['vout'], {legacy: coin['amount'] - fee}, other_key.hex())
        self.mine()
        assert_equal(n0.getpubkey(legacy)['kem_keys'], [first])

        self.log.info('Disconnecting the block removes the registration and the next valid one takes over')
        late = n0.getnewaddress()
        self.fund(late, 5, outputs=2)
        published = n0.depinpublishkemkey(late)
        block = self.mine()
        assert_equal(n0.getpubkey(late)['kem_keys'][0]['txid'], published['txid'])
        for node in self.nodes:
            node.invalidateblock(block)
        assert_equal(n0.getpubkey(late)['kem_keys'], [])
        assert_equal(n0.depinkeminfo(late)['state'], 'pending')
        for node in self.nodes:
            node.reconsiderblock(block)
        sync_blocks(self.nodes)
        assert_equal(n0.getpubkey(late)['kem_keys'][0]['blockhash'], block)
        # Now replace it: drop the block and the transaction, then register another key
        for node in self.nodes:
            node.invalidateblock(block)
        self.stop_node(0)
        self.start_node(0, self.extra_args[0] + ['-persistmempool=0'])
        connect_nodes_bi(self.nodes, 0, 1)
        connect_nodes_bi(self.nodes, 0, 2)
        n0 = self.nodes[0]
        for node in self.nodes[1:]:
            node.reconsiderblock(block)
        # The other nodes go back to the block; node 0, without it, mines a longer chain
        assert_equal(n0.getpubkey(late)['kem_keys'], [])
        coin = self.utxo(n0, late, Decimal('4'))
        replacement = self.raw_registration(n0, coin['txid'], coin['vout'], {late: coin['amount'] - fee}, other_key.hex())
        tip = n0.generate(5)[-1]
        sync_blocks(self.nodes)
        assert_equal(n1.getbestblockhash(), tip)
        keys = n0.getpubkey(late)['kem_keys']
        assert_equal(keys[0]['txid'], replacement)
        assert_equal(keys[0]['key_id'], hashlib.sha256(other_key).hexdigest())
        assert_equal(n1.getpubkey(late)['kem_keys'], keys)
        assert_equal(n0.depinkeminfo(late)['state'], 'mismatch')

        self.log.info('Restart, a rebuild from the blocks and -reindex give the same index')
        snapshot = {a: n0.getpubkey(a)['kem_keys'] for a in (legacy, ecdsa, pq, late, target, plain)}
        self.restart_node(0, self.extra_args[0])
        assert_equal({a: self.nodes[0].getpubkey(a)['kem_keys'] for a in snapshot}, snapshot)
        self.stop_node(0)
        shutil.rmtree(os.path.join(self.nodes[0].datadir, 'regtest', 'indexes', 'depinkem'))
        self.start_node(0, self.extra_args[0])
        assert_equal({a: self.nodes[0].getpubkey(a)['kem_keys'] for a in snapshot}, snapshot)
        self.restart_node(0, self.extra_args[0] + ['-reindex'])
        wait_until(lambda: self.nodes[0].getblockcount() == n1.getblockcount(), timeout=120, err_msg='reindex')
        assert_equal({a: self.nodes[0].getpubkey(a)['kem_keys'] for a in snapshot}, snapshot)
        connect_nodes_bi(self.nodes, 0, 1)
        connect_nodes_bi(self.nodes, 0, 2)
        n0 = self.nodes[0]

        self.log.info('Relay policy: 1,600 bytes of data script pass, 1,601 do not')
        for size, accepted in ((1596, True), (1597, False)):
            raw = n0.createrawtransaction([], {'data': '00' * size})
            funded = n0.fundrawtransaction(raw)['hex']
            signed = n0.signrawtransaction(funded)['hex']
            if accepted:
                n0.sendrawtransaction(signed)
            else:
                assert_raises_rpc_error(-26, 'scriptpubkey', n0.sendrawtransaction, signed)
        self.mine()

        self.log.info('With -datacarrier=0 the node does not relay registrations')
        self.restart_node(1, self.extra_args[1] + ['-datacarrier=0'])
        connect_nodes_bi(self.nodes, 0, 1)
        fresh = self.nodes[1].getnewaddress()
        self.fund(fresh)
        assert_raises_rpc_error(-4, 'rejected', self.nodes[1].depinpublishkemkey, fresh)

        self.log.info('Errors: an address of another wallet, a P2SH address, a node without -pubkeyindex')
        assert_raises_rpc_error(-4, 'not of this wallet', n0.depinkeminfo, pq)
        assert_raises_rpc_error(-5, 'canonical', n0.depinkeminfo, n0.addmultisigaddress(1, [legacy]))
        self.restart_node(2, ['-bip44=1', '-addresstype=pq', '-mnemonic=' + TWENTY_FOUR, '-reindex'])
        assert_raises_rpc_error(-1, 'KEM index not ready', self.nodes[2].depinkeminfo, pq)
        assert_raises_rpc_error(-1, 'Pubkey index not enabled', self.nodes[2].getpubkey, pq)


if __name__ == '__main__':
    DepinKemRegistrationTest().main()
