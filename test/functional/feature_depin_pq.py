#!/usr/bin/env python3
# Copyright (c) 2026 The Neurai developers
# Distributed under the MIT software license, see COPYING.
"""The DePIN PQ mode (doc/depin-pq-mode.md): a pool with a strict PQ address and
an ML-KEM-768 transport key, RPC protocol 7, envelopes of format 4 between the
three address families, and the configuration of the mode.

The client side is independent of the node: test_framework/depin_pq.py builds
and opens the requests, the responses and the envelopes, with ML-KEM-768 in
pure Python. The node wallets only sign (signmessage)."""
import base64
import json
import time
import os
import tempfile

from test_framework import mlkem
from test_framework.authproxy import JSONRPCException
from test_framework.depin_pq import (PROTOCOL_PQ, Z32, DepinPQClient, Sealed, destination_id, message_context,
                                     message_digest, message_wire, open_envelope, parse, signing_text,
                                     wallet_receive_keys)
from test_framework.test_framework import NeuraiTestFramework
from test_framework.util import (assert_equal, assert_raises_rpc_error, connect_nodes_bi, sync_blocks,
                                 sync_mempools)

TOKEN = '&PQMSG'
NOT_RUNNING = 'The DePIN service is not running'
KINDS = {'private': 1, 'group': 2}


def rpc_error(function, *args):
    """The JSON-RPC error object a call fails with."""
    try:
        function(*args)
    except JSONRPCException as e:
        return e.error
    raise AssertionError('the call did not fail')


class DepinPQTest(NeuraiTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 3
        index = ['-assetindex', '-pubkeyindex', '-bip44=1', '-fallbackfee=0.01']
        self.pool_args = index + ['-addresstype=pq', '-wallet=primary', '-depinwallet=primary', '-depinmsg=1',
                                  '-depinmsgtoken=' + TOKEN, '-depinpoolpersist=1', '-depinratelimit=0',
                                  '-depinmode=pq']
        self.legacy_args = index + ['-addresstype=legacy']
        self.extra_args = [self.pool_args, self.legacy_args, index + ['-addresstype=ecdsa']]

    def mine(self, count=1):
        sync_mempools(self.nodes)
        block = self.nodes[1].generate(count)[-1]
        sync_blocks(self.nodes)
        return block

    def clients(self):
        pool = self.nodes[0]
        self.pq_client = DepinPQClient(pool, self.nodes[0])
        self.legacy_client = DepinPQClient(pool, self.nodes[1])
        self.ecdsa_client = DepinPQClient(pool, self.nodes[2])

    def restart_pool(self, extra=()):
        self.restart_node(0, self.pool_args + list(extra))
        connect_nodes_bi(self.nodes, 0, 1)
        connect_nodes_bi(self.nodes, 0, 2)
        sync_blocks(self.nodes)
        self.clients()

    def directory(self):
        result = self.legacy_client.call('depingetancestorrecipients', TOKEN)['recipients']
        return {entry['address']: entry for entry in result}

    def find(self, messages, digest):
        found = [m for m in messages if m['hash'] == digest]
        assert_equal(len(found), 1)
        return found[0]

    def read_independently(self, wallet, address, message, network):
        """The text of a served message for `address`, opened in Python, and its signature checked."""
        envelope = bytes.fromhex(message['encrypted_payload_hex'])
        context = message_context(network, message['token'], message['sender'], message['timestamp'],
                                  KINDS[message['message_type']])
        assert_equal(message_digest(context, envelope)[::-1].hex(), message['hash'])
        signature = base64.b64encode(bytes.fromhex(message['signature_hex'])).decode()
        assert wallet.verifymessage(message['sender'], signature, signing_text(context, envelope))
        ek, dk = wallet_receive_keys(wallet, address)
        return open_envelope(envelope, destination_id(wallet, address), ek, dk, context).decode()

    def starts_without_the_service(self, index, args, part):
        node = self.nodes[index]
        self.stop_node(index)
        with tempfile.TemporaryFile() as node_stderr:
            self.start_node(index, args, stderr=node_stderr)
            warnings = node.getnetworkinfo()['warnings']
            assert NOT_RUNNING in warnings and part in warnings, warnings
            self.stop_node(index)
            node_stderr.seek(0)
            console = node_stderr.read().decode('utf-8')
        assert part in console, console

    def run_test(self):
        pool, legacy_node, ecdsa_node = self.nodes
        assert mlkem.self_test()
        self.mine(432)

        self.log.info('Members of the three families hold the token; three of them publish their reception key')
        alice, dave = pool.getnewaddress(), pool.getnewaddress()
        bob = legacy_node.getnewaddress()
        carol, eve = ecdsa_node.getnewaddress(), ecdsa_node.getnewaddress()
        assert alice.startswith('tpq1') and carol.startswith('tnq1'), (alice, carol)
        for address in (alice, bob, carol, eve, dave):
            legacy_node.sendtoaddress(address, 20)
        self.mine()
        legacy_node.issue(TOKEN, 100, bob)
        self.mine()
        legacy_node.transfer(TOKEN + '!', 1, bob)
        self.mine()
        for address in (alice, carol, eve, dave):
            legacy_node.transferfromaddress(TOKEN, bob, 10, address, '', 0, '', bob)
            self.mine()
        # The transfers spent their XNA: each address gets a plain coin to publish with
        for address in (alice, bob, carol, eve, dave):
            legacy_node.sendtoaddress(address, 5)
        self.mine()
        for node, address in ((pool, alice), (legacy_node, bob), (ecdsa_node, carol), (pool, dave)):
            assert node.depinpublishkemkey(address)['sent']
        self.mine()

        self.log.info('The pool descriptor: a strict PQ address, its ML-KEM-768 transport key, protocol 7')
        self.clients()
        response, info = self.legacy_client.bootstrap()
        assert_equal(response['protocol'], PROTOCOL_PQ)
        assert_equal(info['protocol'], PROTOCOL_PQ)
        assert_equal(info['accepted_protocols'], [PROTOCOL_PQ])
        assert_equal(info['mode'], 'pq')
        assert_equal(info['address_types'], ['legacy', 'ecdsa', 'pq'])
        assert_equal(info['content_formats'], [4])
        assert 'ecies_formats' not in info and 'depinpoolpkey' not in info
        assert_equal(info['transport_kem_suite'], 'ML-KEM-768')
        assert_equal(info['state_format'], 4)
        assert_equal(info['max_signature_bytes'], 4000)
        assert_equal(info['max_message_wire_bytes'], 81920)
        pool_address = info['pool_address']
        assert pool_address.startswith('tpq1'), pool_address
        assert_equal(info['depinpooladdress'], pool_address)
        assert_equal(info['depinpoolslot'], 0)
        local = pool.depinpoolpkey()
        assert_equal(local['mode'], 'pq')
        assert_equal(local['address'], pool_address)
        assert_equal(local['slot'], 0)
        assert_equal(local['path'], "m_pq/100'/1'/200'/0'/0'")
        assert_equal(local['transport_key_id'], info['transport_key_id'])
        # The transport key is the receive/v1 key of the pool address
        ek, _ = wallet_receive_keys(pool, pool_address)
        assert_equal(ek.hex(), info['transport_kem_pubkey'])
        # Not a member: the pool address holds no token and published no key
        assert pool_address not in self.directory()

        self.log.info('A pool serves one protocol and tells the other one which to use')
        classic_bootstrap = {'protocol': 6, 'request_id': os.urandom(32).hex(), 'timestamp_ms': 1}
        error = rpc_error(pool.depingetmsginfo, classic_bootstrap)
        assert_equal(error['code'], -8)
        assert 'this pool serves protocol 7 (pq mode)' in error['message'], error
        assert_equal(error['data']['depin_error'], 'unsupported_protocol')
        assert_equal(error['data']['expected_protocol'], 7)
        assert_equal(error['data']['mode'], 'pq')
        pq_bootstrap = {'protocol': 7, 'request_id': os.urandom(32).hex(), 'timestamp_ms': 1}
        error = rpc_error(legacy_node.depingetmsginfo, pq_bootstrap)
        assert_equal(error['data']['expected_protocol'], 6)
        assert_equal(error['data']['mode'], 'classic')

        self.log.info('Public queries travel in clear: the directory lists registered holders only, with their key ids')
        directory = self.directory()
        assert_equal(set(directory), {alice, bob, carol, dave})
        keys = self.legacy_client.kem_keys([alice, bob, carol, eve])
        assert keys[eve] is None
        for address, node in ((alice, pool), (bob, legacy_node), (carol, ecdsa_node)):
            assert_equal(keys[address]['key_id'], node.depinkeminfo(address)['key_id'])
            assert_equal(directory[address]['key_id'], keys[address]['key_id'])
            assert 'pubkey' not in directory[address]
        self.legacy_client.call('depinpoolstats', TOKEN)
        assert_equal(self.legacy_client.call('depinlistsections', TOKEN)['sections'][0]['name'], TOKEN)
        self.log.info('...and an authenticated request in clear is refused')
        clear = self.legacy_client.prepare('depinchallenge', TOKEN, bob, args={'type': 'receive'})
        assert_raises_rpc_error(-8, 'travel sealed', pool.depinchallenge, clear)

        self.log.info('A PQ sender on the pool node; the Legacy reader reads it through sealed requests')
        network = bytes.fromhex(info['network'])
        sent = pool.depinsendmsg(TOKEN, 'from PQ alice to everyone', alice)['hash']
        served = self.find(self.legacy_client.receive(TOKEN, bob), sent)
        assert 'sender_pubkey_hex' not in served
        assert_equal(served['sender'], alice)
        assert len(served['signature_hex']) > 2 * 3000  # ML-DSA-44 signature with its key
        assert_equal(legacy_node.depinopenmsg(bob, served), 'from PQ alice to everyone')
        assert_equal(self.read_independently(legacy_node, bob, served, network), 'from PQ alice to everyone')
        assert_equal(set(destination_id(pool, a) for a in (alice, bob, carol, dave)),
                     set(parse(bytes.fromhex(served['encrypted_payload_hex']))[2]))

        self.log.info('An ECDSA sender composes in Python and submits sealed; every family reads it')
        wire, _, _ = self.ecdsa_client.compose(TOKEN, carol, sorted(directory), 'from ECDSA carol')
        submitted = self.ecdsa_client.submit(carol, wire)
        carol_hash = submitted['hash']
        served = self.find(self.legacy_client.receive(TOKEN, bob), carol_hash)
        assert_equal(legacy_node.depinopenmsg(bob, served), 'from ECDSA carol')
        read = [m for m in pool.depingetmsg(TOKEN, alice) if m['sender'] == carol]
        assert_equal([m['message'] for m in read], ['from ECDSA carol'])
        served = self.find(self.pq_client.receive(TOKEN, alice), carol_hash)
        assert_equal(pool.depinopenmsg(alice, served), 'from ECDSA carol')
        assert_equal(self.read_independently(pool, alice, served, network), 'from ECDSA carol')

        self.log.info('A Legacy sender, and a PQ client that signs its requests with ML-DSA-44')
        wire, _, _ = self.legacy_client.compose(TOKEN, bob, [carol, alice], 'from Legacy bob', kind=1)
        bob_hash = self.legacy_client.submit(bob, wire)['hash']
        served = self.find(self.ecdsa_client.receive(TOKEN, carol), bob_hash)
        assert_equal(served['message_type'], 'private')
        assert_equal(ecdsa_node.depinopenmsg(carol, served), 'from Legacy bob')
        assert bob_hash not in [m['hash'] for m in self.pq_client.receive(TOKEN, dave)]
        wire, _, _ = self.pq_client.compose(TOKEN, dave, [bob], 'from PQ dave, sealed')
        dave_hash = self.pq_client.submit(dave, wire)['hash']
        served = self.find(self.legacy_client.receive(TOKEN, bob), dave_hash)
        assert_equal(self.read_independently(legacy_node, bob, served, network), 'from PQ dave, sealed')

        self.log.info('A recipient without a confirmed reception key is refused')
        stranger_key = mlkem.keypair_from_seed(os.urandom(64))[0]
        known = self.ecdsa_client.kem_keys([bob])
        wire, _, _ = self.ecdsa_client.compose(TOKEN, carol, [bob, eve], 'to an unregistered holder',
                                               keys={bob: bytes.fromhex(known[bob]['pubkey']), eve: stranger_key})
        assert_raises_rpc_error(-26, 'no confirmed ML-KEM-768 reception key', self.ecdsa_client.submit, carol, wire)
        self.log.info('...and so is an envelope of format 3, or a message whose signature does not cover it')
        classic = message_wire(TOKEN, carol, int(time.time()), 2, b'\x00\x03' + os.urandom(200), b'\x01' * 70)
        assert_raises_rpc_error(-22, 'format 4 only', self.ecdsa_client.submit, carol, classic)
        tampered = bytearray(self.ecdsa_client.compose(TOKEN, carol, [bob], 'signed',
                                                       keys={bob: bytes.fromhex(known[bob]['pubkey'])})[0])
        tampered[-1] ^= 1
        assert_raises_rpc_error(-25, 'Invalid message signature', self.ecdsa_client.submit, carol, bytes(tampered))

        self.log.info('A first registration renews the membership: a request prepared before it is stale')
        challenge = self.legacy_client.challenge(TOKEN, bob)
        sealed, pending = self.legacy_client.prepare_sealed('depinreceivemsg', TOKEN, bob, challenge)
        ecdsa_node.depinpublishkemkey(eve)
        registration_block = self.mine()
        assert_raises_rpc_error(-32600, 'membership changed', self.legacy_client.send_sealed, 'depinreceivemsg', sealed, pending)
        assert eve in self.directory()
        self.log.info('...and leaving the active chain removes it again')
        pool.invalidateblock(registration_block)
        assert eve not in self.directory()
        pool.reconsiderblock(registration_block)
        assert eve in self.directory()

        self.log.info('Transport errors before the request opens carry no detail and no signature')
        method = 'depinchallenge'
        sealed, request = self.legacy_client.prepare_sealed(method, TOKEN, bob, args={'type': 'receive'})
        inner = json.dumps(request).encode()
        for field, change in (('sealed', lambda v: v[:-2] + ('00' if v[-2:] != '00' else '01')),
                              ('kem_ct', lambda v: ('00' if v[:2] != '00' else '01') + v[2:]),
                              ('transport_key_id', lambda v: '11' * 32),
                              ('pool_address', lambda v: alice),
                              ('instance_id', lambda v: '22' * 32)):
            outer = sealed.wrap(inner)
            outer[field] = change(outer[field])
            assert_raises_rpc_error(-32600, 'DePIN transport error', pool.depinchallenge, outer)
        self.log.info('...after it opens, errors are signed and encrypted, for no request hash')
        assert_raises_rpc_error(-8, 'not a JSON object', self.legacy_client.send_sealed, method, sealed, request,
                                b'not json', Z32)
        other = Sealed(method, self.legacy_client.identity)
        assert_raises_rpc_error(-8, 'not bound to this encapsulation', self.legacy_client.send_sealed, method, other,
                                request, None, Z32)
        public = self.legacy_client.prepare('depinpoolstats', TOKEN)
        stats = Sealed('depinpoolstats', self.legacy_client.identity)
        assert_raises_rpc_error(-8, 'only authenticated requests', self.legacy_client.send_sealed, 'depinpoolstats',
                                stats, public, None, Z32)
        # The request itself, still unused, is accepted once
        challenge = self.legacy_client.send_sealed(method, sealed, request)['challenge']
        assert_equal(len(challenge), 64)
        assert_raises_rpc_error(-32600, 'request_replayed', self.legacy_client.send_sealed, method, sealed, request)
        # A tampered signature is refused inside the encrypted answer
        sealed, request = self.legacy_client.prepare_sealed(method, TOKEN, bob, args={'type': 'receive'})
        request['signature'] = legacy_node.signmessage(bob, 'something else')
        assert_raises_rpc_error(-32600, 'signature_invalid', self.legacy_client.send_sealed, method, sealed, request)

        self.log.info('The same slot gives the same pool identity after a restart; the history survives')
        before = self.legacy_client.bootstrap()[1]
        self.restart_pool()
        after = self.legacy_client.bootstrap()[1]
        for key in ('pool_address', 'transport_key_id', 'transport_kem_pubkey', 'network'):
            assert_equal(after[key], before[key])
        assert after['instance_id'] != before['instance_id']
        served = self.find(self.legacy_client.receive(TOKEN, bob), carol_hash)
        assert_equal(legacy_node.depinopenmsg(bob, served), 'from ECDSA carol')
        self.restart_pool(['-depinidentityslot=1'])
        other = self.legacy_client.bootstrap()[1]
        assert other['pool_address'] != before['pool_address']
        assert other['transport_key_id'] != before['transport_key_id']
        assert_equal(pool.depinpoolpkey()['path'], "m_pq/100'/1'/200'/0'/1'")
        assert_equal(other['depinpoolslot'], 1)
        self.restart_pool()
        assert_equal(self.legacy_client.bootstrap()[1]['pool_address'], before['pool_address'])

        self.log.info('An incoherent configuration leaves the node running without the service')
        legacy_pool = self.legacy_args + ['-depinmsg=1', '-depinmsgtoken=' + TOKEN]
        self.starts_without_the_service(1, legacy_pool + ['-depinmode=pq'], 'requires a PQ wallet')
        self.starts_without_the_service(1, legacy_pool + ['-depinidentityslot=1'], 'only used with -depinmode=pq')
        self.starts_without_the_service(1, legacy_pool + ['-depinmode=hybrid'], 'Invalid -depinmode')
        self.starts_without_the_service(0, [a for a in self.pool_args if a != '-pubkeyindex'] + ['-reindex'],
                                        '-pubkeyindex')
        self.start_node(1, self.legacy_args)
        self.start_node(0, self.pool_args + ['-reindex'])
        connect_nodes_bi(self.nodes, 0, 1)
        connect_nodes_bi(self.nodes, 0, 2)
        sync_blocks(self.nodes)
        self.clients()
        assert_equal(set(self.directory()), {alice, bob, carol, dave, eve})


if __name__ == '__main__':
    DepinPQTest().main()
