# Copyright (c) 2026 The Neurai developers
# Distributed under the MIT software license, see COPYING.
"""Independent test client of the DePIN PQ mode (doc/depin-pq-mode.md).

RPC protocol 7 and message envelopes of format 4, built and opened here:
ML-KEM-768 from test_framework.mlkem (pure Python, no liboqs), HKDF-SHA512 and
SHA-256 from hashlib, AES-256-GCM from the system OpenSSL. Signatures of the
client addresses and of the pool are message signatures: the node wallet makes
them (signmessage) and verifymessage checks them.
"""
import base64
import copy
import ctypes
import ctypes.util
import hashlib
import json
import os
import re
import struct
import time

from test_framework import mlkem
from test_framework.authproxy import JSONRPCException
from test_framework.depin import arguments as arguments_v6, blob, compact, label, text, var

PROTOCOL_PQ = 7
Z32 = '00' * 32
SUITE_ML_KEM_768 = 2

MESSAGE_TAG = 'Neurai/DePIN/message/v4'
WRAP_TAG = 'Neurai/DePIN/wrap/v4'
COMMIT_TAG = 'Neurai/DePIN/commit/v4'


def sha256(data):
    return hashlib.sha256(data).digest()


# --- AES-256-GCM with the system OpenSSL ----------------------------------------

def _crypto():
    crypto = ctypes.CDLL(ctypes.util.find_library('crypto'))
    pointer = ctypes.c_void_p
    crypto.EVP_CIPHER_CTX_new.restype = pointer
    crypto.EVP_aes_256_gcm.restype = pointer
    crypto.EVP_CIPHER_CTX_free.argtypes = [pointer]
    for name in ('EVP_EncryptInit_ex', 'EVP_DecryptInit_ex'):
        getattr(crypto, name).argtypes = [pointer, pointer, pointer, pointer, pointer]
    for name in ('EVP_EncryptUpdate', 'EVP_DecryptUpdate'):
        getattr(crypto, name).argtypes = [pointer, pointer, pointer, pointer, ctypes.c_int]
    for name in ('EVP_EncryptFinal_ex', 'EVP_DecryptFinal_ex'):
        getattr(crypto, name).argtypes = [pointer, pointer, pointer]
    crypto.EVP_CIPHER_CTX_ctrl.argtypes = [pointer, ctypes.c_int, ctypes.c_int, pointer]
    return crypto


def gcm_seal(key, plaintext, aad=b'', nonce=None):
    """nonce (12) || ciphertext || tag (16)."""
    nonce = os.urandom(12) if nonce is None else nonce
    crypto = _crypto()
    context = crypto.EVP_CIPHER_CTX_new()
    assert context
    output = ctypes.create_string_buffer(len(plaintext) + 16)
    count, final = ctypes.c_int(), ctypes.c_int()
    tag = ctypes.create_string_buffer(16)
    try:
        assert crypto.EVP_EncryptInit_ex(context, crypto.EVP_aes_256_gcm(), None, None, None) == 1
        assert crypto.EVP_CIPHER_CTX_ctrl(context, 9, 12, None) == 1  # SET_IVLEN
        assert crypto.EVP_EncryptInit_ex(context, None, None, ctypes.create_string_buffer(key), ctypes.create_string_buffer(nonce)) == 1
        if aad:
            assert crypto.EVP_EncryptUpdate(context, None, ctypes.byref(count), ctypes.create_string_buffer(aad), len(aad)) == 1
        assert crypto.EVP_EncryptUpdate(context, output, ctypes.byref(count), ctypes.create_string_buffer(plaintext), len(plaintext)) == 1
        assert crypto.EVP_EncryptFinal_ex(context, ctypes.byref(output, count.value), ctypes.byref(final)) == 1
        assert crypto.EVP_CIPHER_CTX_ctrl(context, 16, 16, tag) == 1  # GET_TAG
        return nonce + output.raw[:count.value + final.value] + tag.raw
    finally:
        crypto.EVP_CIPHER_CTX_free(context)


def gcm_open(key, sealed, aad=b''):
    """The plaintext of nonce || ciphertext || tag, or None if it does not authenticate."""
    if len(sealed) <= 28:
        return None
    nonce, ciphertext, tag = sealed[:12], sealed[12:-16], sealed[-16:]
    crypto = _crypto()
    context = crypto.EVP_CIPHER_CTX_new()
    assert context
    output = ctypes.create_string_buffer(len(ciphertext) + 16)
    count, final = ctypes.c_int(), ctypes.c_int()
    try:
        assert crypto.EVP_DecryptInit_ex(context, crypto.EVP_aes_256_gcm(), None, None, None) == 1
        assert crypto.EVP_CIPHER_CTX_ctrl(context, 9, 12, None) == 1  # SET_IVLEN
        assert crypto.EVP_DecryptInit_ex(context, None, None, ctypes.create_string_buffer(key), ctypes.create_string_buffer(nonce)) == 1
        if aad:
            assert crypto.EVP_DecryptUpdate(context, None, ctypes.byref(count), ctypes.create_string_buffer(aad), len(aad)) == 1
        assert crypto.EVP_DecryptUpdate(context, output, ctypes.byref(count), ctypes.create_string_buffer(ciphertext), len(ciphertext)) == 1
        assert crypto.EVP_CIPHER_CTX_ctrl(context, 17, 16, ctypes.create_string_buffer(tag)) == 1  # SET_TAG
        if crypto.EVP_DecryptFinal_ex(context, ctypes.byref(output, count.value), ctypes.byref(final)) != 1:
            return None
        return output.raw[:count.value + final.value]
    finally:
        crypto.EVP_CIPHER_CTX_free(context)


# --- Destinations -----------------------------------------------------------------

def destination_id(node, address):
    """dest_id from the script of the address: 00 || hash160, or 02/03 || commitment."""
    script = bytes.fromhex(node.validateaddress(address)['scriptPubKey'])
    if script[:3] == b'\x76\xa9\x14':
        return b'\x00' + script[3:23]
    assert script[0] in (0x52, 0x53) and script[1] == 0x20, script.hex()
    return bytes([script[0] - 0x50]) + script[2:34]


def wallet_receive_keys(wallet, address):
    """The receive/v1 key pair of an address of `wallet`, from its mnemonic."""
    words = wallet.getmywords()
    seed = mlkem.bip39_seed(words['word_list'], words.get('passphrase', ''))
    network = bytes.fromhex(wallet.getblockhash(0))
    return mlkem.receive_keys(seed, network, destination_id(wallet, address))


# --- Envelope of format 4 ---------------------------------------------------------

def message_context(network, token, sender, timestamp, kind, suite=SUITE_ML_KEM_768):
    return sha256(label(MESSAGE_TAG) + network + var(token.encode()) + var(sender.encode()) +
                  struct.pack('<qBB', timestamp, kind, suite))


def message_digest(context, envelope):
    """SHA256d(context || var(payload)): what the sender signs, in byte order."""
    return sha256(sha256(context + var(envelope)))


def signing_text(context, envelope):
    return 'DEPIN-MSG-v4|' + message_digest(context, envelope).hex()


def _wrap_key(shared, context, recipient, ek, commitment, ciphertext):
    info = label(WRAP_TAG) + var(recipient) + sha256(ek) + commitment + sha256(ciphertext)
    return mlkem.hkdf_sha512(shared, context, info, 32)


def seal(plaintext, recipients, context):
    """An envelope of format 4 for [(dest_id, ek)], bound to `context`."""
    content_key = os.urandom(32)
    payload = gcm_seal(content_key, plaintext, context)
    commitment = sha256(label(COMMIT_TAG) + context + content_key)
    entries = []
    for recipient, ek in recipients:
        shared, ciphertext = mlkem.encaps(ek)
        wrap = _wrap_key(shared, context, recipient, ek, commitment, ciphertext)
        wrapped = gcm_seal(wrap, content_key, context + var(recipient))
        entries.append((recipient, ciphertext, wrapped))
    entries.sort(key=lambda entry: entry[0])
    return (bytes([0, 4, SUITE_ML_KEM_768]) + commitment + var(payload) + compact(len(entries)) +
            b''.join(var(r) + c + w for r, c, w in entries))


def parse(envelope):
    """(commitment, payload, {dest_id: (kem_ct, wrap)}) of an envelope of format 4."""
    assert envelope[:3] == bytes([0, 4, SUITE_ML_KEM_768]), envelope[:3].hex()
    position = 3
    commitment = envelope[position:position + 32]
    position += 32

    def size():
        nonlocal position
        first = envelope[position]
        position += 1
        if first < 253:
            return first
        width = {253: 2, 254: 4}[first]
        value = int.from_bytes(envelope[position:position + width], 'little')
        position += width
        return value

    length = size()
    payload = envelope[position:position + length]
    position += length
    entries = {}
    for _ in range(size()):
        length = size()
        recipient = envelope[position:position + length]
        position += length
        entries[recipient] = (envelope[position:position + 1088], envelope[position + 1088:position + 1148])
        position += 1148
    assert position == len(envelope)
    return commitment, payload, entries


def open_envelope(envelope, recipient, ek, dk, context):
    """The text of an envelope of format 4 for `recipient`, with its key pair."""
    commitment, payload, entries = parse(envelope)
    ciphertext, wrapped = entries[recipient]
    shared = mlkem.decaps(dk, ciphertext)
    content_key = gcm_open(_wrap_key(shared, context, recipient, ek, commitment, ciphertext), wrapped,
                           context + var(recipient))
    assert content_key is not None, 'the wrapped key does not open'
    assert sha256(label(COMMIT_TAG) + context + content_key) == commitment
    text_bytes = gcm_open(content_key, payload, context)
    assert text_bytes is not None, 'the payload does not open'
    return text_bytes


def message_wire(token, sender, timestamp, kind, envelope, signature):
    return (var(token.encode()) + var(sender.encode()) + struct.pack('<qB', timestamp, kind) +
            var(envelope) + var(signature))


# --- RPC protocol 7 ---------------------------------------------------------------

def arguments(method, r):
    a = r.get('args', {})
    if method == 'depinsubmitmsg':
        return 1, blob(bytes.fromhex(a['message']))
    if method == 'depingetkemkeys':
        return 0, struct.pack('<I', len(a['addresses'])) + b''.join(text(address) for address in a['addresses'])
    return arguments_v6(method, r)


def request_bytes(method, request):
    """R7 (doc/depin-pq-mode.md)."""
    r = copy.deepcopy(request)
    if method == 'depingetmsginfo':
        r.update(network=Z32, pool_address='', pool_root='', instance_id=Z32, outer_hash=Z32,
                 membership_revision=Z32, token='', address='', challenge='', args={})
    if method == 'depinclearmsg' and not r['token']:
        r['token'] = r['pool_root']
    kind, args = arguments(method, r)
    return (text('Neurai/DePIN/RPC/request') + struct.pack('<H', PROTOCOL_PQ) + text(method) + bytes([kind]) +
            bytes.fromhex(r['network']) + text(r['pool_address']) + text(r['pool_root']) +
            bytes.fromhex(r['instance_id']) + bytes.fromhex(r['outer_hash']) + bytes.fromhex(r['membership_revision']) +
            bytes.fromhex(r['request_id']) + struct.pack('<q', r['timestamp_ms']) + text(r['token']) +
            text(r['address']) + blob(bytes.fromhex(r['challenge'])) + blob(args))


def request_hash(method, request):
    return sha256(request_bytes(method, request)).hex()


def preimage(method, request):
    return 'DEPIN-RPC-REQUEST-v%d|' % PROTOCOL_PQ + request_hash(method, request)


def outer_hash(method, network, pool, instance, key_id, kem_ct):
    return sha256(text('Neurai/DePIN/RPC/outer') + struct.pack('<H', PROTOCOL_PQ) + text(method) +
                  bytes.fromhex(network) + text(pool) + bytes.fromhex(instance) + bytes.fromhex(key_id) +
                  sha256(kem_ct))


def transport_key(shared, outer, response):
    return mlkem.hkdf_sha512(shared, outer, text('Neurai/DePIN/RPC/response-key' if response else
                                                 'Neurai/DePIN/RPC/request-key'), 32)


def response_preimage(method, response):
    kind = response['body_kind']
    body = bytes.fromhex(response['encrypted' if kind else 'body'])
    q = (text('Neurai/DePIN/RPC/response') + struct.pack('<H', PROTOCOL_PQ) + text(method) +
         bytes.fromhex(response['network']) + text(response['pool_address']) + text(response['pool_root']) +
         bytes.fromhex(response['instance_id']) + bytes.fromhex(response['transport_key_id']) +
         bytes.fromhex(response['outer_hash']) + bytes.fromhex(response['membership_revision']) +
         struct.pack('<q', response['membership_height']) + bytes.fromhex(response['membership_blockhash']) +
         bytes.fromhex(response['request_hash']) + bytes([kind]) + blob(body))
    return 'DEPIN-RPC-RESPONSE-v%d|' % PROTOCOL_PQ + sha256(q).hex()


RESPONSE_KEYS = {'protocol', 'network', 'pool_address', 'pool_root', 'instance_id', 'transport_key_id', 'outer_hash',
                 'membership_revision', 'membership_height', 'membership_blockhash', 'request_hash', 'body_kind', 'poolsig'}


class Sealed:
    """One encapsulation to the transport key of the pool, for one request."""

    def __init__(self, method, identity, kem_ct=None, shared=None):
        if kem_ct is None:
            shared, kem_ct = mlkem.encaps(bytes.fromhex(identity['transport_kem_pubkey']))
        self.method, self.identity, self.kem_ct, self.shared = method, identity, kem_ct, shared
        self.outer = outer_hash(method, identity['network'], identity['pool_address'], identity['instance_id'],
                                identity['transport_key_id'], kem_ct)
        self.request_key = transport_key(shared, self.outer, False)
        self.response_key = transport_key(shared, self.outer, True)

    def wrap(self, inner):
        """The outer request around `inner`, bytes of JSON."""
        i = self.identity
        return {'protocol': PROTOCOL_PQ, 'network': i['network'], 'pool_address': i['pool_address'],
                'instance_id': i['instance_id'], 'transport_key_id': i['transport_key_id'],
                'kem_ct': self.kem_ct.hex(), 'sealed': gcm_seal(self.request_key, inner, self.outer).hex()}


class DepinPQClient:
    """A client of a pool in the PQ mode. `wallet` holds the client addresses."""

    def __init__(self, node, wallet=None):
        self.node = node
        self.wallet = wallet or node
        self.identity = None

    def verify(self, method, response, request_hash_hex, sealed=None, pinned=None):
        assert response['protocol'] == PROTOCOL_PQ
        kind = response['body_kind']
        assert kind in (0, 1)
        assert set(response) == RESPONSE_KEYS | {'encrypted' if kind else 'body'}, sorted(response)
        assert response['request_hash'] == request_hash_hex, (response['request_hash'], request_hash_hex)
        if pinned:
            for key in ('network', 'pool_address', 'transport_key_id'):
                assert response[key] == pinned[key], key
        assert response['outer_hash'] == (sealed.outer.hex() if sealed else Z32)
        assert bool(kind) == bool(sealed), 'only a sealed request has an encrypted answer'
        assert self.node.verifymessage(response['pool_address'], response['poolsig'], response_preimage(method, response))
        body_hex = response['encrypted' if kind else 'body']
        assert len(body_hex) % 2 == 0 and re.fullmatch('[0-9a-f]+', body_hex)
        if kind:
            plain = gcm_open(sealed.response_key, bytes.fromhex(body_hex),
                             sealed.outer + bytes.fromhex(request_hash_hex))
            assert plain is not None, 'the response does not open with K_resp'
        else:
            plain = bytes.fromhex(body_hex)
        result = json.loads(plain.decode())
        self.context = {key: response[key] for key in ('membership_revision', 'membership_height', 'membership_blockhash')}
        if isinstance(result, dict) and 'error' in result:
            raise JSONRPCException(result['error'])
        return result

    def bootstrap(self):
        r = {'protocol': PROTOCOL_PQ, 'request_id': os.urandom(32).hex(), 'timestamp_ms': int(time.time() * 1000)}
        response = self.node.depingetmsginfo(r)
        info = self.verify('depingetmsginfo', response, request_hash('depingetmsginfo', r))
        assert info['network'] == response['network'] and info['instance_id'] == response['instance_id']
        assert info['pool_address'] == response['pool_address']
        assert info['transport_key_id'] == response['transport_key_id']
        assert sha256(bytes.fromhex(info['transport_kem_pubkey'])).hex() == info['transport_key_id']
        assert mlkem.check_public_key(bytes.fromhex(info['transport_kem_pubkey']))
        identity = dict(info)
        identity['membership_revision'] = response['membership_revision']
        self.identity = identity
        return response, info

    def prepare(self, method, token='', address='', nonce='', args=None, sealed=None):
        """The request object under the last bootstrap; signed and bound to `sealed` when it is authenticated."""
        if self.identity is None:
            self.bootstrap()
        identity = self.identity
        r = {key: identity[key] for key in ('network', 'pool_address', 'pool_root', 'instance_id', 'membership_revision')}
        r.update(protocol=PROTOCOL_PQ, outer_hash=sealed.outer.hex() if sealed else Z32,
                 request_id=os.urandom(32).hex(), timestamp_ms=identity['server_time_ms'], token=token,
                 address=address, challenge=nonce, args=args or {}, signature='')
        if arguments(method, r)[0]:
            expected = preimage(method, r)
            native = self.wallet.depinsignrpc(method, r)
            assert native['preimage'] == expected, (native['preimage'], expected)
            assert native['request_hash'] == request_hash(method, r)
            assert self.node.verifymessage(address, native['request']['signature'], expected)
            r['signature'] = self.wallet.signmessage(address, expected)
        return r

    def prepare_sealed(self, method, token='', address='', nonce='', args=None, refresh=True):
        """(sealed, request) of an authenticated call, to send later with send_sealed."""
        if refresh or self.identity is None:
            self.bootstrap()
        sealed = Sealed(method, self.identity)
        return sealed, self.prepare(method, token, address, nonce, args, sealed)

    def call(self, method, token='', address='', nonce='', args=None):
        """A complete call: public in clear, authenticated sealed to the transport key."""
        self.bootstrap()
        probe = {'args': args or {}, 'address': address, 'pool_root': self.identity['pool_root']}
        if not arguments(method, probe)[0]:
            r = self.prepare(method, token, address, nonce, args)
            response = getattr(self.node, method)(r)
            return self.verify(method, response, request_hash(method, r), None, self.identity)
        sealed, r = self.prepare_sealed(method, token, address, nonce, args, refresh=False)
        return self.send_sealed(method, sealed, r)

    def send_sealed(self, method, sealed, request, inner=None, expected_hash=None):
        """Send `request` sealed; `inner` replaces its JSON and `expected_hash` its hash."""
        inner = json.dumps(request).encode() if inner is None else inner
        expected_hash = request_hash(method, request) if expected_hash is None else expected_hash
        response = getattr(self.node, method)(sealed.wrap(inner))
        return self.verify(method, response, expected_hash, sealed, self.identity)

    def challenge(self, token, address, kind='receive'):
        return self.call('depinchallenge', token, address, args={'type': kind})['challenge']

    def receive(self, token, address):
        return self.call('depinreceivemsg', token, address, self.challenge(token, address))['messages']

    def kem_keys(self, addresses):
        """{address: registration or None}, from the pool."""
        self.bootstrap()
        return {entry['address']: entry['kem_key'] for entry in
                self.call('depingetkemkeys', self.identity['pool_root'], args={'addresses': addresses})['keys']}

    def compose(self, token, sender, recipients, content, kind=2, timestamp=None, keys=None):
        """A signed message of format 4 for `recipients` ([address]): its wire and context."""
        if self.identity is None:
            self.bootstrap()
        network = bytes.fromhex(self.identity['network'])
        timestamp = int(time.time()) if timestamp is None else timestamp
        context = message_context(network, token, sender, timestamp, kind)
        if keys is None:
            registered = self.kem_keys(recipients)
            keys = {address: bytes.fromhex(registered[address]['pubkey']) for address in recipients}
        envelope = seal(content.encode(), [(destination_id(self.node, a), keys[a]) for a in recipients], context)
        signature = base64.b64decode(self.wallet.signmessage(sender, signing_text(context, envelope)))
        return message_wire(token, sender, timestamp, kind, envelope, signature), context, envelope

    def submit(self, sender, wire):
        return self.call('depinsubmitmsg', '', sender, args={'message': wire.hex()})
