#!/usr/bin/env python3
# Copyright (c) 2026 The Neurai developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""ML-KEM-768 (FIPS 203) in pure Python, for tests only.

Slow and not constant time. It shares no code with liboqs, which the node
uses, so tests that run both cross-check the two implementations.
"""
import hashlib
import hmac
import os

Q = 3329
N = 256
K = 3
ETA1 = 2
ETA2 = 2
DU = 10
DV = 4

PUBLIC_KEY_SIZE = 384 * K + 32          # 1184
SECRET_KEY_SIZE = 768 * K + 96          # 2400
CIPHERTEXT_SIZE = 32 * (DU * K + DV)    # 1088
SHARED_SECRET_SIZE = 32


def _bitrev7(i):
    return int('{:07b}'.format(i)[::-1], 2)


ZETAS = [pow(17, _bitrev7(i), Q) for i in range(128)]
GAMMAS = [pow(17, 2 * _bitrev7(i) + 1, Q) for i in range(128)]


def H(data):
    return hashlib.sha3_256(data).digest()


def J(data):
    return hashlib.shake_256(data).digest(32)


def G(data):
    digest = hashlib.sha3_512(data).digest()
    return digest[:32], digest[32:]


def PRF(eta, seed, nonce):
    return hashlib.shake_256(seed + bytes([nonce])).digest(64 * eta)


def byte_encode(f, d):
    bits = 0
    count = 0
    out = bytearray()
    for value in f:
        bits |= (value % (1 << d) if d < 12 else value) << count
        count += d
        while count >= 8:
            out.append(bits & 0xff)
            bits >>= 8
            count -= 8
    return bytes(out)


def byte_decode(data, d):
    m = (1 << d) if d < 12 else Q
    bits = int.from_bytes(data, 'little')
    return [((bits >> (d * i)) & ((1 << d) - 1)) % m for i in range(N)]


def compress(x, d):
    return [((v << d) + Q // 2) // Q % (1 << d) for v in x]


def decompress(y, d):
    return [(v * Q + (1 << (d - 1))) >> d for v in y]


def sample_ntt(seed):
    stream = hashlib.shake_128(seed).digest(168 * 6)
    out = []
    position = 0
    while len(out) < N:
        if position + 3 > len(stream):
            stream = hashlib.shake_128(seed).digest(len(stream) * 2)
        c0, c1, c2 = stream[position], stream[position + 1], stream[position + 2]
        position += 3
        d1 = c0 + 256 * (c1 % 16)
        d2 = c1 // 16 + 16 * c2
        if d1 < Q:
            out.append(d1)
        if d2 < Q and len(out) < N:
            out.append(d2)
    return out


def sample_cbd(data, eta):
    bits = int.from_bytes(data, 'little')
    out = []
    for i in range(N):
        x = sum((bits >> (2 * i * eta + j)) & 1 for j in range(eta))
        y = sum((bits >> (2 * i * eta + eta + j)) & 1 for j in range(eta))
        out.append((x - y) % Q)
    return out


def ntt(f):
    f = list(f)
    i = 1
    length = 128
    while length >= 2:
        for start in range(0, N, 2 * length):
            zeta = ZETAS[i]
            i += 1
            for j in range(start, start + length):
                t = zeta * f[j + length] % Q
                f[j + length] = (f[j] - t) % Q
                f[j] = (f[j] + t) % Q
        length //= 2
    return f


def ntt_inverse(f):
    f = list(f)
    i = 127
    length = 2
    while length <= 128:
        for start in range(0, N, 2 * length):
            zeta = ZETAS[i]
            i -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % Q
                f[j + length] = zeta * (f[j + length] - t) % Q
        length *= 2
    return [v * 3303 % Q for v in f]


def multiply_ntts(a, b):
    out = [0] * N
    for i in range(128):
        a0, a1, b0, b1 = a[2 * i], a[2 * i + 1], b[2 * i], b[2 * i + 1]
        out[2 * i] = (a0 * b0 + a1 * b1 * GAMMAS[i]) % Q
        out[2 * i + 1] = (a0 * b1 + a1 * b0) % Q
    return out


def add(a, b):
    return [(x + y) % Q for x, y in zip(a, b)]


def sub(a, b):
    return [(x - y) % Q for x, y in zip(a, b)]


def _matrix(rho):
    return [[sample_ntt(rho + bytes([j, i])) for j in range(K)] for i in range(K)]


def kpke_keygen(d):
    rho, sigma = G(d + bytes([K]))
    a = _matrix(rho)
    nonce = 0
    s = []
    for _ in range(K):
        s.append(sample_cbd(PRF(ETA1, sigma, nonce), ETA1))
        nonce += 1
    e = []
    for _ in range(K):
        e.append(sample_cbd(PRF(ETA1, sigma, nonce), ETA1))
        nonce += 1
    s_hat = [ntt(p) for p in s]
    e_hat = [ntt(p) for p in e]
    t_hat = []
    for i in range(K):
        acc = [0] * N
        for j in range(K):
            acc = add(acc, multiply_ntts(a[i][j], s_hat[j]))
        t_hat.append(add(acc, e_hat[i]))
    ek = b''.join(byte_encode(p, 12) for p in t_hat) + rho
    dk = b''.join(byte_encode(p, 12) for p in s_hat)
    return ek, dk


def kpke_encrypt(ek, m, r):
    t_hat = [byte_decode(ek[384 * i:384 * (i + 1)], 12) for i in range(K)]
    rho = ek[384 * K:]
    a = _matrix(rho)
    nonce = 0
    y = []
    for _ in range(K):
        y.append(sample_cbd(PRF(ETA1, r, nonce), ETA1))
        nonce += 1
    e1 = []
    for _ in range(K):
        e1.append(sample_cbd(PRF(ETA2, r, nonce), ETA2))
        nonce += 1
    e2 = sample_cbd(PRF(ETA2, r, nonce), ETA2)
    y_hat = [ntt(p) for p in y]
    u = []
    for i in range(K):
        acc = [0] * N
        for j in range(K):
            acc = add(acc, multiply_ntts(a[j][i], y_hat[j]))
        u.append(add(ntt_inverse(acc), e1[i]))
    mu = decompress(byte_decode(m, 1), 1)
    acc = [0] * N
    for i in range(K):
        acc = add(acc, multiply_ntts(t_hat[i], y_hat[i]))
    v = add(add(ntt_inverse(acc), e2), mu)
    c1 = b''.join(byte_encode(compress(p, DU), DU) for p in u)
    c2 = byte_encode(compress(v, DV), DV)
    return c1 + c2


def kpke_decrypt(dk, c):
    c1, c2 = c[:32 * DU * K], c[32 * DU * K:]
    u = [decompress(byte_decode(c1[32 * DU * i:32 * DU * (i + 1)], DU), DU) for i in range(K)]
    v = decompress(byte_decode(c2, DV), DV)
    s_hat = [byte_decode(dk[384 * i:384 * (i + 1)], 12) for i in range(K)]
    acc = [0] * N
    for i in range(K):
        acc = add(acc, multiply_ntts(s_hat[i], ntt(u[i])))
    w = sub(v, ntt_inverse(acc))
    return byte_encode(compress(w, 1), 1)


def keygen_internal(d, z):
    """(ek, dk) from the 64-byte seed d || z, as OQS keypair_derand."""
    assert len(d) == 32 and len(z) == 32
    ek, dk_pke = kpke_keygen(d)
    return ek, dk_pke + ek + H(ek) + z


def keypair_from_seed(seed):
    assert len(seed) == 64
    return keygen_internal(seed[:32], seed[32:])


def check_public_key(ek):
    """FIPS 203 7.2: length and modulus check."""
    if len(ek) != PUBLIC_KEY_SIZE:
        return False
    for i in range(K):
        chunk = ek[384 * i:384 * (i + 1)]
        if byte_encode(byte_decode(chunk, 12), 12) != chunk:
            return False
    return True


def encaps(ek, m=None):
    """(shared secret, ciphertext); `m` makes it deterministic (32 bytes)."""
    if not check_public_key(ek):
        raise ValueError('invalid ML-KEM-768 public key')
    m = os.urandom(32) if m is None else m
    shared, r = G(m + H(ek))
    return shared, kpke_encrypt(ek, m, r)


def decaps(dk, c):
    if len(dk) != SECRET_KEY_SIZE or len(c) != CIPHERTEXT_SIZE:
        raise ValueError('invalid ML-KEM-768 secret key or ciphertext')
    dk_pke = dk[:384 * K]
    ek = dk[384 * K:768 * K + 32]
    h = dk[768 * K + 32:768 * K + 64]
    z = dk[768 * K + 64:]
    m = kpke_decrypt(dk_pke, c)
    shared, r = G(m + h)
    rejected = J(z + c)
    return shared if hmac.compare_digest(kpke_encrypt(ek, m, r), c) else rejected


def hkdf_sha512(ikm, salt, info, length):
    """RFC 5869 with SHA-512; an empty salt is 64 zero bytes."""
    prk = hmac.new(salt or b'\x00' * 64, ikm, hashlib.sha512).digest()
    out = b''
    block = b''
    counter = 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha512).digest()
        out += block
        counter += 1
    return out[:length]


RECEIVE_SALT = b'Neurai/DePIN/ML-KEM-768/receive/v1'


def receive_keys(bip39_seed, network, destination_id):
    """The receive/v1 key pair of a destination (doc/depin-pq-mode.md)."""
    return keypair_from_seed(hkdf_sha512(bip39_seed, RECEIVE_SALT, network + destination_id, 64))


def bip39_seed(mnemonic, passphrase=''):
    import unicodedata
    words = unicodedata.normalize('NFKD', mnemonic)
    salt = unicodedata.normalize('NFKD', 'mnemonic' + passphrase)
    return hashlib.pbkdf2_hmac('sha512', words.encode(), salt.encode(), 2048, 64)


def self_test():
    """The control vector of the Neurai BIP39 converter 0.5.6.8 (testnet, P2PKH m/44'/1'/0'/0/0)."""
    seed = bip39_seed(' '.join(['abandon'] * 11 + ['about']))
    assert seed.hex().startswith('5eb00bbddcf069084889a8ab9155568165f5c453')
    network = bytes.fromhex('000000c710413a4265a996d30c86043aedef6a563900f1bc43fea61d5b2dc77d')
    destination = bytes.fromhex('003a2d4145a4f098523b3e8127f1da87cfc55b8e79')
    kem_seed = hkdf_sha512(seed, RECEIVE_SALT, network + destination, 64)
    assert kem_seed.hex() == ('f8655d6abb0ca0737b716b6c454ac6e088f37f2daa4295a680bc3af64894951e'
                              'a88710fa341bf91aadcecefca22c951e1c87fbb0dd7fc38846d68d542c95bc16')
    ek, dk = keypair_from_seed(kem_seed)
    assert hashlib.sha256(ek).hexdigest() == '4e7c3c3b223ce4c4bbb258c4bef05f76fd759096265ec2ca9b923d456f8794be'
    shared, ct = encaps(ek)
    assert decaps(dk, ct) == shared
    assert decaps(dk, bytes([ct[0] ^ 1]) + ct[1:]) != shared
    return True


if __name__ == '__main__':
    self_test()
    print('ML-KEM-768 self test OK')
