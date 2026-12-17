#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import argparse
import math
import re
import struct
import time
from random import Random

import requests
from Crypto.Cipher import AES


def pad(data_to_pad, block_size):
    # zero-pad, pad one byte at least
    padding_len = block_size - len(data_to_pad) % block_size
    return data_to_pad + b'\x00' * padding_len


def unpad(padded_data, block_size):
    # zero-unpad, only work for null-terminated string
    return padded_data[:-block_size] + padded_data[-block_size:].rstrip(b'\x00')


def _pad16(data):
    return pad(data, 16)


def _unpad_all(data):
    # AES zero padding can span blocks; strip all trailing zero bytes.
    return data.rstrip(b'\x00')


def _leading_int(field):
    """Return the first decimal integer in field, or None when there is none."""
    if isinstance(field, (bytes, bytearray)):
        field = bytes(field).decode('latin-1', errors='ignore')
    match = re.match(r'\s*(-?\d+)', field or '')
    if not match:
        return None
    return int(match.group(1))


def _calc_seed(rand60, field):
    # idx = ((0x1000193 * rand60) & 0x3F ^ newrand) % 60
    value = _leading_int(field)
    if value is None:
        raise ValueError('branch token carries no integer: %r' % (field,))
    if value < 0 or value > 59:
        raise ValueError('branch rand %d out of range (must be 0-59)' % value)
    return ((0x1000193 * rand60) & 0x3F ^ value) % 60


def _derive_key(pool, seed, n=24):
    if seed < 0 or seed + n > len(pool):
        raise ValueError('key seed %d is outside the %d-byte pool' % (seed, len(pool)))
    return bytes((b ^ 0xA5) & 0xFF for b in pool[seed:seed + n])


def _magic_table():
    # First preimage v in [0, 2537) for every byte of (v^1271 mod 2537) & 0xff.
    table = [None] * 256
    for v in range(2537):
        d = pow(v, 1271, 2537) & 0xFF
        if table[d] is None:
            table[d] = v
    return table


MAGIC_TABLE = _magic_table()
MAGIC_TAIL = (0x7C4, 0x6CA, 0x495, 0x84E, 0x1CD, 0x827)
# Fixed 6-byte segments placed after the client MAC in the reference sequence.
MAC_CONST_A = bytes.fromhex('00ff72463421')
MAC_CONST_B = bytes.fromhex('00ff72463411')
# Fixed exponent/modulus for the non-C payloads (0x17 = 23, inverse of 1271 mod phi(2537)).
KEY_EXP = 0x17
KEY_MOD = 0x9E9
RSA_BY_CORE = {
    'C': (30049, 103),
    'M': (2537, 23),
}


def _modinv(a, m):
    # Extended Euclid; a and m are coprime by construction.
    old_r, r = a, m
    old_s, s = 1, 0
    while r:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
    if old_r != 1:
        raise ValueError('no modular inverse: gcd(%d, %d) != 1' % (a, m))
    return old_s % m


def _is_prime(n):
    if n < 2:
        return False
    i = 2
    while i * i <= n:
        if n % i == 0:
            return False
        i += 1
    return True


def _rsa_gen(rnd, si_mod):
    """Generate the small RSA key used by the C branch SendInfo exchange."""
    cap = si_mod - 1
    lo, hi = 60, 159
    if lo * lo > cap:
        lo = 17
        hi = int(math.sqrt(cap))
        while hi > lo and hi * hi > cap:
            hi -= 1
    primes = [n for n in range(lo, hi + 1) if _is_prime(n)]
    while True:
        p = rnd.choice(primes)
        q = rnd.choice(primes)
        if p == q:
            continue
        n = p * q
        if 255 < n <= cap and math.gcd(n, si_mod) == 1:
            break
    phi = (p - 1) * (q - 1)
    candidates = []
    e = phi - 1
    while e > 1 and len(candidates) < 100:
        if math.gcd(e, phi) == 1:
            candidates.append(e)
        e -= 1
    ev = rnd.choice(candidates)
    return dict(p=p, q=q, n=n, phi=phi, e=ev, d=_modinv(ev, phi))


def _build_magic(mac):
    """Build the 48-byte V2 magic payload: 6 MAC preimages + 6 fixed filler words."""
    words = [MAGIC_TABLE[b] for b in bytes(mac)[:6]] + list(MAGIC_TAIL)
    return b''.join(struct.pack('<I', v) for v in words)


def _build_seq(client_mac, rnd):
    """Reference sequence: client MAC, 3421, 3411 and six random bytes (24 bytes)."""
    return [bytes(client_mac), MAC_CONST_A, MAC_CONST_B,
            bytes(rnd.randrange(256) for _ in range(6))]


def _build_sendinfo(core, server_mac, seq, rsa, si_exp, si_mod):
    """Build the SendInfo command for the C (RSA header) and non-C branches."""
    if core == 'C':
        words = [pow(x, si_exp, si_mod) for x in (0, rsa['d'], 0, rsa['n'])]
        exp, mod = rsa['e'], rsa['n']
        data = bytes(server_mac) + b''.join(bytes(m) for m in seq)
    else:
        words = []
        exp, mod = KEY_EXP, KEY_MOD
        data = b''.join(bytes(m) for m in seq)
    words += [pow(b, exp, mod) for b in data]
    body = b''.join(struct.pack('<I', v & 0xFFFFFFFF) for v in words)
    return ('SendInfo.gch?info=%d|' % len(words)).encode('latin-1') + body


def _printable_ratio(data):
    if not data:
        return 0.0
    return sum(1 for c in data if 0x20 <= c < 0x7F or c in (9, 10, 13)) / len(data)


def _norm_mac(value):
    if value is None:
        return None
    if isinstance(value, (bytes, bytearray)):
        return bytes(value) if len(value) == 6 else None
    parts = str(value).replace('-', ':').split(':')
    if len(parts) != 6 or any(len(part) != 2 for part in parts):
        return None
    try:
        return bytes(int(part, 16) for part in parts)
    except ValueError:
        return None


class WebFac:
    AES_KEY_POOL = [
        0x7B, 0x56, 0xB0, 0xF7, 0xDA, 0x0E, 0x68, 0x52, 0xC8, 0x19,
        0xF3, 0x2B, 0x84, 0x90, 0x79, 0xE5, 0x62, 0xF8, 0xEA, 0xD2,
        0x64, 0x93, 0x87, 0xDF, 0x73, 0xD7, 0xFB, 0xCC, 0xAA, 0xFE,
        0x75, 0x43, 0x1C, 0x29, 0xDF, 0x4C, 0x52, 0x2C, 0x6E, 0x7B,
        0x45, 0x3D, 0x1F, 0xF1, 0xDE, 0xBC, 0x27, 0x85, 0x8A, 0x45,
        0x91, 0xBE, 0x38, 0x13, 0xDE, 0x67, 0x32, 0x08, 0x54, 0x11,
        0x75, 0xF4, 0xD3, 0xB4, 0xA4, 0xB3, 0x12, 0x86, 0x67, 0x23,
        0x99, 0x4C, 0x61, 0x7F, 0xB1, 0xD2, 0x30, 0xDF, 0x47, 0xF1,
        0x76, 0x93, 0xA3, 0x8C, 0x95, 0xD3, 0x59, 0xBF, 0x87, 0x8E,
        0xF3, 0xB3, 0xE4, 0x76, 0x49, 0x88
    ]

    # newrand (V2 / core B)
    AES_KEY_POOL_NEW = [
        0x8C, 0x23, 0x65, 0xD1, 0xFC, 0x32, 0x45, 0x37, 0x11, 0x28,
        0x71, 0x63, 0x07, 0x20, 0x69, 0x14, 0x73, 0xE7, 0xD4, 0x53,
        0x13, 0x24, 0x36, 0xC2, 0xB5, 0xE1, 0xFC, 0xCF, 0x8A, 0x9A,
        0x41, 0x89, 0x3C, 0x49, 0xCF, 0x5C, 0x72, 0x8C, 0x9E, 0xEB,
        0x75, 0x0D, 0x3F, 0xD1, 0xFE, 0xCC, 0x57, 0x65, 0x7A, 0x35,
        0x21, 0x3E, 0x68, 0x53, 0x7E, 0x97, 0x02, 0x48, 0x74, 0x71,
        0x95, 0x34, 0x53, 0x84, 0xB4, 0xC3, 0xE2, 0xD6, 0x27, 0x3D,
        0xE6, 0x5D, 0x72, 0x9C, 0xBC, 0x3D, 0x03, 0xFD, 0x76, 0xC1,
        0x9C, 0x25, 0xA8, 0x92, 0x47, 0xE4, 0x18, 0x0F, 0x24, 0x3F,
        0x4F, 0x67, 0xEC, 0x97, 0xF4, 0x99
    ]

    # re_rand (V3 / core C); the kgA pool from qqiu13/Zte_Onu_py.
    AES_KEY_POOL_2025 = [
        0x9C, 0x33, 0x75, 0xD1, 0x1C, 0x42, 0x45, 0x37, 0x18, 0x48,
        0x91, 0x73, 0x17, 0x45, 0x79, 0x44, 0x43, 0xD7, 0xD5, 0x73,
        0x33, 0x54, 0x76, 0xD2, 0xC5, 0xF1, 0x2C, 0x4F, 0x7A, 0xBA,
        0x61, 0xD9, 0x5C, 0x69, 0xDF, 0x8C, 0xD2, 0x1C, 0xDE, 0x3B,
        0x35, 0x2D, 0x2F, 0xE1, 0xDE, 0x4C, 0x77, 0xF5, 0x1A, 0x65,
        0xD1, 0xFE, 0x18, 0x43, 0x8E, 0xA7, 0x42, 0x08, 0x04, 0x78,
        0xD5, 0xE4, 0xF3, 0x34, 0xA4, 0xD3, 0xF2, 0x36, 0x47, 0x6D,
        0x86, 0x9D, 0x42, 0x65, 0x13, 0x42, 0xDC, 0x42, 0x99, 0x48,
        0xDC, 0x67, 0x9F, 0x9E, 0xDC, 0x46, 0x37, 0x5F, 0x84, 0x9F,
        0x6F, 0x76, 0xCE, 0x79, 0x4F, 0x49
    ]

    # mipsrand (M / MIPS); the kgB pool from qqiu13/Zte_Onu_py.
    AES_KEY_POOL_MIPS = [
        0xB2, 0x5E, 0x20, 0x7B, 0xB8, 0x83, 0x4C, 0x67, 0xDF, 0x90,
        0xE3, 0xA6, 0x58, 0xBC, 0xD2, 0xBC, 0xAD, 0x40, 0x00, 0x47,
        0x0D, 0x5B, 0x3C, 0x29, 0xE5, 0x9A, 0x74, 0xE9, 0xB0, 0x56,
        0x27, 0x57, 0x0F, 0x7E, 0x1C, 0x6F, 0x1C, 0x97, 0x55, 0x80,
        0xFB, 0x00, 0x3F, 0x8E, 0xB3, 0x7B, 0x2B, 0xF4, 0x3C, 0xE9,
        0x01, 0x4D, 0xDA, 0x55, 0x33, 0x95, 0xA9, 0x34, 0xF1, 0x8C,
        0x78, 0xEB, 0x9C, 0x5B, 0xDA, 0x92, 0x7C, 0x7A, 0x7B, 0xF8,
        0xB5, 0xD1, 0xB1, 0xE7, 0x77, 0x1E, 0x53, 0xA9, 0x76, 0x96,
        0xCE, 0xCA, 0x9A, 0xCF, 0x75, 0x20, 0xF7, 0xDD, 0x19, 0x09,
        0xFF, 0xBC, 0xDA, 0xF4, 0xF6, 0xEE
    ]

    def __init__(self, ip, port, user, pw, mac=None, rng=None) -> None:
        self.ip = ip
        self.port = port
        self.user = user
        self.pw = pw
        self.mac = _norm_mac(mac)
        self.rng = rng or Random()
        self.S = requests.Session()
        self.S.headers.update({'User-Agent': 'zte', 'Content-Type': 'text/plain'})
        self.core = None
        self.version_str = '50'
        self.server_mac = None
        self.chiper = None
        self.last_status = None
        self.last_dec = b''
        self.ms = int(time.time() * 1000) & 0x7FFFFFFF

    def _post(self, path, data, timeout=None):
        headers = {'Referer': f'http://{self.ip}/login.html'}
        return self.S.post(f'http://{self.ip}:{self.port}{path}', data=data,
                           headers=headers, timeout=timeout or 5.0)

    def _post_enc(self, plain):
        return self._post('/webFacEntry', self.chiper.encrypt(_pad16(plain)))

    def _decrypt(self, content):
        # The device may truncate the response ciphertext; only complete blocks
        # can be decrypted.
        n = len(content) // 16 * 16
        if n == 0:
            return b''
        return _unpad_all(self.chiper.decrypt(content[:n]))

    def reset(self):
        # any wrong step request should reset the facTelnetStep
        try:
            resp = self._post('/webFac', b'SendSq.gch', timeout=2.0)
        except requests.exceptions.RequestException:
            return True
        if resp.status_code == 400:
            return True
        return False

    def requestFactoryMode(self):
        try:
            return self._post('/webFac', b'RequestFactoryMode.gch')
        except requests.exceptions.ConnectionError:
            # this is normal
            return None
        except Exception as e:
            print(e)
            return None

    def sendSq(self):
        try:
            # rand is a client nonce in 0-59
            rand = self.rng.randrange(60)

            # the byte after last digital can not be null
            resp = self._post('/webFac', f'SendSq.gch?rand={rand}\r\n'.encode('latin-1'))
            if resp.status_code != 200:
                print("protocol error")
                return False

            body = resp.content
            self.server_mac = None
            if len(body) == 0:
                # Legacy / core A
                index = rand
                key_pool = WebFac.AES_KEY_POOL
                version = 1
                self.core = 'A'
                self.version_str = '50'
            elif b're_rand=' in body:
                # V3 / core C: re_rand=N&M&<6-byte device MAC>
                pos = body.find(b're_rand=') + len(b're_rand=')
                val = body[pos:]
                parts = val.split(b'&', 2)
                if len(parts) < 3 or len(parts[2]) < 6:
                    print("protocol error: malformed re_rand response")
                    return False
                try:
                    index = _calc_seed(rand, parts[0])
                except ValueError as e:
                    print(e)
                    return False
                key_pool = WebFac.AES_KEY_POOL_2025
                version = 3
                self.core = 'C'
                self.version_str = '76'
                self.server_mac = parts[2][:6]
            elif b'newrand=' in body:
                # V2 / core B
                pos = body.find(b'newrand=') + len(b'newrand=')
                try:
                    index = _calc_seed(rand, body[pos:])
                except ValueError as e:
                    print(e)
                    return False
                key_pool = WebFac.AES_KEY_POOL_NEW
                version = 2
                self.core = 'B'
                self.version_str = '50'
            elif b'mipsrand=' in body:
                # M / MIPS branch: mipsrand=N
                pos = body.find(b'mipsrand=') + len(b'mipsrand=')
                try:
                    index = _calc_seed(rand, body[pos:])
                except ValueError as e:
                    print(e)
                    return False
                key_pool = WebFac.AES_KEY_POOL_MIPS
                version = 4
                self.core = 'M'
                self.version_str = '76'
            else:
                print("protocol error")
                return False

            try:
                key = _derive_key(key_pool, index)
            except ValueError as e:
                print(e)
                return False

            self.chiper = AES.new(key, AES.MODE_ECB)
            return version
        except requests.exceptions.ConnectionError:
            print("protocol error?")
        except Exception as e:
            print(e)
        return False

    def sendInfo(self):
        # Legacy V2 SendInfo: info=6 with no body.
        try:
            resp = self._post_enc(b'SendInfo.gch?info=6|')
            self.last_status = resp.status_code
            if resp.status_code == 200:
                return True
            elif resp.status_code == 400:
                print("protocol error")
            elif resp.status_code == 401:
                print("info error")
        except Exception as e:
            print(e)
        return False

    def sendInfoMagic(self):
        # V2 magic payload: 12 little-endian uint32 values (48 bytes).
        if self.mac is None:
            print("client MAC is required for the magic SendInfo payload (use --mac)")
            return False
        try:
            plain = b'SendInfo.gch?info=12|' + _build_magic(self.mac)
            resp = self._post_enc(plain)
            self.last_status = resp.status_code
            if resp.status_code == 200:
                return True
            elif resp.status_code == 400:
                print("protocol error")
            elif resp.status_code == 401:
                print("info error")
        except Exception as e:
            print(e)
        return False

    def sendInfoV3(self):
        # V3 (re_rand / core C): 34-word RSA-header payload from the reference
        # implementation qqiu13/Zte_Onu_py.
        if self.mac is None:
            print("client MAC is required for re_rand SendInfo (use --mac)")
            return False
        try:
            si_mod, si_exp = RSA_BY_CORE['C']
            rsa = _rsa_gen(self.rng, si_mod)
            seq = _build_seq(self.mac, self.rng)
            plain = _build_sendinfo('C', self.server_mac, seq, rsa, si_exp, si_mod)
            resp = self._post_enc(plain)
            self.last_status = resp.status_code
            if resp.status_code == 200:
                return True
            elif resp.status_code == 400:
                print("protocol error")
            elif resp.status_code == 401:
                print("info error")
        except Exception as e:
            print(e)
        return False

    def sendInfoM(self):
        # M (mipsrand) branch: 24-word payload with the fixed exponent/modulus.
        if self.mac is None:
            print("client MAC is required for mipsrand SendInfo (use --mac)")
            return False
        try:
            seq = _build_seq(self.mac, self.rng)
            plain = _build_sendinfo('M', bytes(6), seq, None, 0, 0)
            resp = self._post_enc(plain)
            self.last_status = resp.status_code
            if resp.status_code == 200:
                return True
            elif resp.status_code == 400:
                print("protocol error")
            elif resp.status_code == 401:
                print("info error")
        except Exception as e:
            print(e)
        return False

    def checkLoginAuth(self):
        try:
            plain = (f'CheckLoginAuth.gch?time{self.ms}&version{self.version_str}'
                     f'&user={self.user}&pass={self.pw}').encode('latin-1')
            resp = self._post_enc(plain)
            self.last_status = resp.status_code
            self.last_dec = b''
            if resp.status_code == 200:
                url = self._decrypt(resp.content)
                self.last_dec = url
                if _printable_ratio(url) < 0.8:
                    print("protocol error: undecryptable response")
                    return False
                # resp should start with "FactoryMode.gch"
                return url
            elif resp.status_code == 400:
                self.last_dec = self._decrypt(resp.content)
                print("protocol error")
            elif resp.status_code == 401:
                print("user/pass error")
        except requests.exceptions.ConnectionError:
            print("wrong step?")
        except Exception as e:
            print(e)
        return False


class WebFacSerial(WebFac):
    def __init__(self, ip, port, user, pw, mac=None, rng=None) -> None:
        super().__init__(ip, port, user, pw, mac=mac, rng=rng)

    def serialSlience(self, action):
        try:
            resp = self._post_enc(f'SerialSlience.gch?action={action}'.encode('latin-1'))
            if resp.status_code == 200:
                return True
            elif resp.status_code == 400:
                print("protocol error")
        except Exception as e:
            print(e)
        return False


class WebFacTelnet(WebFac):
    def __init__(self, ip, port, user, pw, mac=None, rng=None) -> None:
        super().__init__(ip, port, user, pw, mac=mac, rng=rng)

    def factoryMode(self, action):
        try:
            if action == 'close':
                plain = f'FactoryMode.gch?{action}'.encode('latin-1')
            else:
                # mode 1:ops 2:dev 3:production 4:user; the reference command
                # carries the client millisecond timestamp before mode.
                plain = f'FactoryMode.gch?time{self.ms}&mode=2&user=notused'.encode('latin-1')
            resp = self._post_enc(plain)
            self.last_status = resp.status_code
            if resp.status_code == 200:
                # resp should be "FactoryModeAuth.gch?user=<telnetuser>&pass=<telnetpass>"
                return self._decrypt(resp.content)
            elif resp.status_code == 400:
                print("protocol error")
            elif resp.status_code == 401:
                print("user/pass error")
        except requests.exceptions.ConnectionError as e:
            print(e)
            print("wrong step?")
        except Exception as e:
            print(e)
        return False


def dealFacAuth(Class: WebFac, ip, port, users, pws, mac=None):
    for user in users:
        for pw in pws:
            webfac = None
            for attempt in range(2):
                print(f"trying  user:\"{user}\" pass:\"{pw}\" ")
                webfac = Class(ip, port, user, pw, mac=mac)
                print("reset facTelnetSteps:")
                if webfac.reset():
                    print("reset OK!\n")

                print("facStep 1:")
                resp1 = webfac.requestFactoryMode()
                if resp1 is not None and resp1.status_code != 200:
                    print(f"facStep 1 returned {resp1.status_code}")
                    if attempt == 0:
                        # The webFac state machine may still hold the previous
                        # session; wait for its timeout and restart from step 1.
                        print("waiting 3.2s for the webFac state machine to reset...")
                        time.sleep(3.2)
                        continue
                    webfac = None
                    break
                print("OK!\n")

                print("facStep 2:")
                version = webfac.sendSq()
                if not version:
                    print("protocol error")
                    webfac = None
                    break
                print("OK!\n")

                if version == 1:
                    print("facStep 3:")
                    print("OK!\n")
                    print("facStep 4:")
                    url = webfac.checkLoginAuth()
                    if url:
                        print("OK!\n")
                        return webfac
                elif version == 2:
                    print("facStep 3:")
                    # Keep the legacy info=6 payload as the primary form and
                    # fall back to the 12-word magic payload when it is rejected.
                    if not webfac.sendInfo() and not webfac.sendInfoMagic():
                        print("sendInfo error")
                        webfac = None
                        break
                    print("OK!\n")

                    print("facStep 4:")
                    url = webfac.checkLoginAuth()
                    if not url:
                        if (webfac.last_status == 400 and b'State_WebFac' in webfac.last_dec
                                and attempt == 0):
                            print("stale webFac state, waiting 3.2s and retrying...")
                            time.sleep(3.2)
                            continue
                        print("try next...\n")
                        webfac = None
                        break
                    print("OK!\n")
                    print(repr(url))
                    return webfac
                elif version in (3, 4):
                    print("facStep 3:")
                    if version == 3:
                        ok = webfac.sendInfoV3()
                    else:
                        ok = webfac.sendInfoM()
                    if not ok:
                        print("sendInfo error")
                        webfac = None
                        break
                    print("OK!\n")

                    print("facStep 4:")
                    url = webfac.checkLoginAuth()
                    if not url:
                        if (webfac.last_status == 400 and b'State_WebFac' in webfac.last_dec
                                and attempt == 0):
                            print("stale webFac state, waiting 3.2s and retrying...")
                            time.sleep(3.2)
                            continue
                        print("try next...\n")
                        webfac = None
                        break
                    print("OK!\n")
                    print(repr(url))
                    return webfac
                else:
                    webfac = None
                    break
                # checkLoginAuth failed in the version 1 path: retry on stale state.
                if webfac is not None and getattr(webfac, 'last_status', None) == 400 \
                        and b'State_WebFac' in getattr(webfac, 'last_dec', b'') and attempt == 0:
                    print("stale webFac state, waiting 3.2s and retrying...")
                    time.sleep(3.2)
                    continue
                if webfac is not None:
                    print("try next...\n")
                webfac = None
                break
    return False


def dealSerial(ip, port, users, pws, action, mac=None):
    serial = dealFacAuth(WebFacSerial, ip, port, users, pws, mac)
    if not serial:
        return

    print("facStep 5:")
    if serial.serialSlience(action):
        print("OK!\n")
    print('done')
    return


def dealTelnet(ip, port, users, pws, action, mac=None):
    telnet = dealFacAuth(WebFacTelnet, ip, port, users, pws, mac)
    if not telnet:
        print('No Luck!')
        return

    print("facStep 5:")
    url = telnet.factoryMode(action)
    if url:
        print("OK!\n")
        print(repr(url))
        print('done')
        return


def parseArgs():
    parser = argparse.ArgumentParser(prog='zte_factroymode', epilog='https://github.com/douniwan5788/zte_modem_tools',
                                     formatter_class=argparse.ArgumentDefaultsHelpFormatter)

    parser.add_argument('--user', '-u', nargs='+', help='factorymode auth username', default=[
                        'factorymode', "CMCCAdmin", "CUAdmin", "telecomadmin", "cqadmin",
                        "user", "admin", "cuadmin", "lnadmin", "useradmin"])
    parser.add_argument('--pass', '-p', metavar='PASS', dest='pw', nargs='+', help='factorymode auth password', default=[
                        'nE%jA@5b', "aDm8H%MdA", "CUAdmin", "nE7jA%5m", "cqunicom",
                        "1620@CTCC", "1620@CUcc", "admintelecom", "cuadmin", "lnadmin"])
    parser.add_argument('--ip', help='route ip', default="192.168.1.1")
    parser.add_argument('--port', help='router http port', type=int, default=80)
    parser.add_argument('--mac', '-m', help='client NIC MAC address (required for re_rand and mipsrand branches)',
                        default=None)
    subparsers = parser.add_subparsers(dest='cmd', title='subcommands',
                                       description='valid subcommands',
                                       help='supported commands')
    telnet_parser = subparsers.add_parser("telnet", help='control telnet services on/off',
                                          formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    telnet_parser.add_argument('action', nargs="?", choices=['open', 'close'], help='action', default='open')
    serial_parser = subparsers.add_parser("serial", help='control /proc/serial on/off',
                                          formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    serial_parser.add_argument('action', nargs="?", choices=['open', 'close'], help='action', default='open')
    return parser.parse_args()


def main():
    args = parseArgs()
    mac = None
    if args.mac is not None:
        mac = _norm_mac(args.mac)
        if mac is None:
            raise SystemExit(f'invalid --mac value: {args.mac!r} (expected AA:BB:CC:DD:EE:FF)')
    # print(args)
    if args.cmd == 'serial':
        dealSerial(args.ip, args.port, args.user, args.pw, args.action, mac)
    elif args.cmd == 'telnet':
        dealTelnet(args.ip, args.port, args.user, args.pw, args.action, mac)


if __name__ == '__main__':
    main()