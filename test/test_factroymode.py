#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import io
import os
import random
import struct
import sys
import threading
import unittest
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from Crypto.Cipher import AES

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import zte_factroymode as zfm  # noqa: E402


CLIENT_MAC = bytes.fromhex('000729553557')
DEVICE_MAC = bytes.fromhex('f8792845e2f8')


def aes_pad(data):
    return data + b'\x00' * (16 - len(data) % 16)


def aes_decrypt(key, data):
    return AES.new(key, AES.MODE_ECB).decrypt(data).rstrip(b'\x00')


def aes_encrypt(key, data):
    return AES.new(key, AES.MODE_ECB).encrypt(aes_pad(data))


def device_power_check(payload, mac):
    """Device check for the non-RSA SendInfo payloads (V2 magic and M)."""
    if len(payload) % 4:
        return False
    bb = []
    for i in range(0, len(payload), 4):
        w = struct.unpack('<I', payload[i:i + 4])[0]
        bb.append(pow(w, 1271, 2537) & 0xFF)
    for i in range(0, len(bb) - 5, 6):
        if bytes(bb[i:i + 6]) == mac:
            return True
    return False


def device_check_v3(payload, server_mac, client_mac, idx):
    """Replica of do_check_client for the V3 (re_rand) SendInfo payload."""
    if len(payload) < 40 or len(payload) % 4:
        return False
    words = [struct.unpack('<I', payload[i:i + 4])[0] for i in range(0, len(payload), 4)]
    sel = [pow(w, 0x1687, 0x7561) for w in words[:4]]
    exponent = sel[0] * idx + sel[1]
    modulus = sel[2] * idx + sel[3]
    if modulus == 0:
        return False
    dec = bytes(pow(w, exponent, modulus) & 0xFF for w in words[4:])
    if dec[:6] != server_mac:
        return False
    return any(dec[i:i + 6] == client_mac for i in range(6, len(dec) - 5, 6))


class FakeONU:
    """Minimal webFac device for the A/B/C/M branches."""

    def __init__(self, core, reject_simple_v2=False, fail_step1_times=0):
        self.core = core
        self.reject_simple_v2 = reject_simple_v2
        self.fail_step1_times = fail_step1_times
        self.server_rand = 42
        self.client_rand = None
        self.key = None
        self.commands = []
        self.step1_requests = 0
        self.v2_simple_rejected = 0
        self.httpd = None
        self.thread = None

    def key_for(self, client_rand):
        if self.core == 'A':
            return zfm._derive_key(zfm.WebFac.AES_KEY_POOL, client_rand)
        if self.core == 'B':
            pool = zfm.WebFac.AES_KEY_POOL_NEW
        elif self.core == 'C':
            pool = zfm.WebFac.AES_KEY_POOL_2025
        else:
            pool = zfm.WebFac.AES_KEY_POOL_MIPS
        seed = ((0x1000193 * client_rand) & 0x3F ^ self.server_rand) % 60
        return bytes(b ^ 0xA5 for b in pool[seed:seed + 24])

    def start(self):
        onu = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _reply(self, code, body=b''):
                self.send_response(code)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                if body:
                    self.wfile.write(body)

            def do_POST(self):
                length = int(self.headers.get('Content-Length', '0'))
                body = self.rfile.read(length)
                if self.path != '/webFac' and self.path != '/webFacEntry':
                    self._reply(404)
                    return
                if self.path == '/webFac':
                    if body == b'SendSq.gch':
                        self._reply(400)
                        return
                    if body.startswith(b'RequestFactoryMode.gch'):
                        onu.step1_requests += 1
                        if onu.step1_requests <= onu.fail_step1_times:
                            self._reply(400, b'dirty')
                        else:
                            self._reply(200)
                        return
                    if body.startswith(b'SendSq.gch?rand='):
                        onu.client_rand = int(body.split(b'=')[1].strip())
                        if onu.core == 'A':
                            reply = b''
                        elif onu.core == 'B':
                            reply = b'newrand=%d' % onu.server_rand
                        elif onu.core == 'C':
                            reply = b're_rand=%d&30&' % onu.server_rand + DEVICE_MAC
                        else:
                            reply = b'mipsrand=%d' % onu.server_rand
                        onu.key = onu.key_for(onu.client_rand)
                        self._reply(200, reply)
                        return
                    self._reply(400)
                    return
                # /webFacEntry: AES-ECB encrypted command
                if onu.key is None:
                    self._reply(400)
                    return
                plain = aes_decrypt(onu.key, body)
                onu.commands.append(plain)
                text = plain.decode('latin-1')
                if text.startswith('SendInfo.gch'):
                    if onu.check_sendinfo(plain):
                        self._reply(200)
                    else:
                        self._reply(401)
                    return
                if text.startswith('CheckLoginAuth.gch'):
                    version = '50' if onu.core in ('A', 'B') else '76'
                    ok = ('CheckLoginAuth.gch?time' in text
                          and ('&version%s&user=admin&pass=secret' % version) in text)
                    if ok:
                        self._reply(200, aes_encrypt(onu.key, b'FactoryMode.gch'))
                    else:
                        self._reply(400, aes_encrypt(onu.key, b'State_WebFac'))
                    return
                if text.startswith('FactoryMode.gch'):
                    if text == 'FactoryMode.gch?close' or (
                            text.startswith('FactoryMode.gch?time') and '&mode=2&user=notused' in text):
                        self._reply(200, aes_encrypt(
                            onu.key, b'FactoryModeAuth.gch?user=tempuser&pass=temppass'))
                    else:
                        self._reply(400)
                    return
                if text.startswith('SerialSlience.gch?action='):
                    self._reply(200)
                    return
                self._reply(400)

        self.httpd = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        return self.httpd.server_address[1]

    def stop(self):
        if self.httpd:
            self.httpd.shutdown()
            self.httpd.server_close()

    def check_sendinfo(self, plain):
        if not plain.startswith(b'SendInfo.gch?info='):
            return False
        bar = plain.index(b'|')
        n = int(plain[len(b'SendInfo.gch?info='):bar])
        raw = plain[bar + 1:]
        if len(raw) > n * 4:
            return False
        payload = raw + b'\x00' * (n * 4 - len(raw))
        if self.core == 'B':
            if n == 6 and len(raw) == 0:
                if self.reject_simple_v2:
                    self.v2_simple_rejected += 1
                    return False
                return True
            return n == 12 and device_power_check(payload, CLIENT_MAC)
        if self.core == 'C':
            if n != 34:
                return False
            idx = ((0x1000193 * self.client_rand) & 0x3F ^ self.server_rand) % 60
            return device_check_v3(payload, DEVICE_MAC, CLIENT_MAC, idx)
        if self.core == 'M':
            return n == 24 and device_power_check(payload, CLIENT_MAC)
        return False


class ProtocolUnitTests(unittest.TestCase):
    def test_calc_seed_matches_formula(self):
        for rand60 in (0, 1, 15, 30, 59):
            for field in (b'0', b'17', b'42', b'59'):
                value = int(field)
                expected = ((0x1000193 * rand60) & 0x3F ^ value) % 60
                self.assertEqual(zfm._calc_seed(rand60, field), expected)

    def test_calc_seed_rejects_out_of_range(self):
        for bad in (b'-1', b'60', b'abc', b''):
            with self.assertRaises(ValueError):
                zfm._calc_seed(10, bad)

    def test_key_pools_length_and_mac_parsing(self):
        for pool in (zfm.WebFac.AES_KEY_POOL, zfm.WebFac.AES_KEY_POOL_NEW,
                     zfm.WebFac.AES_KEY_POOL_2025, zfm.WebFac.AES_KEY_POOL_MIPS):
            self.assertEqual(len(pool), 96)
        self.assertEqual(zfm._norm_mac('00:07:29:55:35:57'), CLIENT_MAC)
        self.assertEqual(zfm._norm_mac('00-07-29-55-35-57'), CLIENT_MAC)
        self.assertIsNone(zfm._norm_mac('00:07:29:55:35'))
        self.assertIsNone(zfm._norm_mac('zz:07:29:55:35:57'))

    def test_magic_payload_is_48_bytes_and_valid(self):
        payload = zfm._build_magic(CLIENT_MAC)
        self.assertEqual(len(payload), 48)
        self.assertTrue(device_power_check(payload, CLIENT_MAC))
        self.assertFalse(device_power_check(payload, bytes.fromhex('000729553558')))

    def test_v3_payload_device_check_all_indices(self):
        rnd = random.Random(1)
        for server_mac, client_mac in ((DEVICE_MAC, CLIENT_MAC),
                                       (b'\x00' * 6, b'\xff' * 6),
                                       (b'\xde\xad\xbe\xef\x00\x01', b'\x12\x34\x56\x78\x9a\xbc')):
            rsa = zfm._rsa_gen(rnd, 30049)
            seq = zfm._build_seq(client_mac, rnd)
            plain = zfm._build_sendinfo('C', server_mac, seq, rsa, 103, 30049)
            self.assertTrue(plain.startswith(b'SendInfo.gch?info=34|'))
            payload = plain[len(b'SendInfo.gch?info=34|'):]
            self.assertEqual(len(payload), 34 * 4)
            for idx in range(60):
                self.assertTrue(device_check_v3(payload, server_mac, client_mac, idx))
            self.assertFalse(device_check_v3(payload, server_mac,
                                             bytes([client_mac[0] ^ 1]) + client_mac[1:], 0))
            bad = bytearray(payload)
            bad[4] ^= 0xFF
            self.assertFalse(device_check_v3(bytes(bad), server_mac, client_mac, 28))

    def test_m_payload_device_check(self):
        rnd = random.Random(2)
        seq = zfm._build_seq(CLIENT_MAC, rnd)
        plain = zfm._build_sendinfo('M', bytes(6), seq, None, 0, 0)
        self.assertTrue(plain.startswith(b'SendInfo.gch?info=24|'))
        payload = plain[len(b'SendInfo.gch?info=24|'):]
        self.assertEqual(len(payload), 24 * 4)
        self.assertTrue(device_power_check(payload, CLIENT_MAC))
        self.assertFalse(device_power_check(payload, bytes.fromhex('000729553558')))


class FlowIntegrationTests(unittest.TestCase):
    def run_telnet(self, onu):
        port = onu.start()
        self.addCleanup(onu.stop)
        with redirect_stdout(io.StringIO()):
            fac = zfm.dealFacAuth(zfm.WebFacTelnet, '127.0.0.1', port,
                                  ['admin'], ['secret'], mac=CLIENT_MAC)
        self.assertIsInstance(fac, zfm.WebFacTelnet)
        with redirect_stdout(io.StringIO()):
            resp = fac.factoryMode('open')
        self.assertIn(b'user=tempuser', resp)
        self.assertIn(b'pass=temppass', resp)
        return fac

    def test_branch_a(self):
        onu = FakeONU('A')
        self.run_telnet(onu)
        self.assertEqual(len(onu.commands), 2)
        self.assertTrue(onu.commands[0].startswith(b'CheckLoginAuth.gch?time'))
        self.assertTrue(onu.commands[0].endswith(b'&version50&user=admin&pass=secret'))
        self.assertTrue(onu.commands[1].startswith(b'FactoryMode.gch?time'))

    def test_branch_b_legacy_simple(self):
        onu = FakeONU('B')
        self.run_telnet(onu)
        self.assertEqual(onu.commands[0], b'SendInfo.gch?info=6|')
        self.assertEqual(onu.v2_simple_rejected, 0)

    def test_branch_b_magic_fallback(self):
        onu = FakeONU('B', reject_simple_v2=True)
        self.run_telnet(onu)
        self.assertEqual(onu.commands[0], b'SendInfo.gch?info=6|')
        self.assertTrue(onu.commands[1].startswith(b'SendInfo.gch?info=12|'))
        self.assertEqual(onu.v2_simple_rejected, 1)
        self.assertTrue(onu.commands[2].startswith(b'CheckLoginAuth.gch?time'))
        self.assertIn(b'&version50&', onu.commands[2])

    def test_branch_c(self):
        onu = FakeONU('C')
        self.run_telnet(onu)
        self.assertTrue(onu.commands[0].startswith(b'SendInfo.gch?info=34|'))
        self.assertIn(b'&version76&', onu.commands[1])

    def test_branch_m(self):
        onu = FakeONU('M')
        self.run_telnet(onu)
        self.assertTrue(onu.commands[0].startswith(b'SendInfo.gch?info=24|'))
        self.assertIn(b'&version76&', onu.commands[1])

    def test_step1_state_retry(self):
        onu = FakeONU('A', fail_step1_times=1)
        port = onu.start()
        self.addCleanup(onu.stop)
        with mock.patch.object(zfm.time, 'sleep') as sleep:
            with redirect_stdout(io.StringIO()):
                fac = zfm.dealFacAuth(zfm.WebFac, '127.0.0.1', port,
                                      ['admin'], ['secret'], mac=CLIENT_MAC)
        self.assertIsInstance(fac, zfm.WebFac)
        self.assertEqual(onu.step1_requests, 2)
        sleep.assert_called_once_with(3.2)

    def test_missing_mac_rejected_for_c(self):
        onu = FakeONU('C')
        port = onu.start()
        self.addCleanup(onu.stop)
        with redirect_stdout(io.StringIO()):
            fac = zfm.dealFacAuth(zfm.WebFac, '127.0.0.1', port,
                                  ['admin'], ['secret'], mac=None)
        self.assertFalse(fac)
        self.assertEqual(onu.commands, [])


if __name__ == '__main__':
    unittest.main()