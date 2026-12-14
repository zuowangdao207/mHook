#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ApkSigBlock 算法的离线等价验证（与 app/src/main/java/cn/mhook/npatch/ApkSigBlock.java 同逻辑）。

用途：换一个目标 APK 时，先在电脑上确认能取到「原签名证书」，
免得 App 里跑完才发现在 3/6 步骤报「未取到原始证书」。

用法：
    python3 tools/selftest_apsig.py /path/to/target.apk
输出：
    ids=...  blockSize=...  cert_len=...  cert_sha256=...
    subject=CN=xxx（OpenSSL 解出的证书主体）
"""
import hashlib
import os
import struct
import subprocess
import sys
import tempfile

MAGIC = b"APK Sig Block 42"
EOCD = b"PK\x05\x06"


def find_eocd(d):
    start = max(0, len(d) - (65557 + 22))
    tail = d[start:]
    for i in range(len(tail) - 22, -1, -1):
        if tail[i:i + 4] == EOCD:
            clen = struct.unpack("<H", tail[i + 20:i + 22])[0]
            if start + i + 22 + clen == len(d):
                return start + i
    return -1


def parse_block(d):
    eocd = find_eocd(d)
    if eocd < 0:
        raise SystemExit("找不到 EOCD，可能不是 zip/APK")
    cdoff = struct.unpack("<I", d[eocd + 16:eocd + 20])[0]
    if d[cdoff - 16:cdoff] != MAGIC:
        raise SystemExit("cdOffset-16 处不是 APK Sig Block 42（该包可能只有 v1 签名）")
    size = struct.unpack("<Q", d[cdoff - 24:cdoff - 16])[0]
    start = cdoff - 8 - size
    if start < 0:
        raise SystemExit("blockSize 异常: %d" % size)
    block = d[start:cdoff]
    ids = []
    pos = start + 8
    pairs_end = cdoff - 24
    while pos + 12 <= pairs_end:
        plen = struct.unpack("<Q", d[pos:pos + 8])[0]
        if plen < 4 or pos + 8 + plen > pairs_end:
            break
        ids.append(struct.unpack("<I", d[pos + 8:pos + 12])[0])
        pos += 8 + plen
    return block, size, ids


def scan_cert(block):
    i = 0
    while True:
        i = block.find(b"\x30\x82", i)
        if i < 0 or i + 6 >= len(block):
            return None
        ln = struct.unpack(">H", block[i + 2:i + 4])[0]
        total = 4 + ln
        if 300 < total <= 16384 and i + total <= len(block) and block[i + 4] == 0x30:
            der = block[i:i + total]
            with tempfile.NamedTemporaryFile("wb", suffix=".der", delete=False) as f:
                f.write(der)
                fn = f.name
            r = subprocess.run(["openssl", "x509", "-inform", "DER", "-in", fn, "-noout", "-subject"],
                               capture_output=True, text=True)
            os.unlink(fn)
            if r.returncode == 0:
                return der, i, r.stdout.strip()
        i += 1


def main():
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    p = sys.argv[1]
    d = open(p, "rb").read()
    block, size, ids = parse_block(d)
    got = scan_cert(block)
    print("file      : %s (%d bytes)" % (p, len(d)))
    print("ids       : %s" % [hex(x) for x in ids])
    print("blockSize : %d" % size)
    if not got:
        print("cert      : NOT FOUND（v2/v3 块里没扫到合法 X.509，走 META-INF v1 回退）")
        return
    der, off, subj = got
    print("cert      : %d bytes @block+%d" % (len(der), off))
    print("sha256    : %s" % hashlib.sha256(der).hexdigest())
    print("subject   : %s" % subj)


if __name__ == "__main__":
    main()