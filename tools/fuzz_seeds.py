#!/usr/bin/env python3
# Ada Crypto Library 2.0
# SPDX-License-Identifier: Apache-2.0
"""Seed corpora for the fuzz targets (fuzz/src), from the test vectors.

Every seed follows the input layout described at the top of its target.
Valid and invalid vectors both go in: valid ones reach the paths after a
successful check (re-encryption, tag comparison), invalid ones the paths
of rejection. The seeds of fuzz_gcm_file are written by the target
itself (fuzz_gcm_file --seeds DIR).

Usage: tools/fuzz_seeds.py VECTORS_DIR OUT_DIR
  writes OUT_DIR/<target>/seed-N for fuzz_aead, fuzz_ccm, fuzz_cmac,
  fuzz_persistent, fuzz_kw, fuzz_secoc, fuzz_blake2b, fuzz_sha2, fuzz_hmac,
  fuzz_pbkdf2 and fuzz_canary.
"""

import os
import sys


def rows(path):
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                yield line.split()


def hexa(field):
    return b"" if field in ("-", "none") else bytes.fromhex(field)


def aead_seed(alg, key_sel, nonce, aad, ct, tag, key):
    if len(aad) > 255 or len(nonce) > 255:
        return None
    header = bytes([alg, key_sel, len(aad), len(nonce), 0, 0])
    return header + key.ljust(64, b"\0") + nonce + aad + ct + tag


def main():
    vectors, out = sys.argv[1], sys.argv[2]
    seeds = {"fuzz_aead": [], "fuzz_ccm": [], "fuzz_cmac": [], "fuzz_persistent": [], "fuzz_kw": [],
             "fuzz_secoc": [], "fuzz_blake2b": [], "fuzz_sha2": [], "fuzz_hmac": [], "fuzz_pbkdf2": [],
             "fuzz_canary": []}

    # AES-GCM and AES-GCM-SIV: tcId key iv aad msg ct tag result
    for name, alg, sizes in (("aes_gcm_wycheproof.txt", 0, {16: 0, 24: 1, 32: 2}),
                             ("aes_gcm_siv_wycheproof.txt", 1, {16: 0, 32: 1})):
        for r in rows(os.path.join(vectors, name)):
            key, iv, aad, ct, tag = (hexa(x) for x in r[1:4] + r[5:7])
            if len(iv) == 12 and len(key) in sizes and len(tag) == 16:
                seeds["fuzz_aead"].append(aead_seed(alg, sizes[len(key)], iv, aad, ct, tag, key))

    # AES-SIV, deterministic: tcId key aad msg ct result (ct = tag || ciphertext)
    siv_sizes = {32: 0, 48: 1, 64: 2}
    for r in rows(os.path.join(vectors, "aes_siv_wycheproof.txt")):
        key, aad, out_ct = hexa(r[1]), hexa(r[2]), hexa(r[4])
        if len(key) in siv_sizes and len(out_ct) >= 16:
            seeds["fuzz_aead"].append(
                aead_seed(3, siv_sizes[len(key)], b"", aad, out_ct[16:], out_ct[:16], key))

    # AES-SIV with nonce: key nonce aad msg ct
    for r in rows(os.path.join(vectors, "aes_siv_ref.txt")):
        key, nonce, aad, out_ct = hexa(r[0]), hexa(r[1]), hexa(r[2]), hexa(r[4])
        alg = 3 if r[1] == "none" else 2
        if len(key) in siv_sizes and len(out_ct) >= 16:
            seeds["fuzz_aead"].append(
                aead_seed(alg, siv_sizes[len(key)], nonce, aad, out_ct[16:], out_ct[:16], key))

    # AES-CMAC: tcId key msg tag result
    cmac_sizes = {16: 0, 24: 1, 32: 2}
    for r in rows(os.path.join(vectors, "aes_cmac_wycheproof.txt")):
        key, msg, tag = hexa(r[1]), hexa(r[2]), hexa(r[3])
        if len(key) in cmac_sizes:
            seeds["fuzz_cmac"].append(
                bytes([cmac_sizes[len(key)], (len(tag) - 4) % 13, 3, 0])
                + key.ljust(32, b"\0") + tag.ljust(16, b"\0") + msg)

    # AES-KW and AES-KWP: tcId key msg ct result (wrapped keys, valid and
    # invalid, as the data to unwrap)
    kw_sizes = {16: 0, 24: 1, 32: 2}
    for name, mode in (("aes_kw_wycheproof.txt", 0), ("aes_kwp_wycheproof.txt", 1)):
        for r in rows(os.path.join(vectors, name)):
            key, ct = hexa(r[1]), hexa(r[3])
            if len(key) in kw_sizes:
                seeds["fuzz_kw"].append(bytes([mode, kw_sizes[len(key)], 0, 5])
                                        + key.ljust(32, b"\0") + ct)

    # AES-CCM: tcId key iv aad msg ct tag result (only lengths CCM allows;
    # the data is the ciphertext followed by the tag)
    for r in rows(os.path.join(vectors, "aes_ccm_wycheproof.txt")):
        key, iv, aad, ct, tag = (hexa(x) for x in r[1:4] + r[5:7])
        if (len(key) in kw_sizes and 7 <= len(iv) <= 13 and 4 <= len(tag) <= 16
                and len(tag) % 2 == 0 and len(aad) < 256):
            seeds["fuzz_ccm"].append(
                bytes([kw_sizes[len(key)], len(iv) - 7, (len(tag) - 4) // 2, len(aad), 0, 9])
                + key.ljust(32, b"\0") + iv + aad + ct + tag)

    # AUTOSAR SecOC: key dataId pdu fvBits fv txBits macBits header
    # authenticator secured (the Secured I-PDU as the data: valid ones)
    for r in rows(os.path.join(vectors, "aes_cmac_secoc_ref.txt")):
        key, fv, secured = hexa(r[0]), hexa(r[4]), hexa(r[9])
        data_id, fv_bits, tx_bits, mac_bits, header = (int(r[i]) for i in (1, 3, 5, 6, 7))
        seeds["fuzz_secoc"].append(
            bytes([mac_bits - 24, fv_bits, tx_bits, header, data_id // 256, data_id % 256, 0, 9])
            + key + fv.ljust(8, b"\0") + secured)

    # BLAKE2b: key msg digest (hashlib vectors: every digest and key
    # length; split in the middle, flip bit 3)
    for r in rows(os.path.join(vectors, "blake2b_ref.txt")):
        key, msg, digest = hexa(r[0]), hexa(r[1]), hexa(r[2])
        split = len(msg) // 2
        seeds["fuzz_blake2b"].append(
            bytes([len(digest) - 1, len(key), split // 256, split % 256, 3]) + key + msg)

    # SHA-2: alg msg digest (hashlib vectors: the padding boundaries);
    # split in thirds
    algs = {"sha256": 0, "sha384": 1, "sha512": 2, "sha512_256": 3}
    for r in rows(os.path.join(vectors, "sha2_ref.txt")):
        msg = hexa(r[1])
        a, b = len(msg) // 3, len(msg) // 3
        seeds["fuzz_sha2"].append(bytes([algs[r[0]], a // 256, a % 256, b // 256, b % 256]) + msg)

    # HMAC: alg key msg tag (hashlib vectors: keys and messages around the
    # block lengths; keys of at most 255 bytes, the fuzz target's limit);
    # split in thirds, a truncated tag of 16 + 1 bytes
    for r in rows(os.path.join(vectors, "hmac_ref.txt")):
        key, msg = hexa(r[1]), hexa(r[2])
        if len(key) > 255:
            continue
        a, b = len(msg) // 3, len(msg) // 3
        seeds["fuzz_hmac"].append(
            bytes([algs[r[0]], len(key), a // 256, a % 256, b // 256, b % 256, 1]) + key + msg)

    # PBKDF2: alg password salt iterations dk (hashlib vectors with the
    # minimum of 1000 iterations, whose salts are 16 bytes); the key length
    # of the vector, a bit in the middle.
    for r in rows(os.path.join(vectors, "pbkdf2_ref.txt")):
        password, salt, dk = hexa(r[1]), hexa(r[2]), hexa(r[4])
        if r[3] != "1000" or len(password) > 255 or not 16 <= len(dk) <= 128:
            continue
        seeds["fuzz_pbkdf2"].append(
            bytes([algs[r[0]], len(password), len(dk) - 16, 0, 77]) + password + salt)

    # Persistent counter: a few runs of deliver, restart, failed and torn
    # writes, from empty storage with New_Key and from damaged slots.
    for length, ctr, block, new_key, ops in (
            (12, 8, 10, True, [0x10, 1, 0x20, 2, 3, 1, 0x40, 0x16, 0x10, 1, 0x30]),
            (12, 0, 1, True, [3, 3, 1, 3, 6, 3, 1, 3]),
            (4, 1, 100, True, [0xfc, 0xfc, 1, 0xfc, 0xfc]),
            (16, 16, 300, False, [3, 1, 3])):
        state = length + 19
        seeds["fuzz_persistent"].append(
            bytes([length - 1, ctr, block // 256, block % 256, int(new_key), 1, 1])
            + bytes(state) + bytes(range(state)) + bytes(range(0x40, 0x40 + length))
            + bytes(ops))

    seeds["fuzz_canary"] += [b"ABCD", b"zzzz"]

    for target, items in seeds.items():
        d = os.path.join(out, target)
        os.makedirs(d, exist_ok=True)
        unique = list(dict.fromkeys(s for s in items if s is not None))
        for i, s in enumerate(unique):
            with open(os.path.join(d, f"seed-{i}"), "wb") as f:
                f.write(s)
        print(f"{target}: {len(unique)} seeds")


if __name__ == "__main__":
    main()
