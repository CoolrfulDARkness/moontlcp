// Whitebox tests: zero-table bit-sliced SM4 S-box equivalence against the
// GB/T 32907-2016 reference S-box and differential testing across unaligned
// lengths 0..=257 for ECB-PKCS7, CBC-PKCS7, CTR, and GCM against an
// independent scalar reference SM4 oracle (test-only table; production `sm4.mbt`
// contains zero S-box lookup tables). Provenance of the GB/T 32907 S-box is
// documented in THIRD_PARTY_NOTICES.md, Section 2.

///|
let ref_sbox : FixedArray[Byte] = [
  b'\xd6', b'\x90', b'\xe9', b'\xfe', b'\xcc', b'\xe1', b'\x3d', b'\xb7', b'\x16',
  b'\xb6', b'\x14', b'\xc2', b'\x28', b'\xfb', b'\x2c', b'\x05', b'\x2b', b'\x67',
  b'\x9a', b'\x76', b'\x2a', b'\xbe', b'\x04', b'\xc3', b'\xaa', b'\x44', b'\x13',
  b'\x26', b'\x49', b'\x86', b'\x06', b'\x99', b'\x9c', b'\x42', b'\x50', b'\xf4',
  b'\x91', b'\xef', b'\x98', b'\x7a', b'\x33', b'\x54', b'\x0b', b'\x43', b'\xed',
  b'\xcf', b'\xac', b'\x62', b'\xe4', b'\xb3', b'\x1c', b'\xa9', b'\xc9', b'\x08',
  b'\xe8', b'\x95', b'\x80', b'\xdf', b'\x94', b'\xfa', b'\x75', b'\x8f', b'\x3f',
  b'\xa6', b'\x47', b'\x07', b'\xa7', b'\xfc', b'\xf3', b'\x73', b'\x17', b'\xba',
  b'\x83', b'\x59', b'\x3c', b'\x19', b'\xe6', b'\x85', b'\x4f', b'\xa8', b'\x68',
  b'\x6b', b'\x81', b'\xb2', b'\x71', b'\x64', b'\xda', b'\x8b', b'\xf8', b'\xeb',
  b'\x0f', b'\x4b', b'\x70', b'\x56', b'\x9d', b'\x35', b'\x1e', b'\x24', b'\x0e',
  b'\x5e', b'\x63', b'\x58', b'\xd1', b'\xa2', b'\x25', b'\x22', b'\x7c', b'\x3b',
  b'\x01', b'\x21', b'\x78', b'\x87', b'\xd4', b'\x00', b'\x46', b'\x57', b'\x9f',
  b'\xd3', b'\x27', b'\x52', b'\x4c', b'\x36', b'\x02', b'\xe7', b'\xa0', b'\xc4',
  b'\xc8', b'\x9e', b'\xea', b'\xbf', b'\x8a', b'\xd2', b'\x40', b'\xc7', b'\x38',
  b'\xb5', b'\xa3', b'\xf7', b'\xf2', b'\xce', b'\xf9', b'\x61', b'\x15', b'\xa1',
  b'\xe0', b'\xae', b'\x5d', b'\xa4', b'\x9b', b'\x34', b'\x1a', b'\x55', b'\xad',
  b'\x93', b'\x32', b'\x30', b'\xf5', b'\x8c', b'\xb1', b'\xe3', b'\x1d', b'\xf6',
  b'\xe2', b'\x2e', b'\x82', b'\x66', b'\xca', b'\x60', b'\xc0', b'\x29', b'\x23',
  b'\xab', b'\x0d', b'\x53', b'\x4e', b'\x6f', b'\xd5', b'\xdb', b'\x37', b'\x45',
  b'\xde', b'\xfd', b'\x8e', b'\x2f', b'\x03', b'\xff', b'\x6a', b'\x72', b'\x6d',
  b'\x6c', b'\x5b', b'\x51', b'\x8d', b'\x1b', b'\xaf', b'\x92', b'\xbb', b'\xdd',
  b'\xbc', b'\x7f', b'\x11', b'\xd9', b'\x5c', b'\x41', b'\x1f', b'\x10', b'\x5a',
  b'\xd8', b'\x0a', b'\xc1', b'\x31', b'\x88', b'\xa5', b'\xcd', b'\x7b', b'\xbd',
  b'\x2d', b'\x74', b'\xd0', b'\x12', b'\xb8', b'\xe5', b'\xb4', b'\xb0', b'\x89',
  b'\x69', b'\x97', b'\x4a', b'\x0c', b'\x96', b'\x77', b'\x7e', b'\x65', b'\xb9',
  b'\xf1', b'\x09', b'\xc5', b'\x6e', b'\xc6', b'\x84', b'\x18', b'\xf0', b'\x7d',
  b'\xec', b'\x3a', b'\xdc', b'\x4d', b'\x20', b'\x79', b'\xee', b'\x5f', b'\x3e',
  b'\xd7', b'\xcb', b'\x39', b'\x48',
]

///|
fn ref_tau(a : UInt32) -> UInt32 {
  let b0 = ref_sbox[((a >> 24) & 0xFFU).reinterpret_as_int()].to_uint()
  let b1 = ref_sbox[((a >> 16) & 0xFFU).reinterpret_as_int()].to_uint()
  let b2 = ref_sbox[((a >> 8) & 0xFFU).reinterpret_as_int()].to_uint()
  let b3 = ref_sbox[(a & 0xFFU).reinterpret_as_int()].to_uint()
  (b0 << 24) | (b1 << 16) | (b2 << 8) | b3
}

///|
fn ref_expand_key(key : Bytes) -> FixedArray[UInt32] {
  let fk : FixedArray[UInt32] = [
    0xA3B1BAC6U, 0x56AA3350U, 0x677D9197U, 0xB27022DCU,
  ]
  let k = FixedArray::make(36, 0U)
  for i = 0; i < 4; i = i + 1 {
    k[i] = read_be32_bytes(key, i * 4) ^ fk[i]
  }
  let rk = FixedArray::make(32, 0U)
  for i = 0; i < 32; i = i + 1 {
    let x = k[i + 1] ^ k[i + 2] ^ k[i + 3] ^ ck[i]
    let b = ref_tau(x)
    let tp = b ^ rotl32(b, 13) ^ rotl32(b, 23)
    k[i + 4] = k[i] ^ tp
    rk[i] = k[i + 4]
  }
  rk
}

///|
fn ref_encrypt_block(rk : FixedArray[UInt32], blk : FixedArray[Byte]) -> Unit {
  let mut x0 = read_be32_arr(blk, 0)
  let mut x1 = read_be32_arr(blk, 4)
  let mut x2 = read_be32_arr(blk, 8)
  let mut x3 = read_be32_arr(blk, 12)
  for i = 0; i < 32; i = i + 1 {
    let b = ref_tau(x1 ^ x2 ^ x3 ^ rk[i])
    let t = b ^ rotl32(b, 2) ^ rotl32(b, 10) ^ rotl32(b, 18) ^ rotl32(b, 24)
    let next = x0 ^ t
    x0 = x1
    x1 = x2
    x2 = x3
    x3 = next
  }
  write_be32_arr(blk, 0, x3)
  write_be32_arr(blk, 4, x2)
  write_be32_arr(blk, 8, x1)
  write_be32_arr(blk, 12, x0)
}

///|
fn ref_ecb_encrypt_pkcs7(rk : FixedArray[UInt32], pt : Bytes) -> Bytes {
  let pad_len = 16 - pt.length() % 16
  let total = pt.length() + pad_len
  let out = FixedArray::make(total, b'\x00')
  for i = 0; i < pt.length(); i = i + 1 {
    out[i] = pt[i]
  }
  let pb = pad_len.to_byte()
  for i = pt.length(); i < total; i = i + 1 {
    out[i] = pb
  }
  let blk = FixedArray::make(16, b'\x00')
  let mut off = 0
  while off < total {
    for j = 0; j < 16; j = j + 1 {
      blk[j] = out[off + j]
    }
    ref_encrypt_block(rk, blk)
    for j = 0; j < 16; j = j + 1 {
      out[off + j] = blk[j]
    }
    off = off + 16
  }
  Bytes::from_array(out)
}

///|
fn ref_cbc_encrypt_pkcs7(
  rk : FixedArray[UInt32],
  iv : Bytes,
  pt : Bytes,
) -> Bytes {
  let pad_len = 16 - pt.length() % 16
  let total = pt.length() + pad_len
  let out = FixedArray::make(total, b'\x00')
  let prev = FixedArray::make(16, b'\x00')
  for j = 0; j < 16; j = j + 1 {
    prev[j] = iv[j]
  }
  let blk = FixedArray::make(16, b'\x00')
  let mut off = 0
  while off < total {
    for j = 0; j < 16; j = j + 1 {
      let idx = off + j
      let p = if idx < pt.length() { pt[idx] } else { pad_len.to_byte() }
      blk[j] = (p.to_int() ^ prev[j].to_int()).to_byte()
    }
    ref_encrypt_block(rk, blk)
    for j = 0; j < 16; j = j + 1 {
      out[off + j] = blk[j]
      prev[j] = blk[j]
    }
    off = off + 16
  }
  Bytes::from_array(out)
}

///|
fn ref_ctr_crypt(rk : FixedArray[UInt32], iv : Bytes, data : Bytes) -> Bytes {
  let n = data.length()
  let out = FixedArray::make(n, b'\x00')
  let ctr = FixedArray::make(16, b'\x00')
  for j = 0; j < 16; j = j + 1 {
    ctr[j] = iv[j]
  }
  let ks = FixedArray::make(16, b'\x00')
  let mut off = 0
  while off < n {
    for j = 0; j < 16; j = j + 1 {
      ks[j] = ctr[j]
    }
    ref_encrypt_block(rk, ks)
    let take = if n - off < 16 { n - off } else { 16 }
    for j = 0; j < take; j = j + 1 {
      out[off + j] = (data[off + j].to_int() ^ ks[j].to_int()).to_byte()
    }
    // Big-endian 128-bit counter increment
    let mut carry = 1
    for j = 15; j >= 0; j = j - 1 {
      let sum = ctr[j].to_int() + carry
      ctr[j] = (sum & 0xFF).to_byte()
      carry = sum >> 8
    }
    off = off + take
  }
  Bytes::from_array(out)
}

///|
fn ref_gcm_encrypt(
  rk : FixedArray[UInt32],
  nonce : Bytes,
  aad : Bytes,
  pt : Bytes,
) -> (Bytes, Bytes) {
  let h = FixedArray::make(16, b'\x00')
  ref_encrypt_block(rk, h)
  let j0 = FixedArray::make(16, b'\x00')
  for i = 0; i < 12; i = i + 1 {
    j0[i] = nonce[i]
  }
  j0[15] = b'\x01'
  let ctr = FixedArray::make(16, b'\x00')
  for i = 0; i < 16; i = i + 1 {
    ctr[i] = j0[i]
  }
  let ct = FixedArray::make(pt.length(), b'\x00')
  let ks = FixedArray::make(16, b'\x00')
  let mut off = 0
  while off < pt.length() {
    // 32-bit BE counter increment on last 4 bytes
    let c32 = read_be32_arr(ctr, 12) + 1U
    write_be32_arr(ctr, 12, c32)
    for i = 0; i < 16; i = i + 1 {
      ks[i] = ctr[i]
    }
    ref_encrypt_block(rk, ks)
    let take = if pt.length() - off < 16 { pt.length() - off } else { 16 }
    for i = 0; i < take; i = i + 1 {
      ct[off + i] = (pt[off + i].to_int() ^ ks[i].to_int()).to_byte()
    }
    off = off + take
  }
  let ct_bytes = Bytes::from_array(ct)
  let h_hi = read_be64_arr(h, 0)
  let h_lo = read_be64_arr(h, 8)
  let (y1h, y1l) = ghash_update_bytes(h_hi, h_lo, 0UL, 0UL, aad)
  let (y2h, y2l) = ghash_update_bytes(h_hi, h_lo, y1h, y1l, ct_bytes)
  let len_hi = aad.length().to_uint64() << 3
  let len_lo = ct_bytes.length().to_uint64() << 3
  let (sh, sl) = ghash_mul(y2h ^ len_hi, y2l ^ len_lo, h_hi, h_lo)
  let s = FixedArray::make(16, b'\x00')
  write_be64_arr(s, 0, sh)
  write_be64_arr(s, 8, sl)
  let mask = FixedArray::make(16, b'\x00')
  for i = 0; i < 16; i = i + 1 {
    mask[i] = j0[i]
  }
  ref_encrypt_block(rk, mask)
  let tag = FixedArray::make(16, b'\x00')
  for i = 0; i < 16; i = i + 1 {
    tag[i] = (s[i].to_int() ^ mask[i].to_int()).to_byte()
  }
  (ct_bytes, Bytes::from_array(tag))
}

///|
test "SM4 S-box zero-table bit-sliced tau equals GB/T 32907 reference table (all 256 values & 4-lane words)" {
  assert_eq(ref_sbox.length(), 256)
  // Exhaustive single-byte check across all 4 byte lanes simultaneously
  for b = 0; b < 256; b = b + 1 {
    let b0 = b.reinterpret_as_uint()
    let b1 = ((b + 64) & 0xFF).reinterpret_as_uint()
    let b2 = ((b + 128) & 0xFF).reinterpret_as_uint()
    let b3 = ((b + 192) & 0xFF).reinterpret_as_uint()
    let word = (b0 << 24) | (b1 << 16) | (b2 << 8) | b3
    assert_eq(tau(word), ref_tau(word))
  }
  // Explicit sanity vector
  assert_eq(tau(0x01020304U), ref_tau(0x01020304U))
}

///|
test "SM4 bit-sliced differential vs reference oracle across unaligned lengths 0..=257 (ECB/CBC/CTR/GCM)" {
  let key_bytes = b"\x01\x23\x45\x67\x89\xab\xcd\xef\xfe\xdc\xba\x98\x76\x54\x32\x10"
  let iv_bytes = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\xcc\xdd\xee\xff"
  let nonce_bytes = b"\xaa\xbb\xcc\xdd\xee\xff\x00\x11\x22\x33\x44\x55"
  let aad_bytes = b"moontlcp-v0.4.0-aad-check"
  let prod = Sm4Key::new(key_bytes)
  let ref_rk = ref_expand_key(key_bytes)
  // Verify all 32 round keys match bit-for-bit
  for i = 0; i < 32; i = i + 1 {
    assert_eq(prod.rk[i], ref_rk[i])
  }
  // Differential check across every length 0..=257 (covers empty, sub-block,
  // exact block multiples, unaligned tails, and multi-block streams).
  for len = 0; len <= 257; len = len + 1 {
    let pt_arr = FixedArray::make(len, b'\x00')
    for j = 0; j < len; j = j + 1 {
      pt_arr[j] = ((j * 73 + len * 19 + 5) & 0xFF).to_byte()
    }
    let pt = Bytes::from_array(pt_arr)

    // 1. ECB-PKCS7
    let ecb_prod = prod.ecb_encrypt_pkcs7(pt)
    let ecb_ref = ref_ecb_encrypt_pkcs7(ref_rk, pt)
    assert_eq(ecb_prod, ecb_ref)
    assert_eq(prod.ecb_decrypt_pkcs7(ecb_prod), pt)

    // 2. CBC-PKCS7
    let cbc_prod = prod.cbc_encrypt_pkcs7(iv_bytes, pt)
    let cbc_ref = ref_cbc_encrypt_pkcs7(ref_rk, iv_bytes, pt)
    assert_eq(cbc_prod, cbc_ref)
    assert_eq(prod.cbc_decrypt_pkcs7(iv_bytes, cbc_prod), pt)

    // 3. CTR
    let ctr_prod = prod.ctr_crypt(iv_bytes, pt)
    let ctr_ref = ref_ctr_crypt(ref_rk, iv_bytes, pt)
    assert_eq(ctr_prod, ctr_ref)
    assert_eq(prod.ctr_crypt(iv_bytes, ctr_prod), pt)

    // 4. GCM
    let (gcm_ct, gcm_tag) = prod.gcm_encrypt(nonce_bytes, aad_bytes, pt)
    let (ref_ct, ref_tag) = ref_gcm_encrypt(ref_rk, nonce_bytes, aad_bytes, pt)
    assert_eq(gcm_ct, ref_ct)
    assert_eq(gcm_tag, ref_tag)
    assert_eq(prod.gcm_decrypt(nonce_bytes, aad_bytes, gcm_ct, gcm_tag), pt)
  }
}

///|
#cfg(target="native")
test "SM4 V128 4-lane tau equals scalar tau (exhaustive bytes and pseudo-random words)" {
  for b = 0; b < 256; b = b + 1 {
    let b0 = b.reinterpret_as_uint()
    let b1 = ((b + 64) & 0xFF).reinterpret_as_uint()
    let b2 = ((b + 128) & 0xFF).reinterpret_as_uint()
    let b3 = ((b + 192) & 0xFF).reinterpret_as_uint()
    let w0 = (b0 << 24) | (b1 << 16) | (b2 << 8) | b3
    let w1 = (b1 << 24) | (b2 << 16) | (b3 << 8) | b0
    let w2 = (b2 << 24) | (b3 << 16) | (b0 << 8) | b1
    let w3 = (b3 << 24) | (b0 << 16) | (b1 << 8) | b2
    let v = @simd.i32x4_const(w0, w1, w2, w3)
    let r = tau_v128(v)
    assert_eq(@simd.i32x4_extract_lane(r, 0), tau(w0))
    assert_eq(@simd.i32x4_extract_lane(r, 1), tau(w1))
    assert_eq(@simd.i32x4_extract_lane(r, 2), tau(w2))
    assert_eq(@simd.i32x4_extract_lane(r, 3), tau(w3))
  }
  let mut s = 0x12345678U
  for _i = 0; _i < 1024; _i = _i + 1 {
    s = s * 1664525U + 1013904223U
    let w0 = s
    let w1 = s ^ 0xA5A5A5A5U
    let w2 = s + 0x12345678U
    let w3 = s * 3U
    let v = @simd.i32x4_const(w0, w1, w2, w3)
    let r = tau_v128(v)
    assert_eq(@simd.i32x4_extract_lane(r, 0), tau(w0))
    assert_eq(@simd.i32x4_extract_lane(r, 1), tau(w1))
    assert_eq(@simd.i32x4_extract_lane(r, 2), tau(w2))
    assert_eq(@simd.i32x4_extract_lane(r, 3), tau(w3))
  }
}

///|
#cfg(not(target="native"))
test "SM4 SWAR 2-lane tau equals scalar tau (exhaustive bytes and pseudo-random words)" {
  for b = 0; b < 256; b = b + 1 {
    let b0 = b.reinterpret_as_uint()
    let b1 = ((b + 64) & 0xFF).reinterpret_as_uint()
    let b2 = ((b + 128) & 0xFF).reinterpret_as_uint()
    let b3 = ((b + 192) & 0xFF).reinterpret_as_uint()
    let w0 = (b0 << 24) | (b1 << 16) | (b2 << 8) | b3
    let w1 = (b1 << 24) | (b2 << 16) | (b3 << 8) | b0
    let v = w0.to_uint64() | (w1.to_uint64() << 32)
    let r = tau64(v)
    assert_eq((r & 0xFFFFFFFFUL).to_uint(), tau(w0))
    assert_eq((r >> 32).to_uint(), tau(w1))
  }
  let mut s = 0x12345678U
  for _i = 0; _i < 1024; _i = _i + 1 {
    s = s * 1664525U + 1013904223U
    let w0 = s
    let w1 = s ^ 0xA5A5A5A5U
    let v = w0.to_uint64() | (w1.to_uint64() << 32)
    let r = tau64(v)
    assert_eq((r & 0xFFFFFFFFUL).to_uint(), tau(w0))
    assert_eq((r >> 32).to_uint(), tau(w1))
  }
}

///|
test "SM4 parallel block path matches scalar reference for 0..=40 blocks" {
  let key_bytes = b"\x01\x23\x45\x67\x89\xab\xcd\xef\xfe\xdc\xba\x98\x76\x54\x32\x10"
  let prod = Sm4Key::new(key_bytes)
  for nblocks = 0; nblocks <= 40; nblocks = nblocks + 1 {
    let len = nblocks * 16
    let src = FixedArray::make(len, b'\x00')
    for i = 0; i < len; i = i + 1 {
      src[i] = ((i * 37 + nblocks * 11 + 3) & 0xFF).to_byte()
    }
    let par = FixedArray::make(len, b'\x00')
    let ref_buf = FixedArray::make(len, b'\x00')
    for i = 0; i < len; i = i + 1 {
      par[i] = src[i]
      ref_buf[i] = src[i]
    }
    prod.encrypt_blocks_inplace(par, 0, nblocks)
    for b = 0; b < nblocks; b = b + 1 {
      prod.encrypt_block_inplace(ref_buf, b * 16)
    }
    assert_eq(Bytes::from_array(par), Bytes::from_array(ref_buf))
    let par_dec = FixedArray::make(len, b'\x00')
    let ref_dec = FixedArray::make(len, b'\x00')
    for i = 0; i < len; i = i + 1 {
      par_dec[i] = ref_buf[i]
      ref_dec[i] = ref_buf[i]
    }
    prod.decrypt_blocks_inplace(par_dec, 0, nblocks)
    for b = 0; b < nblocks; b = b + 1 {
      prod.decrypt_block_inplace(ref_dec, b * 16)
    }
    assert_eq(Bytes::from_array(par_dec), Bytes::from_array(ref_dec))
    assert_eq(Bytes::from_array(par_dec), Bytes::from_array(src))
  }
}
