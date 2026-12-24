///|
/// GB/T 32907-2016 SM4 Block Cipher with CBC, CTR, and RFC 8998 / GM/T 0024-2023 GCM AEAD.

///|
pub const SM4_KEY_SIZE : Int32 = 16

///|
pub const SM4_BLOCK_SIZE : Int32 = 16

///|
pub const SM4_GCM_TAG_SIZE : Int32 = 16

///|
/// Lane mask for 4-byte SWAR bit-slicing inside a `UInt32` (bit 0 of each byte).
const ONE4 : UInt32 = 0x01010101U

///|
let ck : FixedArray[UInt32] = [
  0x00070E15U, 0x1C232A31U, 0x383F464DU, 0x545B6269U, 0x70777E85U, 0x8C939AA1U, 0xA8AFB6BDU,
  0xC4CBD2D9U, 0xE0E7EEF5U, 0xFC030A11U, 0x181F262DU, 0x343B4249U, 0x50575E65U, 0x6C737A81U,
  0x888F969DU, 0xA4ABB2B9U, 0xC0C7CED5U, 0xDCE3EAF1U, 0xF8FF060DU, 0x141B2229U, 0x30373E45U,
  0x4C535A61U, 0x686F767DU, 0x848B9299U, 0xA0A7AEB5U, 0xBCC3CAD1U, 0xD8DFE6EDU, 0xF4FB0209U,
  0x10171E25U, 0x2C333A41U, 0x484F565DU, 0x646B7279U,
]

///|
fn rotl32(x : UInt32, n : Int32) -> UInt32 {
  (x << n) | (x >> (32 - n))
}

///|
/// Zero-table constant-time SM4 S-box τ (GB/T 32907-2016), evaluating all four
/// bytes of `a` in parallel via 4-lane SWAR bit-slicing over a Canright
/// normal-basis composite-field tower `GF(2^8) ≅ GF(((2^2)^2)^2)`.
///
/// Algebraic identity (GB/T 32907):
///   `S(x) = A(Inv_{0x1F5}(A(x) ⊕ 0xD3)) ⊕ 0xD3`
/// where `0x1F5 = x^8 + x^7 + x^6 + x^5 + x^4 + x^2 + 1` and `A` is the 8x8
/// binary circulant matrix with row 0 = `0xA7` (`rotl8(0xA7, i)`).
///
/// Folding the tower isomorphism `M` into the input/output affine maps
/// (`L_in = M·A`, `c_in = M(0xD3) = 0xC2`, `L_out = A·M^-1`, `c_out = 0xD3`)
/// yields a pure bitwise (`&`, `|`, `^`, shifts) circuit with zero lookup
/// tables, zero memory accesses, and zero secret-dependent branches.
fn tau(a : UInt32) -> UInt32 {
  // Unpack the 4 bytes of `a` into 8 SWAR bit-planes (lanes at bits 0, 8, 16, 24).
  let x0 = a & ONE4
  let x1 = (a >> 1) & ONE4
  let x2 = (a >> 2) & ONE4
  let x3 = (a >> 3) & ONE4
  let x4 = (a >> 4) & ONE4
  let x5 = (a >> 5) & ONE4
  let x6 = (a >> 6) & ONE4
  let x7 = (a >> 7) & ONE4

  // Input affine layer: u = M(A(x) ^ 0xD3) = L_in(x) ^ 0xC2 (12 XORs + 3 flips)
  let t0 = x4 ^ x6
  let t1 = x0 ^ t0
  let u0 = x1 ^ x2 ^ x5
  let u1 = x2 ^ t0 ^ ONE4
  let u2 = x1 ^ x7
  let u3 = x3 ^ x5 ^ x6 ^ x7
  let u4 = x5 ^ t1
  let u5 = x0 ^ x1 ^ x6
  let u6 = t1 ^ ONE4
  let u7 = x2 ^ ONE4

  // GF(2^8) normal-basis inversion with tower constant nu = 0x7 in GF(2^4):
  //   u = (u_hi, u_lo) = ((u7,u6,u5,u4), (u3,u2,u1,u0))
  //   s = u_hi ^ u_lo;  sq = s^2 * nu
  let s0 = u4 ^ u0
  let s1 = u5 ^ u1
  let s2 = u6 ^ u2
  let s3 = u7 ^ u3
  let sq0 = s3
  let sq1 = s2
  let sq2 = s0 ^ s1 ^ s3
  let sq3 = s1 ^ s2

  // Reusable GF(2^2) sums for u_hi and u_lo
  let uh_s1 = u7 ^ u5
  let uh_s0 = u6 ^ u4
  let ul_s1 = u3 ^ u1
  let ul_s0 = u2 ^ u0

  // m = u_hi * u_lo in GF(2^4)
  let mt_ab = (uh_s1 ^ uh_s0) & (ul_s1 ^ ul_s0)
  let mt_p1 = uh_s1 & ul_s1
  let mt_p0 = uh_s0 & ul_s0
  let mt1 = mt_p0 ^ mt_ab
  let mt0 = mt_p1 ^ mt_p0
  let mh_ab = (u7 ^ u6) & (u3 ^ u2)
  let m3 = (u7 & u3) ^ mh_ab ^ mt1
  let m2 = (u6 & u2) ^ mh_ab ^ mt0
  let ml_ab = (u5 ^ u4) & (u1 ^ u0)
  let m1 = (u5 & u1) ^ ml_ab ^ mt1
  let m0 = (u4 & u0) ^ ml_ab ^ mt0

  // d = sq ^ m, then di = d^(-1) in GF(2^4)
  let d0 = sq0 ^ m0
  let d1 = sq1 ^ m1
  let d2 = sq2 ^ m2
  let d3 = sq3 ^ m3
  let ds1 = d3 ^ d1
  let ds0 = d2 ^ d0
  let dp_ab = (d3 ^ d2) & (d1 ^ d0)
  let c1 = ds1 ^ (d3 & d1) ^ dp_ab
  let c0 = ds1 ^ ds0 ^ (d2 & d0) ^ dp_ab
  // c^(-1) in GF(2^2) normal basis is (c0, c1)
  let ci_s = c0 ^ c1
  let dh_ab = (d1 ^ d0) & ci_s
  let di3 = (d1 & c0) ^ dh_ab
  let di2 = (d0 & c1) ^ dh_ab
  let dl_ab = (d3 ^ d2) & ci_s
  let di1 = (d3 & c0) ^ dl_ab
  let di0 = (d2 & c1) ^ dl_ab

  // Reusable GF(2^2) sums for di
  let di_s1 = di3 ^ di1
  let di_s0 = di2 ^ di0
  let di_s01 = di_s1 ^ di_s0
  let di_hi_s = di3 ^ di2
  let di_lo_s = di1 ^ di0

  // v_hi = u_lo * di in GF(2^4) -> (v7, v6, v5, v4)
  let vht_ab = (ul_s1 ^ ul_s0) & di_s01
  let vht_p1 = ul_s1 & di_s1
  let vht_p0 = ul_s0 & di_s0
  let vht1 = vht_p0 ^ vht_ab
  let vht0 = vht_p1 ^ vht_p0
  let vhh_ab = (u3 ^ u2) & di_hi_s
  let v7 = (u3 & di3) ^ vhh_ab ^ vht1
  let v6 = (u2 & di2) ^ vhh_ab ^ vht0
  let vhl_ab = (u1 ^ u0) & di_lo_s
  let v5 = (u1 & di1) ^ vhl_ab ^ vht1
  let v4 = (u0 & di0) ^ vhl_ab ^ vht0

  // v_lo = u_hi * di in GF(2^4) -> (v3, v2, v1, v0)
  let vlt_ab = (uh_s1 ^ uh_s0) & di_s01
  let vlt_p1 = uh_s1 & di_s1
  let vlt_p0 = uh_s0 & di_s0
  let vlt1 = vlt_p0 ^ vlt_ab
  let vlt0 = vlt_p1 ^ vlt_p0
  let vlh_ab = (u7 ^ u6) & di_hi_s
  let v3 = (u7 & di3) ^ vlh_ab ^ vlt1
  let v2 = (u6 & di2) ^ vlh_ab ^ vlt0
  let vll_ab = (u5 ^ u4) & di_lo_s
  let v1 = (u5 & di1) ^ vll_ab ^ vlt1
  let v0 = (u4 & di0) ^ vll_ab ^ vlt0

  // Output affine layer: y = A(M^-1(v)) ^ 0xD3 = L_out(v) ^ 0xD3 (12 XORs + 5 flips)
  let o0 = v4 ^ v5
  let o1 = v0 ^ o0
  let o2 = v1 ^ v3
  let o3 = v6 ^ o1
  let o4 = o1 ^ o2
  let y0 = v6 ^ ONE4
  let y1 = v2 ^ v4 ^ v6 ^ ONE4
  let y2 = o3
  let y3 = v7 ^ o0 ^ o2
  let y4 = v1 ^ v7 ^ o3 ^ ONE4
  let y5 = v2 ^ o4
  let y6 = v1 ^ ONE4
  let y7 = o4 ^ ONE4

  // Pack the 8 bit-planes back into a 4-byte UInt32 word
  y0 |
  (y1 << 1) |
  (y2 << 2) |
  (y3 << 3) |
  (y4 << 4) |
  (y5 << 5) |
  (y6 << 6) |
  (y7 << 7)
}

///|
fn t_enc(x : UInt32) -> UInt32 {
  let b = tau(x)
  b ^ rotl32(b, 2) ^ rotl32(b, 10) ^ rotl32(b, 18) ^ rotl32(b, 24)
}

///|
fn t_key(x : UInt32) -> UInt32 {
  let b = tau(x)
  b ^ rotl32(b, 13) ^ rotl32(b, 23)
}

///|
fn read_be32_bytes(b : Bytes, off : Int32) -> UInt32 {
  (b[off].to_uint() << 24) |
  (b[off + 1].to_uint() << 16) |
  (b[off + 2].to_uint() << 8) |
  b[off + 3].to_uint()
}

///|
fn read_be32_arr(b : FixedArray[Byte], off : Int32) -> UInt32 {
  (b[off].to_uint() << 24) |
  (b[off + 1].to_uint() << 16) |
  (b[off + 2].to_uint() << 8) |
  b[off + 3].to_uint()
}

///|
fn write_be32_arr(b : FixedArray[Byte], off : Int32, v : UInt32) -> Unit {
  b[off] = ((v >> 24) & 0xFFU).to_byte()
  b[off + 1] = ((v >> 16) & 0xFFU).to_byte()
  b[off + 2] = ((v >> 8) & 0xFFU).to_byte()
  b[off + 3] = (v & 0xFFU).to_byte()
}

///|
#derive(Debug, Eq)
pub suberror Sm4Error {
  InvalidKeyLength(Int32)
  InvalidIvLength(Int32)
  InvalidBlockLength(Int32)
  InvalidPadding
  AuthFailed
}

///|
/// Expanded SM4 round keys (32 rounds).
pub struct Sm4Key {
  rk : FixedArray[UInt32]
}

///|
/// Expands a 16-byte SM4 key into 32 round keys.
pub fn Sm4Key::new(key : Bytes) -> Sm4Key raise Sm4Error {
  if key.length() != SM4_KEY_SIZE {
    raise InvalidKeyLength(key.length())
  }
  let mk0 = read_be32_bytes(key, 0)
  let mk1 = read_be32_bytes(key, 4)
  let mk2 = read_be32_bytes(key, 8)
  let mk3 = read_be32_bytes(key, 12)
  let mut k0 = mk0 ^ 0xA3B1BAC6U
  let mut k1 = mk1 ^ 0x56AA3350U
  let mut k2 = mk2 ^ 0x677D9197U
  let mut k3 = mk3 ^ 0xB27022DCU
  let rk = FixedArray::make(32, 0U)
  for i = 0; i < 32; i = i + 1 {
    let k4 = k0 ^ t_key(k1 ^ k2 ^ k3 ^ ck[i])
    rk[i] = k4
    k0 = k1
    k1 = k2
    k2 = k3
    k3 = k4
  }
  { rk, }
}

///|
/// Encrypts a single 16-byte block in place.
pub fn Sm4Key::encrypt_block_inplace(
  self : Sm4Key,
  buf : FixedArray[Byte],
  off : Int32,
) -> Unit {
  let mut x0 = read_be32_arr(buf, off)
  let mut x1 = read_be32_arr(buf, off + 4)
  let mut x2 = read_be32_arr(buf, off + 8)
  let mut x3 = read_be32_arr(buf, off + 12)
  for i = 0; i < 32; i = i + 1 {
    let x4 = x0 ^ t_enc(x1 ^ x2 ^ x3 ^ self.rk[i])
    x0 = x1
    x1 = x2
    x2 = x3
    x3 = x4
  }
  write_be32_arr(buf, off, x3)
  write_be32_arr(buf, off + 4, x2)
  write_be32_arr(buf, off + 8, x1)
  write_be32_arr(buf, off + 12, x0)
}

///|
/// Decrypts a single 16-byte block in place.
pub fn Sm4Key::decrypt_block_inplace(
  self : Sm4Key,
  buf : FixedArray[Byte],
  off : Int32,
) -> Unit {
  let mut x0 = read_be32_arr(buf, off)
  let mut x1 = read_be32_arr(buf, off + 4)
  let mut x2 = read_be32_arr(buf, off + 8)
  let mut x3 = read_be32_arr(buf, off + 12)
  for i = 0; i < 32; i = i + 1 {
    let x4 = x0 ^ t_enc(x1 ^ x2 ^ x3 ^ self.rk[31 - i])
    x0 = x1
    x1 = x2
    x2 = x3
    x3 = x4
  }
  write_be32_arr(buf, off, x3)
  write_be32_arr(buf, off + 4, x2)
  write_be32_arr(buf, off + 8, x1)
  write_be32_arr(buf, off + 12, x0)
}

///|
/// Encrypts a single 16-byte block.
pub fn Sm4Key::encrypt_block(
  self : Sm4Key,
  block : Bytes,
) -> Bytes raise Sm4Error {
  if block.length() != SM4_BLOCK_SIZE {
    raise InvalidBlockLength(block.length())
  }
  let buf = FixedArray::make(16, b'\x00')
  for i = 0; i < 16; i = i + 1 {
    buf[i] = block[i]
  }
  self.encrypt_block_inplace(buf, 0)
  Bytes::from_array(buf)
}

///|
/// Decrypts a single 16-byte block.
pub fn Sm4Key::decrypt_block(
  self : Sm4Key,
  block : Bytes,
) -> Bytes raise Sm4Error {
  if block.length() != SM4_BLOCK_SIZE {
    raise InvalidBlockLength(block.length())
  }
  let buf = FixedArray::make(16, b'\x00')
  for i = 0; i < 16; i = i + 1 {
    buf[i] = block[i]
  }
  self.decrypt_block_inplace(buf, 0)
  Bytes::from_array(buf)
}

///|
/// SM4-ECB encryption with PKCS#7 padding (1..16 bytes, GB/T 32907-2016 / GB/T 38635.4).
pub fn Sm4Key::ecb_encrypt_pkcs7(self : Sm4Key, plaintext : Bytes) -> Bytes {
  let plen = plaintext.length()
  let pad_len = SM4_BLOCK_SIZE - plen % SM4_BLOCK_SIZE
  let total_len = plen + pad_len
  let out = FixedArray::make(total_len, pad_len.to_byte())
  for i = 0; i < plen; i = i + 1 {
    out[i] = plaintext[i]
  }
  self.encrypt_blocks_inplace(out, 0, total_len / SM4_BLOCK_SIZE)
  Bytes::from_array(out)
}

///|
/// SM4-ECB decryption with constant-time PKCS#7 padding verification (GB/T 32907-2016 / GB/T 38635.4).
pub fn Sm4Key::ecb_decrypt_pkcs7(
  self : Sm4Key,
  ciphertext : Bytes,
) -> Bytes raise Sm4Error {
  let clen = ciphertext.length()
  if clen == 0 || clen % SM4_BLOCK_SIZE != 0 {
    raise InvalidBlockLength(clen)
  }
  let dec = FixedArray::make(clen, b'\x00')
  for i = 0; i < clen; i = i + 1 {
    dec[i] = ciphertext[i]
  }
  self.decrypt_blocks_inplace(dec, 0, clen / SM4_BLOCK_SIZE)
  let pad_len = dec[clen - 1].to_uint()
  // Valid PKCS#7 pad_len must satisfy 1 <= pad_len <= 16
  let mut good = @ct.ct_lt_u32(0U, pad_len) & @ct.ct_lt_u32(pad_len, 17U)
  // Always inspect all last 16 bytes in constant time
  for i = 0; i < 16; i = i + 1 {
    let in_pad = @ct.ct_lt_u32(i.reinterpret_as_uint(), pad_len)
    let b = dec[clen - 1 - i].to_uint()
    let byte_ok = @ct.ct_eq_u32(b, pad_len)
    good = good & @ct.ct_select_u32(in_pad, byte_ok, 1U)
  }
  if good == 0U {
    raise InvalidPadding
  }
  let out_len = clen - pad_len.reinterpret_as_int()
  let out = FixedArray::make(out_len, b'\x00')
  for i = 0; i < out_len; i = i + 1 {
    out[i] = dec[i]
  }
  Bytes::from_array(out)
}

///|
/// Raw SM4-CBC encryption (no padding added; `data.length()` must be a multiple of 16).
pub fn Sm4Key::cbc_encrypt_raw(
  self : Sm4Key,
  iv : Bytes,
  data : Bytes,
) -> Bytes raise Sm4Error {
  if iv.length() != SM4_BLOCK_SIZE {
    raise InvalidIvLength(iv.length())
  }
  if data.length() % SM4_BLOCK_SIZE != 0 {
    raise InvalidBlockLength(data.length())
  }
  let out = FixedArray::make(data.length(), b'\x00')
  let prev = FixedArray::make(16, b'\x00')
  for i = 0; i < 16; i = i + 1 {
    prev[i] = iv[i]
  }
  let mut off = 0
  while off < data.length() {
    for i = 0; i < 16; i = i + 1 {
      out[off + i] = (data[off + i].to_uint() ^ prev[i].to_uint()).to_byte()
    }
    self.encrypt_block_inplace(out, off)
    for i = 0; i < 16; i = i + 1 {
      prev[i] = out[off + i]
    }
    off = off + 16
  }
  Bytes::from_array(out)
}

///|
/// Raw SM4-CBC decryption (no padding stripped; `data.length()` must be a multiple of 16).
pub fn Sm4Key::cbc_decrypt_raw(
  self : Sm4Key,
  iv : Bytes,
  data : Bytes,
) -> Bytes raise Sm4Error {
  if iv.length() != SM4_BLOCK_SIZE {
    raise InvalidIvLength(iv.length())
  }
  if data.length() % SM4_BLOCK_SIZE != 0 {
    raise InvalidBlockLength(data.length())
  }
  let out = FixedArray::make(data.length(), b'\x00')
  for i = 0; i < data.length(); i = i + 1 {
    out[i] = data[i]
  }
  let nblocks = data.length() / SM4_BLOCK_SIZE
  self.decrypt_blocks_inplace(out, 0, nblocks)
  for blk = 0; blk < nblocks; blk = blk + 1 {
    let base = blk * SM4_BLOCK_SIZE
    for j = 0; j < 16; j = j + 1 {
      let prev = if blk == 0 { iv[j] } else { data[base - 16 + j] }
      out[base + j] = (out[base + j].to_uint() ^ prev.to_uint()).to_byte()
    }
  }
  Bytes::from_array(out)
}

///|
/// SM4-CBC encryption with PKCS#7 padding.
pub fn Sm4Key::cbc_encrypt_pkcs7(
  self : Sm4Key,
  iv : Bytes,
  plaintext : Bytes,
) -> Bytes raise Sm4Error {
  let pad_len = SM4_BLOCK_SIZE - plaintext.length() % SM4_BLOCK_SIZE
  let padded = FixedArray::make(plaintext.length() + pad_len, pad_len.to_byte())
  for i = 0; i < plaintext.length(); i = i + 1 {
    padded[i] = plaintext[i]
  }
  self.cbc_encrypt_raw(iv, Bytes::from_array(padded))
}

///|
/// SM4-CBC decryption with constant-time PKCS#7 padding verification.
pub fn Sm4Key::cbc_decrypt_pkcs7(
  self : Sm4Key,
  iv : Bytes,
  ciphertext : Bytes,
) -> Bytes raise Sm4Error {
  if ciphertext.length() == 0 || ciphertext.length() % SM4_BLOCK_SIZE != 0 {
    raise InvalidBlockLength(ciphertext.length())
  }
  let dec = self.cbc_decrypt_raw(iv, ciphertext)
  let n = dec.length()
  let pad_len = dec[n - 1].to_uint()
  // Valid PKCS#7 pad_len must satisfy 1 <= pad_len <= 16
  let mut good = @ct.ct_lt_u32(0U, pad_len) & @ct.ct_lt_u32(pad_len, 17U)
  // Always inspect all last 16 bytes in constant time
  for i = 0; i < 16; i = i + 1 {
    let in_pad = @ct.ct_lt_u32(i.reinterpret_as_uint(), pad_len)
    let b = dec[n - 1 - i].to_uint()
    let byte_ok = @ct.ct_eq_u32(b, pad_len)
    // If in_pad == 1, require byte_ok == 1
    good = good & @ct.ct_select_u32(in_pad, byte_ok, 1U)
  }
  if good == 0U {
    raise InvalidPadding
  }
  let out_len = n - pad_len.reinterpret_as_int()
  let out = FixedArray::make(out_len, b'\x00')
  for i = 0; i < out_len; i = i + 1 {
    out[i] = dec[i]
  }
  Bytes::from_array(out)
}

///|
/// SM4-CTR encryption/decryption (big-endian 128-bit counter increment).
pub fn Sm4Key::ctr_crypt(
  self : Sm4Key,
  iv : Bytes,
  data : Bytes,
) -> Bytes raise Sm4Error {
  if iv.length() != SM4_BLOCK_SIZE {
    raise InvalidIvLength(iv.length())
  }
  let ctr = FixedArray::make(16, b'\x00')
  for i = 0; i < 16; i = i + 1 {
    ctr[i] = iv[i]
  }
  let out = FixedArray::make(data.length(), b'\x00')
  let ctr_buf = FixedArray::make(16 * 16, b'\x00')
  let mut off = 0
  while off < data.length() {
    let remaining = data.length() - off
    let nblocks = if remaining >= 256 { 16 } else { (remaining + 15) / 16 }
    for b = 0; b < nblocks; b = b + 1 {
      for i = 0; i < 16; i = i + 1 {
        ctr_buf[b * 16 + i] = ctr[i]
      }
      // Increment 128-bit counter big-endian
      let mut carry = 1U
      for i = 15; i >= 0; i = i - 1 {
        let sum = ctr[i].to_uint() + carry
        ctr[i] = (sum & 0xFFU).to_byte()
        carry = sum >> 8
      }
    }
    self.encrypt_blocks_inplace(ctr_buf, 0, nblocks)
    let chunk_len = if remaining < nblocks * 16 {
      remaining
    } else {
      nblocks * 16
    }
    for i = 0; i < chunk_len; i = i + 1 {
      out[off + i] = (data[off + i].to_uint() ^ ctr_buf[i].to_uint()).to_byte()
    }
    off = off + chunk_len
  }
  Bytes::from_array(out)
}

///|
/// GF(2^128) multiplication for GCM GHASH: X * Y mod (x^128 + x^7 + x^2 + x + 1).
/// Uses NIST SP 800-38D bit reflection convention (bit 0 is MSB of byte 0).
fn ghash_mul(
  x_hi : UInt64,
  x_lo : UInt64,
  y_hi : UInt64,
  y_lo : UInt64,
) -> (UInt64, UInt64) {
  let mut z_hi : UInt64 = 0UL
  let mut z_lo : UInt64 = 0UL
  let mut v_hi = y_hi
  let mut v_lo = y_lo
  for i = 0; i < 128; i = i + 1 {
    let bit = if i < 64 {
      (x_hi >> (63 - i)) & 1UL
    } else {
      (x_lo >> (127 - i)) & 1UL
    }
    let mask = 0UL - bit
    z_hi = z_hi ^ (v_hi & mask)
    z_lo = z_lo ^ (v_lo & mask)
    let lsb = v_lo & 1UL
    let r_mask = 0UL - lsb
    let new_lo = (v_lo >> 1) | (v_hi << 63)
    let new_hi = (v_hi >> 1) ^ (0xE100000000000000UL & r_mask)
    v_hi = new_hi
    v_lo = new_lo
  }
  (z_hi, z_lo)
}

///|
fn read_be64_arr(b : FixedArray[Byte], off : Int32) -> UInt64 {
  (b[off].to_uint64() << 56) |
  (b[off + 1].to_uint64() << 48) |
  (b[off + 2].to_uint64() << 40) |
  (b[off + 3].to_uint64() << 32) |
  (b[off + 4].to_uint64() << 24) |
  (b[off + 5].to_uint64() << 16) |
  (b[off + 6].to_uint64() << 8) |
  b[off + 7].to_uint64()
}

///|
fn write_be64_arr(b : FixedArray[Byte], off : Int32, v : UInt64) -> Unit {
  b[off] = ((v >> 56) & 0xFFUL).to_byte()
  b[off + 1] = ((v >> 48) & 0xFFUL).to_byte()
  b[off + 2] = ((v >> 40) & 0xFFUL).to_byte()
  b[off + 3] = ((v >> 32) & 0xFFUL).to_byte()
  b[off + 4] = ((v >> 24) & 0xFFUL).to_byte()
  b[off + 5] = ((v >> 16) & 0xFFUL).to_byte()
  b[off + 6] = ((v >> 8) & 0xFFUL).to_byte()
  b[off + 7] = (v & 0xFFUL).to_byte()
}

///|
fn ghash_update_bytes(
  h_hi : UInt64,
  h_lo : UInt64,
  acc_hi : UInt64,
  acc_lo : UInt64,
  data : Bytes,
) -> (UInt64, UInt64) {
  let mut y_hi = acc_hi
  let mut y_lo = acc_lo
  let blk = FixedArray::make(16, b'\x00')
  let mut off = 0
  while off < data.length() {
    let take = if data.length() - off < 16 { data.length() - off } else { 16 }
    for i = 0; i < 16; i = i + 1 {
      blk[i] = if i < take { data[off + i] } else { b'\x00' }
    }
    let b_hi = read_be64_arr(blk, 0)
    let b_lo = read_be64_arr(blk, 8)
    let (nh, nl) = ghash_mul(y_hi ^ b_hi, y_lo ^ b_lo, h_hi, h_lo)
    y_hi = nh
    y_lo = nl
    off = off + take
  }
  (y_hi, y_lo)
}

///|
fn inc32(counter : FixedArray[Byte]) -> Unit {
  let c = read_be32_arr(counter, 12) + 1U
  write_be32_arr(counter, 12, c)
}

///|
fn Sm4Key::gcm_j0(
  self : Sm4Key,
  h_hi : UInt64,
  h_lo : UInt64,
  iv : Bytes,
) -> FixedArray[Byte] raise Sm4Error {
  if iv.length() == 0 {
    raise InvalidIvLength(0)
  }
  let j0 = FixedArray::make(16, b'\x00')
  if iv.length() == 12 {
    for i = 0; i < 12; i = i + 1 {
      j0[i] = iv[i]
    }
    j0[15] = b'\x01'
  } else {
    let (yh, yl) = ghash_update_bytes(h_hi, h_lo, 0UL, 0UL, iv)
    let len_hi = 0UL
    let len_lo = iv.length().to_uint64() << 3
    let (fh, fl) = ghash_mul(yh ^ len_hi, yl ^ len_lo, h_hi, h_lo)
    write_be64_arr(j0, 0, fh)
    write_be64_arr(j0, 8, fl)
  }
  ignore(self)
  j0
}

///|
fn Sm4Key::gctr(self : Sm4Key, icb : FixedArray[Byte], data : Bytes) -> Bytes {
  let ctr = FixedArray::make(16, b'\x00')
  for i = 0; i < 16; i = i + 1 {
    ctr[i] = icb[i]
  }
  let out = FixedArray::make(data.length(), b'\x00')
  let ctr_buf = FixedArray::make(16 * 16, b'\x00')
  let mut off = 0
  while off < data.length() {
    let remaining = data.length() - off
    let nblocks = if remaining >= 256 { 16 } else { (remaining + 15) / 16 }
    for b = 0; b < nblocks; b = b + 1 {
      for i = 0; i < 16; i = i + 1 {
        ctr_buf[b * 16 + i] = ctr[i]
      }
      inc32(ctr)
    }
    self.encrypt_blocks_inplace(ctr_buf, 0, nblocks)
    let chunk_len = if remaining < nblocks * 16 {
      remaining
    } else {
      nblocks * 16
    }
    for i = 0; i < chunk_len; i = i + 1 {
      out[off + i] = (data[off + i].to_uint() ^ ctr_buf[i].to_uint()).to_byte()
    }
    off = off + chunk_len
  }
  Bytes::from_array(out)
}

///|
/// RFC 8998 / GM/T 0024-2023 SM4-GCM authenticated encryption.
/// Returns `(ciphertext, tag)` where `tag.length() == 16`.
pub fn Sm4Key::gcm_encrypt(
  self : Sm4Key,
  iv : Bytes,
  aad : Bytes,
  plaintext : Bytes,
) -> (Bytes, Bytes) raise Sm4Error {
  let h_buf = FixedArray::make(16, b'\x00')
  self.encrypt_block_inplace(h_buf, 0)
  let h_hi = read_be64_arr(h_buf, 0)
  let h_lo = read_be64_arr(h_buf, 8)
  let j0 = self.gcm_j0(h_hi, h_lo, iv)
  let cb = FixedArray::make(16, b'\x00')
  for i = 0; i < 16; i = i + 1 {
    cb[i] = j0[i]
  }
  inc32(cb)
  let ciphertext = self.gctr(cb, plaintext)
  let (y1h, y1l) = ghash_update_bytes(h_hi, h_lo, 0UL, 0UL, aad)
  let (y2h, y2l) = ghash_update_bytes(h_hi, h_lo, y1h, y1l, ciphertext)
  let len_hi = aad.length().to_uint64() << 3
  let len_lo = ciphertext.length().to_uint64() << 3
  let (sh, sl) = ghash_mul(y2h ^ len_hi, y2l ^ len_lo, h_hi, h_lo)
  let s_bytes = FixedArray::make(16, b'\x00')
  write_be64_arr(s_bytes, 0, sh)
  write_be64_arr(s_bytes, 8, sl)
  let tag = self.gctr(j0, Bytes::from_array(s_bytes))
  (ciphertext, tag)
}

///|
/// RFC 8998 / GM/T 0024-2023 SM4-GCM authenticated decryption.
/// Verifies the 16-byte tag in constant time before releasing plaintext.
pub fn Sm4Key::gcm_decrypt(
  self : Sm4Key,
  iv : Bytes,
  aad : Bytes,
  ciphertext : Bytes,
  tag : Bytes,
) -> Bytes raise Sm4Error {
  if tag.length() != SM4_GCM_TAG_SIZE {
    raise AuthFailed
  }
  let h_buf = FixedArray::make(16, b'\x00')
  self.encrypt_block_inplace(h_buf, 0)
  let h_hi = read_be64_arr(h_buf, 0)
  let h_lo = read_be64_arr(h_buf, 8)
  let j0 = self.gcm_j0(h_hi, h_lo, iv)
  let (y1h, y1l) = ghash_update_bytes(h_hi, h_lo, 0UL, 0UL, aad)
  let (y2h, y2l) = ghash_update_bytes(h_hi, h_lo, y1h, y1l, ciphertext)
  let len_hi = aad.length().to_uint64() << 3
  let len_lo = ciphertext.length().to_uint64() << 3
  let (sh, sl) = ghash_mul(y2h ^ len_hi, y2l ^ len_lo, h_hi, h_lo)
  let s_bytes = FixedArray::make(16, b'\x00')
  write_be64_arr(s_bytes, 0, sh)
  write_be64_arr(s_bytes, 8, sl)
  let expected_tag = self.gctr(j0, Bytes::from_array(s_bytes))
  if !@ct.ct_eq(expected_tag, tag) {
    raise AuthFailed
  }
  let cb = FixedArray::make(16, b'\x00')
  for i = 0; i < 16; i = i + 1 {
    cb[i] = j0[i]
  }
  inc32(cb)
  self.gctr(cb, ciphertext)
}
