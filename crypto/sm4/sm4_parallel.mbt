///|
/// Parallel 4-lane V128 bit-sliced SM4 S-box and bulk block encryption.
///
/// Each `V128` carries four independent 32-bit SM4 words (one per 32-bit
/// lane), so `tau_v128` evaluates 16 S-box lookups in parallel with the same
/// zero-table, branch-free circuit as the scalar 4-lane `tau`. Bulk helpers
/// process 4, 8, or 16 blocks per call and fall back to the scalar reference
/// implementation for tails.

///|
#cfg(target="native")
#inline
fn vxor(a : V128, b : V128) -> V128 {
  @simd.v128_xor(a, b)
}

///|
#cfg(target="native")
#inline
fn vand(a : V128, b : V128) -> V128 {
  @simd.v128_and_(a, b)
}

///|
#cfg(target="native")
#inline
fn vor(a : V128, b : V128) -> V128 {
  @simd.v128_or_(a, b)
}

///|
#cfg(target="native")
#inline
fn vshl(a : V128, n : Int32) -> V128 {
  @simd.i32x4_shl(a, n)
}

///|
#cfg(target="native")
#inline
fn vshr(a : V128, n : Int32) -> V128 {
  @simd.i32x4_shr_u(a, n)
}

///|
#cfg(target="native")
#inline
fn vrotl32(a : V128, n : Int32) -> V128 {
  vor(vshl(a, n), vshr(a, 32 - n))
}

///|
/// Zero-table constant-time SM4 S-box τ evaluated on four 32-bit words in
/// parallel (16 byte lanes). Mirrors the scalar `tau` circuit exactly.
#cfg(target="native")
fn tau_v128(a : V128) -> V128 {
  let one = @simd.i32x4_splat(0x01010101U)
  let x0 = vand(a, one)
  let x1 = vand(vshr(a, 1), one)
  let x2 = vand(vshr(a, 2), one)
  let x3 = vand(vshr(a, 3), one)
  let x4 = vand(vshr(a, 4), one)
  let x5 = vand(vshr(a, 5), one)
  let x6 = vand(vshr(a, 6), one)
  let x7 = vand(vshr(a, 7), one)

  let t0 = vxor(x4, x6)
  let t1 = vxor(x0, t0)
  let u0 = vxor(vxor(x1, x2), x5)
  let u1 = vxor(vxor(x2, t0), one)
  let u2 = vxor(x1, x7)
  let u3 = vxor(vxor(vxor(x3, x5), x6), x7)
  let u4 = vxor(x5, t1)
  let u5 = vxor(vxor(x0, x1), x6)
  let u6 = vxor(t1, one)
  let u7 = vxor(x2, one)

  let s0 = vxor(u4, u0)
  let s1 = vxor(u5, u1)
  let s2 = vxor(u6, u2)
  let s3 = vxor(u7, u3)
  let sq0 = s3
  let sq1 = s2
  let sq2 = vxor(vxor(s0, s1), s3)
  let sq3 = vxor(s1, s2)

  let uh_s1 = vxor(u7, u5)
  let uh_s0 = vxor(u6, u4)
  let ul_s1 = vxor(u3, u1)
  let ul_s0 = vxor(u2, u0)

  let mt_ab = vand(vxor(uh_s1, uh_s0), vxor(ul_s1, ul_s0))
  let mt_p1 = vand(uh_s1, ul_s1)
  let mt_p0 = vand(uh_s0, ul_s0)
  let mt1 = vxor(mt_p0, mt_ab)
  let mt0 = vxor(mt_p1, mt_p0)
  let mh_ab = vand(vxor(u7, u6), vxor(u3, u2))
  let m3 = vxor(vxor(vand(u7, u3), mh_ab), mt1)
  let m2 = vxor(vxor(vand(u6, u2), mh_ab), mt0)
  let ml_ab = vand(vxor(u5, u4), vxor(u1, u0))
  let m1 = vxor(vxor(vand(u5, u1), ml_ab), mt1)
  let m0 = vxor(vxor(vand(u4, u0), ml_ab), mt0)

  let d0 = vxor(sq0, m0)
  let d1 = vxor(sq1, m1)
  let d2 = vxor(sq2, m2)
  let d3 = vxor(sq3, m3)
  let ds1 = vxor(d3, d1)
  let ds0 = vxor(d2, d0)
  let dp_ab = vand(vxor(d3, d2), vxor(d1, d0))
  let c1 = vxor(vxor(ds1, vand(d3, d1)), dp_ab)
  let c0 = vxor(vxor(vxor(ds1, ds0), vand(d2, d0)), dp_ab)
  let ci_s = vxor(c0, c1)
  let dh_ab = vand(vxor(d1, d0), ci_s)
  let di3 = vxor(vand(d1, c0), dh_ab)
  let di2 = vxor(vand(d0, c1), dh_ab)
  let dl_ab = vand(vxor(d3, d2), ci_s)
  let di1 = vxor(vand(d3, c0), dl_ab)
  let di0 = vxor(vand(d2, c1), dl_ab)

  let di_s1 = vxor(di3, di1)
  let di_s0 = vxor(di2, di0)
  let di_s01 = vxor(di_s1, di_s0)
  let di_hi_s = vxor(di3, di2)
  let di_lo_s = vxor(di1, di0)

  let vht_ab = vand(vxor(ul_s1, ul_s0), di_s01)
  let vht_p1 = vand(ul_s1, di_s1)
  let vht_p0 = vand(ul_s0, di_s0)
  let vht1 = vxor(vht_p0, vht_ab)
  let vht0 = vxor(vht_p1, vht_p0)
  let vhh_ab = vand(vxor(u3, u2), di_hi_s)
  let v7 = vxor(vxor(vand(u3, di3), vhh_ab), vht1)
  let v6 = vxor(vxor(vand(u2, di2), vhh_ab), vht0)
  let vhl_ab = vand(vxor(u1, u0), di_lo_s)
  let v5 = vxor(vxor(vand(u1, di1), vhl_ab), vht1)
  let v4 = vxor(vxor(vand(u0, di0), vhl_ab), vht0)

  let vlt_ab = vand(vxor(uh_s1, uh_s0), di_s01)
  let vlt_p1 = vand(uh_s1, di_s1)
  let vlt_p0 = vand(uh_s0, di_s0)
  let vlt1 = vxor(vlt_p0, vlt_ab)
  let vlt0 = vxor(vlt_p1, vlt_p0)
  let vlh_ab = vand(vxor(u7, u6), di_hi_s)
  let v3 = vxor(vxor(vand(u7, di3), vlh_ab), vlt1)
  let v2 = vxor(vxor(vand(u6, di2), vlh_ab), vlt0)
  let vll_ab = vand(vxor(u5, u4), di_lo_s)
  let v1 = vxor(vxor(vand(u5, di1), vll_ab), vlt1)
  let v0 = vxor(vxor(vand(u4, di0), vll_ab), vlt0)

  let o0 = vxor(v4, v5)
  let o1 = vxor(v0, o0)
  let o2 = vxor(v1, v3)
  let o3 = vxor(v6, o1)
  let o4 = vxor(o1, o2)
  let y0 = vxor(v6, one)
  let y1 = vxor(vxor(vxor(v2, v4), v6), one)
  let y2 = o3
  let y3 = vxor(vxor(v7, o0), o2)
  let y4 = vxor(vxor(vxor(v1, v7), o3), one)
  let y5 = vxor(v2, o4)
  let y6 = vxor(v1, one)
  let y7 = vxor(o4, one)

  vor(
    vor(
      vor(
        vor(
          vor(vor(vor(y0, vshl(y1, 1)), vshl(y2, 2)), vshl(y3, 3)),
          vshl(y4, 4),
        ),
        vshl(y5, 5),
      ),
      vshl(y6, 6),
    ),
    vshl(y7, 7),
  )
}

///|
#cfg(target="native")
fn t_enc_v128(x : V128) -> V128 {
  let b = tau_v128(x)
  vxor(
    vxor(vxor(b, vrotl32(b, 2)), vxor(vrotl32(b, 10), vrotl32(b, 18))),
    vrotl32(b, 24),
  )
}

///|
#cfg(target="native")
fn load_v128_4blocks(
  buf : FixedArray[Byte],
  base : Int32,
  word_off : Int32,
) -> V128 {
  @simd.i32x4_const(
    read_be32_arr(buf, base + word_off),
    read_be32_arr(buf, base + 16 + word_off),
    read_be32_arr(buf, base + 32 + word_off),
    read_be32_arr(buf, base + 48 + word_off),
  )
}

///|
#cfg(target="native")
fn store_v128_4blocks(
  buf : FixedArray[Byte],
  base : Int32,
  word_off : Int32,
  v : V128,
) -> Unit {
  write_be32_arr(buf, base + word_off, @simd.i32x4_extract_lane(v, 0))
  write_be32_arr(buf, base + 16 + word_off, @simd.i32x4_extract_lane(v, 1))
  write_be32_arr(buf, base + 32 + word_off, @simd.i32x4_extract_lane(v, 2))
  write_be32_arr(buf, base + 48 + word_off, @simd.i32x4_extract_lane(v, 3))
}

///|
/// Encrypts or decrypts `nblocks` contiguous 16-byte blocks in place using
/// 4-lane V128 bit-slicing. `nblocks` must be a positive multiple of 4.
#cfg(target="native")
fn crypt_blocks_v128(
  rk : FixedArray[UInt32],
  buf : FixedArray[Byte],
  off : Int32,
  nblocks : Int32,
  decrypt : Bool,
) -> Unit {
  let ngroups = nblocks / 4
  let zero = @simd.i32x4_splat(0U)
  let x0 = FixedArray::make(ngroups, zero)
  let x1 = FixedArray::make(ngroups, zero)
  let x2 = FixedArray::make(ngroups, zero)
  let x3 = FixedArray::make(ngroups, zero)
  for g = 0; g < ngroups; g = g + 1 {
    let base = off + g * 64
    x0[g] = load_v128_4blocks(buf, base, 0)
    x1[g] = load_v128_4blocks(buf, base, 4)
    x2[g] = load_v128_4blocks(buf, base, 8)
    x3[g] = load_v128_4blocks(buf, base, 12)
  }
  for i = 0; i < 32; i = i + 1 {
    let rki = if decrypt { rk[31 - i] } else { rk[i] }
    let rkv = @simd.i32x4_splat(rki)
    for g = 0; g < ngroups; g = g + 1 {
      let t = vxor(vxor(vxor(x1[g], x2[g]), x3[g]), rkv)
      let x4 = vxor(x0[g], t_enc_v128(t))
      x0[g] = x1[g]
      x1[g] = x2[g]
      x2[g] = x3[g]
      x3[g] = x4
    }
  }
  for g = 0; g < ngroups; g = g + 1 {
    let base = off + g * 64
    store_v128_4blocks(buf, base, 0, x3[g])
    store_v128_4blocks(buf, base, 4, x2[g])
    store_v128_4blocks(buf, base, 8, x1[g])
    store_v128_4blocks(buf, base, 12, x0[g])
  }
}

///|
#cfg(target="native")
fn Sm4Key::encrypt_blocks_inplace(
  self : Sm4Key,
  buf : FixedArray[Byte],
  off : Int32,
  nblocks : Int32,
) -> Unit {
  let mut done = 0
  while done + 16 <= nblocks {
    crypt_blocks_v128(self.rk, buf, off + done * 16, 16, false)
    done = done + 16
  }
  while done + 8 <= nblocks {
    crypt_blocks_v128(self.rk, buf, off + done * 16, 8, false)
    done = done + 8
  }
  while done + 4 <= nblocks {
    crypt_blocks_v128(self.rk, buf, off + done * 16, 4, false)
    done = done + 4
  }
  while done < nblocks {
    self.encrypt_block_inplace(buf, off + done * 16)
    done = done + 1
  }
}

///|
#cfg(target="native")
fn Sm4Key::decrypt_blocks_inplace(
  self : Sm4Key,
  buf : FixedArray[Byte],
  off : Int32,
  nblocks : Int32,
) -> Unit {
  let mut done = 0
  while done + 16 <= nblocks {
    crypt_blocks_v128(self.rk, buf, off + done * 16, 16, true)
    done = done + 16
  }
  while done + 8 <= nblocks {
    crypt_blocks_v128(self.rk, buf, off + done * 16, 8, true)
    done = done + 8
  }
  while done + 4 <= nblocks {
    crypt_blocks_v128(self.rk, buf, off + done * 16, 4, true)
    done = done + 4
  }
  while done < nblocks {
    self.decrypt_block_inplace(buf, off + done * 16)
    done = done + 1
  }
}

///|
/// Lane mask for two 32-bit words packed in a `UInt64` (bit 0 of each byte).
#cfg(not(target="native"))
const ONE8_2 : UInt64 = 0x0101010101010101UL

///|
/// Zero-table constant-time SM4 S-box τ evaluated on two 32-bit words packed
/// in a `UInt64` (low and high 32-bit lanes). Mirrors the scalar `tau` circuit.
#cfg(not(target="native"))
fn tau64(a : UInt64) -> UInt64 {
  let x0 = a & ONE8_2
  let x1 = (a >> 1) & ONE8_2
  let x2 = (a >> 2) & ONE8_2
  let x3 = (a >> 3) & ONE8_2
  let x4 = (a >> 4) & ONE8_2
  let x5 = (a >> 5) & ONE8_2
  let x6 = (a >> 6) & ONE8_2
  let x7 = (a >> 7) & ONE8_2

  let t0 = x4 ^ x6
  let t1 = x0 ^ t0
  let u0 = x1 ^ x2 ^ x5
  let u1 = x2 ^ t0 ^ ONE8_2
  let u2 = x1 ^ x7
  let u3 = x3 ^ x5 ^ x6 ^ x7
  let u4 = x5 ^ t1
  let u5 = x0 ^ x1 ^ x6
  let u6 = t1 ^ ONE8_2
  let u7 = x2 ^ ONE8_2

  let s0 = u4 ^ u0
  let s1 = u5 ^ u1
  let s2 = u6 ^ u2
  let s3 = u7 ^ u3
  let sq0 = s3
  let sq1 = s2
  let sq2 = s0 ^ s1 ^ s3
  let sq3 = s1 ^ s2

  let uh_s1 = u7 ^ u5
  let uh_s0 = u6 ^ u4
  let ul_s1 = u3 ^ u1
  let ul_s0 = u2 ^ u0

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

  let d0 = sq0 ^ m0
  let d1 = sq1 ^ m1
  let d2 = sq2 ^ m2
  let d3 = sq3 ^ m3
  let ds1 = d3 ^ d1
  let ds0 = d2 ^ d0
  let dp_ab = (d3 ^ d2) & (d1 ^ d0)
  let c1 = ds1 ^ (d3 & d1) ^ dp_ab
  let c0 = ds1 ^ ds0 ^ (d2 & d0) ^ dp_ab
  let ci_s = c0 ^ c1
  let dh_ab = (d1 ^ d0) & ci_s
  let di3 = (d1 & c0) ^ dh_ab
  let di2 = (d0 & c1) ^ dh_ab
  let dl_ab = (d3 ^ d2) & ci_s
  let di1 = (d3 & c0) ^ dl_ab
  let di0 = (d2 & c1) ^ dl_ab

  let di_s1 = di3 ^ di1
  let di_s0 = di2 ^ di0
  let di_s01 = di_s1 ^ di_s0
  let di_hi_s = di3 ^ di2
  let di_lo_s = di1 ^ di0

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

  let o0 = v4 ^ v5
  let o1 = v0 ^ o0
  let o2 = v1 ^ v3
  let o3 = v6 ^ o1
  let o4 = o1 ^ o2
  let y0 = v6 ^ ONE8_2
  let y1 = v2 ^ v4 ^ v6 ^ ONE8_2
  let y2 = o3
  let y3 = v7 ^ o0 ^ o2
  let y4 = v1 ^ v7 ^ o3 ^ ONE8_2
  let y5 = v2 ^ o4
  let y6 = v1 ^ ONE8_2
  let y7 = o4 ^ ONE8_2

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
#cfg(not(target="native"))
fn rotl32x2(x : UInt64, n : Int32) -> UInt64 {
  let m = (0xFFFFFFFFUL << n) & 0xFFFFFFFFUL
  let mask_hi = m | (m << 32)
  let low = (1UL << n) - 1UL
  let mask_lo = low | (low << 32)
  ((x << n) & mask_hi) | ((x >> (32 - n)) & mask_lo)
}

///|
#cfg(not(target="native"))
fn t_enc64(x : UInt64) -> UInt64 {
  let b = tau64(x)
  b ^ rotl32x2(b, 2) ^ rotl32x2(b, 10) ^ rotl32x2(b, 18) ^ rotl32x2(b, 24)
}

///|
#cfg(not(target="native"))
fn load_u64_2blocks(
  buf : FixedArray[Byte],
  base : Int32,
  word_off : Int32,
) -> UInt64 {
  read_be32_arr(buf, base + word_off).to_uint64() |
  (read_be32_arr(buf, base + 16 + word_off).to_uint64() << 32)
}

///|
#cfg(not(target="native"))
fn store_u64_2blocks(
  buf : FixedArray[Byte],
  base : Int32,
  word_off : Int32,
  v : UInt64,
) -> Unit {
  write_be32_arr(buf, base + word_off, (v & 0xFFFFFFFFUL).to_uint())
  write_be32_arr(buf, base + 16 + word_off, (v >> 32).to_uint())
}

///|
/// Encrypts or decrypts `nblocks` contiguous 16-byte blocks in place using
/// two 32-bit SWAR lanes per `UInt64`. `nblocks` must be a positive even
/// number.
#cfg(not(target="native"))
fn crypt_blocks_swar64(
  rk : FixedArray[UInt32],
  buf : FixedArray[Byte],
  off : Int32,
  nblocks : Int32,
  decrypt : Bool,
) -> Unit {
  let npairs = nblocks / 2
  let x0 = FixedArray::make(npairs, 0UL)
  let x1 = FixedArray::make(npairs, 0UL)
  let x2 = FixedArray::make(npairs, 0UL)
  let x3 = FixedArray::make(npairs, 0UL)
  for p = 0; p < npairs; p = p + 1 {
    let base = off + p * 32
    x0[p] = load_u64_2blocks(buf, base, 0)
    x1[p] = load_u64_2blocks(buf, base, 4)
    x2[p] = load_u64_2blocks(buf, base, 8)
    x3[p] = load_u64_2blocks(buf, base, 12)
  }
  for i = 0; i < 32; i = i + 1 {
    let rki = if decrypt { rk[31 - i] } else { rk[i] }
    let rk64 = rki.to_uint64() | (rki.to_uint64() << 32)
    for p = 0; p < npairs; p = p + 1 {
      let t = x1[p] ^ x2[p] ^ x3[p] ^ rk64
      let x4 = x0[p] ^ t_enc64(t)
      x0[p] = x1[p]
      x1[p] = x2[p]
      x2[p] = x3[p]
      x3[p] = x4
    }
  }
  for p = 0; p < npairs; p = p + 1 {
    let base = off + p * 32
    store_u64_2blocks(buf, base, 0, x3[p])
    store_u64_2blocks(buf, base, 4, x2[p])
    store_u64_2blocks(buf, base, 8, x1[p])
    store_u64_2blocks(buf, base, 12, x0[p])
  }
}

///|
#cfg(not(target="native"))
fn Sm4Key::encrypt_blocks_inplace(
  self : Sm4Key,
  buf : FixedArray[Byte],
  off : Int32,
  nblocks : Int32,
) -> Unit {
  let mut done = 0
  while done + 16 <= nblocks {
    crypt_blocks_swar64(self.rk, buf, off + done * 16, 16, false)
    done = done + 16
  }
  while done + 8 <= nblocks {
    crypt_blocks_swar64(self.rk, buf, off + done * 16, 8, false)
    done = done + 8
  }
  while done + 4 <= nblocks {
    crypt_blocks_swar64(self.rk, buf, off + done * 16, 4, false)
    done = done + 4
  }
  while done + 2 <= nblocks {
    crypt_blocks_swar64(self.rk, buf, off + done * 16, 2, false)
    done = done + 2
  }
  while done < nblocks {
    self.encrypt_block_inplace(buf, off + done * 16)
    done = done + 1
  }
}

///|
#cfg(not(target="native"))
fn Sm4Key::decrypt_blocks_inplace(
  self : Sm4Key,
  buf : FixedArray[Byte],
  off : Int32,
  nblocks : Int32,
) -> Unit {
  let mut done = 0
  while done + 16 <= nblocks {
    crypt_blocks_swar64(self.rk, buf, off + done * 16, 16, true)
    done = done + 16
  }
  while done + 8 <= nblocks {
    crypt_blocks_swar64(self.rk, buf, off + done * 16, 8, true)
    done = done + 8
  }
  while done + 4 <= nblocks {
    crypt_blocks_swar64(self.rk, buf, off + done * 16, 4, true)
    done = done + 4
  }
  while done + 2 <= nblocks {
    crypt_blocks_swar64(self.rk, buf, off + done * 16, 2, true)
    done = done + 2
  }
  while done < nblocks {
    self.decrypt_block_inplace(buf, off + done * 16)
    done = done + 1
  }
}
