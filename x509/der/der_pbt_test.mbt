///|
/// Property-based and deterministic boundary tests for Strict ASN.1 DER
/// length decoding (ITU-T X.690 §8.1.3) and canonical length encoding.

///|
fn der_err_name(e : @der.DerError) -> String {
  match e {
    @der.DerError::UnexpectedEof => "UnexpectedEof"
    @der.DerError::InvalidTag(tag) => "InvalidTag:" + tag.to_int().to_string()
    @der.DerError::NonCanonicalLength => "NonCanonicalLength"
    @der.DerError::IndefiniteLengthNotAllowed => "IndefiniteLengthNotAllowed"
    @der.DerError::LengthOverflow => "LengthOverflow"
    @der.DerError::TrailingData => "TrailingData"
    @der.DerError::InvalidInteger => "InvalidInteger"
    @der.DerError::InvalidBitString => "InvalidBitString"
    @der.DerError::InvalidOid => "InvalidOid"
    @der.DerError::InvalidPem(msg) => "InvalidPem:" + msg
  }
}

///|
fn ref_parse_tlv_header(
  data : BytesView,
) -> Result[(Byte, Int32, Int32), String] {
  if data.length() == 0 {
    return Err("UnexpectedEof")
  }
  let tag = data[0]
  if tag == b'\x00' || (tag.to_int() & 0x1f) == 0x1f {
    return Err("InvalidTag:" + tag.to_int().to_string())
  }
  if data.length() < 2 {
    return Err("UnexpectedEof")
  }
  let first = data[1].to_int()
  let mut cur = 2
  let content_len = if first < 0x80 {
    first
  } else if first == 0x80 {
    return Err("IndefiniteLengthNotAllowed")
  } else {
    let n = first & 0x7f
    if n > 4 {
      return Err("LengthOverflow")
    }
    if n > data.length() - cur {
      return Err("UnexpectedEof")
    }
    if data[cur] == b'\x00' {
      return Err("NonCanonicalLength")
    }
    let mut acc : Int64 = 0L
    for i = 0; i < n; i = i + 1 {
      acc = (acc << 8) | data[cur + i].to_int().to_int64()
    }
    if acc > 0x7FFF_FFFFL {
      return Err("LengthOverflow")
    }
    let parsed = acc.to_int()
    if parsed < 128 {
      return Err("NonCanonicalLength")
    }
    cur = cur + n
    parsed
  }
  if content_len > data.length() - cur {
    return Err("UnexpectedEof")
  }
  Ok((tag, content_len, cur))
}

///|
fn actual_parse_tlv_header(
  data : BytesView,
) -> Result[(Byte, Int32, Int32), String] {
  let r = @der.DerReader::new(data)
  try {
    let (tag, content, full) = r.read_tlv_with_raw()
    Ok((tag, content.length(), full.length()))
  } catch {
    e => Err(der_err_name(e))
  }
}

///|
test "PBT: strict DER TLV length decoder matches reference on arbitrary bytes" {
  @quickcheck.check(
    (data : Bytes) => {
      let actual = actual_parse_tlv_header(data[:])
      let expected = ref_parse_tlv_header(data[:])
      match (actual, expected) {
        (Ok((t1, l1, f1)), Ok((t2, l2, h2))) =>
          t1 == t2 && l1 == l2 && f1 == h2 + l2
        (Err(e1), Err(e2)) => e1 == e2
        _ => false
      }
    },
    count=500,
    max_size=256,
    seed=20261224,
  )
}

///|
test "PBT: DER writer emits canonical length and reader round-trips arbitrary content" {
  @quickcheck.check(
    (content : Bytes) => {
      let w = @der.DerWriter::new()
      w.write_tlv(b'\x04', content[:])
      let der = w.to_bytes()
      let n = content.length()
      let header_len = if n < 128 {
        2
      } else if n <= 255 {
        3
      } else if n <= 65535 {
        4
      } else {
        5
      }
      if der.length() != header_len + n {
        return false
      }
      let r = @der.DerReader::new(der[:])
      let (tag, out, full) = r.read_tlv_with_raw()
      tag == b'\x04' &&
      out.to_owned() == content &&
      full.length() == der.length() &&
      r.is_empty()
    },
    count=300,
    max_size=1024,
    seed=20261225,
  )
}

///|
test "DER length decoder exhaustive first length octet 0x00..0xFF" {
  for b = 0; b < 256; b = b + 1 {
    let buf = FixedArray::make(302, b'\x00')
    buf[0] = b'\x04'
    buf[1] = b.to_byte()
    let data = Bytes::from_array(buf)
    let actual = actual_parse_tlv_header(data[:])
    let expected = ref_parse_tlv_header(data[:])
    match (actual, expected) {
      (Ok((t1, l1, f1)), Ok((t2, l2, h2))) => {
        assert_eq(t1, t2)
        assert_eq(l1, l2)
        assert_eq(f1, h2 + l2)
      }
      (Err(e1), Err(e2)) => assert_eq(e1, e2)
      _ => fail("exhaustive length octet mismatch at " + b.to_string())
    }
  }
}

///|
test "DER length boundary headers: 1/2/3/4-octet canonical, overflow, and truncation" {
  // Canonical 1-octet long form for length 128.
  let body128 = Bytes::make(128, b'\x5a')
  let hdr128 = FixedArray::make(3 + 128, b'\x00')
  hdr128[0] = b'\x04'
  hdr128[1] = b'\x81'
  hdr128[2] = b'\x80'
  for i = 0; i < 128; i = i + 1 {
    hdr128[3 + i] = body128[i]
  }
  let r128 = @der.DerReader::new(Bytes::from_array(hdr128)[:])
  let (_, c128) = r128.read_tlv()
  assert_eq(c128.length(), 128)
  assert_true(r128.is_empty())

  // Canonical 2-octet long form for length 256.
  let hdr256 = FixedArray::make(4 + 256, b'\x00')
  hdr256[0] = b'\x04'
  hdr256[1] = b'\x82'
  hdr256[2] = b'\x01'
  hdr256[3] = b'\x00'
  let r256 = @der.DerReader::new(Bytes::from_array(hdr256)[:])
  let (_, c256) = r256.read_tlv()
  assert_eq(c256.length(), 256)

  // Non-canonical leading zero in 2/3/4-octet forms.
  for
    bad in [
      b"\x04\x82\x00\x80", b"\x04\x84\x00\x01\x00\x00", b"\x04\x83\x00\xff\xff",
    ] {
    let r = @der.DerReader::new(bad[:])
    let err = try {
      ignore(r.read_tlv())
      None
    } catch {
      e => Some(der_err_name(e))
    }
    assert_eq(err, Some("NonCanonicalLength"))
  }

  // 5 length octets and 0x80000000 length overflow.
  for
    bad in [
      b"\x04\x85\x01\x00\x00\x00\x00", b"\x04\x84\x80\x00\x00\x00", b"\x04\x84\xff\xff\xff\xff",
    ] {
    let r = @der.DerReader::new(bad[:])
    let err = try {
      ignore(r.read_tlv())
      None
    } catch {
      e => Some(der_err_name(e))
    }
    assert_eq(err, Some("LengthOverflow"))
  }

  // Valid 3/4-octet headers with absent content must report UnexpectedEof.
  for hdr in [b"\x04\x83\xff\xff\xff", b"\x04\x84\x7f\xff\xff\xff"] {
    let r = @der.DerReader::new(hdr[:])
    let err = try {
      ignore(r.read_tlv())
      None
    } catch {
      e => Some(der_err_name(e))
    }
    assert_eq(err, Some("UnexpectedEof"))
  }
}

///|
test "DER 3-octet and 4-octet canonical length encoding and round-trip" {
  // 3-octet length: 65536 bytes -> 0x83 0x01 0x00 0x00.
  let content3 = Bytes::make(65536, b'\x5a')
  let w3 = @der.DerWriter::new()
  w3.write_tlv(b'\x04', content3[:])
  let der3 = w3.to_bytes()
  assert_eq(der3.length(), 5 + 65536)
  assert_eq(der3[0:5].to_owned(), b"\x04\x83\x01\x00\x00")
  let r3 = @der.DerReader::new(der3[:])
  let (tag3, out3, full3) = r3.read_tlv_with_raw()
  assert_eq(tag3, b'\x04')
  assert_eq(out3.length(), 65536)
  assert_eq(full3.length(), der3.length())
  assert_true(r3.is_empty())

  // 4-octet length: 16 MiB + 1 bytes -> 0x84 0x01 0x00 0x00 0x01.
  let content4 = Bytes::make(0x01000000 + 1, b'\xa5')
  let w4 = @der.DerWriter::new()
  w4.write_tlv(b'\x04', content4[:])
  let der4 = w4.to_bytes()
  assert_eq(der4.length(), 6 + content4.length())
  assert_eq(der4[0:6].to_owned(), b"\x04\x84\x01\x00\x00\x01")
  let r4 = @der.DerReader::new(der4[:])
  let (tag4, out4, full4) = r4.read_tlv_with_raw()
  assert_eq(tag4, b'\x04')
  assert_eq(out4.length(), content4.length())
  assert_eq(full4.length(), der4.length())
  assert_true(r4.is_empty())
}
