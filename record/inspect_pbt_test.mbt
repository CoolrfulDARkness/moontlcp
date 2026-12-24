///|
/// Property-based and deterministic boundary tests for stateless TLCP/TLS
/// wire record inspection (`inspect_record` / `inspect_record_stream`).

///|
fn record_err_name(e : @record.RecordError) -> String {
  match e {
    @record.RecordError::Incomplete => "Incomplete"
    @record.RecordError::InvalidContentType(b) =>
      "InvalidContentType:" + b.to_int().to_string()
    @record.RecordError::UnsupportedVersion(a, b) =>
      "UnsupportedVersion:" +
      a.to_int().to_string() +
      "," +
      b.to_int().to_string()
    @record.RecordError::RecordOverflow(n) => "RecordOverflow:" + n.to_string()
    @record.RecordError::BadRecordMac => "BadRecordMac"
    @record.RecordError::SequenceOverflow => "SequenceOverflow"
    @record.RecordError::CryptoError(msg) => "CryptoError:" + msg
  }
}

///|
fn ref_inspect_at(
  data : BytesView,
  base : Int32,
) -> Result[(Byte, Byte, Byte, Int32, Int32), String] {
  let remaining = data.length() - base
  if remaining < @record.RECORD_HEADER_LEN {
    return Err("Incomplete")
  }
  let ct = data[base]
  if ct < b'\x14' || ct > b'\x17' {
    return Err("InvalidContentType:" + ct.to_int().to_string())
  }
  let maj = data[base + 1]
  let min = data[base + 2]
  let plen = (data[base + 3].to_int() << 8) | data[base + 4].to_int()
  if plen > @record.MAX_CIPHERTEXT_LEN {
    return Err("RecordOverflow:" + plen.to_string())
  }
  let total = @record.RECORD_HEADER_LEN + plen
  if remaining < total {
    return Err("Incomplete")
  }
  Ok((ct, maj, min, plen, total))
}

///|
fn actual_inspect_at(
  data : BytesView,
  base : Int32,
) -> Result[(Byte, Byte, Byte, Int32, Int32), String] {
  try {
    let v = @record.inspect_record(data[base:])
    Ok(
      (
        v.content_type,
        v.version_major,
        v.version_minor,
        v.payload_len,
        v.total_wire_len,
      ),
    )
  } catch {
    e => Err(record_err_name(e))
  }
}

///|
test "PBT: inspect_record matches reference parser on arbitrary bytes" {
  @quickcheck.check(
    (data : Bytes) => {
      let actual = actual_inspect_at(data[:], 0)
      let expected = ref_inspect_at(data[:], 0)
      match (actual, expected) {
        (Ok((c1, ma1, mi1, l1, t1)), Ok((c2, ma2, mi2, l2, t2))) =>
          c1 == c2 &&
          ma1 == ma2 &&
          mi1 == mi2 &&
          l1 == l2 &&
          t1 == t2 &&
          t1 == @record.RECORD_HEADER_LEN + l1
        (Err(e1), Err(e2)) => e1 == e2
        _ => false
      }
    },
    count=500,
    max_size=2048,
    seed=20261227,
  )
}

///|
test "PBT: inspect_record_stream matches reference walk on arbitrary bytes" {
  @quickcheck.check(
    (data : Bytes) => {
      let actual : Result[
        Array[(Byte, Byte, Byte, Int32, Int32, Int32)],
        String,
      ] = try {
        let views = @record.inspect_record_stream(data[:])
        let out : Array[(Byte, Byte, Byte, Int32, Int32, Int32)] = []
        for i = 0; i < views.length(); i = i + 1 {
          let v = views[i]
          out.push(
            (
              v.content_type,
              v.version_major,
              v.version_minor,
              v.payload_len,
              v.total_wire_len,
              v.payload_offset,
            ),
          )
        }
        Ok(out)
      } catch {
        e => Err(record_err_name(e))
      }
      let expected : Result[
        Array[(Byte, Byte, Byte, Int32, Int32, Int32)],
        String,
      ] = {
        let out : Array[(Byte, Byte, Byte, Int32, Int32, Int32)] = []
        let mut off = 0
        let mut err : String? = None
        while off < data.length() && err is None {
          match ref_inspect_at(data[:], off) {
            Ok((ct, maj, min, plen, total)) =>
              if out.length() >= @record.MAX_INSPECT_RECORDS {
                err = Some("RecordOverflow:" + (out.length() + 1).to_string())
              } else {
                out.push(
                  (ct, maj, min, plen, total, off + @record.RECORD_HEADER_LEN),
                )
                off = off + total
              }
            Err(e) => err = Some(e)
          }
        }
        match err {
          Some(e) => Err(e)
          None => Ok(out)
        }
      }
      match (actual, expected) {
        (Ok(a), Ok(b)) =>
          if a.length() != b.length() {
            false
          } else {
            let mut ok = true
            for i = 0; i < a.length(); i = i + 1 {
              if a[i] != b[i] {
                ok = false
              }
            }
            ok
          }
        (Err(e1), Err(e2)) => e1 == e2
        _ => false
      }
    },
    count=300,
    max_size=1024,
    seed=20261228,
  )
}

///|
test "inspect_record_stream MAX_INSPECT_RECORDS boundary (1024 ok, 1025 overflow)" {
  let empty_rec = b"\x17\x01\x01\x00\x00"
  let ok_buf = FixedArray::make(
    empty_rec.length() * @record.MAX_INSPECT_RECORDS,
    b'\x00',
  )
  for i = 0; i < @record.MAX_INSPECT_RECORDS; i = i + 1 {
    for j = 0; j < empty_rec.length(); j = j + 1 {
      ok_buf[i * empty_rec.length() + j] = empty_rec[j]
    }
  }
  let views = @record.inspect_record_stream(Bytes::from_array(ok_buf)[:])
  assert_eq(views.length(), @record.MAX_INSPECT_RECORDS)
  assert_eq(views[0].payload_offset, 5)
  assert_eq(
    views[@record.MAX_INSPECT_RECORDS - 1].payload_offset,
    5 * (@record.MAX_INSPECT_RECORDS - 1) + 5,
  )

  let over_buf = FixedArray::make(
    empty_rec.length() * (@record.MAX_INSPECT_RECORDS + 1),
    b'\x00',
  )
  for i = 0; i < @record.MAX_INSPECT_RECORDS + 1; i = i + 1 {
    for j = 0; j < empty_rec.length(); j = j + 1 {
      over_buf[i * empty_rec.length() + j] = empty_rec[j]
    }
  }
  let err = try {
    ignore(@record.inspect_record_stream(Bytes::from_array(over_buf)[:]))
    None
  } catch {
    e => Some(e)
  }
  assert_true(
    err is Some(@record.RecordError::RecordOverflow(n)) &&
    n == @record.MAX_INSPECT_RECORDS + 1,
  )
}

///|
test "inspect_record_stream 1024 complete records + truncated tail reports Incomplete" {
  let empty_rec = b"\x17\x01\x01\x00\x00"
  let base = FixedArray::make(
    empty_rec.length() * @record.MAX_INSPECT_RECORDS,
    b'\x00',
  )
  for i = 0; i < @record.MAX_INSPECT_RECORDS; i = i + 1 {
    for j = 0; j < empty_rec.length(); j = j + 1 {
      base[i * empty_rec.length() + j] = empty_rec[j]
    }
  }
  let base_bytes = Bytes::from_array(base)
  // 1-byte truncated trailing record header.
  let tail1 = FixedArray::make(base_bytes.length() + 1, b'\x00')
  for i = 0; i < base_bytes.length(); i = i + 1 {
    tail1[i] = base_bytes[i]
  }
  tail1[base_bytes.length()] = b'\x17'
  let err1 = try {
    ignore(@record.inspect_record_stream(Bytes::from_array(tail1)[:]))
    None
  } catch {
    e => Some(e)
  }
  assert_true(err1 is Some(@record.RecordError::Incomplete))
  // 4-byte truncated trailing record header.
  let tail4 = FixedArray::make(base_bytes.length() + 4, b'\x00')
  for i = 0; i < base_bytes.length(); i = i + 1 {
    tail4[i] = base_bytes[i]
  }
  tail4[base_bytes.length()] = b'\x17'
  tail4[base_bytes.length() + 1] = b'\x01'
  tail4[base_bytes.length() + 2] = b'\x01'
  tail4[base_bytes.length() + 3] = b'\x00'
  let err4 = try {
    ignore(@record.inspect_record_stream(Bytes::from_array(tail4)[:]))
    None
  } catch {
    e => Some(e)
  }
  assert_true(err4 is Some(@record.RecordError::Incomplete))
  // 5-byte header advertising a 1-byte payload, but payload is missing.
  let tail_hdr = FixedArray::make(base_bytes.length() + 5, b'\x00')
  for i = 0; i < base_bytes.length(); i = i + 1 {
    tail_hdr[i] = base_bytes[i]
  }
  tail_hdr[base_bytes.length()] = b'\x17'
  tail_hdr[base_bytes.length() + 1] = b'\x01'
  tail_hdr[base_bytes.length() + 2] = b'\x01'
  tail_hdr[base_bytes.length() + 3] = b'\x00'
  tail_hdr[base_bytes.length() + 4] = b'\x01'
  let err_hdr = try {
    ignore(@record.inspect_record_stream(Bytes::from_array(tail_hdr)[:]))
    None
  } catch {
    e => Some(e)
  }
  assert_true(err_hdr is Some(@record.RecordError::Incomplete))
}

///|
test "inspect_record MAX_CIPHERTEXT_LEN and truncation boundaries" {
  let max_payload = Bytes::make(@record.MAX_CIPHERTEXT_LEN, b'\x5a')
  let max_wire = @record.encode_record({
    content_type: @record.ApplicationData,
    version_major: @record.TLCP_VERSION_MAJOR,
    version_minor: @record.TLCP_VERSION_MINOR,
    payload: max_payload,
  })
  let view = @record.inspect_record(max_wire[:])
  assert_eq(view.payload_len, @record.MAX_CIPHERTEXT_LEN)
  assert_eq(view.total_wire_len, 5 + @record.MAX_CIPHERTEXT_LEN)
  assert_true(view.is_tlcp_1_1)

  // One byte short of the full payload must be Incomplete.
  let err = try {
    ignore(@record.inspect_record(max_wire[:max_wire.length() - 1]))
    None
  } catch {
    e => Some(e)
  }
  assert_true(err is Some(@record.RecordError::Incomplete))

  // Header advertising MAX_CIPHERTEXT_LEN + 1 must be RecordOverflow.
  let bad_hdr = b"\x17\x01\x01\x48\x01"
  let err2 = try {
    ignore(@record.inspect_record(bad_hdr[:]))
    None
  } catch {
    e => Some(e)
  }
  assert_true(
    err2 is Some(@record.RecordError::RecordOverflow(n)) &&
    n == @record.MAX_CIPHERTEXT_LEN + 1,
  )
}
