///|
/// Property-based and deterministic boundary tests for TLCP 1.1 16KB
/// plaintext fragmentation, record framing, and reassembly.

///|
fn verify_fragmentation(ct : @record.ContentType, data : Bytes) -> Bool {
  let frags = @record.fragment_plaintext(ct, data)
  let expected_count = if data.length() == 0 {
    1
  } else {
    (data.length() + @record.MAX_PLAINTEXT_LEN - 1) / @record.MAX_PLAINTEXT_LEN
  }
  if frags.length() != expected_count {
    return false
  }
  let mut off = 0
  for i = 0; i < frags.length(); i = i + 1 {
    let f = frags[i]
    let plen = f.payload.length()
    if f.content_type != ct {
      return false
    }
    if f.version_major != @record.TLCP_VERSION_MAJOR ||
      f.version_minor != @record.TLCP_VERSION_MINOR {
      return false
    }
    if plen > @record.MAX_PLAINTEXT_LEN {
      return false
    }
    if i < frags.length() - 1 && plen != @record.MAX_PLAINTEXT_LEN {
      return false
    }
    if off + plen > data.length() {
      return false
    }
    for j = 0; j < plen; j = j + 1 {
      if f.payload[j] != data[off + j] {
        return false
      }
    }
    off = off + plen
    let wire = @record.encode_record(f) catch { _ => return false }
    if wire.length() != @record.RECORD_HEADER_LEN + plen {
      return false
    }
    let (dec, consumed) = @record.decode_record(wire[:]) catch {
      _ => return false
    }
    if dec != f || consumed != wire.length() {
      return false
    }
    let view = @record.inspect_record(wire[:]) catch { _ => return false }
    if view.content_type != ct.to_byte() ||
      view.payload_len != plen ||
      view.total_wire_len != wire.length() ||
      view.payload_offset != @record.RECORD_HEADER_LEN ||
      !view.is_tlcp_1_1 {
      return false
    }
    let payload_slice = wire[view.payload_offset:view.payload_offset +
    view.payload_len].to_owned()
    if payload_slice != f.payload {
      return false
    }
  }
  off == data.length()
}

///|
test "PBT: 16KB fragmentation reassembles arbitrary plaintext and round-trips records" {
  @quickcheck.check(
    (data : Bytes) => verify_fragmentation(@record.ApplicationData, data),
    count=100,
    max_size=40000,
    seed=20261226,
  )
}

///|
test "Record fragmentation deterministic 16KB boundary lengths" {
  let lengths : Array[Int32] = [
    0, 1, 15, 16, 17, 16383, 16384, 16385, 32767, 32768, 32769, 49152, 65536, 65537,
  ]
  for li = 0; li < lengths.length(); li = li + 1 {
    let len = lengths[li]
    let buf = FixedArray::make(len, b'\x00')
    for i = 0; i < len; i = i + 1 {
      buf[i] = ((i * 29 + len * 7 + 11) & 0xFF).to_byte()
    }
    let data = Bytes::from_array(buf)
    assert_true(verify_fragmentation(@record.ApplicationData, data))
  }
}

///|
test "Record fragmentation preserves all four content types at 16KB boundaries" {
  let types : Array[@record.ContentType] = [
    @record.ChangeCipherSpec,
    @record.Alert,
    @record.Handshake,
    @record.ApplicationData,
  ]
  for ti = 0; ti < types.length(); ti = ti + 1 {
    let ct = types[ti]
    for len in [0, 16384, 16385, 32769] {
      let data = Bytes::make(len, b'\x3c')
      assert_true(verify_fragmentation(ct, data))
    }
  }
}

///|
test "Record encode/decode rejects payloads above MAX_CIPHERTEXT_LEN" {
  let too_big = Bytes::make(@record.MAX_CIPHERTEXT_LEN + 1, b'\x00')
  let rec = @record.RawRecord::{
    content_type: @record.ApplicationData,
    version_major: @record.TLCP_VERSION_MAJOR,
    version_minor: @record.TLCP_VERSION_MINOR,
    payload: too_big,
  }
  let err = try {
    ignore(@record.encode_record(rec))
    None
  } catch {
    e => Some(e)
  }
  assert_true(
    err is Some(@record.RecordError::RecordOverflow(n)) &&
    n == @record.MAX_CIPHERTEXT_LEN + 1,
  )
}
