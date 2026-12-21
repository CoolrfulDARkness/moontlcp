///|
fn extract_json_string(json : String, key : String) -> String {
  let needle = "\"" + key + "\":\""
  let n = json.length()
  let m = needle.length()
  for i = 0; i + m <= n; i = i + 1 {
    let mut matched = true
    for j = 0; j < m; j = j + 1 {
      if json[i + j] != needle[j] {
        matched = false
        break
      }
    }
    if matched {
      let buf = StringBuilder()
      let mut k = i + m
      while k < n && json[k] != '"' {
        buf.write_char(json[k].to_int().unsafe_to_char())
        k = k + 1
      }
      return buf.to_string()
    }
  }
  ""
}

///|
fn extract_json_int(json : String, key : String) -> Int32 {
  let needle = "\"" + key + "\":"
  let n = json.length()
  let m = needle.length()
  for i = 0; i + m <= n; i = i + 1 {
    let mut matched = true
    for j = 0; j < m; j = j + 1 {
      if json[i + j] != needle[j] {
        matched = false
        break
      }
    }
    if matched {
      let mut val = 0
      let mut k = i + m
      while k < n {
        let ch = json[k].to_int()
        if ch >= 48 && ch <= 57 {
          val = val * 10 + (ch - 48)
          k = k + 1
        } else {
          break
        }
      }
      return val
    }
  }
  -1
}

///|
test "tongsuo_bridge single-endpoint client <-> server roundtrip (GCM + CBC)" {
  let pki_json = @tongsuo_bridge.bridge_gen_test_pki("0102030405060708")
  assert_true(pki_json.contains("\"ok\":true"))
  let ca_hex = extract_json_string(pki_json, "ca_der_hex")
  let sign_hex = extract_json_string(pki_json, "sign_der_hex")
  let sign_priv = extract_json_string(pki_json, "sign_priv_hex")
  let enc_hex = extract_json_string(pki_json, "enc_der_hex")
  let enc_priv = extract_json_string(pki_json, "enc_priv_hex")
  let suites = ["ECC-SM2-SM4-GCM-SM3", "ECC-SM2-SM4-CBC-SM3"]
  for i = 0; i < suites.length(); i = i + 1 {
    let suite = suites[i]
    let c_res = @tongsuo_bridge.bridge_new_client(
      ca_hex, suite, "a1a2a3a4a5a6a7a8",
    )
    let s_res = @tongsuo_bridge.bridge_new_server(
      sign_hex, sign_priv, enc_hex, enc_priv, suite, "b1b2b3b4b5b6b7b8",
    )
    assert_true(c_res.contains("\"ok\":true"))
    assert_true(s_res.contains("\"ok\":true"))
    let ch = extract_json_int(c_res, "handle")
    let sh = extract_json_int(s_res, "handle")
    // Pump handshake flights
    for _step = 0; _step < 8; _step = _step + 1 {
      let c_out = @tongsuo_bridge.bridge_poll_out(ch)
      let c_wire = extract_json_string(c_out, "hex")
      if c_wire.length() > 0 {
        let sf = @tongsuo_bridge.bridge_feed_in(sh, c_wire)
        assert_true(sf.contains("\"ok\":true"))
      }
      let s_out = @tongsuo_bridge.bridge_poll_out(sh)
      let s_wire = extract_json_string(s_out, "hex")
      if s_wire.length() > 0 {
        let cf = @tongsuo_bridge.bridge_feed_in(ch, s_wire)
        assert_true(cf.contains("\"ok\":true"))
      }
    }
    assert_true(
      @tongsuo_bridge.bridge_poll_out(ch).contains("\"established\":true"),
    )
    assert_true(
      @tongsuo_bridge.bridge_poll_out(sh).contains("\"established\":true"),
    )
    // Bidirectional encrypted app data
    assert_true(
      @tongsuo_bridge.bridge_send_app(ch, "PING-TLCP").contains("\"ok\":true"),
    )
    let c_app_wire = extract_json_string(
      @tongsuo_bridge.bridge_poll_out(ch),
      "hex",
    )
    let s_recv = @tongsuo_bridge.bridge_feed_in(sh, c_app_wire)
    assert_true(s_recv.contains("\"ok\":true"))
    // "PING-TLCP" in hex = 50494e472d544c4350
    assert_eq(extract_json_string(s_recv, "app_hex"), "50494e472d544c4350")
    assert_true(
      @tongsuo_bridge.bridge_send_app(sh, "PONG-TLCP").contains("\"ok\":true"),
    )
    let s_app_wire = extract_json_string(
      @tongsuo_bridge.bridge_poll_out(sh),
      "hex",
    )
    let c_recv = @tongsuo_bridge.bridge_feed_in(ch, s_app_wire)
    assert_eq(extract_json_string(c_recv, "app_hex"), "504f4e472d544c4350")
    // Graceful close_notify
    assert_true(@tongsuo_bridge.bridge_close(ch).contains("\"ok\":true"))
    let close_wire = extract_json_string(
      @tongsuo_bridge.bridge_poll_out(ch),
      "hex",
    )
    let s_closed = @tongsuo_bridge.bridge_feed_in(sh, close_wire)
    assert_true(s_closed.contains("\"peer_closed\":true"))
  }
}
