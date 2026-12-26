///|
/// Pure-MoonBit JS ESM bridge for live TCP TLCP 1.1 interoperability against
/// Tongsuo (`enable-ntls` / GM/T 0024-2023 / GB/T 38636-2020).
///
/// Exposes single-endpoint `ClientConn` and `ServerConn` handles accepting
/// external X.509 SM2 DER certificates and 32-byte SM2 private keys so
/// MoonTLCP can perform real-TCP bidirectional TLCP 1.1 handshakes against
/// `tongsuo s_server -enable_ntls` and `tongsuo s_client -enable_ntls -ntls`.

///|
priv enum PeerHandle {
  Client(@state.ClientConn, Array[Byte])
  Server(@state.ServerConn, Array[Byte])
}

///|
let peer_registry : Array[PeerHandle] = []

///|
fn hex_char(nibble : Int32) -> Char {
  let digits = "0123456789abcdef"
  digits[nibble & 0xF].to_int().unsafe_to_char()
}

///|
fn to_hex(data : Bytes) -> String {
  let buf = StringBuilder()
  for i = 0; i < data.length(); i = i + 1 {
    let v = data[i].to_int()
    buf.write_char(hex_char((v >> 4) & 0xF))
    buf.write_char(hex_char(v & 0xF))
  }
  buf.to_string()
}

///|
fn hex_nibble(c : Int32) -> Int32? {
  if c >= 48 && c <= 57 {
    Some(c - 48)
  } else if c >= 97 && c <= 102 {
    Some(c - 87)
  } else if c >= 65 && c <= 70 {
    Some(c - 55)
  } else {
    None
  }
}

///|
fn from_hex(s : String) -> Bytes? {
  if s.length() % 2 != 0 {
    return None
  }
  let n = s.length() / 2
  let out = FixedArray::make(n, b'\x00')
  for i = 0; i < n; i = i + 1 {
    match (hex_nibble(s[i * 2].to_int()), hex_nibble(s[i * 2 + 1].to_int())) {
      (Some(hi), Some(lo)) => out[i] = ((hi << 4) | lo).to_byte()
      _ => return None
    }
  }
  Some(Bytes::from_array(out))
}

///|
fn json_str(s : String) -> String {
  let buf = StringBuilder()
  buf.write_char('"')
  for ch in s {
    let cp = ch.to_int()
    if ch == '"' {
      buf.write_string("\\\"")
    } else if ch == '\\' {
      buf.write_string("\\\\")
    } else if ch == '\n' {
      buf.write_string("\\n")
    } else if ch == '\r' {
      buf.write_string("\\r")
    } else if ch == '\t' {
      buf.write_string("\\t")
    } else if cp < 0x20 {
      buf.write_string("\\u00")
      buf.write_char(hex_char((cp >> 4) & 0xF))
      buf.write_char(hex_char(cp & 0xF))
    } else {
      buf.write_char(ch)
    }
  }
  buf.write_char('"')
  buf.to_string()
}

///|
fn json_bool(b : Bool) -> String {
  if b {
    "true"
  } else {
    "false"
  }
}

///|
fn json_err(msg : String) -> String {
  "{\"ok\":false,\"error\":" + json_str(msg) + "}"
}

///|
fn append_wire(dst : Array[Byte], src : Bytes) -> Unit {
  for i = 0; i < src.length(); i = i + 1 {
    dst.push(src[i])
  }
}

///|
fn drain_wire(buf : Array[Byte]) -> Bytes {
  let n = buf.length()
  if n == 0 {
    return b""
  }
  let out = FixedArray::make(n, b'\x00')
  for i = 0; i < n; i = i + 1 {
    out[i] = buf[i]
  }
  buf.clear()
  Bytes::from_array(out)
}

///|
fn parse_suite(name : String) -> @handshake.CipherSuite? {
  match name {
    "ECC_SM4_GCM_SM3" | "ECC-SM2-SM4-GCM-SM3" => Some(@handshake.EccSm4GcmSm3)
    "ECC_SM4_CBC_SM3" | "ECC-SM2-SM4-CBC-SM3" | "ECC-SM2-WITH-SM4-SM3" =>
      Some(@handshake.EccSm4CbcSm3)
    "ECDHE_SM4_GCM_SM3" | "ECDHE-SM2-SM4-GCM-SM3" =>
      Some(@handshake.EcdheSm4GcmSm3)
    "ECDHE_SM4_CBC_SM3" | "ECDHE-SM2-SM4-CBC-SM3" =>
      Some(@handshake.EcdheSm4CbcSm3)
    _ => None
  }
}

///|
fn format_state_err(err : @state.StateError) -> String {
  match err {
    @state.ProtocolError(desc, detail) =>
      "ProtocolError(" + desc.name() + "): " + detail
    @state.RecordError(detail) => "RecordError: " + detail
    @state.CertificateError(detail) => "CertificateError: " + detail
    @state.CryptoError(detail) => "CryptoError: " + detail
    @state.InvalidState(detail) => "InvalidState: " + detail
  }
}

///|
fn format_x509_err(err : @x509.X509Error) -> String {
  match err {
    @x509.DerError(m) => "DerError: " + m
    @x509.UnsupportedVersion => "UnsupportedVersion"
    @x509.UnsupportedAlgorithm(m) => "UnsupportedAlgorithm: " + m
    @x509.InvalidPublicKey => "InvalidPublicKey"
    @x509.InvalidSignature => "InvalidSignature"
    @x509.NotCa => "NotCa"
    @x509.BadKeyUsage(m) => "BadKeyUsage: " + m
    @x509.ChainVerificationFailed(m) => "ChainVerificationFailed: " + m
    @x509.DualCertMismatch(m) => "DualCertMismatch: " + m
    @x509.InvalidCertCount(n) => "InvalidCertCount: " + n.to_string()
  }
}

///|
fn format_sm2_err(err : @sm2.Sm2Error) -> String {
  match err {
    @sm2.InvalidPrivateKey => "InvalidPrivateKey"
    @sm2.InvalidPublicKey => "InvalidPublicKey"
    @sm2.InvalidSignature => "InvalidSignature"
    @sm2.InvalidCiphertext => "InvalidCiphertext"
    @sm2.DecryptionFailed => "DecryptionFailed"
    @sm2.KeyExchangeFailed => "KeyExchangeFailed"
    @sm2.InvalidLength(n) => "InvalidLength(" + n.to_string() + ")"
  }
}

///|
fn utf8_encode(s : String) -> Bytes {
  let out : Array[Byte] = []
  for ch in s {
    let cp = ch.to_int()
    if cp <= 0x7F {
      out.push(cp.to_byte())
    } else if cp <= 0x7FF {
      out.push((0xC0 | ((cp >> 6) & 0x1F)).to_byte())
      out.push((0x80 | (cp & 0x3F)).to_byte())
    } else if cp <= 0xFFFF {
      out.push((0xE0 | ((cp >> 12) & 0x0F)).to_byte())
      out.push((0x80 | ((cp >> 6) & 0x3F)).to_byte())
      out.push((0x80 | (cp & 0x3F)).to_byte())
    } else {
      out.push((0xF0 | ((cp >> 18) & 0x07)).to_byte())
      out.push((0x80 | ((cp >> 12) & 0x3F)).to_byte())
      out.push((0x80 | ((cp >> 6) & 0x3F)).to_byte())
      out.push((0x80 | (cp & 0x3F)).to_byte())
    }
  }
  Bytes::from_array(out)
}

///|
fn concat_chunks(parts : Array[Bytes]) -> Bytes {
  let mut total = 0
  for i = 0; i < parts.length(); i = i + 1 {
    total = total + parts[i].length()
  }
  let out = FixedArray::make(total, b'\x00')
  let mut off = 0
  for i = 0; i < parts.length(); i = i + 1 {
    let p = parts[i]
    for j = 0; j < p.length(); j = j + 1 {
      out[off + j] = p[j]
    }
    off = off + p.length()
  }
  Bytes::from_array(out)
}

///|
/// Generates a fresh pure-MoonBit SM2 Root CA + dual server certificates for
/// local loopback self-testing of the bridge when Tongsuo is not installed.
#export_name("bridge_gen_test_pki")
pub fn bridge_gen_test_pki(seed_hex : String) -> String {
  let seed = match from_hex(seed_hex) {
    Some(b) => b
    None => return json_err("invalid seed hex")
  }
  let pki = @x509.generate_test_pki(seed) catch {
    err => return json_err("generate_test_pki failed: " + format_x509_err(err))
  }
  "{\"ok\":true,\"ca_der_hex\":" +
  json_str(to_hex(pki.ca_cert().raw_der)) +
  ",\"sign_der_hex\":" +
  json_str(to_hex(pki.server_sign_cert().raw_der)) +
  ",\"sign_priv_hex\":" +
  json_str(to_hex(pki.server_sign_priv().to_bytes())) +
  ",\"enc_der_hex\":" +
  json_str(to_hex(pki.server_enc_cert().raw_der)) +
  ",\"enc_priv_hex\":" +
  json_str(to_hex(pki.server_enc_priv().to_bytes())) +
  ",\"client_sign_der_hex\":" +
  json_str(to_hex(pki.client_sign_cert().raw_der)) +
  ",\"client_sign_priv_hex\":" +
  json_str(to_hex(pki.client_sign_priv().to_bytes())) +
  ",\"client_enc_der_hex\":" +
  json_str(to_hex(pki.client_enc_cert().raw_der)) +
  ",\"client_enc_priv_hex\":" +
  json_str(to_hex(pki.client_enc_priv().to_bytes())) +
  "}"
}

///|
/// Creates a single TLCP 1.1 client handle trusting `ca_der_hex`, starts the
/// handshake immediately, and queues the `ClientHello` wire bytes for polling.
#export_name("bridge_new_client")
pub fn bridge_new_client(
  ca_der_hex : String,
  suite_name : String,
  seed_hex : String,
) -> String {
  let ca_der = match from_hex(ca_der_hex) {
    Some(b) => b
    None => return json_err("invalid ca_der_hex")
  }
  let seed = match from_hex(seed_hex) {
    Some(b) => b
    None => return json_err("invalid seed_hex")
  }
  let suite = match parse_suite(suite_name) {
    Some(s) => s
    None => return json_err("unsupported suite: " + suite_name)
  }
  let ca_cert = @x509.Certificate::from_der(ca_der) catch {
    err => return json_err("CA cert parse failed: " + format_x509_err(err))
  }
  let client = @state.ClientConn::new(
    @state.ClientConfig::new([ca_cert], seed)
    .with_cipher_suites([suite])
    .with_client_certs(None)
    .with_resume_session(None),
  )
  let out_q : Array[Byte] = []
  let ch = client.start_handshake() catch {
    err => return json_err("start_handshake failed: " + format_state_err(err))
  }
  append_wire(out_q, ch)
  let handle = peer_registry.length()
  peer_registry.push(Client(client, out_q))
  "{\"ok\":true,\"handle\":" +
  handle.to_string() +
  ",\"suite\":" +
  json_str(suite.name()) +
  "}"
}

///|
fn parse_client_certs(
  sign_der_hex : String,
  sign_priv_hex : String,
  enc_der_hex : String,
  enc_priv_hex : String,
) -> (@x509.Certificate, @sm2.PrivateKey, @x509.Certificate, @sm2.PrivateKey)? {
  let sign_der = match from_hex(sign_der_hex) {
    Some(b) => b
    None => return None
  }
  let sign_priv_b = match from_hex(sign_priv_hex) {
    Some(b) => b
    None => return None
  }
  let enc_der = match from_hex(enc_der_hex) {
    Some(b) => b
    None => return None
  }
  let enc_priv_b = match from_hex(enc_priv_hex) {
    Some(b) => b
    None => return None
  }
  let sign_cert = @x509.Certificate::from_der(sign_der) catch {
    _ => return None
  }
  let enc_cert = @x509.Certificate::from_der(enc_der) catch { _ => return None }
  let sign_priv = @sm2.PrivateKey::from_bytes(sign_priv_b) catch {
    _ => return None
  }
  let enc_priv = @sm2.PrivateKey::from_bytes(enc_priv_b) catch {
    _ => return None
  }
  Some((sign_cert, sign_priv, enc_cert, enc_priv))
}

///|
/// Creates a TLCP 1.1 client handle with dual client certificates for mTLCP
/// mutual authentication (required by ECDHE-SM2-SM4-* suites).
#export_name("bridge_new_client_mtls")
pub fn bridge_new_client_mtls(
  ca_der_hex : String,
  suite_name : String,
  seed_hex : String,
  client_sign_der_hex : String,
  client_sign_priv_hex : String,
  client_enc_der_hex : String,
  client_enc_priv_hex : String,
) -> String {
  let ca_der = match from_hex(ca_der_hex) {
    Some(b) => b
    None => return json_err("invalid ca_der_hex")
  }
  let seed = match from_hex(seed_hex) {
    Some(b) => b
    None => return json_err("invalid seed_hex")
  }
  let suite = match parse_suite(suite_name) {
    Some(s) => s
    None => return json_err("unsupported suite: " + suite_name)
  }
  let ca_cert = @x509.Certificate::from_der(ca_der) catch {
    err => return json_err("CA cert parse failed: " + format_x509_err(err))
  }
  let client_certs = match
    parse_client_certs(
      client_sign_der_hex, client_sign_priv_hex, client_enc_der_hex, client_enc_priv_hex,
    ) {
    Some(c) => c
    None => return json_err("invalid client certificate or private key")
  }
  let client = @state.ClientConn::new(
    @state.ClientConfig::new([ca_cert], seed)
    .with_cipher_suites([suite])
    .with_client_certs(Some(client_certs))
    .with_resume_session(None),
  )
  let out_q : Array[Byte] = []
  let ch = client.start_handshake() catch {
    err => return json_err("start_handshake failed: " + format_state_err(err))
  }
  append_wire(out_q, ch)
  let handle = peer_registry.length()
  peer_registry.push(Client(client, out_q))
  "{\"ok\":true,\"handle\":" +
  handle.to_string() +
  ",\"suite\":" +
  json_str(suite.name()) +
  "}"
}

///|
/// Creates a single TLCP 1.1 server handle configured with external SM2 dual
/// certificates (`sign_der_hex`, `enc_der_hex`) and raw 32-byte private keys.
#export_name("bridge_new_server")
pub fn bridge_new_server(
  sign_der_hex : String,
  sign_priv_hex : String,
  enc_der_hex : String,
  enc_priv_hex : String,
  suite_name : String,
  seed_hex : String,
) -> String {
  let sign_der = match from_hex(sign_der_hex) {
    Some(b) => b
    None => return json_err("invalid sign_der_hex")
  }
  let sign_priv_b = match from_hex(sign_priv_hex) {
    Some(b) => b
    None => return json_err("invalid sign_priv_hex")
  }
  let enc_der = match from_hex(enc_der_hex) {
    Some(b) => b
    None => return json_err("invalid enc_der_hex")
  }
  let enc_priv_b = match from_hex(enc_priv_hex) {
    Some(b) => b
    None => return json_err("invalid enc_priv_hex")
  }
  let seed = match from_hex(seed_hex) {
    Some(b) => b
    None => return json_err("invalid seed_hex")
  }
  let suite = match parse_suite(suite_name) {
    Some(s) => s
    None => return json_err("unsupported suite: " + suite_name)
  }
  let sign_cert = @x509.Certificate::from_der(sign_der) catch {
    err => return json_err("sign cert parse failed: " + format_x509_err(err))
  }
  let enc_cert = @x509.Certificate::from_der(enc_der) catch {
    err => return json_err("enc cert parse failed: " + format_x509_err(err))
  }
  let sign_priv = @sm2.PrivateKey::from_bytes(sign_priv_b) catch {
    err => return json_err("sign priv parse failed: " + format_sm2_err(err))
  }
  let enc_priv = @sm2.PrivateKey::from_bytes(enc_priv_b) catch {
    err => return json_err("enc priv parse failed: " + format_sm2_err(err))
  }
  let server = @state.ServerConn::new(
    @state.ServerConfig::new(sign_cert, sign_priv, enc_cert, enc_priv, seed)
    .with_cipher_suites([suite])
    .with_require_client_cert(false)
    .with_client_trust_anchors([])
    .with_session_store(None),
  )
  let handle = peer_registry.length()
  peer_registry.push(Server(server, []))
  "{\"ok\":true,\"handle\":" +
  handle.to_string() +
  ",\"suite\":" +
  json_str(suite.name()) +
  "}"
}

///|
/// Creates a TLCP 1.1 server handle that requires and verifies a client dual
/// certificate chain against `client_ca_der_hex` (mTLCP mutual authentication).
#export_name("bridge_new_server_mtls")
pub fn bridge_new_server_mtls(
  sign_der_hex : String,
  sign_priv_hex : String,
  enc_der_hex : String,
  enc_priv_hex : String,
  suite_name : String,
  seed_hex : String,
  client_ca_der_hex : String,
) -> String {
  let sign_der = match from_hex(sign_der_hex) {
    Some(b) => b
    None => return json_err("invalid sign_der_hex")
  }
  let sign_priv_b = match from_hex(sign_priv_hex) {
    Some(b) => b
    None => return json_err("invalid sign_priv_hex")
  }
  let enc_der = match from_hex(enc_der_hex) {
    Some(b) => b
    None => return json_err("invalid enc_der_hex")
  }
  let enc_priv_b = match from_hex(enc_priv_hex) {
    Some(b) => b
    None => return json_err("invalid enc_priv_hex")
  }
  let seed = match from_hex(seed_hex) {
    Some(b) => b
    None => return json_err("invalid seed_hex")
  }
  let suite = match parse_suite(suite_name) {
    Some(s) => s
    None => return json_err("unsupported suite: " + suite_name)
  }
  let client_ca_der = match from_hex(client_ca_der_hex) {
    Some(b) => b
    None => return json_err("invalid client_ca_der_hex")
  }
  let sign_cert = @x509.Certificate::from_der(sign_der) catch {
    err => return json_err("sign cert parse failed: " + format_x509_err(err))
  }
  let enc_cert = @x509.Certificate::from_der(enc_der) catch {
    err => return json_err("enc cert parse failed: " + format_x509_err(err))
  }
  let sign_priv = @sm2.PrivateKey::from_bytes(sign_priv_b) catch {
    err => return json_err("sign priv parse failed: " + format_sm2_err(err))
  }
  let enc_priv = @sm2.PrivateKey::from_bytes(enc_priv_b) catch {
    err => return json_err("enc priv parse failed: " + format_sm2_err(err))
  }
  let client_ca = @x509.Certificate::from_der(client_ca_der) catch {
    err =>
      return json_err("client CA cert parse failed: " + format_x509_err(err))
  }
  let server = @state.ServerConn::new(
    @state.ServerConfig::new(sign_cert, sign_priv, enc_cert, enc_priv, seed)
    .with_cipher_suites([suite])
    .with_require_client_cert(true)
    .with_client_trust_anchors([client_ca])
    .with_session_store(None),
  )
  let handle = peer_registry.length()
  peer_registry.push(Server(server, []))
  "{\"ok\":true,\"handle\":" +
  handle.to_string() +
  ",\"suite\":" +
  json_str(suite.name()) +
  "}"
}

///|
/// Drains pending outbound TLCP wire bytes for `handle`.
#export_name("bridge_poll_out")
pub fn bridge_poll_out(handle : Int32) -> String {
  if handle < 0 || handle >= peer_registry.length() {
    return json_err("invalid handle")
  }
  let (wire, est, failed) = match peer_registry[handle] {
    Client(c, q) => {
      append_wire(q, c.take_outbound())
      (drain_wire(q), c.is_established(), c.is_failed())
    }
    Server(s, q) => {
      append_wire(q, s.take_outbound())
      (drain_wire(q), s.is_established(), s.is_failed())
    }
  }
  "{\"ok\":true,\"hex\":" +
  json_str(to_hex(wire)) +
  ",\"bytes\":" +
  wire.length().to_string() +
  ",\"established\":" +
  json_bool(est) +
  ",\"failed\":" +
  json_bool(failed) +
  "}"
}

///|
/// Feeds inbound TCP wire bytes (hex-encoded) into `handle` and returns decoded
/// events (handshake completion, decrypted application payload, peer close).
#export_name("bridge_feed_in")
pub fn bridge_feed_in(handle : Int32, wire_hex : String) -> String {
  if handle < 0 || handle >= peer_registry.length() {
    return json_err("invalid handle")
  }
  let data = match from_hex(wire_hex) {
    Some(b) => b
    None => return json_err("invalid wire_hex")
  }
  let events = match peer_registry[handle] {
    Client(c, q) => {
      let ev = c.feed(data[:]) catch {
        err => {
          append_wire(q, c.take_outbound())
          return json_err(format_state_err(err))
        }
      }
      append_wire(q, c.take_outbound())
      ev
    }
    Server(s, q) => {
      let ev = s.feed(data[:]) catch {
        err => {
          append_wire(q, s.take_outbound())
          return json_err(format_state_err(err))
        }
      }
      append_wire(q, s.take_outbound())
      ev
    }
  }
  let app_chunks : Array[Bytes] = []
  let mut hs_done = false
  let mut peer_closed = false
  for i = 0; i < events.length(); i = i + 1 {
    match events[i] {
      @state.HandshakeComplete => hs_done = true
      @state.ApplicationData(chunk) => app_chunks.push(chunk)
      @state.PeerClosed => peer_closed = true
      @state.WarningAlert(_) => ()
    }
  }
  let app = concat_chunks(app_chunks)
  let (est, failed, suite_name, peer_cn) = match peer_registry[handle] {
    Client(c, _) =>
      (
        c.is_established(),
        c.is_failed(),
        match c.negotiated_suite() {
          Some(s) => s.name()
          None => ""
        },
        match c.peer_certs() {
          Some(b) => b.sign_cert.subject_cn
          None => ""
        },
      )
    Server(s, _) =>
      (
        s.is_established(),
        s.is_failed(),
        match s.negotiated_suite() {
          Some(cs) => cs.name()
          None => ""
        },
        match s.peer_certs() {
          Some(b) => b.sign_cert.subject_cn
          None => ""
        },
      )
  }
  "{\"ok\":true,\"handshake_complete\":" +
  json_bool(hs_done) +
  ",\"established\":" +
  json_bool(est) +
  ",\"failed\":" +
  json_bool(failed) +
  ",\"peer_closed\":" +
  json_bool(peer_closed) +
  ",\"suite\":" +
  json_str(suite_name) +
  ",\"peer_cn\":" +
  json_str(peer_cn) +
  ",\"app_hex\":" +
  json_str(to_hex(app)) +
  "}"
}

///|
/// Encrypts UTF-8 application text over the established TLCP session and queues
/// the resulting TLCP record bytes for `bridge_poll_out`.
#export_name("bridge_send_app")
pub fn bridge_send_app(handle : Int32, text : String) -> String {
  if handle < 0 || handle >= peer_registry.length() {
    return json_err("invalid handle")
  }
  let payload = utf8_encode(text)
  let wire = match peer_registry[handle] {
    Client(c, q) => {
      let w = c.write_app_data(payload) catch {
        err => return json_err(format_state_err(err))
      }
      append_wire(q, w)
      w
    }
    Server(s, q) => {
      let w = s.write_app_data(payload) catch {
        err => return json_err(format_state_err(err))
      }
      append_wire(q, w)
      w
    }
  }
  "{\"ok\":true,\"bytes\":" + wire.length().to_string() + "}"
}

///|
/// Sends a TLCP `close_notify` alert and queues the wire bytes for polling.
#export_name("bridge_close")
pub fn bridge_close(handle : Int32) -> String {
  if handle < 0 || handle >= peer_registry.length() {
    return json_err("invalid handle")
  }
  let wire = match peer_registry[handle] {
    Client(c, q) => {
      let w = c.close_notify() catch {
        err => return json_err(format_state_err(err))
      }
      append_wire(q, w)
      w
    }
    Server(s, q) => {
      let w = s.close_notify() catch {
        err => return json_err(format_state_err(err))
      }
      append_wire(q, w)
      w
    }
  }
  "{\"ok\":true,\"bytes\":" + wire.length().to_string() + "}"
}
