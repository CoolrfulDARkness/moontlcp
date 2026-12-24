///|
fn[T] catch_x509(f : () -> T raise @x509.X509Error) -> @x509.X509Error? {
  try {
    ignore(f())
    None
  } catch {
    e => Some(e)
  }
}

///|
fn flip_byte_in_cert(raw : Bytes, idx : Int32) -> Bytes {
  let out = FixedArray::make(raw.length(), b'\x00')
  for i = 0; i < raw.length(); i = i + 1 {
    out[i] = if i == idx { (raw[i].to_int() ^ 0x01).to_byte() } else { raw[i] }
  }
  Bytes::from_array(out)
}

///|
test "generate_test_pki DER/PEM round-trip and dual-cert verification succeed" {
  let pki = @x509.generate_test_pki(b"moontlcp-test-seed-01")
  // Verify CA self-signature and metadata
  assert_true(pki.ca_cert().is_ca)
  assert_eq(pki.ca_cert().subject_cn, "MoonTLCP Test Root CA")
  assert_eq(pki.ca_cert().issuer_cn, "MoonTLCP Test Root CA")
  assert_eq(pki.ca_cert().signature_oid, @der.OID_SM2_SIGN_SM3)
  pki.ca_cert().verify_issued_by(pki.ca_cert())

  // Verify server & client certs directly against CA
  assert_true(!pki.server_sign_cert().is_ca)
  assert_true(!pki.server_enc_cert().is_ca)
  assert_eq(
    pki.server_sign_cert().public_key,
    pki.server_sign_priv().public_key(),
  )
  assert_eq(
    pki.server_enc_cert().public_key,
    pki.server_enc_priv().public_key(),
  )
  assert_eq(
    pki.client_sign_cert().public_key,
    pki.client_sign_priv().public_key(),
  )
  assert_eq(
    pki.client_enc_cert().public_key,
    pki.client_enc_priv().public_key(),
  )
  pki.server_sign_cert().verify_issued_by(pki.ca_cert())
  pki.server_enc_cert().verify_issued_by(pki.ca_cert())
  pki.client_sign_cert().verify_issued_by(pki.ca_cert())
  pki.client_enc_cert().verify_issued_by(pki.ca_cert())

  // PEM round-trip for multi-cert bundle (server sign + server enc + CA)
  let pem_bundle = pki.server_sign_cert().to_pem() +
    "\n" +
    pki.server_enc_cert().to_pem() +
    "\n" +
    pki.ca_cert().to_pem()
  let parsed = @x509.Certificate::from_pem(pem_bundle)
  assert_eq(parsed.length(), 3)
  assert_eq(parsed[0], pki.server_sign_cert())
  assert_eq(parsed[1], pki.server_enc_cert())
  assert_eq(parsed[2], pki.ca_cert())

  // TLCP dual-cert verification for server and client bundles
  let server_bundle = @x509.parse_and_verify_dual_certs(
    [pki.server_sign_cert().raw_der, pki.server_enc_cert().raw_der],
    [pki.ca_cert()],
  )
  assert_eq(server_bundle.sign_cert, pki.server_sign_cert())
  assert_eq(server_bundle.enc_cert, pki.server_enc_cert())
  assert_eq(server_bundle.intermediates.length(), 0)

  let client_bundle = @x509.parse_and_verify_dual_certs(
    [pki.client_sign_cert().raw_der, pki.client_enc_cert().raw_der],
    [pki.ca_cert()],
  )
  assert_eq(client_bundle.sign_cert, pki.client_sign_cert())
  assert_eq(client_bundle.enc_cert, pki.client_enc_cert())
}

///|
test "swapped dual certificates are strictly rejected" {
  let pki = @x509.generate_test_pki(b"swap-test")
  // Put encryption cert at [0] and signing cert at [1]
  let err = catch_x509(() => {
    @x509.parse_and_verify_dual_certs(
      [pki.server_enc_cert().raw_der, pki.server_sign_cert().raw_der],
      [pki.ca_cert()],
    )
  })
  assert_true(err is Some(@x509.X509Error::DualCertMismatch(_)))

  // Put two signing certs -> enc_cert slot [1] fails with DualCertMismatch
  let err2 = catch_x509(() => {
    @x509.parse_and_verify_dual_certs(
      [pki.server_sign_cert().raw_der, pki.client_sign_cert().raw_der],
      [pki.ca_cert()],
    )
  })
  assert_true(err2 is Some(@x509.X509Error::DualCertMismatch(_)))

  // Fewer than 2 certs rejected with InvalidCertCount
  let err3 = catch_x509(() => {
    @x509.parse_and_verify_dual_certs([pki.server_sign_cert().raw_der], [
      pki.ca_cert(),
    ])
  })
  assert_true(err3 is Some(@x509.X509Error::InvalidCertCount(1)))
}

///|
test "tampering single byte in tbs_der fails SM2 signature verification" {
  let pki = @x509.generate_test_pki(b"tamper-test")
  let raw = pki.server_sign_cert().raw_der
  // Locate the UTF-8 byte 's' of "server.moontlcp.local" inside raw_der and flip 1 bit
  let mut target = -1
  for i = 0; i + 6 < raw.length(); i = i + 1 {
    if raw[i] == b's' &&
      raw[i + 1] == b'e' &&
      raw[i + 2] == b'r' &&
      raw[i + 3] == b'v' &&
      raw[i + 4] == b'e' &&
      raw[i + 5] == b'r' {
      target = i
      break
    }
  }
  assert_true(target >= 0)
  let tampered_der = flip_byte_in_cert(raw, target)
  let tampered_cert = @x509.Certificate::from_der(tampered_der)
  // Direct verify_issued_by must reject with InvalidSignature
  assert_true(
    catch_x509(() => tampered_cert.verify_issued_by(pki.ca_cert()))
    is Some(@x509.X509Error::InvalidSignature),
  )
  // Dual-cert verification must also reject tampered cert
  assert_true(
    catch_x509(() => {
      @x509.parse_and_verify_dual_certs(
        [tampered_der, pki.server_enc_cert().raw_der],
        [pki.ca_cert()],
      )
    })
    is Some(@x509.X509Error::InvalidSignature),
  )
}

///|
test "untrusted CA, empty trust_anchors, and non-CA issuer are rejected" {
  let pki_a = @x509.generate_test_pki(b"ca-alpha")
  let pki_b = @x509.generate_test_pki(b"ca-beta")

  // Empty trust_anchors -> fail-closed ChainVerificationFailed
  assert_true(
    catch_x509(() => {
      @x509.parse_and_verify_dual_certs(
        [pki_a.server_sign_cert().raw_der, pki_a.server_enc_cert().raw_der],
        [],
      )
    })
    is Some(@x509.X509Error::ChainVerificationFailed(_)),
  )

  // Certs issued by CA-A verified against untrusted CA-B (different key) -> rejected
  let rogue_ca_priv = @sm2.derive_keypair_from_seed(b"rogue-ca-other-cn")
  let rogue_ca = @x509.build_sm2_cert(
    {
      serial: 99UL,
      subject_cn: "Untrusted Root CA",
      issuer_cn: "Untrusted Root CA",
      not_before: "260101000000Z",
      not_after: "360101000000Z",
      is_ca: true,
      key_usage: {
        digital_signature: false,
        content_commitment: false,
        key_encipherment: false,
        data_encipherment: false,
        key_agreement: false,
        key_cert_sign: true,
        crl_sign: true,
      },
    },
    rogue_ca_priv.public_key(),
    rogue_ca_priv,
  )
  assert_true(
    catch_x509(() => {
      @x509.parse_and_verify_dual_certs(
        [pki_a.server_sign_cert().raw_der, pki_a.server_enc_cert().raw_der],
        [rogue_ca],
      )
    })
    is Some(@x509.X509Error::ChainVerificationFailed(_)),
  )
  // Same CN but different CA key (pki_b.ca_cert()) -> InvalidSignature
  assert_true(
    catch_x509(() => {
      @x509.parse_and_verify_dual_certs(
        [pki_a.server_sign_cert().raw_der, pki_a.server_enc_cert().raw_der],
        [pki_b.ca_cert()],
      )
    })
    is Some(@x509.X509Error::InvalidSignature),
  )

  // Non-CA leaf signing another cert must be rejected with NotCa
  let forged_leaf = @x509.build_sm2_cert(
    {
      serial: 77UL,
      subject_cn: "forged.local",
      issuer_cn: pki_a.server_sign_cert().subject_cn,
      not_before: "260101000000Z",
      not_after: "360101000000Z",
      is_ca: false,
      key_usage: {
        digital_signature: true,
        content_commitment: false,
        key_encipherment: false,
        data_encipherment: false,
        key_agreement: false,
        key_cert_sign: false,
        crl_sign: false,
      },
    },
    pki_b.server_sign_priv().public_key(),
    pki_a.server_sign_priv(),
  )
  assert_true(
    catch_x509(() => forged_leaf.verify_issued_by(pki_a.server_sign_cert()))
    is Some(@x509.X509Error::NotCa),
  )

  // CA with is_ca=true but missing keyCertSign must be rejected with BadKeyUsage
  let bad_ca_priv = @sm2.derive_keypair_from_seed(b"ca-no-keycertsign")
  let bad_ca = @x509.build_sm2_cert(
    {
      serial: 88UL,
      subject_cn: "Bad CA No KeyCertSign",
      issuer_cn: "Bad CA No KeyCertSign",
      not_before: "260101000000Z",
      not_after: "360101000000Z",
      is_ca: true,
      key_usage: {
        digital_signature: true,
        content_commitment: false,
        key_encipherment: false,
        data_encipherment: false,
        key_agreement: false,
        key_cert_sign: false,
        crl_sign: false,
      },
    },
    bad_ca_priv.public_key(),
    bad_ca_priv,
  )
  assert_true(
    catch_x509(() => bad_ca.verify_issued_by(bad_ca))
    is Some(@x509.X509Error::BadKeyUsage(_)),
  )
}

///|
test "3-tier intermediate CA chain verification and OpenSSL-style NULL alg param compatibility" {
  let root_priv = @sm2.derive_keypair_from_seed(b"chain-root")
  let inter_priv = @sm2.derive_keypair_from_seed(b"chain-inter")
  let sign_priv = @sm2.derive_keypair_from_seed(b"chain-sign")
  let enc_priv = @sm2.derive_keypair_from_seed(b"chain-enc")

  let ca_ku : @x509.KeyUsage = {
    digital_signature: false,
    content_commitment: false,
    key_encipherment: false,
    data_encipherment: false,
    key_agreement: false,
    key_cert_sign: true,
    crl_sign: true,
  }
  let root_ca = @x509.build_sm2_cert(
    {
      serial: 1UL,
      subject_cn: "Root GM CA",
      issuer_cn: "Root GM CA",
      not_before: "260101000000Z",
      not_after: "360101000000Z",
      is_ca: true,
      key_usage: ca_ku,
    },
    root_priv.public_key(),
    root_priv,
  )
  let inter_ca = @x509.build_sm2_cert(
    {
      serial: 2UL,
      subject_cn: "Intermediate GM CA",
      issuer_cn: "Root GM CA",
      not_before: "260101000000Z",
      not_after: "360101000000Z",
      is_ca: true,
      key_usage: ca_ku,
    },
    inter_priv.public_key(),
    root_priv,
  )
  let leaf_sign = @x509.build_sm2_cert(
    {
      serial: 3UL,
      subject_cn: "leaf.gm.local",
      issuer_cn: "Intermediate GM CA",
      not_before: "260101000000Z",
      not_after: "360101000000Z",
      is_ca: false,
      key_usage: {
        digital_signature: true,
        content_commitment: true,
        key_encipherment: false,
        data_encipherment: false,
        key_agreement: false,
        key_cert_sign: false,
        crl_sign: false,
      },
    },
    sign_priv.public_key(),
    inter_priv,
  )
  let leaf_enc = @x509.build_sm2_cert(
    {
      serial: 4UL,
      subject_cn: "leaf.gm.local",
      issuer_cn: "Intermediate GM CA",
      not_before: "260101000000Z",
      not_after: "360101000000Z",
      is_ca: false,
      key_usage: {
        digital_signature: false,
        content_commitment: false,
        key_encipherment: true,
        data_encipherment: false,
        key_agreement: false,
        key_cert_sign: false,
        crl_sign: false,
      },
    },
    enc_priv.public_key(),
    inter_priv,
  )

  let bundle = @x509.parse_and_verify_dual_certs(
    [leaf_sign.raw_der, leaf_enc.raw_der, inter_ca.raw_der],
    [root_ca],
  )
  assert_eq(bundle.sign_cert, leaf_sign)
  assert_eq(bundle.enc_cert, leaf_enc)
  assert_eq(bundle.intermediates.length(), 1)
  assert_eq(bundle.intermediates[0], inter_ca)
}

///|
test "OpenSSL-style multi-RDN, NULL alg param, non-critical extensions, and version/alg rejections" {
  // Build a realistic OpenSSL-like SM2 v3 cert with:
  // - AlgorithmIdentifier containing explicit NULL
  // - Multi-attribute DN (C=CN, O=GMSSL, CN=openssl.gm.cn)
  // - Non-critical SKI/AKI/EKU extensions alongside BasicConstraints & KeyUsage
  let ca_priv = @sm2.derive_keypair_from_seed(b"openssl-compat-ca")
  let ca_pub = ca_priv.public_key()
  let tbs_inner = @der.DerWriter::new()
  tbs_inner.write_context_explicit(0, ctx => ctx.write_int_u64(2UL))
  tbs_inner.write_int_u64(42UL)
  // SM2-with-SM3 with explicit NULL parameter
  tbs_inner.write_sequence(alg => {
    alg.write_oid(@der.OID_SM2_SIGN_SM3)
    alg.write_null()
  })
  // Multi-RDN issuer & subject
  let write_multi_dn = (w : @der.DerWriter) => {
    w.write_sequence(name => {
      name.write_set(s => {
        s.write_sequence(a => {
          a.write_oid(@der.OID_COUNTRY)
          a.write_printable_string("CN")
        })
      })
      name.write_set(s => {
        s.write_sequence(a => {
          a.write_oid(@der.OID_ORGANIZATION)
          a.write_utf8_string("国密测试机构")
        })
      })
      name.write_set(s => {
        s.write_sequence(a => {
          a.write_oid(@der.OID_COMMON_NAME)
          a.write_utf8_string("openssl.gm.cn")
        })
      })
    })
  }
  write_multi_dn(tbs_inner)
  tbs_inner.write_sequence(v => {
    v.write_utc_time("260101000000Z")
    v.write_tlv(@der.TAG_GENERALIZED_TIME, b"20500101000000Z"[:])
  })
  write_multi_dn(tbs_inner)
  let pub_bytes = ca_pub.to_uncompressed_bytes()
  tbs_inner.write_sequence(spki => {
    spki.write_sequence(alg => {
      alg.write_oid(@der.OID_EC_PUBLIC_KEY)
      alg.write_oid(@der.OID_SM2_CURVE)
    })
    spki.write_bit_string(pub_bytes[:])
  })
  tbs_inner.write_context_explicit(3, ext_wrap => {
    ext_wrap.write_sequence(exts => {
      // BasicConstraints CA=true with pathLenConstraint=1
      let bc = @der.DerWriter::new()
      bc.write_sequence(s => {
        s.write_boolean(true)
        s.write_int_u64(1UL)
      })
      exts.write_sequence(e => {
        e.write_oid(@der.OID_BASIC_CONSTRAINTS)
        e.write_boolean(true)
        e.write_octet_string(bc.to_bytes()[:])
      })
      // Non-critical SubjectKeyIdentifier (should be ignored cleanly)
      let ski = @der.DerWriter::new()
      ski.write_octet_string(b"\x01\x02\x03\x04"[:])
      exts.write_sequence(e => {
        e.write_oid(@der.OID_SUBJECT_KEY_ID)
        e.write_octet_string(ski.to_bytes()[:])
      })
      // KeyUsage: keyCertSign
      let ku = @der.DerWriter::new()
      ku.write_bit_string(b"\x04"[:], unused_bits=2)
      exts.write_sequence(e => {
        e.write_oid(@der.OID_KEY_USAGE)
        e.write_boolean(true)
        e.write_octet_string(ku.to_bytes()[:])
      })
    })
  })
  let tbs_inner_bytes = tbs_inner.to_bytes()
  let tbs_full_w = @der.DerWriter::new()
  tbs_full_w.write_tlv(@der.TAG_SEQUENCE, tbs_inner_bytes[:])
  let tbs_der = tbs_full_w.to_bytes()
  let sig = @sm2.sign_der(ca_priv, @sm2.DEFAULT_SM2_ID, tbs_der)
  let cert_w = @der.DerWriter::new()
  cert_w.write_sequence(c => {
    c.write_tlv(@der.TAG_SEQUENCE, tbs_inner_bytes[:])
    c.write_sequence(alg => {
      alg.write_oid(@der.OID_SM2_SIGN_SM3)
      alg.write_null()
    })
    c.write_bit_string(sig[:])
  })
  let parsed = @x509.Certificate::from_der(cert_w.to_bytes())
  assert_eq(parsed.subject_cn, "openssl.gm.cn")
  assert_eq(parsed.issuer_cn, "openssl.gm.cn")
  assert_eq(parsed.not_after, "20500101000000Z")
  assert_true(parsed.is_ca)
  parsed.verify_issued_by(parsed)

  // Reject v1 cert (omitted [0] version) with UnsupportedVersion
  let v1_w = @der.DerWriter::new()
  v1_w.write_sequence(c => {
    c.write_sequence(t => {
      t.write_int_u64(1UL)
      t.write_sequence(a => a.write_oid(@der.OID_SM2_SIGN_SM3))
    })
    c.write_sequence(a => a.write_oid(@der.OID_SM2_SIGN_SM3))
    c.write_bit_string(sig[:])
  })
  assert_true(
    catch_x509(() => @x509.Certificate::from_der(v1_w.to_bytes()))
    is Some(@x509.X509Error::UnsupportedVersion),
  )

  // Reject unsupported signature OID with UnsupportedAlgorithm
  let bad_alg_w = @der.DerWriter::new()
  bad_alg_w.write_sequence(c => {
    c.write_sequence(t => t.write_context_explicit(0, x => x.write_int_u64(2UL)))
    c.write_sequence(a => a.write_oid("1.2.840.10045.4.3.2")) // ecdsa-with-SHA256
    c.write_bit_string(sig[:])
  })
  assert_true(
    catch_x509(() => @x509.Certificate::from_der(bad_alg_w.to_bytes()))
    is Some(@x509.X509Error::UnsupportedAlgorithm("1.2.840.10045.4.3.2")),
  )
}

///|
test "CA certificate masquerading as signing or encryption leaf cert is rejected" {
  let pki = @x509.generate_test_pki(b"ca-as-leaf-test")

  // Root CA passed directly in signing slot [0] -> rejected with BadKeyUsage
  assert_true(
    catch_x509(() => {
      @x509.parse_and_verify_dual_certs(
        [pki.ca_cert().raw_der, pki.server_enc_cert().raw_der],
        [pki.ca_cert()],
      )
    })
    is Some(@x509.X509Error::BadKeyUsage(_)),
  )

  // Root CA passed directly in encryption slot [1] -> rejected with BadKeyUsage
  assert_true(
    catch_x509(() => {
      @x509.parse_and_verify_dual_certs(
        [pki.server_sign_cert().raw_der, pki.ca_cert().raw_der],
        [pki.ca_cert()],
      )
    })
    is Some(@x509.X509Error::BadKeyUsage(_)),
  )

  // Intermediate CA that ALSO sets digitalSignature + keyEncipherment must still be rejected as leaf
  let tricky_ca_priv = @sm2.derive_keypair_from_seed(b"tricky-ca-leaf")
  let tricky_ca = @x509.build_sm2_cert(
    {
      serial: 101UL,
      subject_cn: "Tricky Sub-CA",
      issuer_cn: pki.ca_cert().subject_cn,
      not_before: "260101000000Z",
      not_after: "360101000000Z",
      is_ca: true,
      key_usage: {
        digital_signature: true,
        content_commitment: true,
        key_encipherment: true,
        data_encipherment: true,
        key_agreement: true,
        key_cert_sign: true,
        crl_sign: true,
      },
    },
    tricky_ca_priv.public_key(),
    pki.ca_priv(),
  )
  assert_true(
    catch_x509(() => {
      @x509.parse_and_verify_dual_certs(
        [tricky_ca.raw_der, pki.server_enc_cert().raw_der],
        [pki.ca_cert()],
      )
    })
    is Some(@x509.X509Error::BadKeyUsage(_)),
  )
  assert_true(
    catch_x509(() => {
      @x509.parse_and_verify_dual_certs(
        [pki.server_sign_cert().raw_der, tricky_ca.raw_der],
        [pki.ca_cert()],
      )
    })
    is Some(@x509.X509Error::BadKeyUsage(_)),
  )
}

///|
fn build_custom_test_cert(
  serial : UInt64,
  issuer_org : String?,
  issuer_cn : String,
  subject_org : String?,
  subject_cn : String,
  subject_pub : @sm2.PublicKey,
  issuer_priv : @sm2.PrivateKey,
  write_exts : (@der.DerWriter) -> Unit raise @der.DerError,
) -> Bytes raise {
  let write_dn = (w : @der.DerWriter, org : String?, cn : String) => {
    w.write_sequence(name => {
      match org {
        Some(o) =>
          name.write_set(s => {
            s.write_sequence(a => {
              a.write_oid(@der.OID_ORGANIZATION)
              a.write_utf8_string(o)
            })
          })
        None => ()
      }
      name.write_set(s => {
        s.write_sequence(a => {
          a.write_oid(@der.OID_COMMON_NAME)
          a.write_utf8_string(cn)
        })
      })
    })
  }
  let tbs_inner = @der.DerWriter::new()
  tbs_inner.write_context_explicit(0, ctx => ctx.write_int_u64(2UL))
  tbs_inner.write_int_u64(serial)
  tbs_inner.write_sequence(alg => alg.write_oid(@der.OID_SM2_SIGN_SM3))
  write_dn(tbs_inner, issuer_org, issuer_cn)
  tbs_inner.write_sequence(v => {
    v.write_utc_time("260101000000Z")
    v.write_utc_time("360101000000Z")
  })
  write_dn(tbs_inner, subject_org, subject_cn)
  let pub_bytes = subject_pub.to_uncompressed_bytes()
  tbs_inner.write_sequence(spki => {
    spki.write_sequence(alg => {
      alg.write_oid(@der.OID_EC_PUBLIC_KEY)
      alg.write_oid(@der.OID_SM2_CURVE)
    })
    spki.write_bit_string(pub_bytes[:])
  })
  tbs_inner.write_context_explicit(3, ext_wrap => {
    ext_wrap.write_sequence(exts => write_exts(exts))
  })
  let tbs_inner_bytes = tbs_inner.to_bytes()
  let tbs_full_w = @der.DerWriter::new()
  tbs_full_w.write_tlv(@der.TAG_SEQUENCE, tbs_inner_bytes[:])
  let tbs_der = tbs_full_w.to_bytes()
  let sig = @sm2.sign_der(issuer_priv, @sm2.DEFAULT_SM2_ID, tbs_der)
  let cert_w = @der.DerWriter::new()
  cert_w.write_sequence(c => {
    c.write_tlv(@der.TAG_SEQUENCE, tbs_inner_bytes[:])
    c.write_sequence(alg => alg.write_oid(@der.OID_SM2_SIGN_SM3))
    c.write_bit_string(sig[:])
  })
  cert_w.to_bytes()
}

///|
test "RFC 5280 critical/malformed ExtendedKeyUsage enforcement" {
  let pki = @x509.generate_test_pki(b"rfc5280-eku-test")
  let leaf_priv = @sm2.derive_keypair_from_seed(b"rfc5280-eku-leaf")

  // 1. Critical EKU with codeSigning only (1.3.6.1.5.5.7.3.3) -> rejected with BadKeyUsage
  let crit_codesign_der = build_custom_test_cert(
    201UL,
    None,
    pki.ca_cert().subject_cn,
    None,
    "codesign.local",
    leaf_priv.public_key(),
    pki.ca_priv(),
    exts => {
      let eku = @der.DerWriter::new()
      eku.write_sequence(s => s.write_oid("1.3.6.1.5.5.7.3.3"))
      exts.write_sequence(e => {
        e.write_oid(@der.OID_EXT_KEY_USAGE)
        e.write_boolean(true)
        e.write_octet_string(eku.to_bytes()[:])
      })
    },
  )
  assert_true(
    catch_x509(() => @x509.Certificate::from_der(crit_codesign_der))
    is Some(@x509.X509Error::BadKeyUsage(_)),
  )

  // 2. Malformed/empty DER inside EKU OCTET STRING -> rejected with DerError
  let malformed_eku_der = build_custom_test_cert(
    202UL,
    None,
    pki.ca_cert().subject_cn,
    None,
    "bad-eku.local",
    leaf_priv.public_key(),
    pki.ca_priv(),
    exts => {
      exts.write_sequence(e => {
        e.write_oid(@der.OID_EXT_KEY_USAGE)
        e.write_boolean(true)
        e.write_octet_string(b"\x01\x02\x03"[:])
      })
    },
  )
  assert_true(
    catch_x509(() => @x509.Certificate::from_der(malformed_eku_der))
    is Some(@x509.X509Error::DerError(_)),
  )

  let empty_eku_der = build_custom_test_cert(
    203UL,
    None,
    pki.ca_cert().subject_cn,
    None,
    "empty-eku.local",
    leaf_priv.public_key(),
    pki.ca_priv(),
    exts => {
      let eku = @der.DerWriter::new()
      eku.write_sequence(_ => ())
      exts.write_sequence(e => {
        e.write_oid(@der.OID_EXT_KEY_USAGE)
        e.write_octet_string(eku.to_bytes()[:])
      })
    },
  )
  assert_true(
    catch_x509(() => @x509.Certificate::from_der(empty_eku_der))
    is Some(@x509.X509Error::DerError(_)),
  )

  // 3. Non-critical EKU with emailProtection only (1.3.6.1.5.5.7.3.4) -> rejected on leaf dual-cert verification
  let email_leaf_der = build_custom_test_cert(
    204UL,
    None,
    pki.ca_cert().subject_cn,
    None,
    "mail.local",
    leaf_priv.public_key(),
    pki.ca_priv(),
    exts => {
      let eku = @der.DerWriter::new()
      eku.write_sequence(s => s.write_oid("1.3.6.1.5.5.7.3.4"))
      exts.write_sequence(e => {
        e.write_oid(@der.OID_EXT_KEY_USAGE)
        e.write_octet_string(eku.to_bytes()[:])
      })
    },
  )
  assert_true(
    catch_x509(() => {
      @x509.parse_and_verify_dual_certs(
        [email_leaf_der, pki.server_enc_cert().raw_der],
        [pki.ca_cert()],
      )
    })
    is Some(@x509.X509Error::BadKeyUsage(_)),
  )

  // 4. Critical EKU with serverAuth (1.3.6.1.5.5.7.3.1) -> accepted
  let tls_leaf_der = build_custom_test_cert(
    205UL,
    None,
    pki.ca_cert().subject_cn,
    None,
    "tls.local",
    leaf_priv.public_key(),
    pki.ca_priv(),
    exts => {
      let eku = @der.DerWriter::new()
      eku.write_sequence(s => s.write_oid("1.3.6.1.5.5.7.3.1"))
      exts.write_sequence(e => {
        e.write_oid(@der.OID_EXT_KEY_USAGE)
        e.write_boolean(true)
        e.write_octet_string(eku.to_bytes()[:])
      })
    },
  )
  let bundle = @x509.parse_and_verify_dual_certs(
    [tls_leaf_der, pki.server_enc_cert().raw_der],
    [pki.ca_cert()],
  )
  assert_eq(bundle.sign_cert.subject_cn, "tls.local")
}

///|
test "RFC 5280 duplicate extension OID, pathLenConstraint, and full raw DER DN matching" {
  let root_priv = @sm2.derive_keypair_from_seed(b"rfc5280-root")
  let inter_priv = @sm2.derive_keypair_from_seed(b"rfc5280-inter")
  let sign_priv = @sm2.derive_keypair_from_seed(b"rfc5280-sign")
  let enc_priv = @sm2.derive_keypair_from_seed(b"rfc5280-enc")

  // 1. Duplicate extension OID rejected with DerError
  let dup_ext_der = build_custom_test_cert(
    301UL,
    None,
    "Dup Root",
    None,
    "Dup Leaf",
    sign_priv.public_key(),
    root_priv,
    exts => {
      let bc = @der.DerWriter::new()
      bc.write_sequence(_ => ())
      exts.write_sequence(e => {
        e.write_oid(@der.OID_BASIC_CONSTRAINTS)
        e.write_boolean(true)
        e.write_octet_string(bc.to_bytes()[:])
      })
      exts.write_sequence(e => {
        e.write_oid(@der.OID_BASIC_CONSTRAINTS)
        e.write_boolean(true)
        e.write_octet_string(bc.to_bytes()[:])
      })
    },
  )
  assert_true(
    catch_x509(() => @x509.Certificate::from_der(dup_ext_der))
    is Some(@x509.X509Error::DerError(_)),
  )

  // 2. BasicConstraints pathLenConstraint when cA=false rejected with DerError
  let bad_bc_der = build_custom_test_cert(
    302UL,
    None,
    "Bad BC Root",
    None,
    "Bad BC Leaf",
    sign_priv.public_key(),
    root_priv,
    exts => {
      let bc = @der.DerWriter::new()
      bc.write_sequence(s => s.write_int_u64(0UL))
      exts.write_sequence(e => {
        e.write_oid(@der.OID_BASIC_CONSTRAINTS)
        e.write_boolean(true)
        e.write_octet_string(bc.to_bytes()[:])
      })
    },
  )
  assert_true(
    catch_x509(() => @x509.Certificate::from_der(bad_bc_der))
    is Some(@x509.X509Error::DerError(_)),
  )

  // 3. Root CA with pathLenConstraint=0 allows root->leaf but rejects root->inter->leaf
  let root_pl0_der = build_custom_test_cert(
    303UL,
    Some("Org A"),
    "Shared CA CN",
    Some("Org A"),
    "Shared CA CN",
    root_priv.public_key(),
    root_priv,
    exts => {
      let bc = @der.DerWriter::new()
      bc.write_sequence(s => {
        s.write_boolean(true)
        s.write_int_u64(0UL)
      })
      exts.write_sequence(e => {
        e.write_oid(@der.OID_BASIC_CONSTRAINTS)
        e.write_boolean(true)
        e.write_octet_string(bc.to_bytes()[:])
      })
    },
  )
  let root_pl0 = @x509.Certificate::from_der(root_pl0_der)
  let direct_sign_der = build_custom_test_cert(
    304UL,
    Some("Org A"),
    "Shared CA CN",
    Some("Org A"),
    "direct.local",
    sign_priv.public_key(),
    root_priv,
    _ => (),
  )
  let direct_enc_der = build_custom_test_cert(
    305UL,
    Some("Org A"),
    "Shared CA CN",
    Some("Org A"),
    "direct.local",
    enc_priv.public_key(),
    root_priv,
    _ => (),
  )
  let direct_bundle = @x509.parse_and_verify_dual_certs(
    [direct_sign_der, direct_enc_der],
    [root_pl0],
  )
  assert_eq(direct_bundle.sign_cert.subject_cn, "direct.local")

  let inter_der = build_custom_test_cert(
    306UL,
    Some("Org A"),
    "Shared CA CN",
    Some("Org A"),
    "Sub CA",
    inter_priv.public_key(),
    root_priv,
    exts => {
      let bc = @der.DerWriter::new()
      bc.write_sequence(s => s.write_boolean(true))
      exts.write_sequence(e => {
        e.write_oid(@der.OID_BASIC_CONSTRAINTS)
        e.write_boolean(true)
        e.write_octet_string(bc.to_bytes()[:])
      })
    },
  )
  let sub_sign_der = build_custom_test_cert(
    307UL,
    Some("Org A"),
    "Sub CA",
    Some("Org A"),
    "sub.local",
    sign_priv.public_key(),
    inter_priv,
    _ => (),
  )
  let sub_enc_der = build_custom_test_cert(
    308UL,
    Some("Org A"),
    "Sub CA",
    Some("Org A"),
    "sub.local",
    enc_priv.public_key(),
    inter_priv,
    _ => (),
  )
  assert_true(
    catch_x509(() => {
      @x509.parse_and_verify_dual_certs(
        [sub_sign_der, sub_enc_der, inter_der],
        [root_pl0],
      )
    })
    is Some(@x509.X509Error::ChainVerificationFailed(_)),
  )

  // 4. Full raw DER DN matching: same CN="Shared CA CN" but different O="Org B" vs "Org A" -> rejected
  let diff_org_leaf_der = build_custom_test_cert(
    309UL,
    Some("Org B"),
    "Shared CA CN",
    Some("Org B"),
    "orgb.local",
    sign_priv.public_key(),
    root_priv,
    _ => (),
  )
  let diff_org_leaf = @x509.Certificate::from_der(diff_org_leaf_der)
  assert_eq(diff_org_leaf.issuer_cn, root_pl0.subject_cn)
  assert_true(
    catch_x509(() => diff_org_leaf.verify_issued_by(root_pl0))
    is Some(@x509.X509Error::ChainVerificationFailed(_)),
  )
}
