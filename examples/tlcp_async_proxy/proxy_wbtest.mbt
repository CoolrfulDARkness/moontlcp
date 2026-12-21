///|
test "sanitize_header_value strips CRLF and ASCII control characters" {
  assert_eq(
    sanitize_header_value("client.moontlcp.local"),
    "client.moontlcp.local",
  )
  assert_eq(
    sanitize_header_value("evil\r\nX-Admin: true\n\u{0}\u{7f}"),
    "evilX-Admin: true",
  )
}

///|
test "parse_content_length rejects overflow, non-digits, and conflicting duplicates" {
  assert_eq(
    parse_content_length(
      @utf8.encode("POST / HTTP/1.1\r\nContent-Length: 42\r\n\r\n"),
    ),
    Some(42),
  )
  assert_eq(
    parse_content_length(
      @utf8.encode(
        "POST / HTTP/1.1\r\nContent-Length: 42\r\nContent-Length: 42\r\n\r\n",
      ),
    ),
    Some(42),
  )
  let overflow_err = try {
    ignore(
      parse_content_length(
        @utf8.encode(
          "POST / HTTP/1.1\r\nContent-Length: 99999999999999\r\n\r\n",
        ),
      ),
    )
    false
  } catch {
    HttpParseError(_) => true
    _ => false
  }
  assert_true(overflow_err)
  let conflict_err = try {
    ignore(
      parse_content_length(
        @utf8.encode(
          "POST / HTTP/1.1\r\nContent-Length: 10\r\nContent-Length: 20\r\n\r\n",
        ),
      ),
    )
    false
  } catch {
    HttpParseError(_) => true
    _ => false
  }
  assert_true(conflict_err)
  let bad_char_err = try {
    ignore(
      parse_content_length(
        @utf8.encode("POST / HTTP/1.1\r\nContent-Length: -5\r\n\r\n"),
      ),
    )
    false
  } catch {
    HttpParseError(_) => true
    _ => false
  }
  assert_true(bad_char_err)
}
