// Whitebox test: constant-time SM4 S-box equivalence against the GB/T 32907-2016
// reference S-box. The 256 reference values below are an independent in-test copy
// of the standard's S-box used solely as the comparison oracle for `sbox_ct`
// (provenance documented in THIRD_PARTY_NOTICES.md, Section 2).

///|
test "SM4 S-box constant-time masked selection equals GB/T 32907 reference table (all 256 values)" {
  let reference : FixedArray[Byte] = [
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
  assert_eq(reference.length(), 256)
  // Every input byte must produce the standard's table value through the
  // production constant-time S-box path `tau` (no secret-dependent memory
  // access anywhere): drive byte b through the most significant lane.
  for b = 0; b < 256; b = b + 1 {
    let got = tau(b.reinterpret_as_uint() << 24) >> 24
    let want = reference[b].to_uint()
    assert_eq(got, want)
  }
  // tau must apply the constant-time S-box to all four bytes of the word.
  let a = 0x01020304U
  let expect = (reference[1].to_uint() << 24) |
    (reference[2].to_uint() << 16) |
    (reference[3].to_uint() << 8) |
    reference[4].to_uint()
  assert_eq(tau(a), expect)
}
