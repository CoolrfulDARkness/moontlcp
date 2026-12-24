///|
/// Microbenchmarks for the scalar `tau` and parallel `tau_v128` / `tau64`
/// S-box circuits. Run with:
///   moon bench --release --target wasm -p crypto/sm4
///   moon bench --release --target native -p crypto/sm4

///|
test "tau scalar" (b : @bench.T) {
  let mut x = 0x12345678U
  b.bench(fn() {
    x = tau(x) ^ 0x9E3779B9U
    b.keep(x)
  })
}

///|
#cfg(target="native")
test "tau_v128" (b : @bench.T) {
  let v = @simd.i32x4_const(0x12345678U, 0x9ABCDEF0U, 0x0F1E2D3CU, 0x4B5A6978U)
  b.bench(fn() {
    let r = tau_v128(v)
    b.keep(@simd.i32x4_extract_lane(r, 0))
  })
}

///|
#cfg(not(target="native"))
test "tau64" (b : @bench.T) {
  let v = 0x123456789ABCDEF0UL
  b.bench(fn() { b.keep(tau64(v)) })
}
