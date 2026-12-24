# MoonTLCP v0.5.0 性能基准与对标报告

> 本报告记录 MoonTLCP v0.5.0（8/16-block 并行 bit-sliced SM4）在 Wasm / Native 两端的实测吞吐、与 v0.4.1 标量 4-lane 路径的前后对比、与 OpenSSL 3.5.6 的同机对比，以及 `.wasm` 产物尺寸变化。**所有数字均来自本机实测命令输出；本机未安装 Tongsuo 8.4.0 与 GmSSL，因此这两列明确标注为“未实测”，不编造任何数据。**

## 1. 测试环境与方法

| 项目 | 值 |
| :--- | :--- |
| 主机 | Windows 11 x86_64（P16-PRO） |
| MoonBit 工具链 | `moon 0.1.20261218` / `moonc v1.0.0-rc3+59b6157b9`（MoonBit 1.0.0-rc3） |
| OpenSSL | OpenSSL 3.5.6 7 Apr 2026（`/mingw64/bin/openssl`） |
| Tongsuo 8.4.0 | 本机未安装（Linux CI 作业 `tongsuo-tlcp-interop` 负责实时互操作） |
| GmSSL | 本机未安装 |
| MoonTLCP 基准命令 | `moon bench --release --target wasm -p bench` / `moon bench --release --target native -p bench` |
| OpenSSL 基准命令 | `openssl speed -evp <cipher> [-aead|-decrypt] -seconds 2` |

说明：

- MoonTLCP 的 ECB/CBC 基准包含 PKCS#7 填充与模式封装开销；CTR/GCM 包含完整记录/计数器与 GHASH/Tag 开销。OpenSSL `speed` 测量的是 EVP 原始密码吞吐，因此两者是**同机、同数据规模（16KB）的近似对比**，不是逐指令等价对比。
- 所有 MoonTLCP 数字为 `moon bench` 10 组采样的均值；SM4 前后对比使用专门复测的稳定值（`-i 2-11`），全量 28 项基准另见 §5。
- 吞吐换算：`16384 bytes / mean_time`，单位 MB/s（十进制 10^6）。

## 2. SM4 并行路径前后对比（v0.4.1 标量 4-lane → v0.5.0 并行）

v0.5.0 在 `crypto/sm4/sm4_parallel.mbt` 中新增：

- **Native**：`V128` 4×32-bit lane bit-sliced `tau_v128`，一次处理 4 个 SM4 word（16 字节），按 16/8/4 block 分组调度；
- **Wasm / JS**：`UInt64` 2×32-bit lane SWAR `tau64`，一次处理 2 个 SM4 word（8 字节），按 16/8/4/2 block 分组调度；
- 两种路径均复用与标量 `tau` 完全相同的零查表、无分支代数电路；尾部不足 4/2 block 时回退到标量 `encrypt_block_inplace` / `decrypt_block_inplace`。

### 2.1 Wasm（`--target wasm --release`）

| 基准 | v0.4.1 标量 | v0.5.0 并行 | 加速比 |
| :--- | ---: | ---: | ---: |
| SM4-ECB encrypt 1KB | 172.81 µs | 132.13 µs | **1.31×** |
| SM4-ECB encrypt 16KB | 2.81 ms | 2.08 ms | **1.35×** |
| SM4-CTR encrypt 1KB | 191.12 µs | 147.39 µs | **1.30×** |
| SM4-CTR encrypt 16KB | 3.10 ms | 2.37 ms | **1.31×** |
| SM4-CBC decrypt 16KB | 3.19 ms | 2.40 ms | **1.33×** |
| SM4-GCM encrypt 1KB | 286.66 µs | 238.02 µs | **1.20×** |
| SM4-GCM encrypt 16KB | 4.37 ms | 3.59 ms | **1.22×** |
| SM4-CBC encrypt 1KB | 186.41 µs | 191.98 µs | 0.97×（串行链，未并行化） |
| SM4-CBC encrypt 16KB | 2.99 ms | 2.96 ms | 1.01×（串行链，未并行化） |

> Wasm 端 `V128` 在 `moonrun` 解释器下实测 `tau_v128` 单次约 815 ns，而标量 `tau` 约 85 ns（解释器对多 V128 局部变量溢出敏感），因此 Wasm/JS 选择 `UInt64` SWAR 2-lane 路径；Native 端 `V128` 单次 `tau_v128` 约 252 ns 对标量 `tau` 约 238 ns，按 4 word/次折算约 4× 吞吐，因此 Native 选择 `V128` 路径。

### 2.2 Native（`--target native --release`，MSVC）

| 基准 | v0.4.1 标量 | v0.5.0 并行 | 加速比 |
| :--- | ---: | ---: | ---: |
| SM4-ECB encrypt 1KB | 153.73 µs | 63.42 µs | **2.42×** |
| SM4-ECB encrypt 16KB | 2.43 ms | 969.35 µs | **2.51×** |
| SM4-CTR encrypt 1KB | 163.99 µs | 70.59 µs | **2.32×** |
| SM4-CTR encrypt 16KB | 2.58 ms | 1.15 ms | **2.24×** |
| SM4-CBC decrypt 16KB | 2.65 ms | 1.15 ms | **2.30×** |
| SM4-GCM encrypt 1KB | 245.50 µs | 159.95 µs | **1.53×** |
| SM4-GCM encrypt 16KB | 3.90 ms | 2.37 ms | **1.65×** |
| SM4-CBC encrypt 1KB | 160.78 µs | 164.65 µs | 0.98×（串行链，未并行化） |
| SM4-CBC encrypt 16KB | 2.58 ms | 2.55 ms | 1.01×（串行链，未并行化） |

> CBC 加密因块间依赖无法跨块并行，保持标量路径；CBC 解密、ECB、CTR、GCM 的 CTR 密钥流均走并行路径。GCM 的 GHASH 仍为串行 128-bit 位循环，是 GCM 加速比低于 ECB/CTR 的主要原因。

## 3. 与 OpenSSL 3.5.6 同机对比（16KB，MB/s）

| 算法/模式 | MoonTLCP Wasm | MoonTLCP Native | OpenSSL 3.5.6 | OpenSSL / Native | OpenSSL / Wasm |
| :--- | ---: | ---: | ---: | ---: | ---: |
| SM4-ECB | 7.88 | 16.90 | 44.18 | 2.61× | 5.61× |
| SM4-CTR | 6.91 | 14.25 | 40.17 | 2.82× | 5.81× |
| SM4-CBC 加密 | 5.54 | 6.43 | 41.87 | 6.52× | 7.56× |
| SM4-CBC 解密 | 6.83 | 14.25 | 44.55 | 3.13× | 6.53× |
| SM4-GCM | 4.56 | 6.91 | 44.20 | 6.39× | 9.69× |
| SM3 | 12.51 | 20.07 | 87.24 | 4.35× | 6.98× |

解读：

- OpenSSL 3.5.6 的 SM4 为高度优化的 C/汇编实现（含 AES-NI/AVX 等平台优化路径），MoonTLCP 为纯 MoonBit、零 FFI、零查表、恒定时间实现；Native 端 ECB/CTR 已进入 OpenSSL 的 2.6–2.8× 区间，CBC 解密 3.1×。
- CBC 加密与 GCM 的差距主要来自：CBC 加密天然串行；GCM 的 GHASH 在 MoonTLCP 中仍是 128 轮串行位循环（未使用 CLMUL/查表），而 OpenSSL 使用 PCLMULQDQ 加速。
- SM3 差距来自纯 MoonBit 标量压缩函数 vs OpenSSL 的汇编优化实现；本项目优先保证三端一致、零 FFI 与恒定时间属性。

## 4. `.wasm` 产物尺寸

| 版本 | `cmd/main/main.wasm`（release） | 变化 |
| :--- | ---: | ---: |
| v0.4.1（`main`，f8a0ce3） | 201,196 B | — |
| v0.5.0（`feat/v0.5.0`） | 203,484 B | **+2,288 B（+1.14%）** |

构建命令：`moon build --release --target wasm cmd/main`。增量来自并行 SM4 路径（Native 的 `V128` 代码在 wasm 目标下被 `#cfg` 裁剪，Wasm 仅包含 SWAR 2-lane 路径）与新增的 `#cfg` 分发逻辑。

## 5. 全量 28 项基准实测（v0.5.0，`moon bench --release`）

### 5.1 密码原语与协议

| 基准 | Wasm | Native |
| :--- | ---: | ---: |
| SM3 1KB | 87.59 µs | 55.74 µs |
| SM3 16KB | 1.31 ms | 816.50 µs |
| SM4-ECB encrypt 1KB | 134.51 µs | 47.96 µs |
| SM4-ECB encrypt 16KB | 2.06 ms | 967.06 µs |
| SM4-CTR encrypt 1KB | 160.85 µs | 68.73 µs |
| SM4-CTR encrypt 16KB | 2.40 ms | 945.04 µs |
| SM4-CBC encrypt 1KB | 203.20 µs | 93.55 µs |
| SM4-CBC encrypt 16KB | 3.18 ms | 2.23 ms |
| SM4-CBC decrypt 16KB | 2.42 ms | 838.81 µs |
| SM4-GCM encrypt 1KB | 235.12 µs | 159.45 µs |
| SM4-GCM encrypt 16KB | 4.01 ms | 2.39 ms |
| SM2 sign DER | 49.28 ms | 52.24 ms |
| SM2 verify DER | 76.81 ms | 85.19 ms |
| SM2 ASN.1 encrypt 48B | 97.50 ms | 102.13 ms |
| SM2 ASN.1 decrypt 48B | 44.32 ms | 51.93 ms |
| SM2 key exchange (GB/T 32918.3) | 90.15 ms | 111.33 ms |
| X.509 SM2 cert parse + verify | 72.43 ms | 88.75 ms |
| RecordLayer SM4-CBC-HMAC-SM3 seal+open 1KB | 723.20 µs | 449.87 µs |
| RecordLayer SM4-GCM seal+open 1KB | 541.85 µs | 338.59 µs |

> 全量 Native 运行中部分 SM4 基准存在较大方差（例如 CBC 1KB 93.55 µs、CTR 16KB 945.04 µs），SM4 前后对比请以 §2 的专门复测值为准。

### 5.2 SM9 BN256

| 基准 | Wasm | Native |
| :--- | ---: | ---: |
| SM9 BN256 R-ate pairing e(P2, P1) | 328.75 ms | 488.11 ms |
| SM9 G1 scalar mul | 69.11 ms | 99.23 ms |
| SM9 G2 scalar mul | 188.13 ms | 283.79 ms |
| SM9 sign (GB/T 38635.2) | 1.08 s | 1.53 s |
| SM9 verify (GB/T 38635.2) | 1.73 s | 2.24 s |
| SM9 key exchange roundtrip (GB/T 38635.3) | 3.91 s | 5.13 s |
| SM9 KEM encap+decap (GB/T 38635.4) | 1.56 s | 2.14 s |
| SM9 PKE KDF-XOR encrypt+decrypt | 1.51 s | 2.10 s |
| SM9 PKE SM4-ECB-PKCS7 encrypt+decrypt | 1.61 s | 2.15 s |

## 6. Tongsuo 8.4.0 / GmSSL 对标状态（如实记录）

本机（Windows）未安装 Tongsuo 8.4.0 与 GmSSL，因此**未获取这两者的吞吐数字，本报告不填写任何推测值**。可在 Linux 环境用以下命令复现同口径对比：

```bash
# Tongsuo 8.4.0（enable-ntls）
./config --prefix="$HOME/.cache/tongsuo-8.4.0" enable-ntls no-shared no-tests
make -j"$(nproc)" && make install_sw install_ssldirs
"$HOME/.cache/tongsuo-8.4.0/bin/openssl" speed -evp sm4-cbc -seconds 2
"$HOME/.cache/tongsuo-8.4.0/bin/openssl" speed -evp sm4-ctr -seconds 2
"$HOME/.cache/tongsuo-8.4.0/bin/openssl" speed -evp sm4-gcm -aead -seconds 2
"$HOME/.cache/tongsuo-8.4.0/bin/openssl" speed -evp sm3 -seconds 2

# GmSSL 3.x
git clone --depth 1 https://github.com/guanzhi/GmSSL.git
cmake -S GmSSL -B GmSSL/build -DCMAKE_BUILD_TYPE=Release
cmake --build GmSSL/build -j"$(nproc)"
GmSSL/build/bin/gmssl speed sm4-cbc
GmSSL/build/bin/gmssl speed sm3
```

Tongsuo 8.4.0 的 TLCP 1.1 实时互操作（ECC + ECDHE mTLS + 长连接/多连接压测）由 `harness/interop_tongsuo.py` 与 Linux CI 作业 `tongsuo-tlcp-interop` 验证，不在本机吞吐表中伪造数字。

## 7. 复现命令

```bash
# MoonTLCP SM4 前后对比（Wasm / Native）
moon bench --release --target wasm -p bench -f bench_wbtest.mbt -i 2-11
moon bench --release --target native -p bench -f bench_wbtest.mbt -i 2-11

# 全量 28 项基准
moon bench --release --target wasm -p bench
moon bench --release --target native -p bench

# OpenSSL 3.5.6 同机对比
openssl speed -evp sm4-ecb -seconds 2
openssl speed -evp sm4-cbc -seconds 2
openssl speed -evp sm4-cbc -decrypt -seconds 2
openssl speed -evp sm4-ctr -seconds 2
openssl speed -evp sm4-gcm -aead -seconds 2
openssl speed -evp sm3 -seconds 2

# .wasm 产物尺寸
moon build --release --target wasm cmd/main
ls -l _build/wasm/release/build/cmd/main/main.wasm
```
