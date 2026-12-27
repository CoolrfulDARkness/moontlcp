# MoonTLCP v0.5.0 性能基准与对标报告（RC3 复测版）

> 本报告记录 MoonTLCP v0.5.0（8/16-block 并行 bit-sliced SM4）在 Wasm / Native 两端的实测吞吐、与 v0.4.1 / `main`（`f8a0ce3`，RC3 迁移后）标量 4-lane 路径的前后对比、与 OpenSSL 3.5.6 的同机对比，以及 `.wasm` 产物尺寸变化。**所有数字均来自 2026-12-25 在 RC3 工具链下的 3 次独立实测；本机未安装 Tongsuo 8.4.0 与 GmSSL，因此这两列明确标注为“未实测”，不编造任何数据。** 原始输出摘要见 [`BENCHMARK_RAW_RC3.md`](BENCHMARK_RAW_RC3.md)。

## 1. 测试环境、方法与负载条件

| 项目 | 值 |
| :--- | :--- |
| 主机 | Windows 11 x86_64（P16-PRO） |
| MoonBit 工具链 | `moon 0.1.20261218` / `moonc v1.0.0-rc3+59b6157b9` / `moonrun 0.1.20261218`（MoonBit 1.0.0-rc3） |
| OpenSSL | `OpenSSL 3.5.6 7 Apr 2026`（`/mingw64/bin/openssl`） |
| Tongsuo 8.4.0 | 本机未安装（Linux CI 作业 `tongsuo-tlcp-interop` 负责实时互操作） |
| GmSSL | 本机未安装 |
| MoonTLCP 基准命令 | `moon bench --release --target wasm -p bench` / `moon bench --release --target native -p bench` |
| OpenSSL 基准命令 | `openssl speed -evp <cipher> [-aead|-decrypt] -seconds 2` |
| 运行次数 | 每个命令独立运行 **3 次**；每次 `moon bench` 对每项基准执行 10 组采样 |
| 负载条件 | 测量期间未并发运行其他构建/测试/浏览器等重负载；Windows 后台服务与 CPU 频率/温度调节仍会影响绝对值 |
| 统计口径 | 表中 `mean ± stdev` 为 **3 次独立运行均值**的均值与样本标准差；中位数与逐次运行值见 [`BENCHMARK_RAW_RC3.md`](BENCHMARK_RAW_RC3.md) |
| 吞吐换算 | `16384 bytes / mean_time / 10^6`，单位 MB/s（十进制 10^6） |

说明：

- MoonTLCP 的 ECB/CBC 基准包含 PKCS#7 填充与模式封装开销；CTR/GCM 包含完整记录/计数器与 GHASH/Tag 开销。OpenSSL `speed` 测量的是 EVP 原始密码吞吐，因此两者是**同机、同数据规模（16KB）的近似对比**，不是逐指令等价对比。
- 本机为共享桌面环境，SM9 与部分 Native 基准存在明显运行间方差（例如 SM9 verify、RecordLayer Native）；因此同时给出 3 次运行均值、中位数与标准差，**建议以中位数作为稳健参考**。
- 基线 `v0.4.1 / main（f8a0ce3，RC3 迁移后）` 通过 `git archive f8a0ce3` 解出独立工作目录，使用同一 RC3 工具链与同一份 28 项基准文件（仅将 `TestPki` 字段访问适配为基线版本的公开字段）测量 3 次。

## 2. SM4 并行路径前后对比（v0.4.1 标量 4-lane → v0.5.0 并行）

v0.5.0 在 `crypto/sm4/sm4_parallel.mbt` 中新增：

- **Native**：`V128` 4×32-bit lane bit-sliced `tau_v128`，一次处理 4 个 SM4 word（16 字节），按 16/8/4 block 分组调度；
- **Wasm / JS**：`UInt64` 2×32-bit lane SWAR `tau64`，一次处理 2 个 SM4 word（8 字节），按 16/8/4/2 block 分组调度；
- 两种路径均复用与标量 `tau` 完全相同的零查表、无分支代数电路；尾部不足 4/2 block 时回退到标量 `encrypt_block_inplace` / `decrypt_block_inplace`。

### 2.1 Wasm（`--target wasm --release`，3 次运行均值 ± 标准差）

| 基准 | v0.4.1 / main（f8a0ce3） | v0.5.0 并行 | 加速比（均值） |
| :--- | ---: | ---: | ---: |
| SM4-ECB encrypt 1KB | 45.77 µs ± 0.28 µs | 29.98 µs ± 0.29 µs | **1.53×** |
| SM4-ECB encrypt 16KB | 718.05 µs ± 1.13 µs | 464.37 µs ± 2.84 µs | **1.55×** |
| SM4-CTR encrypt 1KB | 49.21 µs ± 0.31 µs | 33.43 µs ± 0.19 µs | **1.47×** |
| SM4-CTR encrypt 16KB | 776.47 µs ± 0.44 µs | 528.81 µs ± 7.28 µs | **1.47×** |
| SM4-CBC decrypt 16KB | 801.17 µs ± 3.62 µs | 525.79 µs ± 4.85 µs | **1.52×** |
| SM4-GCM encrypt 1KB | 68.00 µs ± 0.09 µs | 54.10 µs ± 0.36 µs | **1.26×** |
| SM4-GCM encrypt 16KB | 1.040 ms ± 10.00 µs | 801.33 µs ± 6.12 µs | **1.30×** |
| SM4-CBC encrypt 1KB | 50.13 µs ± 1.28 µs | 49.58 µs ± 0.18 µs | 1.01×（串行链，未并行化） |
| SM4-CBC encrypt 16KB | 776.76 µs ± 6.48 µs | 777.02 µs ± 2.03 µs | 1.00×（串行链，未并行化） |

### 2.2 Native（`--target native --release`，MSVC，3 次运行均值 ± 标准差）

| 基准 | v0.4.1 / main（f8a0ce3） | v0.5.0 并行 | 加速比（均值） |
| :--- | ---: | ---: | ---: |
| SM4-ECB encrypt 1KB | 49.00 µs ± 0.19 µs | 17.97 µs ± 0.16 µs | **2.73×** |
| SM4-ECB encrypt 16KB | 769.30 µs ± 4.52 µs | 277.04 µs ± 2.41 µs | **2.78×** |
| SM4-CTR encrypt 1KB | 49.56 µs ± 0.03 µs | 19.40 µs ± 0.18 µs | **2.55×** |
| SM4-CTR encrypt 16KB | 793.20 µs ± 5.21 µs | 304.94 µs ± 1.19 µs | **2.60×** |
| SM4-CBC decrypt 16KB | 806.11 µs ± 2.47 µs | 308.68 µs ± 0.96 µs | **2.61×** |
| SM4-GCM encrypt 1KB | 68.98 µs ± 0.32 µs | 38.34 µs ± 0.16 µs | **1.80×** |
| SM4-GCM encrypt 16KB | 1.063 ms ± 5.77 µs | 570.60 µs ± 0.85 µs | **1.86×** |
| SM4-CBC encrypt 1KB | 50.65 µs ± 0.33 µs | 50.57 µs ± 0.20 µs | 1.00×（串行链，未并行化） |
| SM4-CBC encrypt 16KB | 794.73 µs ± 4.32 µs | 793.78 µs ± 3.89 µs | 1.00×（串行链，未并行化） |

> CBC 加密因块间依赖无法跨块并行，保持标量路径；CBC 解密、ECB、CTR、GCM 的 CTR 密钥流均走并行路径。GCM 的 GHASH 仍为串行 128-bit 位循环，是 GCM 加速比低于 ECB/CTR 的主要原因。

## 3. 与 OpenSSL 3.5.6 同机对比（16KB，MB/s）

| 算法/模式 | MoonTLCP Wasm | MoonTLCP Native | OpenSSL 3.5.6 | OpenSSL / Native | OpenSSL / Wasm |
| :--- | ---: | ---: | ---: | ---: | ---: |
| SM4-ECB | 35.28 | 59.14 | 128.09 ± 2.34 | 2.17× | 3.63× |
| SM4-CTR | 30.98 | 53.73 | 112.46 ± 0.79 | 2.09× | 3.63× |
| SM4-CBC 加密 | 21.09 | 20.64 | 116.09 ± 1.17 | 5.62× | 5.51× |
| SM4-CBC 解密 | 31.16 | 53.08 | 126.64 ± 1.18 | 2.39× | 4.06× |
| SM4-GCM | 20.45 | 28.71 | 125.16 ± 1.66 | 4.36× | 6.12× |
| SM3 | 64.47 | 93.10 | 331.32 ± 8.77 | 3.56× | 5.14× |

解读：

- OpenSSL 3.5.6 的 SM4 为高度优化的 C/汇编实现（含 AES-NI/AVX 等平台优化路径），MoonTLCP 为纯 MoonBit、零 FFI、零查表、恒定时间实现；Native 端 ECB/CTR 已进入 OpenSSL 的 2.1–2.2× 区间，CBC 解密 2.4×。
- CBC 加密与 GCM 的差距主要来自：CBC 加密天然串行；GCM 的 GHASH 在 MoonTLCP 中仍是 128 轮串行位循环（未使用 CLMUL/查表），而 OpenSSL 使用 PCLMULQDQ 加速。
- SM3 差距来自纯 MoonBit 标量压缩函数 vs OpenSSL 的汇编优化实现；本项目优先保证三端一致、零 FFI 与恒定时间属性。
- OpenSSL 的 3 次运行均值 ± 标准差与逐次值见 [`BENCHMARK_RAW_RC3.md`](BENCHMARK_RAW_RC3.md)；`openssl version -a` 与 `CPUINFO` 已记录在原始日志中。

## 4. `.wasm` 产物尺寸

| 版本 | `cmd/main/main.wasm`（release） | 变化 |
| :--- | ---: | ---: |
| v0.4.1 / main（`f8a0ce3`，RC3 迁移后） | 201,196 B | — |
| v0.5.0（`0f3ae63`，含 P0-1 封装修复） | 208,110 B | **+6,914 B（+3.44%）** |
| v0.5.0（当前 HEAD `74c81aa`，`CertificateVerify` 摘要修复后） | 208,074 B | **+6,878 B（+3.42%）** |

构建命令：`moon build --release --target wasm cmd/main`。增量来自并行 SM4 路径（Native 的 `V128` 代码在 wasm 目标下被 `#cfg` 裁剪，Wasm 仅包含 SWAR 2-lane 路径）、新增 `#cfg` 分发逻辑，以及 P0-1 封装/只读访问器与配置构造器代码。此前报告中的 203,484 B 是 P0-1 封装修复前的单次测量值；208,110 B 为 `0f3ae63` 实测值，`4fbcc75` 将 `CertificateVerify` 改为签 `SM3(transcript)` 后 `raw_bytes()` 在 release 中被裁剪，当前 HEAD 实测为 208,074 B。

## 5. 全量 28 项基准实测（v0.5.0，3 次运行均值 ± 标准差）

### 5.1 密码原语与协议

| 基准 | Wasm | Native |
| :--- | ---: | ---: |
| SM3 1KB | 17.33 µs ± 0.18 µs | 11.81 µs ± 0.04 µs |
| SM3 16KB | 254.14 µs ± 1.87 µs | 175.98 µs ± 0.21 µs |
| SM4-ECB encrypt 1KB | 29.98 µs ± 0.29 µs | 17.97 µs ± 0.16 µs |
| SM4-ECB encrypt 16KB | 464.37 µs ± 2.84 µs | 277.04 µs ± 2.41 µs |
| SM4-CTR encrypt 1KB | 33.43 µs ± 0.19 µs | 19.40 µs ± 0.18 µs |
| SM4-CTR encrypt 16KB | 528.81 µs ± 7.28 µs | 304.94 µs ± 1.19 µs |
| SM4-CBC encrypt 1KB | 49.58 µs ± 0.18 µs | 50.57 µs ± 0.20 µs |
| SM4-CBC encrypt 16KB | 777.02 µs ± 2.03 µs | 793.78 µs ± 3.89 µs |
| SM4-CBC decrypt 16KB | 525.79 µs ± 4.85 µs | 308.68 µs ± 0.96 µs |
| SM4-GCM encrypt 1KB | 54.10 µs ± 0.36 µs | 38.34 µs ± 0.16 µs |
| SM4-GCM encrypt 16KB | 801.33 µs ± 6.12 µs | 570.60 µs ± 0.85 µs |
| SM2 sign DER | 11.137 ms ± 0.103 ms | 11.713 ms ± 0.099 ms |
| SM2 verify DER | 18.433 ms ± 0.159 ms | 17.967 ms ± 0.072 ms |
| SM2 ASN.1 encrypt 48B | 22.677 ms ± 0.433 ms | 22.723 ms ± 0.081 ms |
| SM2 ASN.1 decrypt 48B | 11.363 ms ± 0.055 ms | 11.360 ms ± 0.135 ms |
| SM2 key exchange (GB/T 32918.3) | 23.263 ms ± 0.100 ms | 23.703 ms ± 0.060 ms |
| X.509 SM2 cert parse + verify | 23.907 ms ± 8.386 ms | 19.630 ms ± 1.377 ms |
| RecordLayer SM4-CBC-HMAC-SM3 seal+open 1KB | 156.99 µs ± 1.13 µs | 137.06 µs ± 32.52 µs |
| RecordLayer SM4-GCM seal+open 1KB | 118.81 µs ± 3.74 µs | 121.68 µs ± 70.54 µs |

### 5.2 SM9 BN256

| 基准 | Wasm | Native |
| :--- | ---: | ---: |
| SM9 BN256 R-ate pairing e(P2, P1) | 82.727 ms ± 8.383 ms | 146.833 ms ± 77.305 ms |
| SM9 G1 scalar mul | 16.260 ms ± 0.520 ms | 23.100 ms ± 1.501 ms |
| SM9 G2 scalar mul | 52.883 ms ± 16.807 ms | 64.023 ms ± 8.473 ms |
| SM9 sign (GB/T 38635.2) | 251.547 ms ± 15.843 ms | 322.110 ms ± 3.727 ms |
| SM9 verify (GB/T 38635.2) | 394.693 ms ± 87.277 ms | 482.010 ms ± 31.292 ms |
| SM9 key exchange roundtrip (GB/T 38635.3) | 906.590 ms ± 167.500 ms | 1.113 s ± 0.051 s |
| SM9 KEM encap+decap (GB/T 38635.4) | 372.100 ms ± 60.916 ms | 449.570 ms ± 4.523 ms |
| SM9 PKE KDF-XOR encrypt+decrypt | 353.787 ms ± 7.644 ms | 449.240 ms ± 2.570 ms |
| SM9 PKE SM4-ECB-PKCS7 encrypt+decrypt | 392.853 ms ± 47.641 ms | 454.513 ms ± 12.067 ms |

> 全量运行中部分项存在较大运行间方差（例如 X.509 Wasm、SM9 verify、RecordLayer Native）；中位数与逐次运行值见 [`BENCHMARK_RAW_RC3.md`](BENCHMARK_RAW_RC3.md)。SM4 前后对比请以 §2 的专门复测值为准。

## 6. `tau` / `tau_v128` / `tau64` 微基准（P3-7 复现）

仓库内新增 `crypto/sm4/sm4_bench_wbtest.mbt`，可通过以下命令复现：

```bash
moon bench --release --target wasm -p crypto/sm4
moon bench --release --target native -p crypto/sm4
```

3 次独立运行均值 ± 标准差（每次 10 组采样）：

| 微基准 | Wasm | Native |
| :--- | ---: | ---: |
| 标量 `tau`（1 word/次） | 34.21 ns ± 0.30 ns | 51.24 ns ± 0.86 ns |
| `tau64`（2 words/次，Wasm/JS 路径） | 22.40 ns ± 0.40 ns | —（`#cfg(not(target="native"))`） |
| `tau_v128`（4 words/次，Native 路径） | —（`#cfg(target="native")`） | 59.52 ns ± 6.08 ns |

按每次调用处理的 word 数折算：Wasm `tau64` 约 11.2 ns/word（对标量 34.2 ns/word 约 3.05×），Native `tau_v128` 约 14.9 ns/word（对标量 51.2 ns/word 约 3.44×）；实际 SM4 模式加速比受分组调度、内存拷贝与 GHASH 等开销影响，见 §2。此前报告中的 Wasm `tau_v128` 815 ns / 标量 85 ns、Native `tau_v128` 252 ns / 标量 238 ns 无法在仓库内复现，已由本节实测值替换。

## 7. Tongsuo 8.4.0 / GmSSL 对标状态（如实记录）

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

## 8. 复现命令

```bash
# 全量 28 项基准（各运行 3 次）
moon bench --release --target wasm -p bench
moon bench --release --target native -p bench

# tau / tau64 / tau_v128 微基准
moon bench --release --target wasm -p crypto/sm4
moon bench --release --target native -p crypto/sm4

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

## 9. 原始输出摘要

- 完整 3 次运行逐项值、均值/中位数/标准差、OpenSSL 16384-byte 列与 `CPUINFO` 见 [`BENCHMARK_RAW_RC3.md`](BENCHMARK_RAW_RC3.md)。
- 原始日志（本机）位于 `~/.capy/work/bench-rc3/`，包含 `wasm-v050-run{1,2,3}.txt`、`native-v050-run{1,2,3}.txt`、`wasm-v041-run{1,2,3}.txt`、`native-v041-run{1,2,3}.txt`、`openssl-*-run{1,2,3}.txt`、`tau-*-run{1,2,3}.txt`。
- 示例原始片段（OpenSSL 3.5.6 `sm4-ecb` run1，16384 bytes 列）：

```text
The 'numbers' are in 1000s of bytes per second processed.
type             16 bytes     64 bytes    256 bytes   1024 bytes   8192 bytes  16384 bytes
SM4-ECB         116732.80k   123622.67k   126229.50k   127752.89k   126247.74k   127141.90k
```
