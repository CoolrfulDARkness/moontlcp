# moontlcp

**纯 MoonBit 源码、零 C/FFI 绑定、类型安全的国密全栈安全基础设施：TLCP 1.1 双证书传输层协议（PKI） + SM9 BN256 标识密码全套算法（IBC），共享统一 SM3 / SM4 / CT 密码核心**

> 遵循 **GM/T 0024-2014 / GB/T 38636-2020（TLCP 1.1）**、**GB/T 38635-2020 / GM/T 0044-2016（SM9 Part 1–5）**、**GM/T 0015-2023**、**GB/T 32905-2016（SM3）**、**GB/T 32907-2016（SM4）**、**GB/T 32918-2016（SM2）** 与 **RFC 8998（SM4-GCM）**。  
> 一套零 FFI 绑定、零外部依赖的纯 MoonBit 源码原生运行于 **WebAssembly (Wasm) / JavaScript (JS) / Native (MSVC/GCC)** 三端（native 产物仅链接 MoonBit 工具链自带的标准 runtime），**201 项核心全量测试零警告通过**，并通过 **Tongsuo 8.4.0（`enable-ntls`）Linux CI 双向实时 TCP TLCP 1.1 互操作（8/8，覆盖 ECC + ECDHE mTLS 与长连接/多连接压测）**、**OpenSSL 3.5.6 实时双向 8/8 跨语言字节级对拍**、**原生 `moonbitlang/async/socket` 并发 TLCP 1.1 反向代理（`examples/tlcp_async_proxy/`，8/8 Native TCP 闭环）**、**Node.js 真实 OS TCP Socket 端到端闭环** 与 **`examples/consumer` 已发布包外部消费验证（4/4）**。
> **当前发布版本：`v0.5.3`（文档口径收敛、安全披露流程、审计准备与部署控制文档；库源码/ABI 与 `v0.5.0` 相同）**

- **在线零安装交互实验室（GitHub Pages）**：<https://coolrfuldarkness.github.io/moontlcp/>（浏览器内实时运行纯 MoonBit 编译的 TLCP 1.1 双证书握手显微镜、红队篡改攻防、Session ID 带宽对比与 SM9 邮箱即公钥交互台）
- **mooncakes.io 安装**：
  ```bash
  moon add CoolrfulDARkness/moontlcp
  ```

---

## 核心特性

- **零外部依赖、零 FFI 绑定、零 `unsafe`**：项目源码不含任何 C/FFI 绑定；所有国密算法、双线性对、X.509 DER 解析与 Sans-I/O 状态机均 100% 纯 MoonBit 实现，native 产物仅链接 MoonBit 工具链自带的标准 runtime，因此天然杜绝 C/C++ 缓冲区溢出与 Heartbleed 类内存越界风险。
- **共享统一国密密码基座（零重复核心实现 + 恒定时间侧信道防护）**：
  - `crypto/ct`：恒定时间比较（`ct_eq`/`ct_eq_view`）、无分支比较/选择与清零原语，为 TLCP 记录层、SM2、SM4 及 SM9 统一复用。
  - `crypto/sm3`：**GB/T 32905-2016** 唯一流式/单次 SM3 压缩内核（含 `update_byte`/`reset`/`clone`）、RFC 2104 HMAC-SM3、GM/T 0024 `P_SM3` PRF、GB/T 32918.4 KDF。
  - `crypto/sm4`：**GB/T 32907-2016** 唯一 SM4 分组核，完整支持 **恒定时间 PKCS#7 ECB（供 SM9 Part 4 复用）**、**CBC**、**CTR** 以及 **RFC 8998 / GM/T 0024-2023 SM4-GCM AEAD**；**v0.4.0 零查表 4-lane SWAR bit-sliced 恒定时间 S-box**——基于双侧对称仿射 $S(x) = A(\text{Inv}_{0x1F5}(A(x) \oplus \text{0xD3})) \oplus \text{0xD3}$ 与 Canright 正规基塔域 $\text{GF}(((2^2)^2)^2)$ 纯位运算实现，**生产源码彻底零表、零数组读取、零分支**，较 v0.3.5 掩码扫描实现 **Wasm 26–42× / Native 18–27× 加速**且 release `.wasm` 缩小 1.16 KB，通过 256 值 × 4 通道全量等价性及 `0..=257` 非对齐长度四模式差量对拍。
  - `crypto/sm2`：**GB/T 32918-2016** 全套实现——8×32-bit 有限域 Solinas 快速约简、恒定时间加法链求逆/开方、4-bit 固定窗口恒定时间标量乘（访问集合与秘密无关 + 控制流全程统一无秘密分支），覆盖 **Part 2 签验（RFC 6979 确定性 nonce + DER）**、**Part 3 密钥交换（SM2-KE 含 S1/S2）**、**Part 4 公钥加解密（C1C3C2 与 ASN.1 DER `SM2Cipher`）**。
- **完整 SM9 标识密码套件（`sm9/`，GB/T 38635-2020 / GM/T 0044-2016）**：
  - `sm9/hash`：薄适配层，**100% 委托 `crypto/sm3` 与 `crypto/ct`**（零重复 SM3 压缩代码），提供 GB/T 38635.1 §5.4.2–5.4.3 `H1`/`H2`（恒定时间 320-bit 精确约简）、`KDF`、`MAC` 与 `Hv`。
  - `sm9/field` & `sm9/ec` & `sm9/pairing`：BN256 扩域塔（`U256`、`Fp`、`Fn`、`Fp2`、`Fp6`、`Fp12`）、恒定时间 `G1`/`G2` 标量乘、严格 `G2` 素数阶子群检测（拦截 wrong-twist 与 cofactor 攻击）以及最优 R-ate 双线性对（含双配对乘积优化 `pair_product`）。
  - `sm9/kgc`、`sm9/sign`、`sm9/keyex`、`sm9/enc`、`sm9` 门面：完整覆盖 KGC 签名/加密主密钥与用户私钥提取、**Part 2 数字签名**、**Part 3 密钥交换（含双向 S1/S2 确认）**、**Part 4 KEM 与 PKE（`KdfXor` 与直接调用共享 `crypto/sm4` 的 `Sm4EcbPkcs7`）**，通过全部国标附录 A 字节级测试向量及 IND-CCA2 / 畸形点对抗回归。
- **严格 ASN.1 DER 与国密 X.509 v3 双证书校验（`x509/der`、`x509`）**：
  - Strict DER 拒绝不定长、非最短长度编码、非规范布尔/整数等 BER 歧义攻击。
  - 支持国密 OID（`1.2.156.10197.1.301`、`1.2.156.10197.1.501`），强制校验 TLCP **签名证书 (`digitalSignature`) 与加密证书 (`keyEncipherment`/`keyAgreement`) 用途分离**、拒绝 CA 冒充叶子、严格执行 RFC 5280 **关键/叶子 `ExtendedKeyUsage`（TLS/TLCP 用途约束）、重复扩展 OID 拦截、`BasicConstraints.pathLenConstraint` 链深度校验与完整原始 DER Distinguished Name 字节匹配**，并内置标准 X.509 v3 国密证书签发器。
- **防 Lucky13 记录层与 Sans-I/O TLCP 1.1 状态机（`record`、`handshake`、`state`、`web_api`）**：
  - 支持全部 4 大国标套件：`0xE013` `ECC_SM4_CBC_SM3`、`0xE053` `ECC_SM4_GCM_SM3`、`0xE011` `ECDHE_SM4_CBC_SM3`（SM2-KE + mTLCP）、`0xE051` `ECDHE_SM4_GCM_SM3`（SM2-KE + mTLCP）。
  - 记录层 CBC 解密路径采用**恒定时间填充检查 + 固定窗口 MAC 提取 + SM3 压缩块差值对齐**抵御 Padding Oracle / Lucky13 攻击；支持单向认证、双向 mTLCP、**Session ID 简短握手复用（1183B → 263B，节省 77%）**、16KB 自动分片与全路径 **Fail-Closed** Fatal Alert 终止。
  - 提供 `web_api/` 零依赖 JS ESM 导出包，同时驱动**浏览器零安装交互实验室**与 **Node.js 真实 OS TCP Socket 双向通信演示**；并在 `record/`、`handshake/` 及根门面导出无状态只读线格式解剖 API（`inspect_record` / `inspect_record_stream` / `inspect_handshake` / `inspect_alert`），供下游抓包与协议分析工具零耦合消费。

---

## 快速体验（一键运行）

### 1. 浏览器零安装交互实验室（在线或本地）
- 直接访问在线部署：<https://coolrfuldarkness.github.io/moontlcp/>
- 或本地编译 ESM 并在 Node 22 / 浏览器中运行：
```bash
moon build web_api --target js --release
node examples/web-demo/smoke.mjs
```

### 2. 原生 MoonBit 并发异步 TLCP 1.1 反向代理（`examples/tlcp_async_proxy/`）
```bash
cd examples/tlcp_async_proxy
moon update
moon test --target native -d          # Windows 下需先加载 VS MSVC vcvars64.bat
moon run --target native cmd/main
```
独立子模块（不向核心库引入任何外部依赖），基于 `moonbitlang/async/socket`（`TcpServer` / `Tcp`）与 `@async.with_task_group` 在真实 OS `127.0.0.1` 回路上完整演示：PEM 双证书加载与顺序防篡改、`ECC_SM4_GCM_SM3` 并发握手 + `SessionStore` Session ID 简短复用、`ECDHE_SM4_CBC_SM3` / `ECDHE_SM4_GCM_SM3` mTLCP 双向认证、加密 HTTP 请求向明文后端实时转发、>32KB 自动分片以及密文篡改（`BadRecordMac`）与 TLS 1.2 降级（`ProtocolVersion`）Fail-Closed 断连与优雅停机。

### 3. 真实 OS TCP Socket 端到端 TLCP 1.1 通信演示（Node.js 零 npm 依赖）
```bash
moon build web_api --target js --release
node examples/tlcp-tcp-demo/tlcp_tcp_demo.mjs
```
使用 Node.js 内置 `node:net` 在 `127.0.0.1` 真实 OS TCP 回路上分别跑通 **`ECC_SM4_GCM_SM3`** 与 **`ECDHE_SM4_CBC_SM3`（mTLCP 双向认证）** 完整双证书握手与双向加密报文传输。

### 4. 运行 6 阶段端到端 CLI 实景演示（TLCP 1.1 + SM9）
```bash
moon run --target wasm cmd/main
```
演示依次执行：
1. 国标基础密码向量自检（GB/T 32905 SM3、GB/T 32907 SM4、RFC 8998 SM4-GCM、GB/T 32918.2/3/4 SM2）；
2. 5 证书国密 PKI 生成、链校验与“签名/加密双证位置互换”即时拦截；
3. 全部 4 大 GM/T 0024 套件实景握手与双向密文传输；
4. Session ID 简短握手复用对比（1183B → 263B，节省 77%）；
5. TLCP 实时安全对抗演练（GCM Tag 翻转 → `BadRecordMac` + Fatal Alert；TLS 1.2 `0x0303` 降级 → `ProtocolVersion` + Fatal Alert）；
6. **GB/T 38635-2020 SM9 BN256 IBC 全流程实景演练**（基于共享 SM3/SM4/CT 核心：KGC 密钥派生 + 双线性对 + SM9 签验与篡改拦截 + KEM/PKE `KdfXor` & `Sm4EcbPkcs7` 加解密 + SM9 密钥交换双向确认）。

### 5. 运行全量三端测试（201/201 通过，0 警告）与外部消费端验证
```bash
moon test --target wasm -d
moon test --target js -d
moon test --target native -d   # Windows 下需先加载 VS MSVC vcvars64.bat
# 独立验证 mooncakes.io 已发布包消费（含 inspect_record / inspect_handshake 无状态解剖冒烟测试）：
cd examples/consumer && moon update && moon test --target wasm -d && moon test --target js -d
```

### 6. 运行跨语言双向互操作（OpenSSL 3.5.6 8/8 + Tongsuo `enable-ntls` 实时 TCP TLCP 1.1）
```bash
python harness/interop_openssl.py
python harness/interop_tongsuo.py
```
> - **OpenSSL 3.5.6 ⇄ MoonTLCP（8/8 双向字节级验证）**：实时向量写入未跟踪的 `harness/openssl_vectors_live_test.mbt`（校验通过后自动删除，工作区保持干净）；覆盖 SM3、SM4-CBC/CTR、SM2 DER 签名验签、SM2 ASN.1 `SM2Cipher` 及 X.509 v3 SM2 双证书链双向验证。
> - **Tongsuo 8.4.0（`enable-ntls`）⇄ MoonTLCP（8/8 实时 TCP TLCP 1.1 双向握手 + ECDHE mTLS 长连接/多连接压测）**：在 Linux CI 作业 `tongsuo-tlcp-interop` 中真实运行 `tongsuo s_server -enable_ntls` ⇄ MoonTLCP 客户端与 MoonTLCP 服务端 ⇄ `tongsuo s_client -enable_ntls -ntls`（覆盖 `ECC-SM2-SM4-GCM-SM3`、`ECC-SM2-SM4-CBC-SM3`、`ECDHE-SM2-SM4-GCM-SM3`、`ECDHE-SM2-SM4-CBC-SM3` 四套件与 CA 验链；ECDHE 套件执行 mTLCP 双向认证，并完成 8 记录长连接与 4 并发连接 × 8 记录压测）；本地无 Tongsuo 时自动运行 `harness/tongsuo_bridge` 真实 TCP 回路自检（含 ECC/ECDHE mTLS/长连接/多连接）后干净退出（零未跟踪文件）。

### 7. 代码调用示例

#### TLCP 1.1 Sans-I/O 内存通道握手
```moonbit nocheck
let pki = @moontlcp.generate_test_pki(b"demo-seed")
let client_cfg = @state.ClientConfig::new([pki.ca_cert], b"client-seed")
let server_cfg = @state.ServerConfig::new(
  pki.server_sign_cert,
  pki.server_sign_priv,
  pki.server_enc_cert,
  pki.server_enc_priv,
  b"server-seed",
)
let client = @moontlcp.new_client(client_cfg)
let server = @moontlcp.new_server(server_cfg)
let (c_bytes, s_bytes) = @moontlcp.run_handshake_loop(client, server)

let wire = client.write_app_data(b"hello GM/T 0024 TLCP!")
let events = server.feed(wire[:])
```

#### SM9 BN256 标识签验与公钥加密（共享 SM3/SM4 核心）
```moonbit nocheck
let sign_master = @sm9.sign_master_from_seed(b"kgc-sign-seed")
let ds_alice = @sm9.extract_sign_key(sign_master, b"Alice").unwrap()
let sig = @sm9.sign(sign_master.public_key(), ds_alice, b"hello SM9").unwrap()
assert_true(@sm9.verify(sign_master.public_key(), b"Alice", b"hello SM9", sig))

let enc_master = @sm9.enc_master_from_seed(b"kgc-enc-seed")
let de_bob = @sm9.extract_enc_key(enc_master, b"Bob").unwrap()
let entropy = @moontlcp.sm3_hash(b"csprng-entropy-32b")
let ct = @sm9.encrypt(
  enc_master.public_key(),
  b"Bob",
  b"Chinese IBE standard",
  entropy,
  mode=@sm9_enc.EncMode::Sm4EcbPkcs7,
).unwrap()
let pt = @sm9.decrypt(b"Bob", de_bob, ct, mode=@sm9_enc.EncMode::Sm4EcbPkcs7).unwrap()
```

---

## 威胁模型与明确非目标（Threat Model & Non-Goals）

- **本库防御范围（In-Scope）**：主动网络攻击者（篡改、重放、乱序、TLS 1.2/TLCP 1.0 版本降级、双证书互换、CA 冒充叶子、64KiB/18KiB 帧 DoS、mTLCP 会话复用绕过）、远程时序/预言机攻击（CBC Lucky13 / Padding Oracle、SM9 IND-CCA2 密文探针、G2 wrong-twist/cofactor 攻击）与内存越界类漏洞。详见 [`docs/SECURITY_AUDIT.md`](docs/SECURITY_AUDIT.md)。
- **诚实边界与非目标（Non-Goals & Limitations）**：
  1. **JIT / Wasm / JS 恒定时间边界**：本库在源码与算法层通过 `crypto/ct` 无分支操作、**零查表 bit-sliced SM4 S-box**、恒定时间掩码窗口表选择（SM2/SM9 仅按公开下标读取）、固定窗口标量乘和 SM3 压缩块对齐消除逻辑侧信道（逐访问点审计见 [`docs/CONSTANT_TIME.md`](docs/CONSTANT_TIME.md)），但 Wasm/JS JIT 编译器重排与底层 CPU 微架构侧信道（如 Flush+Reload / Spectre）无法由高级语言源码绝对免疫；对抗本地共置微架构攻击的高敏场景建议使用 Native 目标并在隔离安全域或 HSM/SDF 内运行；可落地的部署/运行时控制清单见 [`docs/DEPLOYMENT_HARDENING.md`](docs/DEPLOYMENT_HARDENING.md)。
  2. **调用方注入 CSPRNG 熵源（空种子 Fail-Closed）**：核心库保持零 FFI 绑定与确定性可测性，不再提供硬编码默认种子回退——空 `seed` 在握手启动/接收时立即转入 `Failed` 态并拒绝；生产部署**必须**由宿主注入操作系统 CSPRNG 高熵 `seed` / `entropy`（SM9 强制 ≥32B）。
  3. **明确不包含**：DTLCP（UDP）、核心库内置异步 Socket 运行时绑定（核心库严格零外部依赖，原生异步代理参见独立子模块 `examples/tlcp_async_proxy/`，Node.js ESM 桥接参见 `examples/tlcp-tcp-demo/`）、PKCS#11/SKF/SDF 硬件驱动、在线 CRL/OCSP 与 OS 时钟读取、会话重协商及 ZUC 套件。

---

## 跨后端实测性能基准（`moon bench`）

以下为本机（Windows AMD64，MoonBit `0.1.20261218` / `moonc v1.0.0-rc3`，MSVC Build Tools 2022）**28 项统一基准**（19 项 TLCP + 9 项 SM9 BN256）在 2026-12-25 的 **3 次独立运行均值 ± 标准差**（每次 `moon bench` 10 组采样；可通过 `moon bench --release --target wasm -p bench` / `moon bench --release --target native -p bench` 复现；**v0.5.0 新增 8/16-block 并行 bit-sliced SM4 路径，SM4-ECB/CTR/CBC 解密/GCM 与 `.wasm` 尺寸前后对比、原始输出摘要详见 [`docs/BENCHMARK_COMPARISON.md`](docs/BENCHMARK_COMPARISON.md) 与 [`docs/BENCHMARK_RAW_RC3.md`](docs/BENCHMARK_RAW_RC3.md)**）：

> **工具链版本记录**：CI 在安装工具链后执行 `moon version --all` 并记录实际版本；当前记录基准为 `0.1.20261218`（`moonc v1.0.0-rc3+59b6157b9`），CI 校验实际版本包含该字符串，不一致时输出 `::warning::` 提示（不阻断构建）。README 文本不参与该检查。原因：MoonBit 官方分发仅提供 `latest` 通道（指定版本的下载地址返回 403），无法在安装阶段固定版本，因此以“记录 + 漂移警告”代替硬性钉版。2026-12-25 在 RC3 工具链下本机复测：`moon fmt --check`、`moon check -d`、三端各 201 项测试、OpenSSL 8/8 双向对拍与 NOTICE 逐字比对通过；2026-12-26 Linux CI 复测 Tongsuo 8.4.0 8/8 实时 TCP 互操作（含 ECDHE mTLS 长连接/多连接压测）通过。

| 基准项 | Wasm (`mean ± σ`, 3 runs) | Native MSVC (`mean ± σ`, 3 runs) |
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
| SM2 Sign DER | 11.137 ms ± 0.103 ms | 11.713 ms ± 0.099 ms |
| SM2 Verify DER | 18.433 ms ± 0.159 ms | 17.967 ms ± 0.072 ms |
| SM2 ASN.1 Encrypt 48B | 22.677 ms ± 0.433 ms | 22.723 ms ± 0.081 ms |
| SM2 ASN.1 Decrypt 48B | 11.363 ms ± 0.055 ms | 11.360 ms ± 0.135 ms |
| SM2 Key Exchange (GB/T 32918.3) | 23.263 ms ± 0.100 ms | 23.703 ms ± 0.060 ms |
| X.509 SM2 Cert Parse + Verify | 23.907 ms ± 8.386 ms | 19.630 ms ± 1.377 ms |
| RecordLayer SM4-CBC-SM3 `seal+open` 1KB | 156.99 µs ± 1.13 µs | 137.06 µs ± 32.52 µs |
| RecordLayer SM4-GCM `seal+open` 1KB | 118.81 µs ± 3.74 µs | 121.68 µs ± 70.54 µs |
| SM9 BN256 R-ate Pairing `e(P2, P1)` | 82.727 ms ± 8.383 ms | 146.833 ms ± 77.305 ms |
| SM9 G1 Scalar Mul | 16.260 ms ± 0.520 ms | 23.100 ms ± 1.501 ms |
| SM9 G2 Scalar Mul | 52.883 ms ± 16.807 ms | 64.023 ms ± 8.473 ms |
| SM9 Sign (GB/T 38635.2) | 251.547 ms ± 15.843 ms | 322.110 ms ± 3.727 ms |
| SM9 Verify (GB/T 38635.2) | 394.693 ms ± 87.277 ms | 482.010 ms ± 31.292 ms |
| SM9 Key Exchange Roundtrip (GB/T 38635.3) | 906.590 ms ± 167.500 ms | 1.113 s ± 0.051 s |
| SM9 KEM Encap+Decap (GB/T 38635.4) | 372.100 ms ± 60.916 ms | 449.570 ms ± 4.523 ms |
| SM9 PKE KDF-XOR Encrypt+Decrypt | 353.787 ms ± 7.644 ms | 449.240 ms ± 2.570 ms |
| SM9 PKE SM4-ECB-PKCS#7 Encrypt+Decrypt | 392.853 ms ± 47.641 ms | 454.513 ms ± 12.067 ms |

> **v0.4.0 零查表 bit-sliced SM4 S-box 实测加速（2026-12-21，同机同工具链 `moon 0.1.20261119`，`--release` 前后连续实测）**：将 v0.3.5 的 256 项掩码全扫描升级为基于双侧对称仿射 $S(x) = A(\text{Inv}_{0x1F5}(A(x) \oplus \text{0xD3})) \oplus \text{0xD3}$ 与 Canright 正规基塔域 $\text{GF}(((2^2)^2)^2)$ 的 **4-lane SWAR bit-sliced 零查表电路** 后，Wasm 侧 SM4-CBC 1KB `7.89 ms → 187.89 µs`（**42.0×**）、16KB `123.11 ms → 3.00 ms`（**41.0×**）、SM4-GCM 1KB `8.02 ms → 305.23 µs`（**26.3×**）、RecordLayer CBC/GCM 1KB `19.9–25.7×`；Native MSVC 侧 SM4-CBC 1KB `4.39 ms → 163.88 µs`（**26.8×**）、SM4-GCM 1KB `4.56 ms → 247.85 µs`（**18.4×**）、RecordLayer CBC/GCM 1KB `16.9–17.4×`；且 release `cmd/main/main.wasm` 由 `223,073 B` 缩小至 **`221,910 B`（-1,163 B）**，生产源码彻底消除全部 S-box 查找表。完整对照见 [`docs/CONSTANT_TIME.md`](docs/CONSTANT_TIME.md) §3.3。

---

## 仓库架构与文档导航

```text
moontlcp/
├── crypto/                     # 统一共享国密密码核心（Zero-FFI，零重复实现）
│   ├── ct/                     # 恒定时间防侧信道原语（TLCP + SM9 共用）
│   ├── sm3/                    # GB/T 32905 唯一 SM3 压缩内核 + HMAC-SM3 + TLCP-PRF + KDF
│   ├── sm4/                    # GB/T 32907 唯一 SM4 块核 + ECB-PKCS7 + CBC + CTR + RFC 8998 GCM
│   └── sm2/                    # GB/T 32918.2/3/4 SM2 曲线/签验/密钥交换/ASN.1 加解密
├── sm9/                        # GB/T 38635-2020 SM9 BN256 标识密码完整套件（复用 crypto/*）
│   ├── hash/                   # 薄适配层：委托 crypto/sm3 & crypto/ct，实现 H1/H2/KDF/MAC
│   ├── field/                  # BN256 有限域塔：U256, Fp, Fn, Fp2, Fp6, Fp12
│   ├── ec/                     # 恒定时间 G1/G2 群运算与 G2 素数阶子群校验
│   ├── pairing/                # BN256 最优 R-ate 双线性对（含双配对乘积）
│   ├── kgc/ · sign/ · keyex/ · enc/ · sm9.mbt
├── x509/                       # Strict ASN.1 DER + 国密 X.509 v3 证书签发与双证书用途分离校验
├── record/                     # GM/T 0024 记录层分片 + 防 Lucky13 CBC-SM3 + GCM AEAD
├── handshake/                  # GB/T 38636 全部 9 类握手消息编解码、Alert、Key Schedule、Transcript
├── state/                      # Sans-I/O ClientConn / ServerConn 状态机 + 27 项独立安全对抗测试
├── web_api/                    # 零依赖 JS ESM / Wasm / Native 交互实验与 TCP 桥接导出包
├── examples/
│   ├── tlcp_async_proxy/       # 独立 Native 并发异步 TLCP 1.1 反向代理（moonbitlang/async/socket）
│   ├── consumer/               # 独立 mooncakes.io 已发布包外部消费冒烟测试（含无状态线格式解剖）
│   ├── web-demo/               # 浏览器零安装交互实验室（index.html + Node smoke.mjs）
│   └── tlcp-tcp-demo/          # 真实 OS TCP Socket 端到端 TLCP 1.1 通信演示（Node.js 零 npm 依赖）
├── cmd/main/                   # 6 阶段一键可运行实景演示 CLI（TLCP 1.1 + SM9）
├── bench/                      # 28 项跨后端统一性能基准套件 (moon bench)
├── harness/                    # OpenSSL 3.5.6 (8/8) + Tongsuo enable-ntls TLCP 1.1 (8/8 实时 TCP + ECDHE mTLS 长连接/多连接压测) 双向互操作 Harness
├── .github/workflows/          # 三端 CI（ci.yml）、GitHub Pages 自动部署（pages.yml）与已发布包消费验证（consumer-verify.yml）
├── SECURITY.md                 # 漏洞披露流程、支持版本与安全边界入口
├── THIRD_PARTY_NOTICES.md      # 国标/RFC 向量溯源与外部参考合规声明
└── docs/
    ├── ARCHITECTURE.md         # 统一分层架构、TLCP + SM9 标准覆盖矩阵与共享原语去重说明
    ├── CONSTANT_TIME.md        # 恒定时间审计清单：逐访问点分类、修复对照与实测代价
    ├── VERIFICATION_LOG.md     # 五层验证闭环、三端回归实测与研发抓虫实录
    ├── SECURITY_AUDIT.md       # P0/P1 安全审计缺陷修复清单与威胁模型
    ├── DEPLOYMENT_HARDENING.md # JIT/GC/微架构、CSPRNG、HSM 与会话管理的部署侧控制清单
    ├── AUDIT_READINESS.md      # 独立第三方审计准备：范围、证据矩阵、复现命令与待办清单
    ├── DEFENSE_QA.md           # 决赛评委白板硬核问答速查表
    └── ROADMAP.md              # 面向未来的演进路线图（v0.5.3 → v1.0.0+）
```

- 统一分层架构与国标条款覆盖矩阵：[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
- 恒定时间审计清单（逐访问点分类与修复对照）：[`docs/CONSTANT_TIME.md`](docs/CONSTANT_TIME.md)
- 五层验证闭环与研发抓虫实录：[`docs/VERIFICATION_LOG.md`](docs/VERIFICATION_LOG.md)
- 安全审计与对抗加固报告：[`docs/SECURITY_AUDIT.md`](docs/SECURITY_AUDIT.md)
- 漏洞披露流程与部署侧控制：[`SECURITY.md`](SECURITY.md)、[`docs/DEPLOYMENT_HARDENING.md`](docs/DEPLOYMENT_HARDENING.md)
- 独立第三方审计准备（范围、证据矩阵、复现命令）：[`docs/AUDIT_READINESS.md`](docs/AUDIT_READINESS.md)
- 决赛评委白板问答速查表：[`docs/DEFENSE_QA.md`](docs/DEFENSE_QA.md)
- 前瞻开发路线图（`v0.5.3 → v1.0.0+`）：[`docs/ROADMAP.md`](docs/ROADMAP.md)
- 第三方合规与标准向量声明：[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)

---

## AI 辅助使用说明

本项目在开发过程中使用了 AI 编码工具。使用范围与对应的人工核验方式如下。

- **工具类别**：对话式 AI 编码代理（agentic coding agent，在编辑器/命令行内以多轮对话方式读写本仓库）与行内代码补全。
- **AI 参与的环节**：
  - 初版代码草稿与包 API 骨架（`crypto/`、`x509/`、`record/`、`handshake/`、`state/`、`sm9/`）的撰写与重构建议；
  - 依据国标 / RFC 条款补写单元测试、畸形输入与对抗回归用例（如 Strict DER 歧义编码、Lucky13 填充预言机、G2 wrong-twist / cofactor）；
  - CI 工作流、`harness/` 对拍脚本与 `scripts/` 打包脚本的模板化编写；
  - `docs/` 与 README 的整理、勘误与中英文术语对齐。
- **人工负责的环节**：协议与密码学设计取舍、算法实现与字节级对齐、标准条款解释、安全审计与缺陷定级，以及全部结论的最终确认。
- **核验方式（均可用仓库内证据复现）**：
  1. 所有密码学实现对国标 / RFC 官方向量逐字节对拍（GB/T 32905、GB/T 32907、GB/T 32918.2–4、GB/T 38635 附录 A、RFC 8998 A.1），用例见各包 `*_test.mbt`，缺陷与修复过程记录于 [`docs/VERIFICATION_LOG.md`](docs/VERIFICATION_LOG.md)；
  2. 三端测试门禁：`moon test --target wasm -d` / `--target js -d` / `--target native -d` 各 **201 项全部通过**（`-d` 表示警告即失败；含零查表 bit-sliced SM4 S-box 256 值 × 4 通道等价性、`0..=257` 非对齐长度四模式差量对拍、非零 off 并行 block 差分、非 12 字节 IV/AAD GCM 与独立 GHASH 对拍、RFC 5280 扩展/链深度/完整 DN 校验、空 PRNG 种子 Fail-Closed 与 `harness/tongsuo_bridge` 单端点回环测试）；
  3. 静态门禁：`moon fmt --check`、`moon check -d`，以及 `moon info` 生成 `.mbti` 后 `git diff --exit-code -- '*.mbti'` 的接口契约校验；
  4. 独立实现交叉验证：`python harness/interop_openssl.py`（OpenSSL 3.5.6 双向 8/8 字节级对拍）与 `python harness/interop_tongsuo.py`（Linux CI Tongsuo 8.4.0 `enable-ntls` 双向 8/8 实时 TCP TLCP 1.1 握手 + ECDHE mTLS 长连接/多连接压测），均不依赖本项目自身实现。

---

## 版本迁移说明（0.4.1 → 0.5.0）

`v0.5.0` 为安全加固版本，对敏感状态类型做了封装收紧（0.x 次版本允许的破坏性变更）：

- `KeyBlock`、`ResumedSession`、`TestPki` 由公开字段结构体改为抽象类型：字段读取改用只读访问器（如 `KeyBlock::client_write_key()`、`TestPki::server_sign_priv()`、`ResumedSession::session_id()`），构造改用 `ResumedSession::new(...)`；`KeyBlock` / `ResumedSession` 不再派生 `Debug`。
- `ClientConfig` / `ServerConfig` 由公开字段结构体改为抽象类型：使用 `ClientConfig::new(...)` / `ServerConfig::new(...)` 加 `with_*` 构造器（如 `with_cipher_suites`、`with_client_certs`、`with_require_client_cert`、`with_client_trust_anchors`、`with_session_store`）。
- `ClientConn`、`ServerConn`、`Transcript`、`RecordLayer`、`Sm4Key`、`Sm3`、`SessionStore` 改为抽象类型（字段不再对外可读），既有公开方法签名保持不变。
- 新增 `scripts/check_private_fields.py` 负向编译检查，CI 中执行，确保敏感字段访问被拒绝。

---

## 开源协议

本项目采用 [Apache-2.0](LICENSE) 开源协议。

## 许可与第三方署名（License & Third-Party Notices）

- 本项目源代码以 **Apache-2.0** 许可证发布，许可证全文见 `LICENSE`；第三方署名汇总见根目录 `NOTICE`。
- 编译产物（GitHub Pages 部署的 `web_api.js`）为内嵌 MoonBit 标准库 **`moonbitlang/core`** 的 Object 形式衍生作品：`moonbitlang/core` 以 **Apache-2.0** 许可发布，版权归 **International Digital Economy Academy（IDEA）** 所有，源码见 <https://github.com/moonbitlang/core>。
- 依据 **Apache-2.0 §4(d)**，`moonbitlang/core` 的 NOTICE 署名以可读形式保留于以下位置：
  1. 仓库根目录 `NOTICE`（含 `moonbitlang/core` NOTICE 全文逐字副本）；
  2. Pages 产物随附的 `NOTICE.txt` 与 `LICENSE.txt`，由 `scripts/stamp-notices.mjs` 在 Pages 构建时自动复制并随包分发；
  3. 编译产物文件头部的署名横幅（由 `scripts/stamp-notices.mjs` 自动写入）；
  4. 演示页面页脚的 Apache-2.0 / `moonbitlang/core` / NOTICE 署名链接。
- 本项目为对公开技术标准（GM/T 0024-2014/2023（TLCP）、GB/T 38636-2020、GB/T 38635-2020（SM9）、GB/T 32905/32907/32918-2016、GM/T 0015-2023、RFC 8998、RFC 2104、RFC 6979 等公开标准文本）的自主实现，未移植或改编任何第三方项目的源码；引用来源即上述公开标准文本。
- **`sm9/` 子树的来源**：该子树由本项目作者本人的前序独立项目 **`moonsm9`**（<https://github.com/CoolrfulDARkness/moonsm9>）合并而来，版权归本项目作者本人所有，**非第三方代码，也不涉及任何第三方许可**；该仓库未作为独立作品申报本次赛事。合并时统一了 SM3 / SM4 / CT 核心：`sm9/` 现全部复用 `crypto/sm3`、`crypto/sm4` 与 `crypto/ct`，随之删除的重复实现属于工程收敛（同一作者、同一标准、同一份实现的归并），而非代码复制。
