# MoonTLCP 工程验证日志与真实抓虫实录

> 对应 2026 MoonBit 黑客松评分维度 **04（开发与验证能力）**：记录本统一国密安全栈（**TLCP 1.1 PKI + SM9 BN256 IBC，共享 SM3/SM4/CT 核心**）的五层闭环验证体系、全量 201 项三端实测结果、全部可复现命令，以及研发与整合过程中真实捕获并修复的典型工程案例。

---

## 1. 五层验证闭环体系

本项目坚持“国标官方向量 + 跨语言实时对拍 + 协议/算法对抗安全测试 + 三端零警告回归 + 跨后端基准”五层验证：

```mermaid
flowchart LR
    L1["Layer 1\n国标 & RFC 官方向量\nGB/T 32905/32907/32918\nGB/T 38635.1–4 / RFC 8998"]
    L2["Layer 2\nOpenSSL 3.5.6 + Tongsuo 双向对拍\ninterop_openssl.py (8/8)\ninterop_tongsuo.py (8/8 + mTLS stress)"]
    L3["Layer 3\n协议端到端 & 安全对抗回归\nTLCP 4 套件 / mTLCP / 复用\nSM9 畸形点 / G2 子群 / IND-CCA2"]
    L4["Layer 4\n三端零警告回归与 CI\nWasm / JS / Native MSVC\n201/201 PASS · 0 Warnings"]
    L5["Layer 5\n跨后端统一性能基准\nbench/bench_wbtest.mbt\n28 项 TLCP + SM9 基准"]

    L1 --> L2 --> L3 --> L4 --> L5
```

### 1.1 各层验证覆盖明细

| 验证层级 | 验证目标与测试位置 | 关键覆盖内容 |
| :--- | :--- | :--- |
| **Layer 1：国标与 IETF 官方向量** | `crypto/{sm3,sm4,sm2}/*_test.mbt`、`x509/der/der_test.mbt`、`sm9/{hash,field,ec,pairing,kgc,sign,keyex,enc}/*_test.mbt`、`sm9/sm9_test.mbt` | GB/T 32905 SM3；GB/T 32907 SM4 单轮、**1,000,000 次迭代**及 GB/T 38635.4 A.3 SM4-ECB-PKCS#7 向量；RFC 8998 A.1 SM4-GCM；GB/T 32918.2/3/4 SM2；**GB/T 38635.1–4 SM9 全套附录 A（`H1`/`H2`/`KDF`/`MAC`、`e(P2,P1)` 384B、KGC 主/用户私钥、Part 2 签名、Part 3 密钥交换、Part 4 A.1 KEM / A.2 KDF-XOR / A.3 SM4-ECB-PKCS#7）逐字节对齐** |
| **Layer 2：OpenSSL 3.5.6 + Tongsuo 实时双向对拍** | `harness/interop_openssl.py`、`harness/interop_tongsuo.py`、`harness/tongsuo_bridge/` | **OpenSSL 3.5.6（8/8 PASS）**：双向 SM3/SM4-CBC/SM4-CTR/SM2 签验与解密 + SM2 X.509 v3 双证书链；**Tongsuo 8.4.0 `enable-ntls`（Linux CI 8/8 + mTLS 压测 PASS）**：真实 OS TCP 双向 TLCP 1.1（`0x0101`）握手（`tongsuo s_server -enable_ntls` ⇄ MoonTLCP client 及 MoonTLCP server ⇄ `tongsuo s_client -enable_ntls -ntls`），覆盖 `ECC-SM2-SM4-GCM-SM3`、`ECC-SM2-SM4-CBC-SM3`、`ECDHE-SM2-SM4-GCM-SM3`、`ECDHE-SM2-SM4-CBC-SM3` 四套件；ECDHE 套件执行 mTLCP 双向认证（双客户端证书 + `-Verify 1` / `require_client_cert`），并完成 8 记录长连接与 4 并发连接 × 8 记录压测 |
| **Layer 3：协议端到端与对抗安全测试** | `record/`、`handshake/`、`x509/`、`state/state_test.mbt`、`state/adversarial_test.mbt`、`sm9/*_test.mbt` | **TLCP 端到端与 27 项对抗**：4 大套件、mTLCP、Session ID 复用、>40KB 分片、1-byte trickle、CBC/GCM 篡改、版本降级 `0x0303`/`0x0100`、双证互换、CA 冒充叶子、RFC 5280 Critical EKU / 重复 OID / `pathLenConstraint` / 完整 DER DN 拒绝、空 PRNG 种子 Fail-Closed、握手帧 DoS、重放与 Fail-Closed；**SM9 端到端与对抗**：off-curve / `>=p` / 无穷远点 / 错误 `0x04` 前缀 / wrong-twist / **非素数阶 G2 cofactor 点拦截**、伪造签名与确认标签、97B IND-CCA2 密文探针统一报错、`entropy < 32B` 与 `klen > 16 MiB` 强制拒绝 |
| **Layer 4：三端零警告回归与 CI 门禁** | `.github/workflows/ci.yml`（Linux + Windows MSVC + `tongsuo-tlcp-interop`） | 强制执行 `moon fmt --check`、`moon info` `.mbti` 契约校验、`moon check -d`，以及 `wasm` / `js` / `native` 三端全量 **201 项测试** `moon test -d`（0 警告、0 失败） |
| **Layer 5：跨后端统一性能基准** | `bench/bench_wbtest.mbt` | 28 项 `@bench.T` 基准统一覆盖 SM3、SM4-CBC/ECB/CTR/GCM 与 CBC 解密、SM2、X.509、RecordLayer（19 项）以及 SM9 BN256 配对、G1/G2 标量乘、签验、密钥交换、KEM 与 PKE（9 项） |

---

## 2. 真实抓虫与架构整合实录

以下 14 个案例均为本项目研发、跨语言对拍、对抗审计与统一合并过程中真实发生并完成回归固化的工程记录：

### 案例 1：RFC 8998 Appendix A.1 SM4-GCM 向量手工录入偏差（OpenSSL 3.5.6 实时比对定位）

- **问题现象**：编写 `crypto/sm4/sm4_test.mbt` 中 RFC 8998 A.1 SM4-GCM 向量时，输出密文部分字节与手工转录串存在差异。
- **根因定位与修复**：通过本机 **OpenSSL 3.5.6** 实测同一组 Key/IV/AAD/Plaintext，证实 MoonBit 输出密文与 Tag 与 OpenSSL **逐字节 100% 一致**，并固化到 `harness/interop_openssl.py` 自动化跨语言对拍。

### 案例 2：GM/T 0024 `ECC_SM4_*` 静态套件 `ServerKeyExchange` 线格式纠正

- **根因与修复**：对照 GB/T 38636-2020 §6.4.5.4 明确静态 `ECC_SM4_*`（`0xE013`/`0xE053`）仍须下发 `ServerKeyExchange` 对 `client_random || server_random || uint24(len(enc_cert)) || enc_cert` 进行 SM2-with-SM3 签名以绑定加密证书；在 `handshake/` 与 `state/` 强制实现并补齐伪造签名对抗用例。

### 案例 3：SM2 `C1C3C2` 无 `0x04` 前缀密文解码边界歧义

- **根因与修复**：在 `crypto/sm2/sm2.mbt` `decrypt_c1c3c2` 中结合 `PublicKey::from_bytes` 曲线点合法性校验进行安全回退，消除无前缀密文 $x_1$ 首字节恰好为 `0x04` 时的 1/256 误判风险。

### 案例 4：Strict DER 对 X.509 `BasicConstraints` 默认值与 `KeyUsage` NamedBitList 规范对齐

- **根因与修复**：严格省略 `BasicConstraints` 的 `cA=FALSE` DEFAULT 编码，剥离 `KeyUsage` `BIT STRING` 尾随零比特，并在 `parse_sig_algorithm` 兼容省略/显式 `NULL` 参数，通过 OpenSSL 3.5.6 规范 DER 重编码逐字节比对。

### 案例 5：OpenSSL 3.5.6 SM2 X.509 `distid` 透传差异（双向对拍实测定位）

- **根因与修复**：OpenSSL 3.5.6 `openssl verify` 未将 `-vfyopt distid:1234567812345678` 透传至 `ASN1_item_verify_ctx`；在 `harness/interop_openssl.py` 升级为 `openssl x509` 规范 DER 重编码比对 + `asn1parse` 提取 `tbsCertificate`/签名 + `pkeyutl -verify -rawin -digest sm3 -pkeyopt distid:1234567812345678` 密码学验签，达成 8/8 双向 PASS。

### 案例 6：MoonBit `v0.10.22` 同名包 `bench` 黑盒测试工具链边界

- **根因与修复**：`bench/` 下黑盒测试包别名 `@bench` 与标准库 `@bench.T` 冲突；将全部 23 项统一基准收敛至 `bench/bench_wbtest.mbt`，在 Wasm / Native MSVC 稳定无警告通过。

### 案例 7：全仓对抗式安全审核与协议纵深加固

- **修复与回归**：补齐 `MAX_HANDSHAKE_MSG_LEN = 65536` 帧上限防 DoS、RFC 5288 严格 64-bit `seq_num` GCM 显式 Nonce、mTLCP 会话复用隔离与 `ResumedSession` 长度校验、`Finished` 后空 `hs_buf` 断言、`CloseNotify` 后拒收应用数据，以及禁止 `is_ca == true` 证书冒充终端双证。

### 案例 8：TLCP 1.1 + SM9 共享密码核心零重复整合（Merge A）

- **架构挑战**：独立开发的 `moonsm9` 自带 588 行 SM3（`moonsm9/sm3/sm3.mbt`）与 304 行 SM4（`moonsm9/sm4/sm4.mbt`），若直接并入会导致同仓库并存两套 SM3 压缩核与两套 SM4 S-box/轮密钥扩展，且 `moonsm9` 中 `Sm3::update` 接受 `BytesView`、返回 `Option` 的 SM4-ECB-PKCS#7 接口与 `moontlcp/crypto/{sm3,sm4}` 存在签名差异。
- **工程解法**：
  1. 在共享 `crypto/sm3` 严格增量补充 `Sm3::update_byte` 与 `Sm3::reset`，在共享 `crypto/sm4` 复用 `encrypt_block_inplace`/`decrypt_block_inplace` 与 `@ct` 新增恒定时间 PKCS#7 `Sm4Key::ecb_encrypt_pkcs7`/`ecb_decrypt_pkcs7`（原有 `.mbti` 导出 100% 向后兼容）；
  2. 将 `sm9/hash` 收敛为薄适配层（仅保留 GB/T 38635.1 `H1`/`H2`/`KDF`/`MAC`/`Hv` 及 `BytesView` 包装），100% 委托 `crypto/sm3` 与 `crypto/ct`；
  3. `sm9/enc` 与 `sm9` 门面直接依赖 `CoolrfulDARkness/moontlcp/crypto/sm4` 调用共享 SM4 核，**彻底消除全部重复 SM3 压缩与 SM4 S-box 代码（静态扫描 0 处残留）**；
  4. 合并后统一验证门禁一次性通过：`moon check -d` 0 警告，`wasm`/`js`/`native` 三端 **175/175 PASS**，CLI 6 阶段全绿，OpenSSL 3.5.6 双向 **8/8 PASS**，23 项统一基准全部通过。

### 案例 9：验收审计驱动的全库恒定时间专项审计与修复（v0.3.4）

- **审计触发**：验收审计驳回申报中的"恒定时间密码核心"表述，指出仍存在依赖秘密数据的表访问（SM4 S-box 按秘密字节索引）并要求提供逐访问点证明。随即对 `crypto/{ct,sm3,sm4,sm2}`、`sm9/` 全部源码及 `record/`/`state/` 秘密路径执行逐访问点枚举审计，产出 [`docs/CONSTANT_TIME.md`](CONSTANT_TIME.md) 审计清单（25 个访问点分类 + 修复对照）。
- **SM4 修复**：S-box 由"秘密字节直接寻址"改为**全表恒定时间掩码选择**（单一 256 项扫描、公开下标、全 1 掩码异或选取、四字节融合）；同时穷举扫描（30 个 8 次不可约多项式 × 15 个比特置换 × 256 个 XOR 偏移 × 两种复合顺序，及旋转组合输出仿射族）证实 **SM4 不存在 AES 式 Affine∘Inverse 代数构造**，故掩码全扫描为源码层可证明的恒定时间方案。新增 `crypto/sm4/sm4_wbtest.mbt`：以 GB/T 32907 参考 S-box 独立副本逐项 256 值等价性对拍；GB/T 32907 附录 A（含 1,000,000 次迭代）、GB/T 38635.4 A.3、RFC 8998 A.1 向量零改动逐字节通过。SM4 吞吐实测折损如实记录于 `README.md` 基准表与 `docs/CONSTANT_TIME.md` §3.3。
- **SM2 修复**：审计确认 4-bit 窗口表本就按公开下标全扫描 + `jac_ct_select` 掩码选取（内存访问集合与秘密无关）；本轮进一步消除控制流侧信道——移除 `scalar_mul` 的 `k==0` 秘密早退分支、`jac_double`/`jac_to_affine` 无条件计算 + 掩码选择、`jac_add` 退化标志无分支化、`raw_sub` 无分支借位、`fe_neg`/约简条件掩码化、`fe_reduce512` 数据依赖 `while` 循环改为固定 4+4 轮掩码条件加减。GB/T 32918.2/3/4 官方向量与 RFC 6979 确定性签名测试零改动通过。
- **SM3 / SM9 / record / state 审计结论**：SM3 无任何表访问（`tj` 由公开轮索引选取）；SM9 `G1`/`G2` 标量乘本就是全线性扫描 + `ct_select`，域求逆/开方/指数走公开常量指数或逐比特掩码，pairing NAF 表为公开常量；Lucky13 CBC 防线、GCM tag、Finished `verify_data`、SM9 IND-CCA2 出口均已恒定时间。以上全部确认合规、无需改动，边界（宿主 CSPRNG、校验分支、~2^-224 级重试循环、JIT/微架构）如实声明于 `docs/CONSTANT_TIME.md` §5。
- **回归门禁**：`moon fmt --check` / `moon check -d` 0 警告；`moon info` `.mbti` 契约零 diff；三端 **176/176 PASS**（175 项既有零改动 + 新增 S-box 等价性测试）。

### 案例 10：v0.4.0 零查表 Bit-Sliced 恒定时间 SM4 S-box 加速与 Tongsuo 双向 TLCP 1.1 实网互操作

- **SM4 代数结构突破与 18–42× 加速**：复核 v0.3.4 单侧仿射扫描 0 命中的根因后，确认 GB/T 32907 SM4 S-box 满足**双侧对称仿射公式** $S(x) = A(\text{Inv}_{0x1F5}(A(x) \oplus \text{0xD3})) \oplus \text{0xD3}$（$f(x)=x^8+x^7+x^6+x^5+x^4+x^2+1$，循环矩阵行 0 为 `0xA7`）。通过 Canright 正规基复合域同构 $\text{GF}(2^8)/\text{0x1F5} \cong \text{GF}(((2^2)^2)^2)$（$\nu=\text{0x7}$）+ Paar 线性层 CSE 优化与 4-lane SWAR 位切片（`ONE4 = 0x01010101U`），彻底删除生产源码中的 `sbox` 查找表，实现**零数组读取、零分支**的 4 字节并行 `tau()`：
  - Wasm（`--release`）：SM4-CBC 1KB `7.89 ms → 187.89 µs`（**42.0×**）、16KB `123.11 ms → 3.00 ms`（**41.0×**），SM4-GCM 1KB `8.02 ms → 305.23 µs`（**26.3×**），RecordLayer CBC/GCM 1KB `19.9–25.7×`；
  - Native MSVC（`--release`）：SM4-CBC 1KB `4.39 ms → 163.88 µs`（**26.8×**）、16KB `69.53 ms → 2.60 ms`（**26.7×**），SM4-GCM 1KB `4.56 ms → 247.85 µs`（**18.4×**），RecordLayer CBC/GCM 1KB `16.9–17.4×`；
  - Release `.wasm`（`cmd/main/main.wasm`）：`223,073 B → 221,910 B`（净缩小 **1,163 bytes**）；
  - 在 `crypto/sm4/sm4_wbtest.mbt` 新增 `0..=257` 全部 258 种非对齐长度的四模式（ECB-PKCS#7 / CBC-PKCS#7 / CTR / GCM）差量对拍回归测试。
- **Tongsuo 8.4.0（`enable-ntls`）双向实时 TCP TLCP 1.1 互操作**：新增 `harness/tongsuo_bridge/`（`pkgtype(kind: "foreign_library")` 零外部依赖单端点 JS ESM 桥接包，原有 `.mbti` 契约零变更）、`harness/tongsuo_peer.mjs`、`harness/interop_tongsuo.py` 与 Linux CI 作业 `tongsuo-tlcp-interop`，覆盖 `tongsuo s_server -enable_ntls` ⇄ MoonTLCP client 及 MoonTLCP server ⇄ `tongsuo s_client -enable_ntls -ntls` 双方向 × `ECC-SM2-SM4-GCM-SM3` / `ECC-SM2-SM4-CBC-SM3` 双套件（4/4 真实 TCP 握手与双向密文收发；无 Tongsuo 本机环境优雅降级运行本地 TCP 回路自检且零污染工作区）。
- **回归门禁**：三端全量 **178/178 PASS**，0 警告，既有 `.mbti` 零 diff。

### 案例 11：v0.4.1 红队深层复审加固（RFC 5280 扩展/链深度/完整 DN、空 PRNG 种子 Fail-Closed 与异步代理边界防护）

- **审计发现与修复**：
  1. **X.509 RFC 5280 深度合规（`x509/cert.mbt`、`x509/dual_cert.mbt`）**：严格解析 `ExtendedKeyUsage`（`2.5.29.37`），拒绝畸形/空 EKU 与不含 `serverAuth`/`clientAuth`/`anyExtendedKeyUsage` 的关键或叶子/签发 CA EKU；拒绝重复扩展 OID；强制校验 `BasicConstraints.pathLenConstraint`（禁止 `cA=false` 携带，DFS 链校验按中间 CA 层数检查）；将 `verify_issued_by` 与链查找从纯 `CN` 比对升级为完整原始 DER Distinguished Name 字节比对（`issuer_der == subject_der`）。新增 2 组永久回归测试（`x509/x509_test.mbt`）。
  2. **空 PRNG 种子 Fail-Closed（`state/types.mbt`、`state/client.mbt`、`state/server.mbt`）**：移除静默硬编码 `b"moontlcp-default-seed"` 回退；空 `seed` 在 `ClientConn::start_handshake` 与 `ServerConn::feed` 立即转入 `Failed` 态并抛出 `CryptoError`（服务端同步下发 `InternalError` Fatal Alert），同时保持既有 `.mbti` 签名 100% 向后兼容。新增 `adversarial 27`（`state/adversarial_test.mbt`）。
  3. **异步反向代理边界加固（`examples/tlcp_async_proxy/proxy.mbt`）**：剥离 `X-TLCP-Client-CN` 中的 `\r`/`\n` 及控制字符防 HTTP 头注入；对 `Content-Length` 实施无溢出/无冲突有界解析，对 HTTP 头（64 KiB）与体（1 MiB）加装硬上限；始终透传 `client_trust_anchors: verified.trust_anchors` 修复 ECDHE 在 `require_client_cert=false` 下的验链问题。新增 3 项代理回归测试（`proxy_test.mbt` + `proxy_wbtest.mbt`，8/8 Native TCP PASS）。
  4. **文档一致性同步**：更新 `docs/ARCHITECTURE.md`（同步零查表 SWAR bit-sliced SM4 描述与全仓包表）、修正 `docs/CONSTANT_TIME.md`（36 个 AND 门精确计数与 SM2 基准交叉引用）、`docs/DEFENSE_QA.md` 与 `docs/SECURITY_AUDIT.md`。
- **回归门禁**：三端全量 **181/181 PASS**，0 警告，`.mbti` 仅在 `pub struct Certificate` 增量新增 `// private fields`（100% 向后兼容）。

### 案例 12：v0.5.0 并行 bit-sliced SM4、Tongsuo ECDHE mTLS 压测与 PBT 边界验证

- **8/16-block 并行 SM4 吞吐路径（`crypto/sm4/sm4_parallel.mbt`）**：
  - Native 端采用 `V128` 4×32-bit lane bit-sliced `tau_v128`（一次 4 个 SM4 word / 16 字节），Wasm/JS 端采用 `UInt64` 2×32-bit lane SWAR `tau64`（一次 2 个 SM4 word / 8 字节）；两者复用与标量 `tau` 完全相同的零查表、无分支代数电路，按 16/8/4（Wasm 另加 2）block 分组调度，尾部回退到标量 `encrypt_block_inplace` / `decrypt_block_inplace`。
  - 保留既有 4-lane 标量参考实现；ECB、CBC 解密、CTR、GCM `gctr` 接入并行路径，CBC 加密因块间依赖保持标量。
  - 新增差分回归：`tau_v128` / `tau64` 对 256 字节穷举 + 1024 组伪随机 word 与标量 `tau` 逐位一致；`encrypt_blocks_inplace` / `decrypt_blocks_inplace` 对 `0..=40` block 与标量逐块实现逐位一致；既有 `0..=257` 非对齐长度四模式（ECB-PKCS#7 / CBC-PKCS#7 / CTR / GCM）对独立标量 oracle 逐位一致测试继续通过。
  - 实测加速（RC3 `moon 0.1.20261218`，3 次独立运行均值 ± 标准差，详见 [`docs/BENCHMARK_COMPARISON.md`](BENCHMARK_COMPARISON.md) 与 [`docs/BENCHMARK_RAW_RC3.md`](BENCHMARK_RAW_RC3.md)）：Native SM4-ECB 16KB `769.30 µs → 277.04 µs`（**2.78×**）、CTR 16KB `793.20 µs → 304.94 µs`（**2.60×**）、CBC 解密 16KB `806.11 µs → 308.68 µs`（**2.61×**）、GCM 16KB `1.063 ms → 570.60 µs`（**1.86×**）；Wasm SM4-ECB 16KB `718.05 µs → 464.37 µs`（**1.55×**）、CTR 16KB `776.47 µs → 528.81 µs`（**1.47×**）、CBC 解密 16KB `801.17 µs → 525.79 µs`（**1.52×**）、GCM 16KB `1.040 ms → 801.33 µs`（**1.30×**）；CBC 加密保持串行无回退。`cmd/main/main.wasm` release 产物 `201,196 B → 208,110 B`（+6,914 B，+3.44%，含 P0-1 封装/访问器代码；`4fbcc75` 后当前 HEAD 实测 208,074 B）。
- **Tongsuo 8.4.0 ECDHE mTLCP 双向认证与长连接/多连接压测**：
  - `harness/tongsuo_bridge/bridge.mbt` 新增 `bridge_new_client_mtls` / `bridge_new_server_mtls`（双客户端证书 + `require_client_cert` + `client_trust_anchors`），`bridge_feed_in` 增量返回 `peer_cn`；`bridge_gen_test_pki` 增量返回客户端双证书；既有导出符号零变更，`.mbti` 仅新增 4 行。
  - `harness/tongsuo_peer.mjs` 支持 `--client-sign-der` / `--client-sign-priv-hex` / `--client-enc-der` / `--client-enc-priv-hex`、`--require-client-cert` / `--client-ca-der` / `--expect-peer-cn`、`--connections`、`--send-count` / `--expect-count` / `--reply-count`；`self-test` 覆盖 ECC、ECDHE mTLS、8 记录长连接与 4 并发连接 × 2 记录压测。
  - `harness/interop_tongsuo.py` 扩展为 4 套件 × 2 方向（ECC GCM/CBC + ECDHE GCM/CBC mTLS）共 8 组实时 TCP 互操作，并新增 ECDHE mTLS 8 记录长连接与 4 并发连接 × 8 记录双向压测；Linux CI 作业 `tongsuo-tlcp-interop` 同步启用。本机无 Tongsuo，已实测本地 MoonTLCP ↔ MoonTLCP 回路自检（含 mTLS/长连接/多连接）通过，Tongsuo 实时路径由 Linux CI 验证。
- **PBT 与 `moon prove` 边界验证**：
  - `x509/der/der_pbt_test.mbt`：QuickCheck 500 组任意字节对 Strict DER TLV 长度解码与参考解析器逐错误码比对；300 组任意内容对 `DerWriter` 规范长度编码与 `DerReader` 往返；`0x00..0xFF` 首长度字节确定性穷举；1/2/3/4 字节长度边界、前导零、5 字节溢出、`0x80000000` 溢出与截断 `UnexpectedEof` 断言。
  - `record/record_pbt_test.mbt`：QuickCheck 100 组最大 40KB 任意明文对 16KB 分片重组、`encode_record` / `decode_record` / `inspect_record` 往返；`0/1/15/16/17/16383/16384/16385/32767/32768/32769/49152/65536/65537` 确定性边界；四内容类型保持；`MAX_CIPHERTEXT_LEN + 1` 拒绝。
  - `record/inspect_pbt_test.mbt`：QuickCheck 500 组任意字节对 `inspect_record` 与参考解析器逐字段/错误码比对；300 组任意字节对 `inspect_record_stream` 与参考遍历逐记录比对；`MAX_INSPECT_RECORDS`（1024 成功 / 1025 `RecordOverflow`）与 `MAX_CIPHERTEXT_LEN` / 截断边界断言。
  - `moon prove` 确认在 RC3 工具链中存在（`moonc-prove.exe` + Why3 运行时），但本机 PATH 中无 `z3` / `cvc5` / `alt-ergo`，执行 `moon prove` 报 `failed to locate any SMT solver for moon prove`；按任务要求以确定性穷举 + QuickCheck PBT 替代并如实记录，未伪造证明结果。
- **回归门禁**：`moon fmt --check` 通过；`moon info` 后 `.mbti` 仅 `harness/tongsuo_bridge/pkg.generated.mbti` 新增 4 行（`bridge_new_client_mtls` / `bridge_new_server_mtls`），根包与既有公开 ABI 零变更；`moon check -d` 0 警告；三端全量 **195/195 PASS**（Wasm / JS / Native MSVC，0 失败）。

### 案例 13：v0.5.0 红队报告修复（P2-1 / P2-2 / P0-1 / P1-6 / P3-5 及其余可行 P3）

- **P2-1 `inspect_record` 截断绕过**：`record/inspect.mbt` 先调用 `inspect_record_at` 再判断 `views.length() >= MAX_INSPECT_RECORDS`，修复 1024 条完整记录后追加截断尾部误报 `RecordOverflow(1025)` 而非 `Incomplete` 的问题；`record/inspect_pbt_test.mbt` 参考遍历同步；新增 1024+1 条/4 字节截断及 5 字节头 payload 截断回归测试。
- **P0-1 敏感状态字段封装**：`ClientConn`、`ServerConn`、`KeyBlock`、`Transcript`、`RecordLayer`、`Sm4Key`、`Sm3`、`TestPki`、`SessionStore`、`ResumedSession`、`ClientConfig`、`ServerConfig` 改为抽象 `struct`（字段不对外可读），`Prng` 改 `priv struct`；新增 `KeyBlock` 六个只读访问器、`TestPki` 十个只读访问器、`ResumedSession` 访问器与 `ResumedSession::new`、`ClientConfig`/`ServerConfig` `with_*` 构造器；既有公开方法签名保持不变。新增 `scripts/check_private_fields.py` 负向编译检查（13 项敏感字段访问被拒绝，正向访问器/构造器片段编译通过）。
- **P2-2 基准复测与文档修正**：RC3 下对当前 v0.5.0 与 `f8a0ce3` 基线各 3 次独立运行 28 项 `moon bench --release --target wasm/native -p bench`，并 3 次运行 OpenSSL 3.5.6 `openssl speed`；重写 `docs/BENCHMARK_COMPARISON.md`、新增 `docs/BENCHMARK_RAW_RC3.md`，记录均值/中位数/标准差、负载条件与原始输出摘要，Tongsuo/GmSSL 明确标注“未实测”。
- **P1-6 / P3-5 文档一致性**：`README.md`、`README.mbt.md`、`docs/CONSTANT_TIME.md`、`docs/ARCHITECTURE.md` 统一为 RC3 `moon 0.1.20261218` / `moonc v1.0.0-rc3+59b6157b9`、201 项测试、28 项基准与 P0-1 封装边界说明，删除“0.1.20261119 不一致会 warning”的过时描述。
- **其余可行 P3**：P3-1 新增独立 GHASH 参考实现、非 12 字节 IV/AAD 差分与 17 字节 IV 已知答案 tag 测试；P3-2 新增 3/4 字节 DER 长度编码往返测试；P3-3 加固 `harness/tongsuo_peer.mjs` 精确行匹配、空 expected 报错、`fed.failed` 检查、`expectPeerCn` 空值校验与负向 mTLS 测试，`harness/interop_tongsuo.py` 增加端口锁、唯一 `--seed`、stderr 临时文件与协商 suite 断言；P3-4 将 `moon.mod` 与示例依赖版本更新为 `0.5.0`；P3-7 新增 `crypto/sm4/sm4_bench_wbtest.mbt`（`tau`/`tau64`/`tau_v128` 微基准）；P3-8 新增非零 off 并行 block 差分测试。
- **回归门禁**：`moon fmt --check` 通过；`moon info` 后 `.mbti` 仅包含 P0-1 封装/访问器/构造器变更，无既有公开方法删除；`moon check -d` 0 警告；三端全量 **201/201 PASS**（Wasm / JS / Native MSVC，0 失败）。

### 案例 14：Tongsuo 8.4.0 ECDHE mTLCP 实时互操作 CI 验证与 `CertificateVerify` 摘要修复

- **实时 CI 结果**：PR #5（`feat/v0.5.0`）的 GitHub Actions 作业 `tongsuo-tlcp-interop` 在 Linux 上真实运行 Tongsuo 8.4.0（`enable-ntls`）⇄ MoonTLCP，日志输出 `ALL 8/8 LIVE TONGSUO (enable-ntls) <-> MOONTCLP TLCP 1.1 HANDSHAKES + ECDHE mTLS STRESS PASSED!`，覆盖 `ECC-SM2-SM4-GCM-SM3`、`ECC-SM2-SM4-CBC-SM3`、`ECDHE-SM2-SM4-GCM-SM3`、`ECDHE-SM2-SM4-CBC-SM3` 四套件 × 双方向、ECDHE mTLCP 双向认证、8 记录长连接与 4 并发连接 × 8 记录压测；同次 CI 的 Linux / Windows 全量测试作业亦全部通过。
- **`CertificateVerify` 签名内容修复（`state/client.mbt`、`state/server.mbt`）**：此前客户端/服务端在 ECDHE mTLCP 中对原始握手 transcript 字节直接做 SM2 签名，与 TLCP 1.1（GM/T 0024）及 Tongsuo/OpenSSL 实现不一致，导致 Tongsuo `s_server`/`s_client` 在 mTLS 握手时拒绝 `CertificateVerify`。修复为对 `SM3(transcript)` 摘要（`self.transcript.hash()`）签名，`handshake/key_schedule.mbt` 注释同步更新；修复后 ECDHE mTLS 双向握手与压测全部通过。
- **互操作 Harness 修复（`harness/interop_tongsuo.py`）**：Tongsuo `s_server`/`s_client` 的 `-cipher` 需要连字符显示名（如 `ECC-SM2-SM4-GCM-SM3`），而 `--suite` 参数使用下划线名；此前直接透传导致 ECDHE 套件协商失败。修复为 `-cipher` 传显示名、`--suite` 传下划线名，并在 mTLS 握手失败时打印 `s_server` stderr 以便定位。
- **回归门禁**：三端全量 **201/201 PASS**（Wasm / JS / Native MSVC，0 失败）；PR #5 CI（Linux / Windows / Tongsuo）全部 success。


### 案例 15：v0.5.2 / v0.5.3 文档口径收敛与 SECURITY.md 支持版本表修正

- `v0.5.2`（`a405608`）：新增 `docs/AUDIT_READINESS.md`；修正 `docs/CONSTANT_TIME.md`、`docs/VERIFICATION_LOG.md` 中遗留的 `200/200` 与 `v0.5.0` 当前口径为 `201/201` 与 `v0.5.2`；库源码/ABI 与 `v0.5.0` 相同，`.wasm` 208,074 B 不变。
- `v0.5.3`：修正 `SECURITY.md` 支持版本表仍将 `0.5.1` 标为 Current 的遗留口径，同步为 `0.5.3` 并补齐 `0.5.2` / `0.5.1` 历史行；同步 `moon.mod` 与示例 pin；三端 201/201 PASS。

---

## 3. 可复现验证命令清单

### Linux / macOS

```bash
# 1. 格式与 .mbti 接口契约检查
moon fmt --check
moon info && git diff --exit-code -- '*.mbti'

# 2. 全库零警告类型检查与三端全量测试 (201/201 PASS)
moon check -d
moon test --target wasm -d
moon test --target js -d
moon test --target native -d

# 3. 6 阶段端到端实景演示 (TLCP 1.1 + SM9)
moon run --target wasm cmd/main

# 4. 跨语言双向对拍：OpenSSL 3.5.6 (8/8) + Tongsuo enable-ntls TLCP 1.1 (8/8 实时 TCP + ECDHE mTLS 长连接/多连接压测)
python3 harness/interop_openssl.py
python3 harness/interop_tongsuo.py

# 5. 28 项跨后端统一性能基准
moon bench --release --target wasm bench
moon bench --release --target native bench
```

### Windows (PowerShell + MSVC Build Tools)

```powershell
$env:PATH = "$env:USERPROFILE\.moon\bin;$env:PATH"

# 1. 格式与接口检查
moon fmt --check
moon info; git diff --exit-code -- '*.mbti'

# 2. Wasm / JS 零警告全量回归 (201/201 PASS)
moon check -d
moon test --target wasm -d
moon test --target js -d

# 3. Native (MSVC) 零警告全量回归 (201/201 PASS)
cmd /c '"C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul && moon test --target native -d'

# 4. 6 阶段 CLI 实景演示、OpenSSL 3.5.6 双向对拍 (8/8) 与 Tongsuo 桥接 TCP 回路自检
moon run --target wasm cmd/main
python harness/interop_openssl.py
python harness/interop_tongsuo.py

# 5. 28 项跨后端统一性能基准
moon bench --release --target wasm bench
cmd /c '"C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul && moon bench --release --target native bench'
```
