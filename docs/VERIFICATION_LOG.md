# MoonTLCP 工程验证日志与真实抓虫实录

> 对应 2026 MoonBit 黑客松评分维度 **04（开发与验证能力）**：记录本统一国密安全栈（**TLCP 1.1 PKI + SM9 BN256 IBC，共享 SM3/SM4/CT 核心**）的五层闭环验证体系、全量 181 项三端实测结果、全部可复现命令，以及研发与整合过程中真实捕获并修复的典型工程案例。

---

## 1. 五层验证闭环体系

本项目坚持“国标官方向量 + 跨语言实时对拍 + 协议/算法对抗安全测试 + 三端零警告回归 + 跨后端基准”五层验证：

```mermaid
flowchart LR
    L1["Layer 1\n国标 & RFC 官方向量\nGB/T 32905/32907/32918\nGB/T 38635.1–4 / RFC 8998"]
    L2["Layer 2\nOpenSSL 3.5.6 + Tongsuo 双向对拍\ninterop_openssl.py (8/8)\ninterop_tongsuo.py (4/4 TLCP TCP)"]
    L3["Layer 3\n协议端到端 & 安全对抗回归\nTLCP 4 套件 / mTLCP / 复用\nSM9 畸形点 / G2 子群 / IND-CCA2"]
    L4["Layer 4\n三端零警告回归与 CI\nWasm / JS / Native MSVC\n181/181 PASS · 0 Warnings"]
    L5["Layer 5\n跨后端统一性能基准\nbench/bench_wbtest.mbt\n23 项 TLCP + SM9 基准"]

    L1 --> L2 --> L3 --> L4 --> L5
```

### 1.1 各层验证覆盖明细

| 验证层级 | 验证目标与测试位置 | 关键覆盖内容 |
| :--- | :--- | :--- |
| **Layer 1：国标与 IETF 官方向量** | `crypto/{sm3,sm4,sm2}/*_test.mbt`、`x509/der/der_test.mbt`、`sm9/{hash,field,ec,pairing,kgc,sign,keyex,enc}/*_test.mbt`、`sm9/sm9_test.mbt` | GB/T 32905 SM3；GB/T 32907 SM4 单轮、**1,000,000 次迭代**及 GB/T 38635.4 A.3 SM4-ECB-PKCS#7 向量；RFC 8998 A.1 SM4-GCM；GB/T 32918.2/3/4 SM2；**GB/T 38635.1–4 SM9 全套附录 A（`H1`/`H2`/`KDF`/`MAC`、`e(P2,P1)` 384B、KGC 主/用户私钥、Part 2 签名、Part 3 密钥交换、Part 4 A.1 KEM / A.2 KDF-XOR / A.3 SM4-ECB-PKCS#7）逐字节对齐** |
| **Layer 2：OpenSSL 3.5.6 + Tongsuo 实时双向对拍** | `harness/interop_openssl.py`、`harness/interop_tongsuo.py`、`harness/tongsuo_bridge/` | **OpenSSL 3.5.6（8/8 PASS）**：双向 SM3/SM4-CBC/SM4-CTR/SM2 签验与解密 + SM2 X.509 v3 双证书链；**Tongsuo 8.4.0 `enable-ntls`（Linux CI 4/4 PASS）**：真实 OS TCP 双向 TLCP 1.1（`0x0101`）握手（`tongsuo s_server -enable_ntls` ⇄ MoonTLCP client 及 MoonTLCP server ⇄ `tongsuo s_client -enable_ntls -ntls`），覆盖 `ECC-SM2-SM4-GCM-SM3` 与 `ECC-SM2-SM4-CBC-SM3` 双套件加密应用数据收发与 CA 验证 |
| **Layer 3：协议端到端与对抗安全测试** | `record/`、`handshake/`、`x509/`、`state/state_test.mbt`、`state/adversarial_test.mbt`、`sm9/*_test.mbt` | **TLCP 端到端与 27 项对抗**：4 大套件、mTLCP、Session ID 复用、>40KB 分片、1-byte trickle、CBC/GCM 篡改、版本降级 `0x0303`/`0x0100`、双证互换、CA 冒充叶子、RFC 5280 Critical EKU / 重复 OID / `pathLenConstraint` / 完整 DER DN 拒绝、空 PRNG 种子 Fail-Closed、握手帧 DoS、重放与 Fail-Closed；**SM9 端到端与对抗**：off-curve / `>=p` / 无穷远点 / 错误 `0x04` 前缀 / wrong-twist / **非素数阶 G2 cofactor 点拦截**、伪造签名与确认标签、97B IND-CCA2 密文探针统一报错、`entropy < 32B` 与 `klen > 16 MiB` 强制拒绝 |
| **Layer 4：三端零警告回归与 CI 门禁** | `.github/workflows/ci.yml`（Linux + Windows MSVC + `tongsuo-tlcp-interop`） | 强制执行 `moon fmt --check`、`moon info` `.mbti` 契约校验、`moon check -d`，以及 `wasm` / `js` / `native` 三端全量 **181 项测试** `moon test -d`（0 警告、0 失败） |
| **Layer 5：跨后端统一性能基准** | `bench/bench_wbtest.mbt` | 23 项 `@bench.T` 基准统一覆盖 SM3、SM4-CBC/GCM、SM2、X.509、RecordLayer（14 项）以及 SM9 BN256 配对、G1/G2 标量乘、签验、密钥交换、KEM 与 PKE（9 项） |

---

## 2. 真实抓虫与架构整合实录

以下 11 个案例均为本项目研发、跨语言对拍、对抗审计与统一合并过程中真实发生并完成回归固化的工程记录：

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

---

## 3. 可复现验证命令清单

### Linux / macOS

```bash
# 1. 格式与 .mbti 接口契约检查
moon fmt --check
moon info && git diff --exit-code -- '*.mbti'

# 2. 全库零警告类型检查与三端全量测试 (181/181 PASS)
moon check -d
moon test --target wasm -d
moon test --target js -d
moon test --target native -d

# 3. 6 阶段端到端实景演示 (TLCP 1.1 + SM9)
moon run --target wasm cmd/main

# 4. 跨语言双向对拍：OpenSSL 3.5.6 (8/8) + Tongsuo enable-ntls TLCP 1.1 (4/4 实时 TCP)
python3 harness/interop_openssl.py
python3 harness/interop_tongsuo.py

# 5. 23 项跨后端统一性能基准
moon bench --release --target wasm bench
moon bench --release --target native bench
```

### Windows (PowerShell + MSVC Build Tools)

```powershell
$env:PATH = "$env:USERPROFILE\.moon\bin;$env:PATH"

# 1. 格式与接口检查
moon fmt --check
moon info; git diff --exit-code -- '*.mbti'

# 2. Wasm / JS 零警告全量回归 (181/181 PASS)
moon check -d
moon test --target wasm -d
moon test --target js -d

# 3. Native (MSVC) 零警告全量回归 (181/181 PASS)
cmd /c '"C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul && moon test --target native -d'

# 4. 6 阶段 CLI 实景演示、OpenSSL 3.5.6 双向对拍 (8/8) 与 Tongsuo 桥接 TCP 回路自检
moon run --target wasm cmd/main
python harness/interop_openssl.py
python harness/interop_tongsuo.py

# 5. 23 项跨后端统一性能基准
moon bench --release --target wasm bench
cmd /c '"C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul && moon bench --release --target native bench'
```
