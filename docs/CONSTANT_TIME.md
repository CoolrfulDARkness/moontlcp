# MoonTLCP 恒定时间（Constant-Time）审计清单

> **版本**：v0.5.2（库源码同 v0.5.0）· **定位**：逐访问点秘密相关内存访问与秘密依赖分支的完整审计清单及修复对照，完整覆盖 v0.3.4 恒定时间加固、**v0.4.0 零查表 SWAR bit-sliced SM4 S-box 升级**（彻底删除运行时 `sbox` 表，Wasm 加速 **26–42×**、Native 加速 **18–27×**，同时 release `.wasm` 缩小 **1.16 KB**）与 **v0.5.0 8/16-block 并行 bit-sliced SM4 路径及 P0-1 敏感状态封装**（`Sm4Key`、`KeyBlock`、`RecordLayer`、`ClientConn`/`ServerConn` 等改为抽象 `struct`，敏感字段不再对外可读）。
>
> **判定标准**：密码核心的（a）内存访问集合（地址序列）与（b）控制流（分支/循环次数）必须与秘密数据（密钥、标量、中间状态、MAC 校验值）无关；下标来自公开值（轮常数、公开循环计数、固定上界）的表访问视为合规。

---

## 1. 审计范围与方法

- **范围**：`crypto/{ct,sm3,sm4,sm2}`、`sm9/{hash,field,ec,pairing,kgc,sign,keyex,enc}` 全部源码；`record/`、`handshake/`、`state/` 的秘密处理路径（MAC、填充、Finished、密钥调度）。
- **方法**：
  1. 枚举全部 `FixedArray`/`Array` 常量表与全部按变量下标的数组读取；
  2. 对每个访问点分类下标来源：**秘密**（密钥/标量/中间状态/校验值派生）vs **公开**（轮常数、公开循环计数、固定循环上界、显式序列化工具）；
  3. 同步枚举全部秘密依赖分支：`if`/`while`/早退 `return`/数据依赖循环次数；
  4. 修复后逐项复核，并以三端测试 + 国标官方向量证明修复未破坏正确性。
- **复现命令**：`moon test --target wasm -d`（201 项，含零查表 bit-sliced SM4 S-box 256 值全量等价性、`0..=257` 非对齐长度四模式对拍、非零 off 并行 block 差分、非 12 字节 IV/AAD GCM 与独立 GHASH 对拍测试）；`moon bench --release --target wasm -p bench`（28 项，3 次独立运行均值 ± 标准差见 [`BENCHMARK_COMPARISON.md`](BENCHMARK_COMPARISON.md)）。

---

## 2. 审计结论总表（秘密相关访问点 → 修复对照）

| # | 访问点 | 下标/分支来源 | 审计分类 | 修复方式 | 修复后状态 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| C-01 | `crypto/sm4/sm4.mbt` `tau` → `sbox[字节]` | **秘密**（轮状态字 = 明文⊕轮密钥派生） | 秘密相关表访问（S-box 加密、解密与密钥扩展共用） | **v0.3.4**：全表 256 项恒定时间掩码扫描 → **v0.4.0 升级为零查表 4-lane SWAR bit-sliced 复合域电路**：基于双侧仿射 $S(x) = A(\text{Inv}_{0x1F5}(A(x) \oplus \text{0xD3})) \oplus \text{0xD3}$ 与 Canright 正规基塔域 $\text{GF}(((2^2)^2)^2)$，纯位运算（`&`/`|`/`^`/移位）并行计算 4 字节；**生产源码已彻底删除 `sbox` 数组，零数组读取、零分支** | **已修复（零表）**；`crypto/sm4/sm4_wbtest.mbt` 逐项 256 值 × 4 字节通道 + `0..=257` 非对齐长度 ECB/CBC/CTR/GCM 四模式对拍通过 |
| C-02 | `crypto/sm4/sm4.mbt` `ck[i]`、`rk[i]` | 公开（固定循环计数 0..31） | 合规 | 无需修复 | 确认合规 |
| C-03 | `crypto/sm2/curve.mbt` `scalar_mul` 窗口表 `table[j]` | 公开（16 项全扫描，`j` 为公开循环计数）；每 nibble 经 `jac_ct_select` 掩码选取 | 合规（内存访问集合与秘密 nibble 无关） | 无需修复；审计确认原实现即掩码选择而非按 nibble 直接索引 | 确认合规 |
| C-04 | `crypto/sm2/curve.mbt` `scalar_mul` 早退 `if p.is_inf \|\| u256_is_zero(k)` | **秘密**（标量 k 是否为零） | 秘密依赖控制流分支 | **移除早退**：主循环对 `k==0`/`P==O` 自然归约到无穷远点，执行剖面与任意标量一致 | **已修复** |
| C-05 | `crypto/sm2/curve.mbt` `jac_double` 早退 `if p.is_inf != 0 \|\| u256_is_zero(p.y)` | **秘密**（中间点状态） | 秘密依赖控制流分支 | 倍点公式无条件完整计算，无穷远/`y==0` 结果经 `jac_ct_select` 掩码选取 | **已修复** |
| C-06 | `crypto/sm2/curve.mbt` `jac_to_affine` 早退 | **秘密**（累加器终点状态） | 秘密依赖控制流分支 | 公式无条件计算，无穷远结果掩码选取 | **已修复** |
| C-07 | `crypto/sm2/curve.mbt` `jac_add` 中 `h_zero`/`r_zero` 以 `if` 求值 | **秘密**（中间值相等性） | 秘密依赖分支 | 改为无分支 `u256_is_zero_u32`（位运算 0/1 掩码），退化情形全部走 `jac_ct_select` | **已修复** |
| C-08 | `crypto/sm2/field.mbt` `raw_sub` 逐 limb `if ai >= bi` | **秘密**（操作数与借位链） | 秘密依赖分支（核心域运算热路径） | 改为**无分支借位算术**：`full = ai + 2^32 - bi`，借位由 `full >> 32` 推导 | **已修复** |
| C-09 | `crypto/sm2/field.mbt` `fe_neg` 早退 `if u256_is_zero(a)` | **秘密** | 秘密依赖分支 | 无条件 `p - a` + `u256_ct_select` 掩码选取 | **已修复** |
| C-10 | `crypto/sm2/field.mbt` `fe_add`/`sn_add`/`sn_mont_mul` 的 `use_sub = if carry != 0 \|\| borrow == 0` | **秘密**（约简条件） | 秘密依赖分支 | 改为位运算掩码表达式（`ct_is_zero_u32` 组合），选择仍走 `u256_ct_select` | **已修复** |
| C-11 | `crypto/sm2/field.mbt` `fe_reduce512` 两个 `while` 循环（`carry < 0` / `carry > 0 ‖ cur >= p`） | **秘密**（512-bit 乘积约简中间值） | 数据依赖循环次数（迭代 0..3 次随秘密值变化） | 改为**固定 4+4 轮掩码条件加减**（carry 界 [-2,1] 已证明，逐轮以 `raw_sub` 借位无分支判定 `cur >= p`），迭代数恒定 | **已修复** |
| C-12 | `crypto/sm2/field.mbt` `u256_cmp_arr` 早退比较 | 公开/校验边界（`fe_is_canonical`、`sn_is_valid_*` 仅作用于调用方显式输入的公钥/签名/私钥；已从 `fe_reduce512` 热路径移除） | 边界校验（输入验证，结果对调用方可见，无远程可放大面） | 保持并声明边界（见 §5-B） | 声明合规 |
| C-13 | `crypto/sm2/curve.mbt` `scalar_mul_add_base`（Shamir 技巧）按 `s`/`t` 比特分支 | **公开**（仅用于 `verify_raw` 验签，s/t 为公开签名值） | 合规（公开数据路径） | 无需修复；已在源码注释与本文档声明 | 确认合规 |
| C-14 | `crypto/sm3/sm3.mbt` 全部数组访问（`w`/`w1` 展开、`self.state`、`self.block`） | 公开（固定循环计数；`tj` 由公开轮索引 `j < 16` 选取常量 0x79CC4519/0x7A879D8A） | **无任何表访问**，更无秘密相关表访问 | 无需修复 | **确认合规**（审计结论：SM3 压缩无秘密相关表） |
| C-15 | `sm9/ec/g1.mbt`、`g2.mbt` `scalar_mul` 窗口表 `table[j]` | 公开（16 项全线性扫描 + `ct_select` 掩码；源码注释明示 "no secret branches or indexing"） | 合规 | 无需修复 | 确认合规 |
| C-16 | `sm9/field/fp.mbt` `Fp::pow`/`Fp::inv`/`Fp::sqrt`、`fp12.mbt` `pow_u256`/`cyclotomic_pow_u256` | 指数为**公开常量**（p-2、(p-5)/8、BN_T）或**掩码选取**（`ct_select` 逐比特，秘密指数 r/h/l 亦恒定时间） | 合规 | 无需修复 | 确认合规 |
| C-17 | `sm9/pairing/pairing.mbt` `six_t_plus_2_naf`、`sm9/field/fp12.mbt` `bn_t_naf` | 公开（公开常量 T 的 NAF 表，公开循环下标，`if d == ±1` 依赖公开常量） | 合规 | 无需修复 | 确认合规 |
| C-18 | `sm9/hash/hash.mbt` `hex_digits` | 公开构造（`bytes_to_hex` 显式序列化工具，下标为待序列化字节的 nibble） | 合规（显式输出路径） | 无需修复 | 确认合规 |
| C-19 | `sm9/hash` H1/H2 320-bit 精确约简、`sm9/field/u256.mbt` `from_be_bytes_mod` | 秘密（哈希派生标量），实现为 `fn_sub_if_gte` 无分支条件减 + Montgomery | 合规 | 无需修复 | 确认合规 |
| C-20 | `sm9/enc/enc.mbt` `decrypt`（C3 MAC + K1 非零 + PKCS#7） | 秘密；MAC 经 `ct_eq_bytes` 全量比较、`is_all_zero_ct` 全扫描，统一 `Err("decryption failed")` 出口 | 合规（无 oracle 区分） | 无需修复 | 确认合规 |
| C-21 | `record/record.mbt` CBC 解密（Lucky13 防线） | 秘密；恒定时间填充校验（固定上界 `min(n,256)`）+ 公开固定窗口 MAC 提取（`ct_select_byte`）+ 单一 `BadRecordMac` 出口 | 合规 | 无需修复 | 确认合规 |
| C-22 | `record/record.mbt` SM4-GCM tag、`state/client.mbt`/`state/server.mbt` Finished `verify_data` | 秘密；均经 `@ct.ct_eq` 全量比较后单一错误出口 | 合规 | 无需修复 | 确认合规 |
| C-23 | `crypto/sm4/sm4.mbt` `ecb/cbc_decrypt_pkcs7` PKCS#7 校验 | 秘密；`ct_lt_u32`/`ct_eq_u32`/`ct_select_u32` 累积 `good`，末尾单点 raise（不区分失败原因） | 合规 | 无需修复 | 确认合规 |
| C-24 | `crypto/sm4/sm4.mbt` `ghash_mul`（GF(2^128)） | 公开循环 0..127，`mask = 0 - bit` 无分支折叠 | 合规 | 无需修复 | 确认合规 |
| C-25 | SM4 **逆 S-box** | 审计确认：**SM4 解密复用同一 S-box**（轮密钥逆序，GB/T 32907 结构），不存在 AES 式逆 S-box 表，故解密路径经 C-01 修复后同样无秘密相关表访问 | 合规（结构事实澄清） | 无需修复 | 确认合规 |

**修复汇总**：本轮修复 8 处秘密相关访问/分支（C-01、C-04..C-11），全部位于 `crypto/sm4` 与 `crypto/sm2`；`sm9/`、`crypto/sm3`、`record/`、`state/` 审计确认合规，无需改动。

---

## 3. SM4 S-box 零查表 Bit-Sliced 恒定时间实现（C-01 详述，v0.4.0 升级）

### 3.1 为什么 v0.3.4 单侧仿射搜索 0 命中，而 v0.4.0 双侧仿射 $A \circ \text{Inv}_{0x1F5} \circ A$ 精确命中

v0.3.4 曾对全部 30 个 8 次不可约多项式执行穷举扫描（单侧复合 `Affine(Inv(x))` 与 `Inv(Affine(x))`）并得到 0 命中，当时据此采用 256 项掩码全扫描。**根因在于 GB/T 32907-2016 的 SM4 S-box 并非 AES 的单侧仿射结构，而是标准定义的双侧对称仿射结构**：

$$S(x) = A\bigl(\text{Inv}_{0x1F5}(A(x) \oplus \text{0xD3})\bigr) \oplus \text{0xD3}$$

其中：
- 不可约多项式为 $f(x) = x^8 + x^7 + x^6 + x^5 + x^4 + x^2 + 1$（`0x1F5`）；
- $A$ 为 $8\times 8$ 二元循环矩阵，第 $i$ 行（对应输出位 $i$）为 `rotl8(0xA7, i)`（`[0xA7, 0x4F, 0x9E, 0x3D, 0x7A, 0xF4, 0xE9, 0xD3]`），仿射常数为 `0xD3`；
- 校验结果：该公式在 256 个输入字节上与 GB/T 32907-2016 官方表 **256/256 逐字节精确相等**。

进一步构造 Canright 正规基复合域同构 $M : \text{GF}(2^8)/\text{0x1F5} \xrightarrow{\sim} \text{GF}(((2^2)^2)^2)$（塔参数 $\nu = \text{0x7} \in \text{GF}(2^4)$），将同构映射吸收进前后线性层：
- 输入仿射层 $L_{\text{in}} = M \cdot A$、$c_{\text{in}} = M(\text{0xD3}) = \text{0xC2}$（经 Paar 公共子表达式优化仅 **12 次 XOR + 3 次常量翻转**）；
- 复合域正规基求逆 $\text{GF}(((2^2)^2)^2)$（`sq_scale_nu` 仅 **3 次 XOR**，核心非线性层共 **36 个 AND 门**：`u_hi * u_lo`、`d^(-1)`、`u_lo * di`、`u_hi * di` 各 9 个 AND）；
- 输出仿射层 $L_{\text{out}} = A \cdot M^{-1}$、$c_{\text{out}} = \text{0xD3}$（经 Paar 优化仅 **12 次 XOR + 5 次常量翻转**）。

### 3.2 4-Lane SWAR Bit-Sliced 实现要点（`crypto/sm4/sm4.mbt`）

```moonbit
const ONE4 : UInt32 = 0x01010101U

fn tau(a : UInt32) -> UInt32 {
  // 将 32-bit 字的 4 个字节解包到 8 个 SWAR 位平面（通道位位于 bit 0, 8, 16, 24）：
  //   x_k = (a >> k) & 0x01010101U
  // 全程仅用 & / | / ^ / 移位在标量寄存器内并行完成 4 个字节的：
  //   L_in(+c_in) -> GF(((2^2)^2)^2) 正规基求逆 -> L_out(+c_out)
  // 零数组读取、零堆分配、零分支；生产源码已彻底删除 sbox 表。
}
```

- **零表、零分支、加密/解密/密钥扩展统一覆盖**：生产源码 `crypto/sm4/sm4.mbt` 中**不再存在任何 S-box 常量数组**；加密、解密（轮密钥逆序）与密钥扩展全部经由同一 `tau`；
- **双层回归验证**（`crypto/sm4/sm4_wbtest.mbt`）：
  1. 独立测试用参考表逐项对拍 `tau` 在全部 256 个字节值 × 4 个字节通道上的输出；
  2. 新增 `0..=257` 全部 258 种非对齐明文长度的四模式差量对拍（ECB-PKCS#7、CBC-PKCS#7、CTR、GCM），与测试内独立标量参考 SM4 实现逐字节比对通过；
- **官方向量铁证**：GB/T 32907 附录 A 单轮 + 1,000,000 次迭代向量、GB/T 38635.4 A.3 SM4-ECB-PKCS#7 向量、RFC 8998 A.1 SM4-GCM 向量零改动逐字节通过。

### 3.3 实测性能加速与产物尺寸（v0.3.5 掩码扫描 → v0.4.0 零查表 Bit-Sliced）

以下为 **v0.3.5（256 项掩码全扫描）与 v0.4.0（零查表 4-lane SWAR bit-sliced）** 在**同机同工具链（Windows AMD64，`moon 0.1.20261119`，`--release`）** 下的历史连续前后实测对照（v0.5.0 在 RC3 `moon 0.1.20261218` 下的 3 次独立运行结果见 [`BENCHMARK_COMPARISON.md`](BENCHMARK_COMPARISON.md)）：

**Wasm（`moon bench --release --target wasm`）**：

| 基准项 | v0.3.5（256 项掩码扫描） | v0.4.0（零查表 bit-sliced） | 加速比 |
| :--- | ---: | ---: | ---: |
| SM4-CBC encrypt 1KB | 7.89 ms ± 136.65 µs | **187.89 µs ± 2.33 µs** | **42.0×** |
| SM4-CBC encrypt 16KB | 123.11 ms ± 1.65 ms | **3.00 ms ± 49.28 µs** | **41.0×** |
| SM4-GCM encrypt 1KB | 8.02 ms ± 63.83 µs | **305.23 µs ± 4.17 µs** | **26.3×** |
| SM4-GCM encrypt 16KB | 126.53 ms ± 4.29 ms | **4.58 ms ± 64.58 µs** | **27.6×** |
| RecordLayer SM4-CBC-HMAC-SM3 seal+open 1KB | 16.74 ms ± 209.21 µs | **842.93 µs ± 21.05 µs** | **19.9×** |
| RecordLayer SM4-GCM seal+open 1KB | 16.40 ms ± 223.94 µs | **639.20 µs ± 6.44 µs** | **25.7×** |

**Native MSVC（`moon bench --release --target native`）**：

| 基准项 | v0.3.5（256 项掩码扫描） | v0.4.0（零查表 bit-sliced） | 加速比 |
| :--- | ---: | ---: | ---: |
| SM4-CBC encrypt 1KB | 4.39 ms ± 42.93 µs | **163.88 µs ± 2.38 µs** | **26.8×** |
| SM4-CBC encrypt 16KB | 69.53 ms ± 1.18 ms | **2.60 ms ± 31.20 µs** | **26.7×** |
| SM4-GCM encrypt 1KB | 4.56 ms ± 50.00 µs | **247.85 µs ± 3.44 µs** | **18.4×** |
| SM4-GCM encrypt 16KB | 70.68 ms ± 371.95 µs | **3.78 ms ± 48.77 µs** | **18.7×** |
| RecordLayer SM4-CBC-HMAC-SM3 seal+open 1KB | 9.32 ms ± 108.78 µs | **550.62 µs ± 8.21 µs** | **16.9×** |
| RecordLayer SM4-GCM seal+open 1KB | 9.19 ms ± 85.48 µs | **528.66 µs ± 6.86 µs** | **17.4×** |

**Release `.wasm` 二进制尺寸（`moon build cmd/main --target wasm --release`）**：
- v0.3.5（含 256B `sbox` 表与掩码扫描循环）：`223,073 bytes`（217.8 KB）
- v0.4.0（零查表 SWAR bit-sliced 电路）：**`221,910 bytes`（216.7 KB，净缩小 1,163 bytes）**

> 历史对照说明：2026-12-17 初次 v0.3.4 审计记录了当时 CPU 频段下的 SM4 折损基线（Wasm 1KB CBC 1.41 ms / Native 891.87 µs）及 SM2 加固代价（Wasm Sign 9.73 ms / Verify 15.50 ms，Native Sign 9.49 ms / Verify 15.08 ms）；上表为 2026-12-21 同机同频段连续对比 v0.3.5 与 v0.4.0 的真实加速比，证明在**保持严格零表、零分支恒定时间语义**的前提下，SM4 吞吐实现了 **18–42×** 的数量级跃升。

---

## 4. SM2 恒定时间加固（C-03..C-11 详述）

- **窗口表访问**：审计确认 `scalar_mul` 的 16 项预计算表**只按公开下标 `j` 全扫描**、每 nibble 以 `jac_ct_select` 掩码选取——地址集合与秘密 nibble 无关（申报描述成立，验收质疑据原注释误读；本轮以源码级注释固化该事实）。
- **控制流统一**：移除 `k == 0` 早退分支（C-04），倍点/仿射转换/退化情形全部掩码化（C-05..C-07），执行剖面与标量取值无关。
- **域运算无分支**：`raw_sub` 借位无分支化（C-08）、`fe_neg` 掩码化（C-09）、约简条件表达式化（C-10）、Solinas 约简固定迭代（C-11）。
- **实测代价**：见 §3.3 历史对照说明及 [`README.md`](../README.md) 跨后端基准表中 SM2 各项（Wasm Sign 9.73 ms / Verify 15.50 ms，Native MSVC Sign 9.49 ms / Verify 15.08 ms）；来自无条件化的域运算与选择开销。

---

## 5. 声明的边界（诚实分类，不虚报）

**A. Sans-I/O 宿主职责（不属于库内恒定时间范畴）**：

1. **CSPRNG**：全部随机性（SM2 RFC 6979 之外的 nonce、SM9 `entropy`、密钥种子）由宿主注入，库内不做任何系统熵源访问——生成侧的侧信道属宿主环境职责（`docs/ARCHITECTURE.md` §2 非目标清单）。
2. **cookie/session 生命周期管理**、TLS 传输层计时抖动与网络栈行为属宿主。

**B. 库内声明的固有边界（保留并如实声明，未修复）**：

1. **校验边界分支**（C-12）：`PublicKey::from_bytes`/`PrivateKey::from_bytes`/签名 `r`,`s` 范围检查等输入验证对**调用方显式提供的数据**分支——结果即 API 返回值本身，无远程可放大面；
2. **天文概率级重试循环**：RFC 6979/确定性派生 nonce 的 `l == 0`、KDF 全零输出、`derive_keypair_from_seed` 候选拒绝等重试，仅以 ~2^-224 及以下概率触发，且属 GB/T/RFC 标准语义的一部分；泄漏量为重试次数（以 2 的负指数级概率非 0），与业界标准实现（如 OpenSSL ECDSA）一致；
3. **JIT / 微架构边界**：源码与算法层恒定时间不免疫 Wasm/JS JIT 重排与 Flush+Reload/Spectre 类微架构攻击（`docs/DEFENSE_QA.md` Q5 诚实威胁模型），高敏场景建议 Native + HSM。

---

## 6. 验证链（修复未破坏正确性）

- `moon fmt --check`、`moon check -d`（0 警告）、`moon info` 后 `.mbti` 仅包含 P0-1 封装变更（敏感字段隐藏、只读访问器与配置 `with_*` 构造器新增），无既有公开方法删除（`Sm4Key::new`/ECB/CBC/CTR/GCM、SM2 全部公开 API 签名不变）；
- `moon test --target wasm -d` / `--target js -d` / `--target native -d`：**201/201 通过**（RC3 `moon 0.1.20261218` / `moonc v1.0.0-rc3+59b6157b9`；含 GB/T 32907 单轮与 1,000,000 次迭代向量、GB/T 38635.4 A.3、RFC 8998 A.1、GB/T 32918.2/3/4 官方向量、RFC 6979 确定性签名、零查表 bit-sliced S-box 256 值 × 4 通道等价性测试、`0..=257` 非对齐长度四模式差量对拍、非零 off 并行 block 差分、非 12 字节 IV/AAD GCM 与独立 GHASH 对拍、RFC 5280 扩展与链校验回归、空 PRNG 种子 Fail-Closed 回归，以及 `harness/tongsuo_bridge` 单端点互操作回环测试）；
- 基准对比见 §3.3。
