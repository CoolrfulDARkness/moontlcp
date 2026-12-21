# MoonTLCP 恒定时间（Constant-Time）审计清单

> **版本**：v0.3.4+ · **定位**：逐访问点秘密相关内存访问与秘密依赖分支的完整审计清单及修复对照，直接回应验收审计意见"申报的恒定时间密码核心仍包含依赖秘密数据的表访问，未达到本期明确要求的恒定时间保证"。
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
- **复现命令**：`moon test --target wasm -d`（176 项，含新增 S-box 恒定时间等价性测试）；`moon bench --target wasm bench`。

---

## 2. 审计结论总表（秘密相关访问点 → 修复对照）

| # | 访问点 | 下标/分支来源 | 审计分类 | 修复方式 | 修复后状态 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| C-01 | `crypto/sm4/sm4.mbt` `tau` → `sbox[字节]` | **秘密**（轮状态字 = 明文⊕轮密钥派生） | 秘密相关表访问（S-box 加密、解密与密钥扩展共用） | 改为**全表恒定时间掩码选择**：单一 256 次扫描按公开下标 `j` 读取全部表项，按 `b == j` 的全 1 掩码异或选取；四字节融合扫描摊薄循环开销；全程无数据分支、无秘密相关地址 | **已修复**；`crypto/sm4/sm4_wbtest.mbt` 以 GB/T 32907 参考 S-box 逐项 256 值等价性对拍 |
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

## 3. SM4 S-box 恒定时间实现（C-01 详述）

### 3.1 为什么不是"GF(2^8) 仿射∘求逆"代数链（方案 A 的不可行性证明）

常见的 AES 类比（S(x) = Affine(Inverse(x))，求逆走 x^254 指数链）对 **SM4 不成立**：与 AES 不同，GB/T 32907-2016 仅以查表形式定义 S-box，官方从未发布任何代数构造；本项目以穷举扫描验证了 folklore 假设不真：

- **扫描 1（本轮已完成）**：对全部 **30 个 8 次不可约多项式** × **15 个比特置换输入/输出映射**（恒等、比特反序、8-bit 循环旋转 rotl/rotr 1..7）× **256 个 XOR 偏移** × **两种复合顺序**（仿射∘求逆 与 求逆∘仿射）逐一检验"余函数为 GF(2) 仿射"的充要条件，**0 命中**；
- **扫描 2（本轮已完成）**：在 0x11B/0x11D 两个多项式上，进一步穷举"输出仿射 = 字节旋转的 XOR 组合"族（2^8 组合 × 15 输入映射 × 256 偏移，仅保留可逆输出映射），**0 命中**。

因此本项目采用与 SM2/SM9 窗口表同一原理的**全表恒定时间掩码选择**：S-box 常量表保留为公开常量数据，但**任何秘密字节都不再成为内存地址**——每次调用按固定公开顺序读取全部 256 项并以掩码选取。这正是验收审计对 SM2 窗口表认可的等价技术（"遍历全部预计算点做掩码选择，确保内存访问集合与秘密无关"）。

### 3.2 实现要点（`crypto/sm4/sm4.mbt`）

```moonbit
fn tau(a : UInt32) -> UInt32 {
  // 单次 256 项扫描同时完成 4 个字节替换：
  //   acc_i ^= sbox[j] & mask(b_i == j)
  // 掩码为全 1/全 0 位运算，无数据分支；j 为公开循环计数。
}
```

- **加密、解密与密钥扩展**全部经由同一 `tau`（SM4 解密复用同一 S-box、仅轮密钥逆序，故不存在独立逆 S-box 表）；
- **等价性测试**（`crypto/sm4/sm4_wbtest.mbt`）：在测试内独立嵌入 GB/T 32907-2016 参考 S-box 256 值，逐项对拍 `tau` 输出（256 值全比对 + 4 字节融合路径断言）——生产路径的全部 S-box 访问都被该测试覆盖；
- **正确性铁证**：GB/T 32907 附录 A 单轮 + 1,000,000 次迭代向量、GB/T 38635.4 A.3 SM4-ECB-PKCS#7 向量、RFC 8998 A.1 SM4-GCM 向量逐字节通过（既有测试零改动、零放宽）。

### 3.3 实测性能代价

**Wasm（同机同工具链 `moon 0.1.20261119`，2026-12-17 同日修复前后实测）**：

| 基准项 | 修复前 | 修复后 | 折损 |
| :--- | ---: | ---: | ---: |
| SM4-CBC encrypt 1KB | 26.96 µs ± 0.61 µs | 1.41 ms ± 5.13 µs | ~52× |
| SM4-CBC encrypt 16KB | 302.86 µs ± 47.01 µs | 22.17 ms ± 85.36 µs | ~73× |
| SM4-GCM encrypt 1KB | 36.12 µs ± 0.56 µs | 1.44 ms ± 9.34 µs | ~40× |
| SM4-GCM encrypt 16KB | 520.62 µs ± 4.12 µs | 22.09 ms ± 230.14 µs | ~42× |
| RecordLayer SM4-CBC-SM3 seal+open 1KB | 241.89 µs ± 37.32 µs | 3.02 ms ± 12.80 µs | ~12× |
| RecordLayer SM4-GCM seal+open 1KB | 125.49 µs ± 1.63 µs | 2.80 ms ± 11.21 µs | ~22× |
| SM2 Sign DER | 3.96 ms ± 47.87 µs | 9.73 ms ± 52.99 µs | ~2.5× |
| SM2 Verify DER | 5.39 ms ± 92.98 µs | 15.50 ms ± 157.06 µs | ~2.9× |
| SM2 ASN.1 Decrypt 48B | 3.77 ms ± 109.72 µs | 8.93 ms ± 77.61 µs | ~2.4× |
| SM2 Key Exchange | 6.66 ms ± 127.86 µs | 19.06 ms ± 158.92 µs | ~2.9× |
| SM3 1KB（未改动，环境参照） | 45.15 µs ± 1.07 µs | 42.96 µs ± 199.04 ns | ~1× |
| SM9 G2 Scalar Mul（未改动，环境参照） | 36.29 ms ± 0.98 ms | 35.83 ms ± 596.40 µs | ~1× |

**Native MSVC（2026-12-17 修复后实测；修复前参考 README 2026-11-30 历史基线）**：

| 基准项 | 2026-11-30 历史基线 | 2026-12-17 修复后 |
| :--- | ---: | ---: |
| SM4-CBC encrypt 1KB | 10.69 µs | 891.87 µs ± 5.42 µs |
| SM4-GCM encrypt 1KB | 22.70 µs | 893.18 µs ± 4.06 µs |
| SM2 Sign DER | 2.56 ms | 9.49 ms ± 25.24 µs |
| SM2 Verify DER | 3.29 ms | 15.08 ms ± 50.67 µs |
| RecordLayer SM4-CBC-SM3 seal+open 1KB | 57.91 µs | 1.82 ms ± 6.28 µs |
| SM9 G2 Scalar Mul（未改动，环境参照） | 37.66 ms | 59.64 ms ± 270.01 µs |

> 代价来源：每字节 256 次掩码扫描（修复前为 1 次直接寻址）与 SM2 控制流统一的无条件化开销。表中"未改动"行（SM3/SM9）用于显示测量环境本身的波动幅度——同代码复测差 ~1×（Wasm）至 ~1.6×（Native），其余差值中超出该波动的部分即恒定时间加固的真实代价。这是纯高级语言源码层可证明的恒定时间选择代价；如需吞吐敏感场景，可按 `docs/ROADMAP.md` 演进方向评估 bitsliced SM4（方案 B）或原生 SIMD 掩码表，本期不做。

---

## 4. SM2 恒定时间加固（C-03..C-11 详述）

- **窗口表访问**：审计确认 `scalar_mul` 的 16 项预计算表**只按公开下标 `j` 全扫描**、每 nibble 以 `jac_ct_select` 掩码选取——地址集合与秘密 nibble 无关（申报描述成立，验收质疑据原注释误读；本轮以源码级注释固化该事实）。
- **控制流统一**：移除 `k == 0` 早退分支（C-04），倍点/仿射转换/退化情形全部掩码化（C-05..C-07），执行剖面与标量取值无关。
- **域运算无分支**：`raw_sub` 借位无分支化（C-08）、`fe_neg` 掩码化（C-09）、约简条件表达式化（C-10）、Solinas 约简固定迭代（C-11）。
- **实测代价**：见 §3.3 基准表中 SM2 各项；来自无条件化的域运算与选择开销。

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

- `moon fmt --check`、`moon check -d`（0 警告）、`moon info` `.mbti` 契约 **零 diff**（`Sm4Key::new`/ECB/CBC/CTR/GCM、SM2 全部公开 API 签名不变）；
- `moon test --target wasm`：**176/176 通过**（175 项既有——含 GB/T 32907 单轮与 1,000,000 次迭代向量、GB/T 38635.4 A.3、RFC 8998 A.1、GB/T 32918.2/3/4 官方向量、RFC 6979 确定性签名——**零改动零放宽**；新增 1 项 SM4 S-box 恒定时间实现 256 值等价性测试）；
- 基准对比见 §3.3。
