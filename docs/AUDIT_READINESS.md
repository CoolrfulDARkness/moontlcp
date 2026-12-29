# Audit Readiness Pack（独立第三方审计准备材料）

> **状态声明**：本仓库**尚未经过独立第三方商业密码审计**。本文件把已有的可执行证据、威胁模型与复现命令集中成审计师可直接使用的入口，缩小“外部审计前缺少自证材料”的边界；它不替代独立审计结论，也不构成“已通过审计”的声明。

---

## 1. 审计范围与资产清单

- **代码范围**：根 `moon.mod` **0 外部依赖**，项目源码 **0 C/FFI 绑定**（Native 仅链接 MoonBit 工具链自带 runtime）；覆盖 `crypto/{ct,sm2,sm3,sm4}`、`sm9/*`、`x509`、`x509/der`、`record`、`handshake`、`state`、`web_api`。
- **规范**：GM/T 0024-2014 / GB/T 38636-2020（TLCP 1.1）、GB/T 38635-2020 / GM/T 0044-2016（SM9 Part 1–5）、GM/T 0015-2023、GB/T 32905-2016（SM3）、GB/T 32907-2016（SM4）、GB/T 32918-2016（SM2）、RFC 8998（SM4-GCM）、RFC 5280（X.509 扩展/链深度/用途约束）。
- **重点资产**：SM2/SM9 私钥与 KGC 主密钥、SM4 密钥与轮密钥、CBC/GCM 记录层状态、握手 Transcript、会话复用密钥、证书链验证状态、空种子 Fail-Closed 路径。
- **威胁模型**：见 [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md) §3；逐访问点恒定时间台账见 [`CONSTANT_TIME.md`](CONSTANT_TIME.md)；部署控制见 [`DEPLOYMENT_HARDENING.md`](DEPLOYMENT_HARDENING.md)。

---

## 2. 证据矩阵（可直接复核）

| 证据类别 | 当前结果 | 复现入口 |
| :--- | :--- | :--- |
| 国标/RFC 向量 | SM3、SM4（含 1,000,000 次迭代与 GB/T 38635.4 A.3）、SM2、SM9 附录 A 全套、RFC 8998 A.1、RFC 5280 扩展/链深度/完整 DN | `moon test --target wasm -d` 等三端测试 |
| 三端回归 | **201/201 PASS**（Wasm / JS / Native MSVC，0 warning） | `moon test --target wasm/js/native -d` |
| 协议与对抗测试 | 27 项 TLCP 对抗、X.509 扩展/链深度/DN 对抗、SM9 畸形点/G2 子群/IND-CCA2、CBC/GCM 篡改、版本降级、双证互换、空种子 Fail-Closed | `state/adversarial_test.mbt`、`x509/x509_test.mbt`、`sm9/*_test.mbt` |
| 属性/边界测试（PBT） | Strict ASN.1 DER 长度解码、Record 16KB 分片重组与无状态解剖边界的确定性穷举 + QuickCheck PBT | `x509/der/der_pbt_test.mbt`、`record/record_pbt_test.mbt`、`record/inspect_pbt_test.mbt` |
| 恒定时间核查 | 逐访问点台账（`crypto/ct`、SM4 零查表 bit-sliced S-box、SM2/SM9 固定窗口标量乘、SM3 压缩块对齐） | [`CONSTANT_TIME.md`](CONSTANT_TIME.md) |
| 跨语言互操作 | OpenSSL 3.5.6 双向 **8/8**；Tongsuo 8.4.0 `enable-ntls` 实时 TCP **8/8**（四套件 × 两方向 + ECDHE mTLS 长连接/多连接压测，Linux CI） | `python harness/interop_openssl.py`、`python harness/interop_tongsuo.py`、CI |
| 构建与接口卫生 | `moon fmt --check`、`moon info` 无 `.mbti` 漂移、`moon check -d` 0 warning、`scripts/check_private_fields.py` 13 项负向编译检查 | CI `ci.yml` |
| 发布产物 | `cmd/main` Release `.wasm` **208,074 B** | `moon build cmd/main --target wasm --release` |
| 供应链/归属 | 根 `moon.mod` 0 deps；`THIRD_PARTY_NOTICES.md` 记录国标/RFC 向量与外部参考；`NOTICE` 逐字复现 `moonbitlang/core` NOTICE | `NOTICE`、`THIRD_PARTY_NOTICES.md`、CI |
| 漏洞披露流程 | `SECURITY.md`（私密报告、支持版本、范围与协调披露） | [`SECURITY.md`](../SECURITY.md) |

---

## 3. 一键复现命令

```bash
moon version --all
moon fmt --check
moon info && git diff --exit-code -- '*.mbti'
moon check -d
moon test --target wasm -d
moon test --target js -d
moon test --target native -d
python harness/interop_openssl.py
python harness/interop_tongsuo.py   # Linux + Tongsuo enable-ntls
```

---

## 4. 仍待外部完成的事项（诚实清单）

1. **独立人工代码审计**：需要外部密码学审计机构/审计师对实现、协议状态机与侧信道设计做独立评审；本仓库无法自证完成。
2. **形式化验证**：`moon prove` 在本机因缺少 `z3`/`cvc5`/`alt-ergo` SMT solver 无法运行，尚未覆盖关键长度边界与状态机不变量（见 [`ROADMAP.md`](ROADMAP.md)）。
3. **平台覆盖**：SM2/SM4/SM9 的时序测量与微架构评估尚未覆盖全部 Wasm/JS JIT、Linux/macOS、ARM 与共享物理核环境。
4. **硬件/部署侧**：HSM/SDF/PKCS#11 驱动、OS 时钟/OCSP/CRL 策略、Socket/async 运行时绑定与多节点会话存储由宿主负责；库内零 FFI 不提供这些能力。
5. **第三方渗透测试/供应链审计**：CI 依赖与 GitHub Actions 权限需由使用方按自身策略复核。

---

## 5. 已知残余边界

- 源码级算法恒定时间不免疫 JS JIT、Wasm VM、GC 搬移与 Flush+Reload/Spectre 等运行时/微架构侧信道；见 [`DEPLOYMENT_HARDENING.md`](DEPLOYMENT_HARDENING.md)。
- 本库不含 DTLCP、PKCS#11/SKF/SDF 硬件驱动、在线 CRL/OCSP 与 OS 时钟读取、会话重协商及 ZUC 套件。
- 独立第三方商业审计尚未完成。
