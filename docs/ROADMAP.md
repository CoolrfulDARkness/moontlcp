# MoonTLCP 开发路线图（Roadmap）

本路线图仅规划面向未来的演进里程碑（`v0.5.3 → v1.0.0+`），所有已交付能力（含 `v0.4.0` 零查表 bit-sliced 恒定时间 SM4 S-box 与 Tongsuo `enable-ntls` 双向实时 TCP TLCP 1.1 CI 互操作、`v0.3.0` 原生并发异步国密反向代理 `examples/tlcp_async_proxy/`、无状态线格式解剖 API、TLCP 1.1 全套件与 SM9 BN256）请参见 [`README.md`](../README.md) 与 [`docs/VERIFICATION_LOG.md`](VERIFICATION_LOG.md)。

## `v0.5.3`：SECURITY.md 支持版本表收敛（2026-12-29）

- [x] 修正 `SECURITY.md` 支持版本表仍将 `0.5.1` 标为 Current 的遗留口径，同步为 `0.5.3` 并补齐 `0.5.2` / `0.5.1` 历史行；
- [x] 在 `docs/SECURITY_AUDIT.md` 与 `docs/VERIFICATION_LOG.md` 补充 `v0.5.2` / `v0.5.3` 文档口径收敛记录；
- [x] 发布 `0.5.3`（库源码/ABI 与 `0.5.0` 相同；`cmd/main` Release `.wasm` 208,074 B 保持不变）。

## `v0.5.2`：文档口径收敛与审计准备包（2026-12-29）

- [x] 修正 `docs/CONSTANT_TIME.md`、`docs/VERIFICATION_LOG.md` 中遗留的 200/200 与 v0.5.0 当前口径为 201/201 与 v0.5.2；
- [x] 新增 `docs/AUDIT_READINESS.md`（范围、证据矩阵、一键复现命令、仍待外部完成事项），并在 README / SECURITY.md / SECURITY_AUDIT.md 链接；
- [x] 发布 `0.5.2`（库源码/ABI 与 `0.5.0` 相同；`cmd/main` Release `.wasm` 208,074 B 保持不变）。

## `v0.5.1`：安全披露、审计准备与部署控制（2026-12-29）

- [x] 新增 `SECURITY.md`（私密漏洞披露、支持版本、范围与协调披露）；
- [x] 新增 `docs/DEPLOYMENT_HARDENING.md`（Native/HSM/SDF、CSPRNG 注入、core dump/CPU 隔离、会话存储与证书生命周期控制清单）；
- [x] 在 README / `docs/SECURITY_AUDIT.md` / `docs/VERIFICATION_LOG.md` 同步审计准备入口与 201 项测试口径；
- [x] 发布 `0.5.1`（库源码/ABI 与 `0.5.0` 相同；`cmd/main` Release `.wasm` 208,074 B 保持不变）。

## `v0.5.0`：Wasm SIMD / Native 向量化探索、压测与形式化边界验证
- [x] 8-block/16-block 并行 bit-sliced SM4 吞吐路径：Native 采用 `V128` 4×32-bit lane，Wasm/JS 采用 `UInt64` 2×32-bit lane SWAR；保留标量 4-lane 参考实现，新增 `0..=40` block 与 `0..=257` 非对齐长度四模式逐位一致性差分回归（`crypto/sm4/sm4_parallel.mbt`、`crypto/sm4/sm4_wbtest.mbt`）；SM3/SM2/SM9 的向量化热点剖析留待后续迭代；
- [x] 扩展 Tongsuo 8.4.0 `enable-ntls` 互操作矩阵：新增 `ECDHE-SM2-SM4-GCM-SM3` / `ECDHE-SM2-SM4-CBC-SM3` mTLCP 双向认证（双客户端证书 + `-Verify 1` / `require_client_cert`），以及 8 记录长连接与 4 并发连接 × 8 记录压测（`harness/interop_tongsuo.py`、`harness/tongsuo_peer.mjs`、`harness/tongsuo_bridge/`、Linux CI `tongsuo-tlcp-interop`）；`examples/tlcp_async_proxy/` 的独立背压压测留待后续；
- [x] 发布 [`docs/BENCHMARK_COMPARISON.md`](BENCHMARK_COMPARISON.md)：v0.4.1 → v0.5.0 SM4 前后对比、OpenSSL 3.5.6 同机 16KB 吞吐对比、全量 28 项基准与 `.wasm` 产物尺寸（201,196 B → 208,110 B，含 P0-1 封装/访问器代码；`4fbcc75` 后当前 HEAD 实测 208,074 B）；本机未安装 Tongsuo/GmSSL，相关列如实标注“未实测”并给出 Linux 复现命令；
- [x] 为 Strict ASN.1 DER 长度解码、Record 16KB 分片重组与无状态解剖边界补充属性测试（PBT）与确定性穷举边界测试（`x509/der/der_pbt_test.mbt`、`record/record_pbt_test.mbt`、`record/inspect_pbt_test.mbt`）。`moon prove` 在 RC3 工具链中存在，但本机缺少 `z3`/`cvc5`/`alt-ergo` SMT 求解器而无法运行（`failed to locate any SMT solver for moon prove`），故按任务要求以确定性穷举 + QuickCheck PBT 替代并如实记录。

## `v0.6.0 → v1.0.0`：MoonBit 1.0 稳定版与公开 ABI 冻结
- [ ] 完整适配 MoonBit `1.0.0-rc` / `1.0` 稳定版编译器，严格维持核心协议包（`CoolrfulDARkness/moontlcp`）零外部依赖及 Wasm / JS / Native 三端 `-d` 零警告；
- [ ] 补齐独立第三方安全审计复核与完整版本迁移指南（Migration Guide）；
- [ ] 冻结公开 `.mbti` ABI 契约并正式发布 `v1.0.0`。
