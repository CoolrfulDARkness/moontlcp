# MoonTLCP 开发路线图（Roadmap）

本路线图仅规划面向未来的演进里程碑（`v0.5.0 → v1.0.0+`），所有已交付能力（含 `v0.4.0` 零查表 bit-sliced 恒定时间 SM4 S-box 与 Tongsuo `enable-ntls` 双向实时 TCP TLCP 1.1 CI 互操作、`v0.3.0` 原生并发异步国密反向代理 `examples/tlcp_async_proxy/`、无状态线格式解剖 API、TLCP 1.1 全套件与 SM9 BN256）请参见 [`README.md`](../README.md) 与 [`docs/VERIFICATION_LOG.md`](VERIFICATION_LOG.md)。

## `v0.5.0`：Wasm SIMD / Native 向量化探索、压测与形式化边界验证
- [ ] 对 `crypto/sm3`、`crypto/sm2` 有限域乘约与 `sm9/pairing` 开展跨后端热点剖析，评估 Wasm `v128` SIMD / Native 向量化加速路径（含 8-block/16-block 并行 bit-sliced SM4 吞吐路径），并保留标量参考实现及逐位一致性回归测试；
- [ ] 推进独立代理模块 `examples/tlcp_async_proxy/` 与 Tongsuo / BabaSSL 的长连接高并发双向互操作压测及背压稳定性验证，并扩展 `ECDHE-SM2-SM4-*` mTLCP 双向认证互操作矩阵；
- [ ] 发布对标 OpenSSL / Tongsuo / GmSSL 的全套件吞吐与 `.wasm` 产物尺寸深度对比报告；
- [ ] 为 Strict ASN.1 DER 长度解码、Record 16KB 分片重组与无状态解剖边界补充属性测试（PBT）及 `moon prove` 边界验证。

## `v0.6.0 → v1.0.0`：MoonBit 1.0 稳定版与公开 ABI 冻结
- [ ] 完整适配 MoonBit `1.0.0-rc` / `1.0` 稳定版编译器，严格维持核心协议包（`CoolrfulDARkness/moontlcp`）零外部依赖及 Wasm / JS / Native 三端 `-d` 零警告；
- [ ] 补齐独立第三方安全审计复核与完整版本迁移指南（Migration Guide）；
- [ ] 冻结公开 `.mbti` ABI 契约并正式发布 `v1.0.0`。
