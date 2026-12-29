# Deployment Hardening Guide（运行时与部署侧控制）

> **边界前提**：`moontlcp` 在**源码与算法层**使用 `crypto/ct` 无分支操作、零查表 bit-sliced SM4 S-box、恒定时间掩码窗口表选择、固定窗口标量乘与 SM3 压缩块对齐，消除秘密相关分支/数组索引。但 JavaScript JIT、WebAssembly VM、托管 GC、CPU 缓存/分支预测等运行时与微架构行为**无法由高级语言源码完全约束**。本文件列出无法“消除”时仍可**缩小与控制**风险的具体措施，不构成硬件级恒定时间保证。

---

## 1. 目标选择与隔离

| 场景 | 建议 | 原因 |
| :--- | :--- | :--- |
| 服务端 TLCP 终止/长期私钥 | **Native（MSVC / Clang）** | 避免 JS JIT 推测编译与 Wasm VM 重排；可配合隔离进程/HSM |
| 浏览器演示/前端代理 | Wasm / JS，仅使用短期/可丢弃会话密钥 | 浏览器环境无法提供硬件级恒定时间保证 |
| 长期签名/加密私钥、SM9 主密钥 | **HSM / SDF / 安全域或独立签名进程** | 库内零 FFI，不直接管理硬件密钥；由宿主适配 PKCS#11/SDF |
| 高敏生产 | 独立最小权限进程 + HSM/SDF + 专用 CPU 核心 | 降低共置缓存/调度侧信道与进程内存暴露 |

- 私钥运算进程与不可信业务进程分离，仅暴露窄 RPC；限制调试端口、`ptrace` 与 core dump（`ulimit -c 0`）。
- 高敏部署评估关闭 SMT/超线程、绑定专用核心、避免与不可信租户共享物理核；限制崩溃转储/日志输出。
- 核心库保持零 FFI、零外部依赖；Socket/async/OS 时钟/OCSP/CRL 由宿主提供（独立示例见 `examples/tlcp_async_proxy/`）。

---

## 2. 熵源、密钥与会话卫生

- **CSPRNG 注入**：所有 `seed` / `entropy` 必须来自宿主密码学安全随机源（OS `getrandom`/`BCryptGenRandom`、浏览器 `crypto.getRandomValues`、Node `node:crypto.randomBytes`）。空 `seed` 在握手启动/接收时立即进入 `Failed` 态并拒绝；SM9 强制 ≥32B entropy。禁止固定/时间/可预测种子。
- **私钥保护**：长期证书私钥、SM9 主密钥不要进入前端/浏览器/日志/崩溃报告；优先 HSM/SDF；宿主侧副本使用后尽快覆盖/释放。
- **会话复用**：`SessionStore`/`ResumedSession` 由宿主持久化并设置过期/容量上限；会话 ticket/key 定期轮换；多节点共享时保证原子性与隔离（mTLS 会话复用已做隔离校验）。
- **证书生命周期**：OCSP/CRL 在线校验、主机名/用途校验与吊销策略由宿主负责；TLCP 要求签名证书与加密证书用途严格分离，不要互换或混用。
- **错误出口与限流**：对外统一错误语义与超时；对握手/记录层做速率限制、连接数上限与告警，避免通过错误差异/耗时差异泄露状态。

---

## 3. 协议侧控制

- 使用恒定时间比较/Tag 校验与统一错误出口；不要把解密/验签失败的具体原因返回给对端。
- 严格限制记录/握手帧大小（库内已有 64KiB/18KiB 上限）并在网关层限制连接与内存。
- 使用最新 `0.5.x` 版本并关注 `docs/SECURITY_AUDIT.md`；不要关闭 `moon check -d` 警告门禁。
- 对 CBC/Lucky13、Padding Oracle、SM9 密文探针等远程时序面，保持库内掩码/块对齐路径，不要自行替换为提前返回或查表实现。

---

## 4. 验证与上线检查清单

- [ ] 已在部署硬件/工具链上运行 `moon fmt --check`、`moon check -d`、三端 `moon test -d`（当前 201/201）与互操作（OpenSSL 8/8 / Tongsuo 8/8）。
- [ ] 长期私钥仅在 Native 或 HSM/SDF/隔离签名进程中运算；浏览器/前端仅使用短期或可丢弃密钥。
- [ ] 宿主 CSPRNG 已确认；空种子 fail-closed；无私钥/种子/会话密钥进入日志、监控或崩溃转储；core dump 已关闭。
- [ ] 会话存储有容量/过期/轮换策略；证书吊销/OCSP/CRL 策略已配置。
- [ ] 已完成独立代码评审/商业审计或明确接受残余风险（见 `docs/SECURITY_AUDIT.md` 与 `SECURITY.md`）。
- [ ] 已配置密钥轮换、监控告警、依赖/CI 供应链复核。

---

## 5. 诚实残余边界

- 源码级算法恒定时间不免疫 JS JIT、Wasm VM、GC 搬移与 Flush+Reload/Spectre 等运行时/微架构侧信道。
- 本库未包含 DTLCP、PKCS#11/SKF/SDF 硬件驱动、在线 CRL/OCSP 与 OS 时钟读取、会话重协商及 ZUC 套件。
- 尚未经过独立第三方商业密码审计；`SECURITY.md` 提供私密披露流程，`docs/SECURITY_AUDIT.md` 与 `docs/CONSTANT_TIME.md` 提供内部审计与逐访问点台账。
