# moonsdjwt 性能基准

## 0.1.0 与 0.1.1 端到端对比

本基准对比 `v0.1.0`（基线提交 `9a38bdf`）与 `0.1.1` 候选版在真实命令行工作流中的耗时变化，涵盖纯 MoonBit 密码原语与协议解析的优化收益：

- **Shamir 联合标量乘与混合雅可比加法**：`es256_verify` 与 `ed25519_verify` 将双点标量乘合并为单次联合倍点主循环，P-256 结合 `z == 1N` 混合坐标加法与 MSB-to-LSB 扫描，Ed25519 新增专用的扩展扭曲爱德华兹倍点公式 `ed_double`。
- **零拷贝定长缓冲区原语**：SHA-256/384/512 直接在原字节视图切片上消费完整分块，仅对末尾不足一块的填充数据分配定长尾部缓冲；Base64url 改用 128 项 ASCII 查找表与一次性定长输出数组，消除 `@buffer.Buffer` 动态扩容与临时解码数组；`BigInt` 编解码改为 64 位分组读写，JWS 三段式格式校验改用单遍字符扫描。

### 测试方法

- 分别在临时隔离工作树（`v0.1.0`）和当前仓库目录使用 `moon build --release --target js cmd/main` 与 `moon build --release --target wasm-gc cmd/main` 编译发布版产物。
- 测试脚本在计时窗口之外预先生成固定密钥对与凭证输入，并校验两版本输出的 JSON 载荷和退出码完全一致。
- 每组 `(场景, 后端)` 各自预热 1 次后交替执行顺序采样 5 次，统计从 CLI 进程启动到标准输出写完退出的总耗时中位数。所有原始样本、机器环境与编译器版本见 [原始测量数据](v0.1.1-windows.json)。

### 实测中位数

测量环境：Windows 11（`win32 10.0.26100 x64`）、AMD Ryzen 7 5800H（16 线程）、Node.js `v24.21.0`、`moon 0.1.20261104` / `moonc v0.10.20+65efd5b93`。单位为毫秒（ms），箭头从 `0.1.0` 指向 `0.1.1`：

| 工作负载 | 说明 | Node.js (`js`) | Wasm-GC (`moonrun`) | 变化幅度（JS / Wasm-GC） |
| --- | --- | ---: | ---: | --- |
| `es256-issue-24disc` | ES256 签发 24 条多层披露项与 8 个诱饵摘要 | 101.42 → 101.57 | 48.64 → 49.82 | +0.1% / +2.4% |
| `es256-present-kb` | 持有人按路径筛选（含递归父项）并签发 ES256 `kb+jwt` | 90.56 → 89.35 | 50.39 → 50.20 | -1.3% / -0.4% |
| `es256-verify-dual` | 双 ES256 联合验签（Issuer JWT + Holder KB-JWT） | 96.73 → 87.60 | 54.46 → 49.69 | -9.4% / -8.8% |
| `eddsa-verify-dual` | 双 EdDSA 联合验签（Issuer JWT + Holder KB-JWT） | 102.64 → 96.10 | 53.87 → 49.59 | -6.4% / -7.9% |
| `sha512-audit-64claims` | SHA-512 验证并严格审计 64 字段凭证（含 48 条披露项） | 158.91 → 154.68 | 48.92 → 44.93 | -2.7% / -8.2% |

结果观察：

- 端到端毫秒中包含 Node.js 与 `moonrun` 单次 CLI 进程冷启动开销（在测试机上分别约为 80–90 ms 与 40–45 ms），因此单次签发场景处于进程启动噪声区间。
- 涉及双曲线联合验签（`es256-verify-dual`、`eddsa-verify-dual`）与高频 SHA-512 / Base64url 处理（`sha512-audit-64claims`）的场景展现出稳定收益，Wasm-GC 端到端中位数降低 **7.9% – 8.8%**，JS 端到端中位数最高降低 **9.4%**。

## 复现命令

```bash
# 对比指定基线标签与当前工作树（需本地完整 git 历史与 Node.js、moon、moonrun）
node benchmarks/bench_sdjwt.mjs --baseline v0.1.0 --samples 5 --out benchmarks/v0.1.1-local.json

# 仅对当前编译产物执行快速冒烟检查（CI 使用）
node benchmarks/bench_sdjwt.mjs --smoke
```
