# moonsdjwt 性能基准

## 0.1.9 与 0.1.10 离线演示重复预览

在 Windows、Node v24.21.0 和 Moon 0.1.20261104 上运行 JS 发布构建。先预热一轮，再交替测量两个版本各 5 轮。每轮遍历全部 32 种选择，计算每次预览的平均耗时。

| 版本 | 各轮平均耗时（毫秒） | 中位数（毫秒） |
| --- | --- | ---: |
| 0.1.9 | 4.2430、4.1475、3.8245、3.6136、3.6807 | 3.8245 |
| 0.1.10 | 0.1891、0.1122、0.1442、0.0971、0.0882 | 0.1122 |

新版演示只在初始化钱包时签发和核验凭证，后续勾选直接复用。计时包含选择字符串构造、演示的 `preview` 调用和 JSON 解析，排除页面渲染、首次初始化和确认出示。这一结果只适用于演示中的连续勾选。

在两个版本的仓库根目录分别执行 `node examples/playground/build.mjs`。在新版目录中运行下列脚本，将参数换为旧版构建的路径。省略参数可单独测量当前版本。

```bash
node benchmarks/bench_playground.mjs ../v0.1.9/_build/js/release/build/examples/playground/playground.js
```

## 0.1.7 与 0.1.8 持有者字段选择对比

使用同一份 [MoonBit 微基准](../holder_bench_test.mbt)，从包含 256 项扁平字段的凭证中按精确路径选择 1 项或 128 项。仅计量 `HolderCredential::select_disclosures`，不含进程启动、签发、接收、序列化和签名。通配符和递归字段不在此组测量中。

| 后端 | 选择项数 | 0.1.7 平均耗时 | 0.1.8 平均耗时 |
| --- | ---: | ---: | ---: |
| wasm-gc | 1 | 37.17 µs | 3.17 µs |
| wasm-gc | 128 | 335.48 µs | 18.73 µs |
| wasm | 1 | 56.00 µs | 5.80 µs |
| wasm | 128 | 547.49 µs | 40.42 µs |
| js | 1 | 69.21 µs | 5.23 µs |
| js | 128 | 465.11 µs | 28.54 µs |

在 Windows 10.0.26100、Ryzen 7 5800H、Node v24.21.0 和 Moon 0.1.20261104 上运行，每组取 `moon bench` 报告的 10 批次均值。旧版使用 `v0.1.7` 源码，只复制新版的 `holder_bench_test.mbt` 和带测试依赖的根目录 `moon.pkg`。在两个版本的根目录分别执行以下命令。

```bash
moon bench holder_bench_test.mbt --release --target wasm-gc
moon bench holder_bench_test.mbt --release --target wasm
moon bench holder_bench_test.mbt --release --target js
```

## 0.1.1 与 0.1.2 端到端对比

本基准对比 `v0.1.1`（基线提交 `78be51ec`）与 `0.1.2` 候选版（提交 `4d09a8a8`）在真实命令行工作流中的端到端耗时变化。`0.1.2` 的核心优化包括：P-256 与 Ed25519 4 齿固定基点 Comb 预计算表（`p256_comb_table`、`ed_comb_table`）、扩展欧几里得模逆（EGCD `mod_inv`）、`UInt64` 4×64 位肢扫位、预计算公钥签名 `ed25519_sign_with_public`、单遍零切片 `parse_compact_jws`、零分配 `compute_presentation_sd_hash`、惰性构造 Issuer 熵源的 `SaltGen`、单次解析的 `HolderCredential::receive` 以及单遍计数的 `AuditReport::to_json`。

- 完整机器环境与逐样本数据见 [v0.1.2-windows.json](./v0.1.2-windows.json)。
- 测试环境：`win32 10.0.26100 x64` · `AMD Ryzen 7 5800H`（16 核）· `Node v24.21.0` · `moon 0.1.20261104` / `moonc v0.10.20+65efd5b93` · 每组 5 个样本取中位数。

| 用例 | Target | `0.1.1` 中位数 | `0.1.2` 中位数 | 加速比 | 变化 |
| --- | --- | ---: | ---: | ---: | ---: |
| `es256-issue-24disc` | `wasm-gc` | `52.9 ms` | `47.1 ms` | `1.12x` | **-11.0%** |
| `es256-present-kb` | `wasm-gc` | `52.95 ms` | `48.3 ms` | `1.10x` | **-8.8%** |
| `es256-verify-dual` | `wasm-gc` | `53.98 ms` | `50.75 ms` | `1.06x` | **-6.0%** |
| `eddsa-verify-dual` | `wasm-gc` | `50.32 ms` | `50.6 ms` | `0.99x` | +0.6% |
| `sha512-audit-64claims` | `wasm-gc` | `48.21 ms` | `47.49 ms` | `1.02x` | -1.5% |
| `es256-issue-24disc` | `js` | `100.61 ms` | `96.28 ms` | `1.04x` | **-4.3%** |
| `es256-present-kb` | `js` | `101.28 ms` | `100.73 ms` | `1.01x` | -0.5% |
| `es256-verify-dual` | `js` | `97.89 ms` | `102.74 ms` | `0.95x` | +5.0% |
| `eddsa-verify-dual` | `js` | `97.93 ms` | `98.52 ms` | `0.99x` | +0.6% |
| `sha512-audit-64claims` | `js` | `160.09 ms` | `158.14 ms` | `1.01x` | -1.2% |

> 说明：单次 CLI 调用中约 ~40–95 ms 来自 Node.js 与运行时冷启动开销；在固定基点签名占比更高的 `es256-issue-24disc`（`wasm-gc` -11.0%，`js` -4.3%）与 `es256-present-kb`（`wasm-gc` -8.8%）上 Comb 预计算表与 EGCD 模逆收益最为明显，而本就处于 ~50 ms / ~98 ms 进程启动平台区的短验签工作流则主要受单进程调度抖动影响。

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
