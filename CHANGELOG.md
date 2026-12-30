# 更新日志

每个版本的源码可通过仓库中的 `v<版本号>` 标签查看。

## 未发布

- 新增可运行的 CI 审计示例，检查通过、警告拦截和错误拦截三种结果。`audit --summary` 仅输出计数、级别和诊断代码，保留原有 `--json` 详细报告。
- 不同披露项使用相同盐值时新增 `RFC9901-S9.3-REUSED-SALT` 警告。在 `--strict` 模式下会以 1 退出。短盐告警只描述长度，消息不再输出盐值。
- CI 检查 `moonc` 最低版本 1.0.0-rc3，单列库与 CLI 发布构建步骤，在三个后端运行全部示例。

## 0.1.10 · 2026-12-27

### 新增与优化

- 新增 `HolderCredential::prepare`，用同一份选择完成预览和出示。`PreparedPresentation` 支持紧凑格式与 JWS JSON，原有 `preview` 和 `present` 接口继续可用。
- CLI `preview` 和 `present` 新增可选参数 `--max-disclosures N`。重复的披露项只计一次，自动带上的父项也计入上限。超限时返回退出码 1，不输出凭证。明文字段不计入上限。
- 离线演示在同一页面中复用已验签的凭证，提示年龄验证之外额外披露的个人信息。每次确认只消费最近一次有效预览。详见[重复预览性能对比](benchmarks/README.md)。

### 修复

- 预览从实际发送的披露编码重建载荷，修复调用方修改解码后的嵌套对象时，预览可能与出示结果不一致的问题。

## 0.1.9 · 2026-12-27

### 新增与优化

- 新增 `HolderCredential::preview` 和 CLI `preview`。持有者可在签名前查看接收方可见的载荷、实际披露路径和自动带上的父项。预览包含明文字段，无需持有者私钥。
- CLI `preview` 和 `present` 可通过 `--issuer-jwk` 或 `--issuer-jwks` 核验签发方签名。默认不验签，预览会明确标记这一状态。
- 离线演示改为先预览再确认出示。修改选择会清除上一次的出示凭证。测试覆盖全部 32 种选择，逐项比较预览和实际验签结果。

### 升级注意

- `--select` 只接受一次，多个路径用逗号分隔。重复传入或包含空项会返回退出码 2。无需披露可选字段时请省略此参数。
- `present` 指定 `--aud`、`--nonce`、`--iat` 或 `--alg` 时必须提供 `--holder-jwk`，避免误生成缺少密钥绑定的出示凭证。

## 0.1.8 · 2026-12-27

### 新增与优化

- 新增 `ClaimFrame::from_claims`，在构建披露规则时核对目标字段、对象类型和数组下标。CLI、数字身份示例、Agent 示例和离线演示均已接入。
- 持有者按精确路径批量选择披露项时只需扫描一次凭证条目，反向追踪父项后恢复原有顺序。重复和重叠的选择不会重复输出。详见[字段选择微基准](benchmarks/README.md)。

### 修复与升级注意

- CLI `issue` 合并重复的 `--disclose` 参数，拒绝空路径和未匹配路径，退出码为 2。需要复用可选字段模板的库调用者仍可使用 `ClaimFrame::from_paths`。
- 签发路径 `items[*].secret` 以前会忽略后缀，现在返回 `InvalidClaimPath`。请改用显式下标，例如 `items[0].secret`。末尾的 `items[*]` 仍然可用。
- 补齐签发时对明文嵌套对象和数组中保留字段 `_sd` 的检查。

## 0.1.7 · 2026-12-27

### 新增

- `VerificationPolicy::for_key_binding` 一次设置受众、挑战值、当前时间、最大有效期和可选的时钟偏差，并强制验证 KB-JWT。数字身份示例和离线演示已采用该接口。
- CLI `verify` 新增 `--leeway <seconds>`，默认容差为 0。显式指定时需要同时传入 `--now`。

### 修复与升级注意

- CLI `verify` 使用 `--aud`、`--nonce`、`--holder-jwk` 或 `--holder-jwks` 时会拒绝缺少 KB-JWT 的凭证。随机数不匹配时，错误消息不再显示期望值和实际值。
- 修复时间戳、时钟容差和绑定有效期在 Int64 边界附近的运算溢出，拒绝超出可用范围的时间声明。
- 库新增 `SdJwtError::InvalidVerificationPolicy`。负数容差、负数最大有效期，或未设置 `now` 却指定正容差或最大有效期时，验证会返回该错误。穷举匹配错误类型的调用方需补充对应分支。

## 0.1.6 · 2026-12-26

### 新增

- `VerifiedPresentation::check_claim` 支持字段存在、布尔真值、字符串相等和数组字符串成员检查。
- CLI `verify` 新增可重复组合的 `--require-string <path> <value>` 与 `--require-member <path> <value>`，对验证后的载荷做区分大小写的精确匹配。
- Agent 示例按工具名检查 `fs.read` 与 `db.query`，并核对工作目录、数据库范围和只读标志。

### 升级注意

- CLI `verify --kb-max-age` 现在强制要求 KB-JWT 和 `--now <epoch>`，避免跳过时效校验。缺少时间参数返回退出码 2，缺少绑定或超龄返回退出码 1。库的 `VerificationPolicy` 默认行为保持不变。

## 0.1.5 · 2026-12-26

### 新增

- `VerifiedPresentation::require_path` 按精确路径读取已经验证的嵌套字段和数组元素。数组下标以重建后的载荷为准。
- CLI `verify` 新增可重复的 `--require-path` 与 `--require-true`，分别检查字段存在和布尔值为真。保留 `--require-claim` 的顶层字段语义。
- 数字身份示例现在显式要求 `age_equal_or_over.18` 为布尔值 `true`。新增三种序列化格式、未披露字段、空值和类型不符的回归测试。

### 修复

- 签发和验证路径时拒绝超过 Int32 上限的数组索引，避免整数溢出后错误选中其他元素。

## 0.1.4 · 2026-12-26

### 兼容性修复

- 演示包显式声明 `foreign_library`，使用 `#export_name` 导出浏览器接口，修复 MoonBit 1.0.0-rc3 下 `moon check -d` 对旧版配置报错的问题。已下载 0.1.3 离线演示的用户可继续使用原文件。
- CLI 校验十进制字符后调用标准库解析整数，兼容新旧工具链，避免使用已弃用的 `base` 参数。

## 0.1.3 · 2026-12-26

### 新增

- [离线交互演示](https://github.com/yiwnagmolu/moonsdjwt/releases/download/v0.1.3/moonsdjwt-demo.html)将 MoonBit 编译为 JavaScript，打包成单个 HTML 文件。可选择 5 项个人信息、查看验签结果和凭证原文，并用同一凭证模拟跨商户重放。
- [演示回归测试](tests/playground_test.mjs)覆盖 32 种字段组合及对应的受众校验，已接入 GitHub Actions 的 JS 任务。

### 修复

- CLI 拒绝超出 Int64 范围的时间戳和整数参数，防止溢出后被当成其他值。限制 `--decoys` 和 `--signature-index` 为非负 Int32，拒绝负数 `--kb-max-age`。无效参数返回退出码 2。

## 0.1.2 · 2026-12-15

### 新增

- **多签名自动识别与索引选择**：根包新增 `verify_auto_presentation`，可自动识别 Compact、Flattened JWS JSON 与 General JWS JSON 序列化，并按 `signature_index` 选择 General JWS JSON 中的目标签名条目。
- **CLI 多签名与可读摘要增强**：`verify`、`audit`、`inspect` 子命令新增 `--signature-index <n>` 参数；`verify` 接入 `verify_auto_presentation` 支持所有序列化格式与多签名选择；`inspect` 文本输出新增 `Disclosed paths:` 列表以直观展示已披露路径。
- **性能基准记录**：新增 [benchmarks/v0.1.2-windows.json](benchmarks/v0.1.2-windows.json)，记录 `v0.1.1` 至 `0.1.2` 在 `wasm-gc` 与 `js` target 下的 5 样本端到端对比数据。

### 改进

- **固定基点 Comb 加速与 EGCD 模逆**：在 P-256（`p256_comb_table` / `p256_base_mul`）与 Ed25519（`ed_comb_table` / `ed_base_mul`）中引入 4 齿固定基点 Comb 预计算表、扩展欧几里得模逆 `mod_inv` 及 `UInt64` 肢位扫描，并优化 `ed_add`（`z == 1`）与预计算公钥签名 `ed25519_sign_with_public`；端到端 `es256-issue-24disc` 在 `wasm-gc` 上再降 **11.0%**（`52.9 ms -> 47.1 ms`）、在 `js` 上降 **4.3%**（`100.61 ms -> 96.28 ms`），`es256-present-kb` 在 `wasm-gc` 上降 **8.8%**（`52.95 ms -> 48.3 ms`），`es256-verify-dual` 在 `wasm-gc` 上降 **6.0%**（`53.98 ms -> 50.75 ms`）。
- **零分配 JWS 解析、摘要与持有方接收路径**：重写单遍零切片 `parse_compact_jws` 与直接拷贝 ASCII 码元的 `compute_presentation_sd_hash`；`SaltGen` 改为惰性求值 Issuer JSON，免除硬件随机数可用时的全量序列化；`HolderCredential::receive` 仅解析一次签发端 JWT 并缓存摘要表；`entry_matches_selector` 减少字符串拼接；`AuditReport::to_json` 改为单遍统计告警计数。

## 0.1.1 · 2026-12-14

### 新增

- `SdJwtPresentation::to_general_jws_json` 支持将紧凑或内部表示直接导出为 RFC 9901 §8.3 General JWS JSON Serialization；`HolderCredential::receive` 与 `from_unverified` 现同样支持直接读取 Section 8 Flattened / General JWS JSON 凭证并新增 `present_to_presentation`。
- CLI `issue` 与 `present` 新增 `--format <compact|flattened|general>` 输出格式切换，`verify` 的 `--issuer-jwk` / `--holder-jwk`（及 `--issuer-jwks` / `--holder-jwks` 别名）原生识别 `{"keys":[...]}` JWKS 多密钥集合并按 `kid` 路由，新增 `--version` / `-V` 版本输出。
- 新增可复现端到端性能基准脚本 [bench_sdjwt.mjs](benchmarks/bench_sdjwt.mjs) 与实测记录，并在三目标 GitHub Actions CI 中接入 `--smoke` 性能回归冒烟检查。

### 改进

- 椭圆曲线验签与标量乘提速：`es256_verify` 与 `ed25519_verify` 改用 Shamir 联合标量乘；NIST P-256 补充 `z == 1N` 混合雅可比-仿射加法快路径；Ed25519 新增专用扩展扭曲爱德华兹倍点公式 `ed_double` 并改用 MSB-to-LSB 主循环，端到端双验签耗时在 Wasm-GC 与 JS 上分别降低 7.9%–8.8% 与 6.4%–9.4%。
- 零拷贝与定长分配优化：SHA-256/384/512 直接原地压缩完整块并仅为尾部填充分配定长切片；Base64url 改用 128 项查找表与单遍定长输出；HMAC、`BigInt` 字节编解码与 JWS 三段式格式校验去除 `@buffer.Buffer` 和中间数组分配，`sha512-audit-64claims` 在 Wasm-GC 上提速 8.2%。

## 0.1.0 · 2026-12-14

### 新增

- 首个完整 IETF RFC 9901 选择性披露 JWT（`SD-JWT`、`SD-JWT+KB`、Section 8 JWS JSON Serialization）纯 MoonBit 协议库与 `moonsdjwt` 命令行工具，零第三方模块依赖。
- 内建纯 MoonBit `crypto` 原语（严格无填充 Base64url、常数时间比较、SHA-256/384/512、HMAC-SHA2、P-256 `ES256` + RFC 6979、Ed25519 `EdDSA`）与可扩展 `Signer` / `Verifier` trait。
- 提供 RFC 9901 Section 5/6/8 与附录 A 官方向量测试、Section 9 离线安全审计器 `audit_token`、EUDI PID 与 AI Agent / MCP 最小权限示例，以及 `wasm-gc` / `wasm` / `js` 三目标与 Node.js OpenSSL 双向差分 CI。
