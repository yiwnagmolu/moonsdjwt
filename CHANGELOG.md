# 更新日志

每个版本的源码可通过仓库中的 `v<版本号>` 标签查看。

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
