# moonsdjwt

[![CI](https://github.com/yiwnagmolu/moonsdjwt/actions/workflows/ci.yml/badge.svg)](https://github.com/yiwnagmolu/moonsdjwt/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

`moonsdjwt` 是用纯 MoonBit 实现的 **RFC 9901 选择性披露 JWT** 协议库和命令行工具。签发方可以签发包含多个字段的凭证，持有者按需出示其中一部分，验证方可以核验签名和持有者密钥绑定。库只依赖 `moonbitlang/core`，支持离线结构审计。

[安装库](#安装) · [Mooncakes](https://mooncakes.io/docs/yiwnagmolu/moonsdjwt/) · [下载离线演示](https://github.com/yiwnagmolu/moonsdjwt/releases/download/v0.1.10/moonsdjwt-demo.html) · [查看 CI](https://github.com/yiwnagmolu/moonsdjwt/actions/workflows/ci.yml)

## 从源码运行

安装 [MoonBit 工具链](https://www.moonbitlang.com/download/)（`moonc` 1.0.0-rc3 或更高）和 Node.js 22 或更高版本。无需安装 npm 依赖或准备密钥。下列命令可在 PowerShell 和 Bash 中逐行执行。

```sh
git clone https://github.com/yiwnagmolu/moonsdjwt.git
cd moonsdjwt
node scripts/check-toolchain.mjs
moon check -d --target wasm-gc
moon build --release --target wasm-gc . cmd/main
moon test --target wasm-gc
moon run examples/eudi_pid --target wasm-gc
moon run examples/agent_delegation --target wasm-gc
node examples/ci_audit.mjs
```

| 场景 | 实现及复现结果 |
| --- | --- |
| [数字身份年龄核验](examples/eudi_pid/main.mbt) | 自动补齐年龄父项，预览与验签后的载荷一致。输出 `Key Binding verified: true` 和 `Audit findings: 0`，姓名、生日保持隐藏。 |
| [Agent 工具授权](examples/agent_delegation/main.mbt) | 分别向文件服务和数据库出示最小权限，跨服务重放时输出 `Cross-audience replay blocked: true`。 |
| [CI 凭证审计](examples/ci_audit.mjs) | 脚本构建并调用 MoonBit CLI，依次输出 `PASS`、`BLOCK`、`BLOCK`。两个拒绝均符合预期时，整个示例以 0 退出。 |

[CI 工作流](.github/workflows/ci.yml) 在 `wasm-gc`、`wasm` 和 `js` 上分别执行检查、发布构建、测试、三个场景、Node.js 双向验证及基准冒烟测试。JS 任务另行测试离线演示的 32 种字段组合。

## 亲手试试 · 证明已满 18 岁，保留生日隐私

**[下载离线演示（单个 HTML 文件）](https://github.com/yiwnagmolu/moonsdjwt/releases/download/v0.1.10/moonsdjwt-demo.html)** · [查看 MoonBit 源码](examples/playground/demo.mbt) · [版本说明](CHANGELOG.md)

下载后用浏览器打开。签发方已签署“已满 18 岁”这一独立声明，商户可以直接核验它，无需知道生日。

1. 点击「全选」，查看会额外披露的 4 项个人信息。再点「仅证明年龄」，对比两次预览。此时钱包还没有生成持有者签名。
2. 点击「确认出示并验签」。商户可以验证年龄声明，姓名和生日仍然隐藏。
3. 点击「尝试向另一商户重放」。同一份出示凭证会因接收方标识 `aud` 不匹配而被拒绝。
4. 点击「清空」并再次确认出示。签名仍然有效，但商户已无法确认年龄。

![钱包预览仅披露已满 18 岁的声明，姓名、生日、城市和国籍仍然隐藏](examples/playground/preview.png)

签发、选择披露和验签都在浏览器本地执行。演示使用虚构身份、公开测试密钥、固定盐值种子、时间和挑战值，仅供学习。展开页面底部可查看完整验证结果，包括始终可见的签发方标识和持有者公钥。

---

## 核心特性

- **零第三方模块依赖**
  - `moon.mod` 零第三方依赖，内建纯 MoonBit 密码学原语包 `yiwnagmolu/moonsdjwt/crypto` 与 JWS 抽象包 `yiwnagmolu/moonsdjwt/jws`。
- **IETF RFC 9901 支持范围**
  - **Compact Serialization**（`<Issuer-JWT>~<Disclosure 1>~...~[<KB-JWT>]`）与 **Section 8 Flattened / General JWS JSON Serialization**（严格校验仅 `signatures[0].header` 可携带 `disclosures` / `kb_jwt`）。
  - **全形态 Disclosure 建模**：扁平对象属性、嵌套子对象（Structured）、递归披露（Recursive）、数组元素（`{"...": "<digest>"}`）以及混淆诱饵摘要（Decoy Digests），`_sd` 数组按字典序排序。
  - **全量 `_sd_alg` 摘要家族**：原生支持 `sha-256`、`sha-384`、`sha-512`；Disclosure 哈希严格对接收到的原始 Base64url ASCII 字节串计算，保留原文抗正则化差异。
  - **Holder Key Binding（Section 4.3 & Section 7.2 / 7.3）**：自动追踪并附带递归父级 Disclosure，支持 `cnf.jwk` / `aud` / `nonce` / `iat` / `kb_max_age_seconds` / `sd_hash` 强校验；Holder 接收凭证时严格拒绝含 KB-JWT 的 `SD-JWT+KB`。
- **原语齐全 · 可扩展接口**
  - 原生 JWK / JWS 支持 **ES256**（NIST P-256 + RFC 6979 确定性签名）、**EdDSA**（Ed25519 RFC 8032）、**HS256 / HS384 / HS512**（HMAC-SHA2）。
  - 通过 `Signer` 和 `Verifier` 接口接入外部签名服务。调用方负责实现密钥访问和签名格式转换。
- **Section 9 安全加固与离线审计器**
  - 严格执行无填充 RFC 4648 Base64url 解码（拒绝 `=`、`+`、`/`、空白、非零尾随填充位与错位长度）。
  - 严格拒绝 `alg: "none"`、算法混淆、嵌套 `_sd_alg`、重复密钥名（`reject_duplicate_keys=true`）、保留字段名（`_sd` / `...`）覆盖、重复摘要、未引用 Disclosure 注入及超深递归结构（`max_depth` 防护）。
  - 支持 CLI 紧凑格式与 Section 8 Flattened / General JWS JSON Serialization 互相转换输出，以及 `--issuer-jwk` / `--holder-jwk` 直接传入 JWKS 密钥集。
  - 提供离线结构审计器 `audit_token` 与命令行工具 `moonsdjwt inspect / audit / verify / issue / preview / present / --version`。

---

## 包结构

| 包名 | 职责 | 主要导出能力 |
| --- | --- | --- |
| `yiwnagmolu/moonsdjwt` | RFC 9901 核心协议 | `ClaimFrame`、`issue_sd_jwt`、`HolderCredential`、`verify_presentation`、`verify_jws_json_presentation`、`verify_auto_presentation`、`audit_token`、`SdJwtPresentation`、`SdJwtJsonSerialization` |
| `yiwnagmolu/moonsdjwt/jws` | JWK / JWS 与签名扩展抽象 | `Signer`、`Verifier`、`PrivateJwk`、`PublicJwk`、`JwkSigner`、`JwkVerifier`、`JwksVerifier`、`FnSigner`、`FnVerifier`、`extract_cnf_jwk` |
| `yiwnagmolu/moonsdjwt/crypto` | 纯 MoonBit 密码原语 | `base64url_encode` / `base64url_decode`、`ct_eq`、`sha256` / `sha384` / `sha512`、`hmac_sha256` / `384` / `512`、`es256_sign` / `es256_verify`、`ed25519_sign` / `ed25519_verify` |
| `yiwnagmolu/moonsdjwt/cmd/main` | `moonsdjwt` CLI 可执行入口 | `issue`、`preview`、`present`、`verify`、`audit`、`inspect` 子命令 |

---

## 安装

在 MoonBit 项目根目录运行以下命令，从 [Mooncakes](https://mooncakes.io/docs/yiwnagmolu/moonsdjwt/) 安装。

```bash
moon add yiwnagmolu/moonsdjwt@0.1.10
```

在可执行包的 `moon.pkg` 中配置以下导入和入口类型。已有项目可将两个导入合并到原有配置。

```moonbit
import {
  "yiwnagmolu/moonsdjwt" @sdjwt,
  "yiwnagmolu/moonsdjwt/jws",
}

pkgtype(kind: "executable")
```

---

## 快速上手（MoonBit 库调用）

### 1. Issuer 签发 -> Holder 选择性披露（含 `kb+jwt`）-> Verifier 校验

在可执行包的 `main.mbt` 中放入以下代码并运行 `moon run .`。以下私钥为公开测试数据，只能用于演示。

```moonbit
fn main {
  try! flow_example()
}

///|
fn flow_example() -> Unit raise {
  let issuer_priv = @jws.PrivateJwk::parse(
    "{\"kty\":\"EC\",\"crv\":\"P-256\",\"d\":\"ya-p2EW6dRZrXCFXZ7HWk05Qw9s26JsSe4piKxIPZyE\"}"[:],
  )
  let holder_priv = @jws.PrivateJwk::parse(
    "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"d\":\"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A\"}"[:],
  )
  let iss_signer = @jws.JwkSigner::new(issuer_priv)
  let iss_verifier = @jws.JwkVerifier::new(issuer_priv.to_public())
  let hold_signer = @jws.JwkSigner::new(holder_priv)

  let claims : Map[String, Json] = {
    "iss": Json::string("https://issuer.example"),
    "sub": Json::string("user-1"),
    "given_name": Json::string("Alice"),
    "email": Json::string("alice@example.com"),
    "age_equal_or_over": Json::object({ "18": Json::boolean(true), "21": Json::boolean(false) }),
    "nationalities": Json::array([Json::string("DE"), Json::string("FR")]),
  }

  // 递归声明可选择性披露路径，并加入 2 个诱饵摘要
  let frame = @sdjwt.ClaimFrame::from_claims(
    claims,
    ["given_name", "email", "age_equal_or_over", "age_equal_or_over.18", "age_equal_or_over.21", "nationalities[*]"],
    decoys=2,
  )

  // 1) Issuer 签发 SD-JWT
  let issued = @sdjwt.issue_sd_jwt(
    claims,
    frame,
    iss_signer,
    hash_alg=@sdjwt.HashAlg::Sha256,
    holder_jwk=holder_priv.to_public(),
    typ="dc+sd-jwt",
  )

  // 2) Holder 接收凭证并最小化呈现（仅披露 age_equal_or_over.18 与 nationalities[0]，自动携带父级 age_equal_or_over）
  let cred = @sdjwt.HolderCredential::receive(issued.compact[:], iss_verifier)
  let selected = ["age_equal_or_over.18", "nationalities[0]"]
  let prepared = cred.prepare(selected)
  // 在钱包中显示此预览，用户确认后用同一个 prepared 出示
  println(Json::object(prepared.preview.processed_payload).stringify(indent=2))
  let presentation = prepared.present(
    key_binding={
      signer: hold_signer,
      aud: "https://rp.example",
      nonce: "nonce-123",
      iat: 1735000100L,
    },
  )

  // 3) Verifier 验证签发方签名、KB-JWT、受众/随机数绑定并重建已披露 JSON Payload
  let policy : @sdjwt.VerificationPolicy = {
    ..@sdjwt.VerificationPolicy::for_key_binding(
      aud="https://rp.example",
      nonce="nonce-123",
      now=1735000120L,
      max_age_seconds=30L,
      leeway_seconds=2L,
    ),
    expected_typ: Some("dc+sd-jwt"),
  }
  let verified = @sdjwt.verify_presentation(presentation[:], iss_verifier, policy~)
  guard verified.require_path("age_equal_or_over.18") is True else {
    fail("未满足年满 18 岁的要求")
  }
  println(Json::object(verified.processed_payload).stringify(indent=2))
}
```

`cred.preview(selected)` 无需持有者私钥，不生成出示凭证。`disclosed_paths` 列出本次披露的路径，其中 `automatic_paths` 单独列出为访问子项而自动带上的父项。查看 `processed_payload` 可以发现随父项一起公开的明文字段。路径保留原始数组下标，结果数组则移除未披露元素。例如只披露 `roles[1]` 时，该元素可能出现在结果的 `roles[0]`。

交互式钱包可以调用 `cred.prepare(selected)` 保存本次选择，读取 `prepared.preview`，确认后用 `prepared.present(...)` 生成紧凑格式，或用 `prepared.present_to_presentation(...)` 导出 JWS JSON。修改原选择数组或预览内容不会改变已准备好的披露项。请将预览视为只读数据。用户重新勾选时应丢弃旧对象，再次调用 `prepare`。受众、挑战值和签发时间在确认时传入，调用方负责核对这些参数。

`prepare` 和 `preview` 本身都不验证签发方签名。需要验签时先使用 `HolderCredential::receive`。可运行 [EUDI PID 示例](examples/eudi_pid/main.mbt) 比较预览与实际验证结果。

### 2. 自定义外部签名器 / 验签器（如 WebCrypto / HSM）

只需实现 `@jws.Signer` 或 `@jws.Verifier` trait，或使用 `@jws.FnSigner::new` / `@jws.FnVerifier::new` 闭包装配器即可接入任意外部密码后端：

```moonbit
let custom_verifier = @jws.FnVerifier::new(fn(alg, kid, signing_input, sig) {
  ignore((alg, kid, signing_input, sig))
  false
})
```

### 3. 离线结构审计（RFC 9901 Section 9）

`audit` 按报文结构和摘要关系检查输入，不校验签发方或持有者的签名。做授权决定前需使用可信密钥执行 `verify`，并核对业务所需的声明。项目未经过独立密码学安全审计。

仓库版本增加了盐值复用告警。它只比较本次输入中实际提供的不同披露项。短盐告警按 Base64url 解码后的字节长度估算，解码失败时使用 UTF-8 字节长度。长度检查无法证明随机性。兼容已有工具，短盐仍使用 `RFC9901-S9.3-LOW-SALT-ENTROPY` 代码。

无需持有 Issuer 私钥/公钥，即可检查报文格式、嵌套 `_sd_alg`、重复字段、未引用 Disclosure、`sd_hash` 一致性、`alg: "none"` 及缺少诱饵/持有者绑定等安全告警：

```moonbit
let report = @sdjwt.audit_token(presentation_or_jws_json[:])
if report.has_errors() {
  println(report.to_json().stringify(indent=2))
}
```

---

## `moonsdjwt` 命令行工具

以下命令从仓库根目录运行。`audit --summary` 是主分支新增功能，适合 CI 日志。它只输出计数、级别和诊断代码。单独使用 `--json` 会包含完整载荷、盐值和披露详情。摘要模式不保护进程参数、命令历史或流水线对命令的回显，请仅用虚构样本运行下方演示。

| 审计结果 | 默认退出码 | `--strict` 退出码 |
| --- | ---: | ---: |
| 无问题或仅有提示 | 0 | 0 |
| 有警告，无错误 | 0 | 1 |
| 存在错误或无法解析凭证 | 1 | 1 |
| 调用参数有误 | 2 | 2 |

`preview` 和 `present` 使用相同的 `--select` 规则。多个路径用逗号分隔，只传一次。省略此参数可隐藏全部可选项，明文字段仍然可见。

可选参数 `--max-disclosures N` 限制去重后的披露项数量，包含自动带上的父项。下例选中 `age_equal_or_over.18`，需要同时披露父项，所以限额为 2。改为 1 会返回退出码 1，标准输出为空。明文字段不计入限额，一个披露项也可能包含多个字段，确认前仍应查看 `processed_payload`。

传入可信的 `--issuer-jwk` 或 `--issuer-jwks` 可在预览和出示前核验签发方签名。省略密钥时，预览会显示 `NOT CHECKED` 或 `issuer_signature_verified: false`。接收方仍需通过 `verify` 检查时间、受众、挑战值和业务要求。

```bash
# 查看帮助与版本
moon run cmd/main -- --help
moon run cmd/main -- --version

# 1. 签发 SD-JWT（支持 compact / flattened / general 三种输出格式）
moon run cmd/main -- issue \
  --claims '{"iss":"https://issuer.example","age_equal_or_over":{"18":true},"secret":"hidden"}' \
  --disclose age_equal_or_over,age_equal_or_over.18 \
  --disclose secret \
  --decoys 2 \
  --issuer-jwk '{"kty":"EC","crv":"P-256","d":"ya-p2EW6dRZrXCFXZ7HWk05Qw9s26JsSe4piKxIPZyE"}' \
  --holder-jwk '{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}' \
  --typ dc+sd-jwt \
  --format compact

# 2a. 签名前预览，automatic_paths 中会包含 age_equal_or_over
moon run cmd/main -- preview "<SD-JWT-OR-JSON>" \
  --select age_equal_or_over.18 --max-disclosures 2 \
  --issuer-jwk '{"kty":"EC","crv":"P-256","x":"YP7UuiVanTHJYet0xjVtaMBJuJI7Yfps5mliLmDyn7Y","y":"eQP-EAi4vJmkGunpVii8ZPLxsgwtfp9Rd6PClNRGIpk"}' \
  --json

# 2b. Holder 最小披露 + 生成 kb+jwt（支持从紧凑或 JWS JSON 凭证读取并导出 flattened/general JSON）
moon run cmd/main -- present "<SD-JWT-OR-JSON>" \
  --select age_equal_or_over.18 --max-disclosures 2 \
  --issuer-jwk '{"kty":"EC","crv":"P-256","x":"YP7UuiVanTHJYet0xjVtaMBJuJI7Yfps5mliLmDyn7Y","y":"eQP-EAi4vJmkGunpVii8ZPLxsgwtfp9Rd6PClNRGIpk"}' \
  --holder-jwk '{"kty":"OKP","crv":"Ed25519","d":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"}' \
  --aud https://rp.example \
  --nonce req-1 \
  --iat 1735000100 \
  --format general

# 3. Verifier 校验（支持 Compact 与 Flattened/General JWS JSON；General 多签名可用 --signature-index 指定索引；--issuer-jwk 支持单枚 Public JWK 或 {"keys":[...]} JWKS；退出码 1 表示验证拒绝）
moon run cmd/main -- verify "<SD-JWT+KB>" \
  --issuer-jwk '{"kty":"EC","crv":"P-256","x":"YP7UuiVanTHJYet0xjVtaMBJuJI7Yfps5mliLmDyn7Y","y":"eQP-EAi4vJmkGunpVii8ZPLxsgwtfp9Rd6PClNRGIpk"}' \
  --signature-index 0 --require-kb --aud https://rp.example --nonce req-1 \
  --now 1735000120 --kb-max-age 30 --leeway 2 \
  --require-string iss https://issuer.example --require-true age_equal_or_over.18 --json

# 4. 离线结构审计，日志仅保留摘要
moon run cmd/main -- audit "<SD-JWT+KB>" --signature-index 0 --strict --summary

# 5. 结构透视（文本模式附带 Disclosed paths: 已披露路径汇总）
moon run cmd/main -- inspect "<SD-JWT+KB>" --signature-index 0 --json
```

---

## 签发前检查披露范围

CLI `issue` 合并所有 `--disclose` 参数，再逐条核对输入的 `--claims`。例如，`--disclose email --disclose 'roles[*]'` 会分别隐藏邮箱和每个角色。若误写成 `emali`，命令返回退出码 2，不输出凭证。省略 `--disclose` 表示不隐藏字段。

| 签发路径 | 作用 |
| --- | --- |
| `address.city` | 隐藏城市，地址中的其他明文字段仍然可见 |
| `address,address.city` | 地址和城市分别生成披露项，出示城市时自动带上父项 |
| `items[0].secret` | 仅隐藏第一个对象的 `secret` 字段 |
| `items[*]` | 将每个数组元素作为独立披露项，允许空数组 |

库调用可使用 `ClaimFrame::from_claims(claims, paths)`。路径指向 `null` 时视为存在，缺少字段、容器类型不匹配或下标越界时抛出 `InvalidClaimPath`。检查发生在创建规则时，修改载荷后请重新创建规则。若需跨凭证复用包含可选字段的模板，可使用 `ClaimFrame::from_paths(paths)`，它只检查路径语法。

**升级注意**：签发路径中的 `[*]` 只能出现在末尾。以前 `items[*].secret` 会忽略后缀并隐藏整个元素。请按实际下标分别写出 `items[0].secret`、`items[1].secret` 等路径。

## 如何检查已验证的字段

`verify` 支持组合或重复使用以下参数，全部条件都满足才会输出验证结果。

| 参数 | 判定方式 |
| --- | --- |
| `--require-claim 'a.b'` | 按原有规则查找名称为 `a.b` 的顶层字段 |
| `--require-path 'a.b'` | 查找对象 `a` 中的字段 `b`，值为 `false` 或 `null` 也算存在 |
| `--require-true 'a.b'` | 要求该值为 JSON 布尔值 `true`，拒绝字符串 `"true"` 和数字 `1` |
| `--require-string db_scope.schema analytics_ro` | 要求该字段为字符串且完整匹配 `analytics_ro` |
| `--require-member allowed_tools db.query` | 要求已披露的数组中有一个字符串元素完整匹配 `db.query` |

字符串匹配区分大小写，不转换类型。成员检查只看数组的直接元素。两个新参数各接收路径和值，均不能以 `--` 开头。检查失败时 CLI 不输出载荷。

库方法 `verified.require_path("items[0].code")` 返回验证后载荷里的 JSON 值。数组下标从 0 开始，指向移除未披露元素后的数组。若只出示原数组第二项，它在验证结果中的下标为 0。路径不支持通配符或转义。字段缺失时抛出 `MissingRequiredClaim`，路径语法错误时抛出 `InvalidClaimPath`，对应 CLI 退出码 1 和 2。

### 密钥绑定与时间校验

从 v0.1.7 起，CLI `verify` 指定 `--aud`、`--nonce`、`--holder-jwk`、`--holder-jwks` 或 `--kb-max-age` 中任一项都会要求 KB-JWT。缺少绑定或验证失败时返回退出码 1。仅验证普通 SD-JWT 时请省略这些参数和 `--require-kb`。

`--now` 传入当前 Unix 时间（秒）。`--leeway` 允许非负整数秒的时钟偏差，默认值为 0。它适用于签发方的 `exp`、`nbf` 和持有者的 `iat`、绑定有效期。单独设置时钟偏差不会要求 KB-JWT。`--leeway` 和 `--kb-max-age` 都需要 `--now`，缺少时返回退出码 2。

例如，绑定于第 100 秒签发，最大有效期为 30 秒，容差为 2 秒。仅考虑绑定时间时，第 98 至 132 秒均可通过，第 133 秒拒绝。签发方凭证另有到期边界，达到 `exp + leeway` 即过期。

库调用可使用上文的 `VerificationPolicy::for_key_binding` 同时要求密钥绑定、受众、挑战值和时间检查。手动构造策略时，`expected_aud` 和 `expected_nonce` 只约束被验证的 KB-JWT，仍需显式启用 `require_key_binding` 才能拒绝无绑定的凭证。示例使用固定时间和挑战值，实际接入时应由验证方提供当前时间和本次请求的挑战值。

### 检查 Agent 工具权限

假设 Agent 只出示了原权限列表中的第二项 `db.query`，重建后的下标会变成 0。[数据库服务示例](examples/agent_delegation/main.mbt)按工具名查找，并同时核对数据库范围和只读标志。

```moonbit
guard db_verified.check_claim("allowed_tools", ContainsString("db.query")) &&
  db_verified.check_claim("db_scope.schema", StringEquals("analytics_ro")) &&
  db_verified.check_claim("db_scope.read_only", IsTrue) else {
  fail("未满足只读查询要求")
}
```

`check_claim` 也支持 `Present`。路径异常或字段缺失时沿用 `require_path` 的错误，字段存在但类型或值不匹配时返回 `false`。这些检查只针对当前出示的内容，无法据此推断原始凭证还拥有何种权限。

## 可运行示例

在仓库根目录使用 MoonBit 和 Node.js 构建离线演示，然后用浏览器打开 `_build/moonsdjwt-demo.html`。

```bash
node examples/playground/build.mjs
node tests/playground_test.mjs
```

也可以在终端运行以下两个场景。

```bash
# 场景 1：EUDI 数字身份钱包最小年龄验证（dc+sd-jwt + 递归属性 + ES256）
moon run examples/eudi_pid --target wasm-gc

# 场景 2：AI Agent / MCP 工具最小权限凭证派生与跨服务重放阻断（EdDSA + SHA-384）
moon run examples/agent_delegation --target js
```

---

## 测试与交叉验证

本仓库包含：
1. 原语单元测试（RFC 4648 Base64url、FIPS 180-4 SHA-256/384/512、RFC 4231 HMAC-SHA2、RFC 6979 P-256 ECDSA、RFC 8032 Ed25519、RFC 7800 JWK/JWS）。
2. **IETF RFC 9901 官方向量一致性测试**（[`rfc9901_vectors_test.mbt`](rfc9901_vectors_test.mbt)：直接验证 RFC 9901 Section 5.1/5.2、Section 6.1–6.3、Section 8.2 Flattened JSON、Section 8.3 General JSON、Appendix A.3 EUDI PID 与 Appendix A.4 W3C VC v2.0 ES256 签名与披露结果）。
3. **Node.js / OpenSSL 双向差分测试**（[`tests/differential_node_test.mjs`](tests/differential_node_test.mjs)）：动态生成真实 P-256 / Ed25519 密钥对，在 `sha-256` / `sha-384` / `sha-512` 上完成“MoonBit CLI 签发与呈现 -> Node.js OpenSSL 验签”、“Node.js 签发（含非规范空白 Disclosure）-> MoonBit 验证与审计”以及三类篡改攻击拒绝验证。

```bash
# 严格零警告检查 + 全量 MoonBit 测试（wasm-gc / wasm / js）
moon check -d --target wasm-gc
moon check -d --target wasm
moon check -d --target js

moon test --target wasm-gc
moon test --target wasm
moon test --target js

# Node.js <-> MoonBit (JS & wasm-gc) 双向 OpenSSL 差分测试
node tests/differential_node_test.mjs

# 性能基准对比与冒烟测试（详见 benchmarks/README.md 与 CHANGELOG.md）
node benchmarks/bench_sdjwt.mjs --baseline v0.1.1 --samples 5 --out benchmarks/v0.1.2-local.json
node benchmarks/bench_sdjwt.mjs --smoke
```

---

## 版本历史与性能基准

- 更新日志：[CHANGELOG.md](CHANGELOG.md)
- 性能基准方法与实测数据：[benchmarks/README.md](benchmarks/README.md)

---

## 开源许可与参考规范

- **License**: [Apache-2.0](LICENSE)
- **Specification**: [IETF RFC 9901 — Selective Disclosure for JSON Web Tokens (SD-JWT)](https://www.rfc-editor.org/rfc/rfc9901)
- RFC 9901 测试向量测试套件中引用的官方示例 JWT 与测试密钥来源于 IETF RFC 9901 Section 5/6/8 与 Appendix A。
