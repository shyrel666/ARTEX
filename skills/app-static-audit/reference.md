# APP Static Audit 参考手册（Windows 本机配置 · MASVS 8 域 · 壳库与白名单）

本文档为 [SKILL.md](SKILL.md) 的配套参考手册，面向 **Windows 本机 `local-bash` 模式**，不依赖 Docker。

---

## 1. Windows 本机反编译工具与双 MCP 配置手册

### 1.1 本机已就绪基础环境
- **JDK 17/21**：配置 `JAVA_HOME` 或将 `java.exe` 加入 `PATH`（若 JDK 安装目录包含空格，命令行与 JSON `args` 均需做好引号/数组转义）。
- **Native 二进制工具（`mingw64`）**：`strings`、`readelf`、`nm`、`objdump`（直接用于 L1/L4 阶段自研 `.so` 符号与字符串分析）。
- **Python 3.11–3.14**：内置 `sqlite3` + FTS5，4 个引擎脚本 100% 零第三方 `pip` 依赖。

---

### 1.2 Engine 1：`jadx` + `jadx-mcp`（核心杠杆 → 立刻达到 90 分 L1 档）

#### 推荐方式 A：本地 HTTP/SSE 模式（最稳，避开 Windows `stdio` 进程与路径空格坑）
1. 下载最新 JADX 发布包（解压至无中文路径，如 `<JADX_DIR>`）及 `jadx-mcp` 插件/服务端（参考开源项目 `jadx-mcp-server` / `jadx-ai-mcp`）。
2. 使用本机 JDK 启动 `jadx-gui`（载入目标 APK 并启用 MCP 插件）或独立启动 `jadx-mcp` HTTP/SSE 服务（假设监听 `http://127.0.0.1:8650/sse` 或 `/mcp`）：
   ```powershell
   $env:JAVA_HOME = "<JAVA_HOME>"
   $env:PATH = "$env:JAVA_HOME\bin;$env:PATH"
   & "<JADX_DIR>\bin\jadx-gui.bat"
   ```
3. 在 ARTEX 中登记名为 **`jadx`** 的 MCP 服务（需与 `SKILL.md` frontmatter 的 `mcps: [jadx, ghidra]` 严格同名），并通过 API 或 `Auto` Agent 将 `timeout_seconds` 设为 **`300`**（支撑大型 APK 首次反编译与跨类 Xref 查询）：
   ```json
   {
     "name": "jadx",
     "transport": "sse",
     "url": "http://127.0.0.1:8650/sse",
     "timeout_seconds": 300,
     "enabled": true
   }
   ```
   > 若服务端提供 Streamable HTTP 端点（如 `/mcp`），将 `"transport"` 改为 `"http"` 即可。

#### 次选方式 B：Windows `stdio` 模式（L2 档，必须显式使用 `.exe`）
Windows `CreateProcess` 直接启动 `.bat` / `.cmd` 在含空格路径下极易因参数拆词或句柄继承失败。若必须使用 `stdio`，**严禁**在 `command` 填写 `.bat`/`.cmd`，必须显式指向 `python.exe` 或 `java.exe`：
```json
{
  "name": "jadx",
  "transport": "stdio",
  "command": "<PYTHON_EXE>",
  "args": ["<JADX_MCP_DIR>/jadx_mcp_server.py"],
  "timeout_seconds": 300,
  "enabled": true
}
```
或通过 `java.exe` 直接启动 JAR：
```json
{
  "name": "jadx",
  "transport": "stdio",
  "command": "<JAVA_HOME>/bin/java.exe",
  "args": ["-Xmx4g", "-jar", "<JADX_MCP_DIR>/jadx-mcp.jar"],
  "timeout_seconds": 300,
  "enabled": true
}
```

---

### 1.3 Engine 2：`ghidra-mcp`（可选高阶增强 → 92–95 分 L0 档）

当目标 APP 将核心加密、请求签名或反调试下沉至自研 Native `.so`（如 `libnative_sign.so`）或未加密 iOS Mach-O 时启用：
1. 下载 Ghidra（需兼容本机 JDK 17/21）解压至 `<GHIDRA_DIR>`，安装 `GhidraMCP` 插件。
2. 以本机 JDK 启动 Ghidra 并开启插件 HTTP/SSE 桥接（假设 `http://127.0.0.1:8089/sse`）。
3. 在 ARTEX 中登记名为 **`ghidra`** 的 MCP 服务，推荐设置 **`timeout_seconds: 600`**（大型 `.so` 首次自动分析耗时较长）：
   ```json
   {
     "name": "ghidra",
     "transport": "sse",
     "url": "http://127.0.0.1:8089/sse",
     "timeout_seconds": 600,
     "enabled": true
   }
   ```

---

### 1.4 本机 CLI 降级工具（L3 档）与 `kind="shell"` 登记示例

无 MCP 时，将 `<JADX_DIR>\bin`、`apktool`、`aapt2` 加入系统 `PATH` 后，`triage_package.py` 会自动探测到并推荐 `L3` 档位。也可在 ARTEX 中按 `kind="shell"` 登记本机反编译命令模板：
```json
{
  "name": "jadx_cli_export",
  "kind": "shell",
  "description": "使用本机 jadx CLI 将 APK 单次反编译导出至指定输出目录",
  "command": "jadx -d \"${OUT_DIR}/decompiled\" --no-debug-info \"${APK_PATH}\""
}
```
> **重要**：L3 导出结束后务必执行 `touch "${OUT_DIR}/decompiled/.ready"`，方便后续重试或模式 B 多 Worker 直接复用。

---

## 2. OWASP MASVS 8 域深度静态审计检查表（D1–D8）

| 域 ID | OWASP MASVS 分类 | 核心静态排查要点 | 对应脚本预设 / 锚点 |
| :---: | --- | --- | --- |
| **D1** | `MASVS-STORAGE` 本地存储与数据泄漏 | `allowBackup=true` 未配排除规则；`SharedPreferences`/SQLite 明文存 Token/密码；`MODE_WORLD_READABLE/WRITEABLE`；外部存储写敏感文件；`Log.d/v/i` 输出敏感凭据；iOS `UIFileSharingEnabled` | `--rules storage`<br>`--query-anchors storage_sink` |
| **D2** | `MASVS-CRYPTO` 密码学实现 | 硬编码 `SecretKeySpec`；`AES/ECB`、DES/3DES/RC4；静态 `IvParameterSpec`；`MD5`/`SHA-1` 用于密码或签名；`SecureRandom.setSeed` 固定种子；自研弱加密 | `--rules crypto`<br>`--query-anchors crypto_sink` |
| **D3** | `MASVS-AUTH` 认证、会话与 API 契约 | Retrofit/OkHttp 接口契约还原（`api_inventory.json`）；客户端硬编码超级 Token / 万能验证码；可绕过的本地生物识别/PIN 校验；弱请求签名算法（仅参数拼接+MD5） | `--rules endpoints`<br>`--query-anchors retrofit_endpoint`<br>`--query-anchors http_interceptor` |
| **D4** | `MASVS-NETWORK` 网络安全与传输 | `usesCleartextTraffic=true`；NSC `cleartextTrafficPermitted` 或 `<certificates src="user"/>`；空实现 `X509TrustManager.checkServerTrusted`；`HostnameVerifier` 恒返回 `true`；`onReceivedSslError` 调用 `handler.proceed()`；iOS `NSAllowsArbitraryLoads=true` | `--rules tls,endpoints`<br>`--query-anchors tls_override` |
| **D5** | `MASVS-PLATFORM` 平台组件与 WebView | 无权限保护的非 Launcher Exported Activity/Service/Receiver/ContentProvider；DeepLink 劫持与参数未校验；Intent 重定向；`ContentProvider.openFile` 路径穿越；`FileProvider` `<root-path>`；WebView `@JavascriptInterface` + `setAllowUniversalAccessFromFileURLs(true)` + `setWebContentsDebuggingEnabled(true)` | `--rules webview,ipc`<br>`--query-anchors webview_bridge`<br>`--query-anchors ipc_deeplink`<br>`--query-anchors component_inheritance` |
| **D6** | `MASVS-CODE` 代码质量、注入与构建配置 | `android:debuggable=true`；iOS `get-task-allow=true`；SQLite `rawQuery`/`execSQL` 字符串拼接注入；Zip Slip 解压；`DexClassLoader` 外部路径动态加载；`Runtime.exec`/`ProcessBuilder` 注入；反序列化风险 | `--rules sql,native`<br>`--query-anchors storage_sink` |
| **D7** | `MASVS-RESILIENCE` 加固、签名与 Native `.so` | 商业加壳识别与止损边界；APK 仅 v1 签名（Janus 风险）或使用 `Android Debug` 证书；iOS Mach-O `cryptid`、缺失 PIE/ARC/Stack Canary；JNI `System.loadLibrary` + `native` 函数与自研 `.so` 导出符号/敏感逻辑 | `--rules native`<br>`--query-anchors jni_native`<br>`readelf -Ws` / `nm -D` / `strings` / `ghidra-mcp` |
| **D8** | `MASVS-PRIVACY-SUPPLYCHAIN` 密钥、混合框架与供应链 | 云服务 AK/SK（AWS/阿里云/腾讯云）、PEM 私钥、钉钉/企微/飞书 Webhook、高熵 Secret 硬编码；React Native 明文/Hermes Bundle、UniApp `__UNI__*`、Cordova `assets/www/`、Flutter 资产；嵌套 `.apk`/`.dex` 插件；剔除第三方 SDK 噪音 | `--rules secrets`<br>`--query-anchors hybrid_api` |

---

## 3. 国内主流商业加固壳特征库（Stage 0 自动识别）

命中以下强加固壳特征时，`triage_package.py` 会将 `stop_loss.recommended` 置为 `true`，`build_index.py` 会自动将 `D1/D2/D3/D6` 预置为 `limited`（保留 `D4/D5/D7/D8` 做外围面审计）：

| 厂商 | 典型 `.so` 特征 | 典型 `assets` / 入口 `Application` 特征 | 止损策略 |
| --- | --- | --- | --- |
| **360 加固** | `libjiagu*.so`、`libprotectClass.so` | `.appkey`、`com.stub.StubApp` | 强止损：审外围明文面，提示需外部脱壳后再审业务 DEX |
| **腾讯乐固** | `libshella-*.so`、`libshellx-*.so`、`libtup.so`、`libBugly-yaq.so` | `tosversion`、`mix.dex`、`com.tencent.StubShell.TxAppEntry` | 强止损 |
| **梆梆加固** | `libDexHelper*.so`、`libSecShell*.so`、`libsecexe.so`、`libsecmain.so` | `secData0.jar`、`com.secneo.apkwrapper.AW` | 强止损 |
| **爱加密** | `libexec.so`、`libexecmain.so`、`libijmDataEncryption.so` | `ijiami.dat`、`ijiami.ajm`、`af.bin`、`s.h.e.l.l.S` | 强止损 |
| **百度加固** | `libbaiduprotect*.so` | `baiduprotect1.jar`、`com.baidu.protect.StubApplication` | 强止损 |
| **阿里聚安全** | `libmobisec*.so`、`libaliprotect.so`、`libdemolish.so`、`libfakejni.so` | `com.ali.mobisecenhance.StubApplication`（注意区分支付宝正常安全保镖 SDK `libsgmain.so`） | 强止损 |
| **网易易盾** | `libnesec.so` | `com.netease.nis.wrapper.MyApplication` | 强止损 |
| **几维 / 娜迦 / 顶象 / Virbox** | `libkwscmm.so`、`libddog.so`、`libchaosvmp.so`、`libx3g.so`、`libvirbox*.so`、`libdpt.so` | `com.wrapper.proxyapplication.WrapperProxyApplication` | 强止损 |
| **iOS FairPlay 加密** | Mach-O `LC_ENCRYPTION_INFO(_64)` 中 `cryptid != 0` | App Store 加密二进制 | 强止损：审 `Info.plist` / Entitlements / 资源与混合脚本，提示需砸壳 IPA |

---

## 4. 国内主流第三方 SDK 噪音白名单（默认索引与扫描排除）

以下包前缀默认不进入 `code_fts` 全文索引和 `scan_patterns.py` 默认扫描（且若某包路径恰好与目标 APP 自身 `package` 一致，脚本会自动保护不误过滤）：

- **基础框架**：`androidx/`、`android/support/`、`kotlin/`、`kotlinx/`、`com/google/android/`、`com/google/gson/`、`com/google/firebase/`、`okhttp3/`、`okio/`、`retrofit2/`、`io/reactivex/`、`org/apache/`、`com/squareup/`、`com/bumptech/glide/`、`com/facebook/react/`、`io/flutter/`
- **统计与监控**：`com/umeng/`、`com/uc/crashsdk/`、`com/tencent/bugly/`、`com/sensorsdata/`、`com/growingio/`、`com/ut/mini/`、`com/hianalytics/`
- **推送与厂商通道**：`cn/jpush/`、`cn/jiguang/`、`com/igexin/`、`com/getui/`、`com/taobao/accs/`、`com/alibaba/sdk/android/push/`、`com/huawei/hms/`、`com/xiaomi/mipush/`、`com/meizu/cloud/pushsdk/`、`com/heytap/msp/`、`com/vivo/push/`
- **支付、社交与地图**：`com/alipay/sdk/`、`com/tencent/mm/opensdk/`、`com/tencent/tauth/`、`com/tencent/tbs/`、`com/tencent/smtt/`、`com/sina/weibo/sdk/`、`com/amap/`、`com/autonavi/`、`com/baidu/location/`、`com/baidu/mapapi/`
- **广告与风控**：`com/bytedance/sdk/`、`com/ss/android/`、`com/kwad/sdk/`、`com/qq/e/`、`com/mob/`、`com/bun/miitmdid/`、`com/netease/nis/`

> **例外规则**：若确实发现 APP 主业务代码错误调用了第三方 SDK 接口并导致真实漏洞，在 `findings_draft.json` 中显式设置 `"call_chain_proven": true` 与 `"caller_evidence": "<主业务调用点证据>"`，即可通过 `verify_findings.py` 门禁。

---

## 5. `findings_draft.json` 规范与 `verify_findings.py` 排错速查

### 5.1 标准发现 JSON 结构（供 `scan_patterns.py --add-finding` 写入）
```json
{
  "id": "FND-001",
  "title": "自定义 X509TrustManager 忽略服务端证书校验（MITM 风险）",
  "domain": "D4",
  "tier": "tier1",
  "severity": "high",
  "category": "tls_bypass",
  "file_id": "F0012",
  "line_start": 18,
  "line_end": 22,
  "code_excerpt": "public void checkServerTrusted(X509Certificate[] chain, String authType) {}",
  "falsification_notes": "1) 无上游开关限制，生产 OkHttpClient 直接绑定；2) 局域网/公网中间人可控；3) 被主业务 ApiClient 调用。",
  "remediation": "移除空实现 X509TrustManager，使用系统默认 TrustManager 并按需配置 CertificatePinner。"
}
```
- **导出组件类发现**（`category: "exported_component"` / `"deeplink"` / `"provider_exposure"`）：必须附带 `"component_name": "com.example.ui.DeepLinkActivity"` 供校验器回核 `triage.json`。
- **硬编码密钥类发现**（`category: "hardcoded_secret"` / `"private_key"`）：可选附带 `"secret_sample"` 或由校验器从 `code_excerpt` 自动提取并检测香农熵与占位符。

### 5.2 常见终审失败码与修复方法
| 失败码 | 含义 | 处理方式 |
| --- | --- | --- |
| `line_range_out_of_bounds` / `code_excerpt_mismatch` | 行号越界或代码片段与文件真实内容不符 | 用 `--show-file Fxxxx` 回读真实行号与源码，逐字修正后再验 |
| `component_protected_by_permission` / `component_not_exported_or_disabled` | 组件未导出或受权限保护 | 核对 `triage.json`；若确有保护且无静态绕过，剔除或降级 `tier2` |
| `secret_placeholder_rejected` / `public_appid_not_secret` / `secret_low_entropy` | 命中测试占位符、微信/友盟等公开 AppID 或低熵假密钥 | 剔除误报，避免污染 Tier 1 精准率 |
| `third_party_sdk_unproven` | 发现位于第三方 SDK 目录且未证明主业务可达 | 补充主业务调用链（`call_chain_proven: true` + `caller_evidence`）或降级 `tier2` |
| `incomplete_domains` | `D1`–`D8` 中仍有域为 `pending`/`in_progress` 或 `limited` 无说明 | 补审对应域并执行 `--update-domain` 落盘后重跑 `verify_findings.py` |
