# NetPure（净脉）

面向 Android 手机端的轻量、零服务器依赖 **IP 纯净度与深度网络环境体检工具**（纯 Java 8 + Android Framework 直编，安装包仅约 73KB）。

## 核心功能

1. **多源出口与分流一致性**
   - 并行探测 4 个国际源（`1.1.1.1/cdn-cgi/trace`、`ipinfo.io`、`ipwho.is`、`ipapi.is`）+ 3 个国内源（`myip.ipip.net`、`Bilibili Zone`、`腾讯 ip2city`）+ 公网 IPv6（`api6.ipify.org`）。
   - 自动识别全局统一出口、国内外直连分流、同区多出口漂移以及无代理时自动回退国内源。
2. **IP 纯净度、伪装拆穿与共享风险**
   - 结合 `ip-api`（`mobile`/`proxy`/`hosting`）、DoH PTR 反向解析（高亮 28 个常见 VPS/机房特征词）、`ipapi.is` 的 Company vs ASN 偏离检测（拆穿挂在 ISP 下的伪装家宽 VPS）、`rdap.org` 权威网段 CIDR 以及 5 条公开 DNSBL 黑名单（SpamCop、Barracuda、UCEPROTECT L1、S5H、DroneBL）。
   - 依据黑名单、代理标记、机房属性与出口漂移给出客观的**共享/滥用风险等级（低 / 中 / 高）**与逐条依据。
3. **DNS 泄漏与 Fake-IP 检测**
   - 通过 `edns.ip-api.com` 获取真实权威 DNS 出口 IP 与归属地，并检测本机是否处于 `172.16.0.0/12` / `198.18.0.0/15` Fake-IP 模式，直观捕获代理出口在海外但 DNS 漏回本地的问题。
4. **延迟、抖动与连接稳定性**
   - 连续 3 次禁用 Keep-Alive 复用的独立 HTTPS 探测，避开 Android TUN 本地假 TCP 握手，输出 min / avg / max、抖动、失败率与 Cloudflare 边缘节点 `colo`。
5. **手机本机端侧环境体检**
   - 仅使用 `INTERNET` 与 `ACCESS_NETWORK_STATE` 非敏感权限：检查 VPN 隧道接口、物理网卡公网 IPv6 归属省市（带开关控制）、系统时区、语言及 SIM / 基站国家码。
6. **Claude / GPT / Gemini 兼容性推荐指数**
   - 检测各自公开 Web 与 API 端点连通性及地区拦截状态；支持识别独立分流链路并自动补查分流出口 IP 纯净度。
7. **节点备注、双节点对比与报告导出**
   - 本地保存最近 20 条完整深度体检记录，支持编辑节点备注、勾选两条记录进入**双节点并排对比**、一键复制脱敏/完整深度文本报告或系统分享。

## 权限与隐私说明
- 仅申请 `android.permission.INTERNET` 与 `android.permission.ACCESS_NETWORK_STATE`。
- 不申请位置、通话记录或 `READ_PHONE_STATE` 等敏感权限。
- 报告默认提供“脱敏深度报告”，自动掩码公网 IP 后段与物理网卡 IPv6 地址；本机 IPv6 归属解析可在界面中随时关闭。

## 本地构建与测试

```bash
# 运行宿主机单元测试（需清除 Termux 注入的 LD_LIBRARY_PATH）
unset LD_LIBRARY_PATH LD_PRELOAD
mkdir -p /tmp/netpure_test
/usr/bin/javac --release 8 -encoding UTF-8 -d /tmp/netpure_test \
  src/cn/netpure/app/util/MiniJson.java \
  src/cn/netpure/app/model/ScanModels.java \
  src/cn/netpure/app/probe/ProbeParsers.java \
  src/cn/netpure/app/scoring/ScoringEngine.java \
  src/cn/netpure/app/storage/HistoryCodec.java \
  src/cn/netpure/app/storage/ReportFormatter.java \
  tests/NetPureUnitTest.java
/usr/bin/java -cp /tmp/netpure_test NetPureUnitTest

# 编译并签名 APK（需配置 ~/.local/share/netpure-signing/ 或 NETPURE_KEYSTORE）
bash build.sh
```
