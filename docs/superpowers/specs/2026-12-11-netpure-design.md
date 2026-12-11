# NetPure（净脉）Android IP 纯净度与深度网络体检 App 设计文档

- **日期**：2026-12-11
- **仓库路径**：`/root/NetPure`
- **包名**：`cn.netpure.app`

## 1. 背景与目标

面向挑选或切换代理节点的用户，提供零服务器依赖、纯原生 Android APK（一键并发六维体检）：
1. 多源出口与分流一致性（国际 4 源 + 国内 3 源 + IPv6，自动回退国内与识别分流/漂移）
2. IP 纯净度、伪装拆穿与共享风险（`ip-api` + DoH PTR + `ipapi.is` Company/ASN 偏离 + RDAP + 5 条 DNSBL + 广播冲突）
3. DNS 泄漏与 Fake-IP 体检（`edns.ip-api.com` + 本地解析检测）
4. 延迟、抖动与断流率（3 次无复用 HTTPS TTFB 实测）
5. 手机本机端侧环境一致性（VPN 接口、物理网卡公网 IPv6 归属、时区/语言/SIM/基站国家码）
6. Claude / GPT / Gemini 兼容性评估（按实际生效分流链路评测，自动补查分流出口 IP 纯净度）
7. 节点自定义备注、最近 20 条深度历史、双节点并排对比视图、脱敏/完整深度报告导出

## 2. 关键约束与工程边界
- `minSdkVersion = 26`，`targetSdkVersion = 34`，纯 Java 8 + Android Framework，零第三方 JAR。
- 仅申请 `INTERNET` 和 `ACCESS_NETWORK_STATE`。
- 默认禁止明文 HTTP，仅 `ip-api.com` 及其子域（`edns.ip-api.com`）允许 HTTP。
- 缺核心风控证据或断网时总分显示 `--`（`null`）；纯 IPv6 封顶 85 并标记 `IPv6 简化评估`。
- 独立签名密钥存于 `~/.local/share/netpure-signing/netpure.keystore`，不入库，仅提交 `signing-certificate.sha256`。
