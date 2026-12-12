package cn.netpure.app.storage;

import cn.netpure.app.model.ScanModels;

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

/**
 * Formats a complete deep text report with optional IPv4/IPv6 privacy masking.
 */
public final class ReportFormatter {

    private ReportFormatter() {}

    public static String maskIp(String ip) {
        if (ip == null || ip.trim().isEmpty()) {
            return "--";
        }
        String s = ip.trim();
        if (s.contains(":")) {
            String[] parts = s.split(":", -1);
            if (parts.length >= 3) {
                return parts[0] + ":" + parts[1] + ":" + parts[2] + ":****:****";
            }
            return "****:****";
        }
        String[] parts = s.split("\\.");
        if (parts.length == 4) {
            return parts[0] + "." + parts[1] + ".*.*";
        }
        return s;
    }

    public static String displayIp(String ip, boolean masked) {
        if (ip == null || ip.trim().isEmpty()) {
            return "--";
        }
        return masked ? maskIp(ip) : ip;
    }

    public static String formatReport(ScanModels.ScanReport r, boolean masked) {
        StringBuilder sb = new StringBuilder(1024);
        SimpleDateFormat fmt = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US);
        String timeStr = r.timestampMs > 0 ? fmt.format(new Date(r.timestampMs)) : "--";

        sb.append("=== NetPure 净脉 · 深度网络体检报告 ===\n");
        if (!r.nodeNote.isEmpty()) {
            sb.append("节点备注: ").append(r.nodeNote).append('\n');
        }
        sb.append("体检时间: ").append(timeStr).append(" | 完整度: ").append(r.completenessPercent).append("%\n");
        sb.append("纯净度总分: ").append(r.purityScore == null ? "--" : r.purityScore + " / 100")
                .append(" (").append(r.purityGrade).append(")\n");
        sb.append("节点画像: ").append(r.nodeArchetype).append(" | 共享/滥用风险: ").append(riskLabel(r.sharedRiskLevel)).append('\n');

        ScanModels.EgressResult eg = r.egress;
        sb.append("主出口 IP: ").append(displayIp(eg.primaryIp, masked))
                .append(" [").append(eg.countryCode).append(' ').append(eg.city).append(']')
                .append(eg.colo.isEmpty() ? "" : " · CF:" + eg.colo).append('\n');
        if (!eg.asn.isEmpty()) {
            sb.append("ASN / 运营商: ").append(eg.asn).append('\n');
        }
        sb.append('\n');

        sb.append("[AI 服务兼容性指数]\n");
        for (ScanModels.AiServiceResult ai : r.aiServices) {
            sb.append("- ").append(ai.serviceName).append(": ").append(ai.score).append("分 (").append(ai.ratingLabel).append(")");
            if (ai.isSplitRouted) {
                sb.append(" [独立分流 ").append(displayIp(ai.effectiveIp, masked)).append(' ').append(ai.effectiveCountryCode).append(']');
            }
            sb.append('\n');
            sb.append("  Web HTTP ").append(ai.webHttpCode).append(" (").append(ai.webLatencyMs).append("ms)")
                    .append(" | API HTTP ").append(ai.apiHttpCode).append(" (").append(ai.apiLatencyMs).append("ms)");
            if (!ai.endpointNote.isEmpty()) {
                sb.append(" · ").append(ai.endpointNote);
            }
            sb.append('\n');
            for (String reason : ai.reasons) {
                sb.append("  * ").append(reason).append('\n');
            }
        }
        sb.append('\n');

        sb.append("[深度综合研判]\n");
        for (ScanModels.DiagnosisItem d : r.diagnosisItems) {
            sb.append("- [").append(d.severity).append("] ").append(d.title).append("：").append(d.detail).append('\n');
        }
        sb.append('\n');

        ScanModels.PurityResult pu = r.purity;
        sb.append("[IP 纯净度、反滥用与黑名单明细]\n");
        sb.append("- 目标 IP: ").append(displayIp(pu.targetIp, masked)).append('\n');
        if (pu.ippureOk) {
            sb.append("- IPPure 欺诈分: ").append(pu.ippureFraudScore).append("/100")
                    .append(" (住宅=").append(pu.ippureResidential)
                    .append(", 广播=").append(pu.ippureBroadcast).append(")\n");
        }
        if (pu.proxyCheckOk) {
            sb.append("- ProxyCheck v2: proxy=").append(pu.proxyCheckProxy)
                    .append(", type=").append(pu.proxyCheckType)
                    .append(", risk=").append(pu.proxyCheckRisk).append("/100")
                    .append(", 观测活跃设备(IP/段)=").append(pu.proxyCheckDevicesIp).append('/').append(pu.proxyCheckDevicesSubnet).append('\n');
        }
        if (pu.blackboxOk) {
            sb.append("- IPInfo Blackbox: ").append(pu.blackboxFlagged ? "Y (命中公开代理/滥用)" : "N (干净)").append('\n');
        }
        if (pu.sfsOk) {
            sb.append("- StopForumSpam: ").append(pu.sfsAppears ? ("命中 频次=" + pu.sfsFrequency) : "0 命中 (干净)").append('\n');
        }
        if (pu.googleCheckOk) {
            sb.append("- Google Search 实测: ").append(pu.googleStatusNote).append('\n');
        }
        sb.append("- ip-api 标记: proxy=").append(pu.proxy).append(", hosting=").append(pu.hosting).append(", mobile=").append(pu.mobile).append('\n');
        if (!pu.ptrHostname.isEmpty()) {
            sb.append("- PTR 反向解析: ").append(masked ? maskPtr(pu.ptrHostname) : pu.ptrHostname);
            if (!pu.matchedPtrKeywords.isEmpty()) {
                sb.append(" (命中机房词: ").append(pu.matchedPtrKeywords).append(')');
            }
            sb.append('\n');
        }
        if (!pu.companyName.isEmpty()) {
            sb.append("- Company: ").append(pu.companyName)
                    .append(pu.companyAsnMismatch ? " (与 ASN 偏离)" : "").append('\n');
        }
        if (!pu.rdapName.isEmpty() || !pu.rdapCidr.isEmpty()) {
            sb.append("- RDAP: ").append(pu.rdapName).append(" · ").append(pu.rdapCidr).append('\n');
        }
        sb.append("- DNSBL 黑名单: ").append(pu.dnsblHits).append('/').append(pu.dnsblChecked).append(" 命中\n");
        for (ScanModels.DnsblItem b : pu.dnsblItems) {
            sb.append("  * ").append(b.label).append(": ").append(b.status)
                    .append(b.answer.isEmpty() ? "" : " (" + b.answer + ")").append('\n');
        }
        if (!r.scoreDeductions.isEmpty()) {
            sb.append("- 扣分依据:\n");
            for (String dec : r.scoreDeductions) {
                sb.append("  * ").append(dec).append('\n');
            }
        }
        sb.append('\n');

        sb.append("[DNS 泄漏与 Fake-IP]\n");
        sb.append("- 状态: ").append(r.dns.leakLabel).append('\n');
        if (!r.dns.dnsIp.isEmpty()) {
            sb.append("- 权威 DNS 出口: ").append(displayIp(r.dns.dnsIp, masked)).append(" (").append(r.dns.dnsGeo).append(")\n");
        }
        sb.append("- Fake-IP 检测: ").append(r.dns.fakeIpDetected ? "已开启 (" + r.dns.fakeIpSample + ")" : "未命中常见 Fake-IP 段").append("\n\n");

        sb.append("[多源出口与分流明细]\n");
        sb.append("- 分流状态: ").append(eg.consistencyLabel).append('\n');
        for (ScanModels.EgressSourceResult s : eg.sources) {
            sb.append("  * [").append(s.regionGroup).append("] ").append(s.sourceName).append(": ");
            if (s.success) {
                sb.append(displayIp(s.ip, masked)).append(' ').append(s.countryCode).append(' ').append(s.city)
                        .append(" (").append(s.latencyMs).append("ms)");
            } else {
                sb.append("失败 (").append(s.error).append(')');
            }
            sb.append('\n');
        }
        sb.append('\n');

        sb.append("[延迟、抖动与稳定性]\n");
        sb.append("- 评级: ").append(r.latency.ratingLabel)
                .append(" | 最小/平均/最大: ").append(r.latency.minMs).append('/')
                .append(r.latency.avgMs).append('/').append(r.latency.maxMs).append("ms")
                .append(" | 抖动: ").append(r.latency.jitterMs).append("ms")
                .append(" | 失败: ").append(r.latency.failCount).append('/').append(r.latency.totalCount).append("\n\n");

        sb.append("[手机本机端侧环境]\n");
        sb.append("- VPN 隧道: ").append(r.deviceEnv.vpnActive ? "活跃 " + r.deviceEnv.vpnInterfaces : "未检测到活跃 VPN").append('\n');
        sb.append("- 时区/语言/SIM/基站: ").append(r.deviceEnv.timezoneId).append(" | ").append(r.deviceEnv.localeTag)
                .append(" | SIM=").append(r.deviceEnv.simCountryIso)
                .append(" | Net=").append(r.deviceEnv.networkCountryIso).append('\n');
        for (ScanModels.LocalIpv6Info v6 : r.deviceEnv.localIpv6List) {
            sb.append("  * 物理网卡 ").append(v6.ifaceName).append(": ").append(displayIp(v6.address, masked));
            if (!v6.resolvedLocation.isEmpty()) {
                sb.append(" -> ").append(v6.resolvedLocation);
            }
            sb.append('\n');
        }
        return sb.toString();
    }

    private static String maskPtr(String ptr) {
        return ptr.replaceAll("\\d+", "*");
    }

    public static String riskLabel(String level) {
        if ("LOW".equals(level)) return "低风险";
        if ("MED".equals(level)) return "中风险";
        if ("HIGH".equals(level)) return "高风险";
        return "未知";
    }
}
