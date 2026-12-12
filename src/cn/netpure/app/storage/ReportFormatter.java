package cn.netpure.app.storage;

import cn.netpure.app.model.ScanModels;

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

/**
 * Formats a pure raw-fact deep report with optional IPv4/IPv6 privacy masking (zero invented scores).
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

        sb.append("=== NetPure 净脉 · 纯原值深度网络体检报告 ===\n");
        if (!r.nodeNote.isEmpty()) {
            sb.append("节点备注: ").append(r.nodeNote).append('\n');
        }
        sb.append("体检时间: ").append(timeStr).append(" | 完整度: ").append(r.completenessPercent).append("%\n");
        sb.append("权威风控实测: ").append(r.riskChecksTotal > 0 ? (r.riskChecksPassed + "/" + r.riskChecksTotal + " 项绿灯") : "--")
                .append(" (").append(r.purityGrade).append(")\n");
        sb.append("IP 事实属性: ").append(r.nodeArchetype).append(" | 风险等级: ").append(riskLabel(r.sharedRiskLevel)).append('\n');

        ScanModels.EgressResult eg = r.egress;
        sb.append("主出口 IP: ").append(displayIp(eg.primaryIp, masked))
                .append(" [").append(eg.countryCode).append(' ').append(eg.city).append(']')
                .append(eg.colo.isEmpty() ? "" : " · CF:" + eg.colo).append('\n');
        if (!eg.asn.isEmpty()) {
            sb.append("ASN / 运营商: ").append(eg.asn).append('\n');
        }
        sb.append('\n');

        sb.append("[第三方权威风控原始结果]\n");
        for (String row : r.riskCheckRows) {
            sb.append("- ").append(row).append('\n');
        }
        sb.append('\n');

        sb.append("[Claude / GPT / Gemini 实测状态]\n");
        for (ScanModels.AiServiceResult ai : r.aiServices) {
            sb.append("- ").append(ai.serviceName).append(": ").append(ai.statusBadge);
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

        sb.append("[关键事实与预警]\n");
        for (ScanModels.DiagnosisItem d : r.diagnosisItems) {
            sb.append("- [").append(d.severity).append("] ").append(d.title).append("：").append(d.detail).append('\n');
        }
        sb.append('\n');

        ScanModels.PurityResult pu = r.purity;
        sb.append("[IP 归属、PTR、RDAP 与黑名单明细]\n");
        sb.append("- 目标 IP: ").append(displayIp(pu.targetIp, masked)).append('\n');
        sb.append("- ip-api 标记: proxy=").append(pu.proxy).append(", hosting=").append(pu.hosting).append(", mobile=").append(pu.mobile).append('\n');
        if (!pu.ptrHostname.isEmpty()) {
            sb.append("- PTR 反向解析: ").append(masked ? maskPtr(pu.ptrHostname) : pu.ptrHostname);
            if (!pu.matchedPtrKeywords.isEmpty()) {
                sb.append(" (含机房词: ").append(pu.matchedPtrKeywords).append(')');
            }
            sb.append('\n');
        }
        if (!pu.companyName.isEmpty()) {
            sb.append("- Company: ").append(pu.companyName)
                    .append(pu.companyAsnMismatch ? " (与 ASN 不同)" : "").append('\n');
        }
        if (!pu.rdapName.isEmpty() || !pu.rdapCidr.isEmpty()) {
            sb.append("- RDAP: ").append(pu.rdapName).append(" · ").append(pu.rdapCidr).append('\n');
        }
        sb.append("- DNSBL 黑名单: ").append(pu.dnsblHits).append('/').append(pu.dnsblChecked).append(" 命中\n");
        for (ScanModels.DnsblItem b : pu.dnsblItems) {
            sb.append("  * ").append(b.label).append(": ").append(b.status)
                    .append(b.answer.isEmpty() ? "" : " (" + b.answer + ")").append('\n');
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

        sb.append("[手机本机端侧参考（不计入网络风控）]\n");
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
