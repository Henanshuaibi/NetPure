package cn.netpure.app.scoring;

import cn.netpure.app.model.ScanModels;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Deterministic, transparent scoring & diagnosis engine (pure JDK 8, zero Android deps).
 */
public final class ScoringEngine {

    private ScoringEngine() {}

    private static final Set<String> UNSUPPORTED_CLAUDE = new HashSet<>(Arrays.asList(
            "CN", "HK", "MO", "RU", "BY", "KP", "IR", "CU", "SY"
    ));

    private static final Set<String> UNSUPPORTED_GPT = new HashSet<>(Arrays.asList(
            "CN", "HK", "MO", "RU", "BY", "KP", "IR", "CU", "SY", "VE"
    ));

    private static final Set<String> UNSUPPORTED_GEMINI = new HashSet<>(Arrays.asList(
            "CN", "HK", "MO", "RU", "BY", "KP", "IR", "CU", "SY"
    ));

    public static void evaluate(ScanModels.ScanReport report) {
        if (report == null) {
            return;
        }
        report.scoreDeductions.clear();
        report.sharedRiskEvidence.clear();
        report.diagnosisItems.clear();

        int completedSteps = computeCompleteness(report);
        report.completenessPercent = completedSteps;

        ScanModels.EgressResult eg = report.egress;
        ScanModels.PurityResult pu = report.purity;

        boolean missingPrimary = report.offline || eg.primaryIp.isEmpty();
        boolean missingCorePurity = (pu == null) || (!pu.skippedIpv6Only && !pu.hasAnyCoreEvidence);

        if (missingPrimary || missingCorePurity) {
            report.purityScore = null;
            report.purityGrade = missingPrimary ? "无法连接" : "数据不足";
            report.nodeArchetype = missingPrimary ? "无公网出口" : "核心风控库不可达";
            report.sharedRiskLevel = "UNKNOWN";
            report.sharedRiskEvidence.add(missingPrimary ? "未获取到公网出口 IP，跳过风控评级" : "ip-api / PTR / DNSBL / RDAP 均不可达，无法可靠评分");
        } else {
            scorePurity(report, eg, pu);
        }

        evaluateAiServices(report);
        buildDiagnosis(report);
    }

    private static int computeCompleteness(ScanModels.ScanReport report) {
        int total = 6;
        int ok = 0;
        if (!report.egress.primaryIp.isEmpty()) ok++;
        if (report.purity.hasAnyCoreEvidence || report.purity.skippedIpv6Only) ok++;
        if (report.dns.ednsOk || !"UNKNOWN".equals(report.dns.leakStatus)) ok++;
        if (report.latency.totalCount > 0 && report.latency.failCount < report.latency.totalCount) ok++;
        if (report.deviceEnv != null) ok++;
        if (!report.aiServices.isEmpty()) ok++;
        return Math.round(ok * 100f / total);
    }

    private static void scorePurity(ScanModels.ScanReport report, ScanModels.EgressResult eg, ScanModels.PurityResult pu) {
        int maxCap = pu.skippedIpv6Only ? 85 : 100;
        int score = maxCap;

        if (pu.skippedIpv6Only) {
            report.scoreDeductions.add("仅 IPv6 出口：跳过 IPv4 黑名单维度，总分上限 85");
        }
        if (pu.dnsblHits > 0) {
            int pen = Math.min(50, pu.dnsblHits * 18);
            score -= pen;
            report.scoreDeductions.add("公开 DNSBL 黑名单命中 " + pu.dnsblHits + " 条（-" + pen + "）");
            report.sharedRiskEvidence.add("DNSBL 黑名单命中 " + pu.dnsblHits + "/" + Math.max(1, pu.dnsblChecked) + " 条");
        } else if (pu.dnsblChecked > 0) {
            report.sharedRiskEvidence.add("公开黑名单 0/" + pu.dnsblChecked + " 命中（干净）");
        }

        if (pu.proxy) {
            score -= 22;
            report.scoreDeductions.add("ip-api 标记为 Proxy/代理节点（-22）");
            report.sharedRiskEvidence.add("ip-api proxy=true（高共享/代理特征）");
        }

        int hostingCombined = 0;
        if (pu.hosting) {
            hostingCombined += 18;
            report.scoreDeductions.add("ip-api 标记为 Hosting/机房段（-18）");
            report.sharedRiskEvidence.add("ip-api hosting=true（数据中心机房 IP）");
        }
        if (!pu.matchedPtrKeywords.isEmpty()) {
            int ptrPen = Math.min(18, Math.max(0, 26 - hostingCombined));
            if (ptrPen > 0) {
                hostingCombined += ptrPen;
                report.scoreDeductions.add("PTR 反向解析含机房/VPS特征词 " + pu.matchedPtrKeywords + "（-" + ptrPen + "）");
            }
            report.sharedRiskEvidence.add("PTR 域名暴露机房特征: " + pu.ptrHostname);
        }
        score -= Math.min(26, hostingCombined);

        if (pu.companyAsnMismatch) {
            score -= 12;
            report.scoreDeductions.add("租用公司 (" + pu.companyName + ") 与 ASN 组织偏离，疑似租用 ISP 段的 VPS（-12）");
            report.sharedRiskEvidence.add("Company 与 ASN 组织不一致（疑似伪装家宽/租用段）");
        }

        if ("LEAK".equals(report.dns.leakStatus)) {
            score -= 15;
            report.scoreDeductions.add("检测到跨区 DNS 泄漏：" + report.dns.dnsIp + "（-15）");
        }

        if ("DRIFT".equals(eg.consistencyStatus)) {
            score -= 10;
            report.scoreDeductions.add("多源检测出现出口 IP 漂移 / 负载均衡（-10）");
            report.sharedRiskEvidence.add("多个国际检测源出口 IP 不一致（存在节点漂移/共享中转）");
        }

        if (eg.geoConflict) {
            score -= 10;
            report.scoreDeductions.add("多库国家归属冲突，疑似广播 IP（-10）");
        }

        if ("on".equalsIgnoreCase(eg.warp) || "plus".equalsIgnoreCase(eg.warp)) {
            score -= 12;
            report.scoreDeductions.add("检测到 Cloudflare WARP 共享出口（-12）");
            report.sharedRiskEvidence.add("Cloudflare WARP 公共出口（高并发共享）");
        }

        if (report.latency.totalCount > 0) {
            if (report.latency.failCount > 0) {
                score -= 10;
                report.scoreDeductions.add("HTTPS 测速出现断流/失败 " + report.latency.failCount + "/" + report.latency.totalCount + " 次（-10）");
            }
            if (report.latency.avgMs > 1500) {
                score -= 8;
                report.scoreDeductions.add("平均 HTTPS 握手延迟偏高（" + report.latency.avgMs + "ms，-8）");
            } else if (report.latency.avgMs > 800) {
                score -= 4;
                report.scoreDeductions.add("平均 HTTPS 延迟一般（" + report.latency.avgMs + "ms，-4）");
            }
        }

        if (report.deviceEnv != null && report.deviceEnv.envMismatch) {
            score -= 4;
            report.scoreDeductions.add("端侧本机环境与出口地区存在差异（-4）");
        }

        score = Math.max(0, Math.min(maxCap, score));
        report.purityScore = score;

        if (score >= 85) {
            report.purityGrade = pu.skippedIpv6Only ? "高纯净·IPv6简化" : "高纯净";
        } else if (score >= 65) {
            report.purityGrade = pu.skippedIpv6Only ? "良好·IPv6简化" : "良好";
        } else if (score >= 45) {
            report.purityGrade = pu.skippedIpv6Only ? "一般·IPv6简化" : "一般（机房/有瑕疵）";
        } else {
            report.purityGrade = pu.skippedIpv6Only ? "较差·IPv6简化" : "较差（高风险）";
        }

        // Node archetype classification
        if (pu.skippedIpv6Only) {
            report.nodeArchetype = "纯 IPv6 出口";
        } else if (!pu.hosting && (!pu.matchedPtrKeywords.isEmpty() || pu.companyAsnMismatch)) {
            report.nodeArchetype = "伪装家宽 (VPS)";
        } else if (pu.proxy) {
            report.nodeArchetype = "疑似代理 / 中转";
        } else if (pu.hosting) {
            report.nodeArchetype = "机房 / 数据中心";
        } else if (pu.mobile) {
            report.nodeArchetype = "疑似移动蜂窝原生";
        } else {
            report.nodeArchetype = "疑似原生家宽 / ISP";
        }

        // Shared / Abuse risk level
        boolean drift = "DRIFT".equals(eg.consistencyStatus);
        boolean warp = "on".equalsIgnoreCase(eg.warp) || "plus".equalsIgnoreCase(eg.warp);
        if (pu.dnsblHits >= 1 || pu.proxy || warp || (pu.hosting && drift)) {
            report.sharedRiskLevel = "HIGH";
        } else if (pu.hosting || !pu.matchedPtrKeywords.isEmpty() || pu.companyAsnMismatch || drift) {
            report.sharedRiskLevel = "MED";
        } else {
            report.sharedRiskLevel = "LOW";
            if (report.sharedRiskEvidence.isEmpty()) {
                report.sharedRiskEvidence.add("未命中黑名单、非机房段且无出口漂移");
            }
        }
    }

    private static void evaluateAiServices(ScanModels.ScanReport report) {
        if (report.aiServices == null || report.aiServices.isEmpty()) {
            return;
        }
        String mainIp = report.egress.primaryIp;
        String mainCc = report.egress.countryCode;

        for (ScanModels.AiServiceResult ai : report.aiServices) {
            ai.reasons.clear();
            String name = ai.serviceName;

            String effCc = !ai.traceLoc.isEmpty() ? ai.traceLoc : mainCc;
            String effIp = !ai.traceIp.isEmpty() ? ai.traceIp : mainIp;

            if (!ai.traceIp.isEmpty() && !mainIp.isEmpty() && !ai.traceIp.equals(mainIp)) {
                ai.isSplitRouted = true;
            }
            // Gemini has no cdn-cgi/trace; if main exit is unsupported (e.g. CN/HK) yet Gemini API is reachable without geo-block, treat as split-routed
            if ("Gemini".equalsIgnoreCase(name) && ai.apiReachable && !ai.geoBlockedByEndpoint
                    && UNSUPPORTED_GEMINI.contains(mainCc.toUpperCase(Locale.US))) {
                ai.isSplitRouted = true;
                effCc = "";
            }

            ai.effectiveCountryCode = effCc;
            ai.effectiveIp = effIp;

            boolean unsupportedCountry = false;
            if (!effCc.isEmpty()) {
                String upper = effCc.toUpperCase(Locale.US);
                if ("Claude".equalsIgnoreCase(name)) {
                    unsupportedCountry = UNSUPPORTED_CLAUDE.contains(upper);
                } else if ("GPT".equalsIgnoreCase(name)) {
                    unsupportedCountry = UNSUPPORTED_GPT.contains(upper);
                } else if ("Gemini".equalsIgnoreCase(name)) {
                    unsupportedCountry = UNSUPPORTED_GEMINI.contains(upper) && !ai.isSplitRouted;
                }
            }

            if (ai.isSplitRouted) {
                ai.reasons.add("检测到独立分流规则生效" + (!effCc.isEmpty() ? "（实际出口 " + effCc + "）" : ""));
            }

            if (unsupportedCountry) {
                ai.score = Math.min(20, ai.apiReachable ? 20 : 10);
                ai.ratingLabel = "地区不支持";
                ai.reasons.add("实际出口地区 (" + effCc + ") 不在官方支持列表");
                continue;
            }

            if (ai.geoBlockedByEndpoint || (!ai.webReachable && !ai.apiReachable)) {
                ai.score = ai.geoBlockedByEndpoint ? 18 : 12;
                ai.ratingLabel = ai.geoBlockedByEndpoint ? "端点地区受限" : "端点不可达";
                ai.reasons.add(ai.endpointNote.isEmpty() ? "Web 与 API 端点均受限或超时" : ai.endpointNote);
                continue;
            }

            // Pick purity reference: splitPurity if split-routed & available, else primary purity
            ScanModels.PurityResult refPurity = report.purity;
            if (ai.isSplitRouted) {
                if (ai.splitPurity != null && ai.splitPurity.hasAnyCoreEvidence) {
                    refPurity = ai.splitPurity;
                } else if (!"Gemini".equalsIgnoreCase(name)) {
                    ai.reasons.add("分流出口纯净度未单独获取，参考主节点特征");
                } else {
                    ai.reasons.add("Gemini 端点直连/分流可达（未暴露独立 trace IP）");
                }
            }

            int basePenalty = computeBaseNodePenalty(report, refPurity);
            double mult = "Claude".equalsIgnoreCase(name) ? 1.2 : ("GPT".equalsIgnoreCase(name) ? 1.0 : 0.7);
            int score = 100 - (int) Math.round(basePenalty * mult);

            if (refPurity != null && refPurity.skippedIpv6Only) {
                score = Math.min(score, 85);
            }
            if (report.purityScore == null && refPurity == report.purity) {
                score = Math.min(score, 68);
                ai.reasons.add("核心风控库数据不足，评分保守封顶");
            }

            // Endpoint & latency penalties
            if (!ai.apiReachable) {
                score -= 18;
                ai.reasons.add("API 端点不可达（" + ai.endpointNote + "）");
            } else {
                ai.reasons.add("API 端点可达（" + (ai.endpointNote.isEmpty() ? "HTTP " + ai.apiHttpCode : ai.endpointNote) + "）");
            }
            if (!ai.webReachable) {
                score -= 10;
                ai.reasons.add("Web 端点不可达或超时");
            }
            if (report.latency.totalCount > 0 && report.latency.avgMs > 1500) {
                int latPen = "Claude".equalsIgnoreCase(name) ? 8 : ("GPT".equalsIgnoreCase(name) ? 6 : 5);
                score -= latPen;
                ai.reasons.add("高延迟 (" + report.latency.avgMs + "ms) 易影响流式响应");
            }

            if (refPurity != null) {
                if (refPurity.dnsblHits > 0) {
                    ai.reasons.add("IP 命中 " + refPurity.dnsblHits + " 条公开黑名单");
                }
                if (refPurity.hosting || !refPurity.matchedPtrKeywords.isEmpty()) {
                    ai.reasons.add("节点带机房/VPS特征（易触发高风控校验）");
                } else if (refPurity.companyAsnMismatch) {
                    ai.reasons.add("租用段偏离 ASN（疑似伪装家宽 VPS）");
                }
            }
            if ("LEAK".equals(report.dns.leakStatus)) {
                ai.reasons.add("存在跨区 DNS 泄漏");
            }
            if ("Claude".equalsIgnoreCase(name) && report.deviceEnv != null && report.deviceEnv.envMismatch) {
                ai.reasons.add("手机时区/SIM 与出口地区不一致（原生 App 较敏感）");
            }

            ai.score = Math.max(0, Math.min(100, score));
            if (ai.score >= 85) {
                ai.ratingLabel = "强烈推荐";
            } else if (ai.score >= 65) {
                ai.ratingLabel = "可用";
            } else if (ai.score >= 45) {
                ai.ratingLabel = "谨慎使用";
            } else {
                ai.ratingLabel = "不推荐";
            }
        }
    }

    private static int computeBaseNodePenalty(ScanModels.ScanReport report, ScanModels.PurityResult pu) {
        int pen = 0;
        if (pu != null && pu.hasAnyCoreEvidence) {
            pen += Math.min(50, pu.dnsblHits * 18);
            if (pu.proxy) pen += 22;
            int hostPen = 0;
            if (pu.hosting) hostPen += 18;
            if (!pu.matchedPtrKeywords.isEmpty()) hostPen += 18;
            pen += Math.min(26, hostPen);
            if (pu.companyAsnMismatch) pen += 12;
        }
        if ("LEAK".equals(report.dns.leakStatus)) pen += 15;
        if ("DRIFT".equals(report.egress.consistencyStatus)) pen += 10;
        if (report.egress.geoConflict) pen += 10;
        if ("on".equalsIgnoreCase(report.egress.warp) || "plus".equalsIgnoreCase(report.egress.warp)) pen += 12;
        if (report.deviceEnv != null && report.deviceEnv.envMismatch) pen += 4;
        return pen;
    }

    private static void buildDiagnosis(ScanModels.ScanReport report) {
        List<ScanModels.DiagnosisItem> items = report.diagnosisItems;
        if (report.offline || report.egress.primaryIp.isEmpty()) {
            addDiag(items, "HIGH", "无有效公网出口", "所有出口探测源均未连接成功，请检查网络或代理状态。");
            return;
        }
        if ("LEAK".equals(report.dns.leakStatus)) {
            addDiag(items, "HIGH", "检测到 DNS 跨区泄漏",
                    "当前 DNS 出口为 " + report.dns.dnsIp + "（" + report.dns.dnsGeo + "），与代理出口 "
                            + report.egress.countryCode + " 不一致，建议开启代理的远程 DNS / DoH 接管。");
        }
        if (report.purity.dnsblHits > 0) {
            addDiag(items, "HIGH", "出口 IP 已被公开黑名单收录",
                    "命中 " + report.purity.dnsblHits + " 条 DNSBL，表明该 IP 历史存在滥用或高并发共享，不建议用于高风控账号。");
        }
        if (!report.purity.hosting && (!report.purity.matchedPtrKeywords.isEmpty() || report.purity.companyAsnMismatch)) {
            addDiag(items, "MED", "拆穿“伪装家宽”特征（实际为 VPS/租用段）",
                    "虽然 ip-api 未直接标注机房，但 PTR (" + report.purity.ptrHostname + ") 或租用公司 ("
                            + report.purity.companyName + ") 与 ASN (" + report.purity.asn + ") 暴露了机房服务器属性。");
        } else if (report.purity.hosting) {
            addDiag(items, "MED", "标准机房 / 数据中心 IP",
                    "该节点属于公开数据中心网段，日常浏览高速稳定，但在严风控平台上较容易触发人机验证。");
        }
        if ("DRIFT".equals(report.egress.consistencyStatus)) {
            addDiag(items, "MED", "同区多出口漂移",
                    "多个检测接口返回了不同出口 IP，说明节点背后可能存在多出口负载均衡或动态转发。");
        } else if ("SPLIT_CN".equals(report.egress.consistencyStatus)) {
            addDiag(items, "OK", "国内外分流规则生效",
                    "国际接口走海外节点，国内接口直连国内 IP，分流配置正常。");
        }
        if (report.latency.failCount > 0 || report.latency.avgMs > 1500) {
            addDiag(items, "LOW", "隧道延迟偏高或存在断流",
                    "3 次独立 HTTPS 探测平均 " + report.latency.avgMs + "ms（失败 " + report.latency.failCount
                            + " 次），可能影响长连接稳定性。");
        }
        if (report.deviceEnv != null && report.deviceEnv.envMismatch && !report.deviceEnv.mismatchNotes.isEmpty()) {
            addDiag(items, "LOW", "手机端侧环境与出口地区存在差异",
                    String.join("；", report.deviceEnv.mismatchNotes));
        }

        // Best AI summary
        ScanModels.AiServiceResult bestAi = null;
        for (ScanModels.AiServiceResult ai : report.aiServices) {
            if (bestAi == null || ai.score > bestAi.score) {
                bestAi = ai;
            }
        }
        if (bestAi != null && bestAi.score >= 65) {
            addDiag(items, "OK", "AI 适配最佳：" + bestAi.serviceName + "（" + bestAi.score + "分 · " + bestAi.ratingLabel + "）",
                    String.join("；", bestAi.reasons));
        }
        if (items.isEmpty()) {
            addDiag(items, "OK", "节点整体表现健康", "未发现明显黑名单、DNS 泄漏或伪装机房特征。");
        }
    }

    private static void addDiag(List<ScanModels.DiagnosisItem> list, String sev, String title, String detail) {
        ScanModels.DiagnosisItem d = new ScanModels.DiagnosisItem();
        d.severity = sev;
        d.title = title;
        d.detail = detail;
        list.add(d);
    }
}
