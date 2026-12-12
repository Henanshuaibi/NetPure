package cn.netpure.app.scoring;

import cn.netpure.app.model.ScanModels;

import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Pure fact-based network & third-party risk aggregator (v2.0.0).
 * Zero subjective author-invented 0-100 scores: every indicator comes straight
 * from named third-party risk databases and live protocol/endpoint probes.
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

    private static final class RiskTally {
        int passed;
        int failed;
        int total;
    }

    public static void evaluate(ScanModels.ScanReport report) {
        if (report == null) {
            return;
        }
        report.scoreDeductions.clear();
        report.sharedRiskEvidence.clear();
        report.riskCheckRows.clear();
        report.diagnosisItems.clear();
        report.completenessPercent = computeCompleteness(report);
        report.purityScore = null;
        report.riskChecksPassed = 0;
        report.riskChecksFailed = 0;
        report.riskChecksTotal = 0;

        ScanModels.EgressResult eg = report.egress;
        ScanModels.PurityResult pu = report.purity;

        boolean missingPrimary = report.offline || eg.primaryIp.isEmpty();
        boolean missingCorePurity = (pu == null) || (!pu.skippedIpv6Only && !pu.hasAnyCoreEvidence);

        if (missingPrimary || missingCorePurity) {
            report.purityGrade = missingPrimary ? "无法连接" : "风控源不可达";
            report.nodeArchetype = missingPrimary ? "无公网出口" : "缺少第三方风控数据";
            report.sharedRiskLevel = "UNKNOWN";
            report.sharedRiskEvidence.add(missingPrimary ? "未获取到公网出口 IP" : "第三方风控库均未返回数据");
        } else {
            analyzePurityFacts(report, eg, pu);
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

    private static boolean isProxyTypeFlagged(String type) {
        if (type == null || type.isEmpty()) return false;
        String low = type.toLowerCase(Locale.US);
        return low.contains("vpn") || low.contains("tor") || low.contains("proxy") || low.contains("compromised");
    }

    private static RiskTally tallyThirdPartyChecks(ScanModels.PurityResult pu, ScanModels.EgressResult eg,
                                                   List<String> rowsOut, List<String> evidenceOut) {
        RiskTally t = new RiskTally();
        if (pu == null) {
            return t;
        }

        // 1. IPPure official fraudScore (0-100)
        if (pu.ippureOk && pu.ippureFraudScore >= 0) {
            t.total++;
            boolean pass = pu.ippureFraudScore < 30;
            if (pass) t.passed++; else t.failed++;
            String row = (pass ? "[绿] " : "[红] ") + "IPPure 欺诈分: " + pu.ippureFraudScore + "/100"
                    + " (住宅=" + pu.ippureResidential + ", 广播=" + pu.ippureBroadcast + ")";
            if (rowsOut != null) rowsOut.add(row);
            if (evidenceOut != null) evidenceOut.add(row);
        }

        // 2. ProxyCheck v2 official proxy/risk/devices
        if (pu.proxyCheckOk) {
            t.total++;
            boolean pcBad = pu.proxyCheckProxy
                    || isProxyTypeFlagged(pu.proxyCheckType)
                    || pu.proxyCheckRisk >= 33
                    || pu.proxyCheckDevicesIp >= 3
                    || pu.proxyCheckDevicesSubnet >= 20;
            if (!pcBad) t.passed++; else t.failed++;
            String row = (!pcBad ? "[绿] " : "[红] ") + "ProxyCheck v2: proxy=" + (pu.proxyCheckProxy ? "yes" : "no")
                    + ", type=" + (pu.proxyCheckType.isEmpty() ? "--" : pu.proxyCheckType)
                    + ", risk=" + pu.proxyCheckRisk + "/100, 设备(IP/段)="
                    + pu.proxyCheckDevicesIp + "/" + pu.proxyCheckDevicesSubnet;
            if (rowsOut != null) rowsOut.add(row);
            if (evidenceOut != null) evidenceOut.add(row);
        }

        // 3. IPInfo Blackbox (Y/N)
        if (pu.blackboxOk) {
            t.total++;
            boolean pass = !pu.blackboxFlagged;
            if (pass) t.passed++; else t.failed++;
            String row = (pass ? "[绿] " : "[红] ") + "IPInfo Blackbox: "
                    + (pu.blackboxFlagged ? "Y（命中代理/滥用库）" : "N（未命中）");
            if (rowsOut != null) rowsOut.add(row);
            if (evidenceOut != null) evidenceOut.add(row);
        }

        // 4. StopForumSpam
        if (pu.sfsOk) {
            t.total++;
            boolean pass = !pu.sfsAppears;
            if (pass) t.passed++; else t.failed++;
            String row = (pass ? "[绿] " : "[红] ") + "StopForumSpam: "
                    + (pu.sfsAppears ? ("命中（举报频次 " + pu.sfsFrequency + "）") : "0 次举报");
            if (rowsOut != null) rowsOut.add(row);
            if (evidenceOut != null) evidenceOut.add(row);
        }

        // 5. Public DNSBL (5 lists via DoH)
        if (!pu.skippedIpv6Only && pu.dnsblChecked > 0) {
            t.total++;
            boolean pass = pu.dnsblHits == 0;
            if (pass) t.passed++; else t.failed++;
            String row = (pass ? "[绿] " : "[红] ") + "DNSBL 黑名单: " + pu.dnsblHits + "/" + pu.dnsblChecked + " 命中";
            if (rowsOut != null) rowsOut.add(row);
            if (evidenceOut != null) evidenceOut.add(row);
        }

        // 6. Live Google Search 429 / Sorry probe
        if (pu.googleCheckOk) {
            t.total++;
            boolean pass = !pu.googleBlocked;
            if (pass) t.passed++; else t.failed++;
            String row = (pass ? "[绿] " : "[红] ") + "Google 实测: " + pu.googleStatusNote;
            if (rowsOut != null) rowsOut.add(row);
            if (evidenceOut != null) evidenceOut.add(row);
        }

        // Fallback if none of the 6 responded but ip-api proxy/hosting responded
        if (t.total == 0 && pu.ipApiOk) {
            t.total++;
            boolean pass = !pu.proxy;
            if (pass) t.passed++; else t.failed++;
            String row = (pass ? "[绿] " : "[红] ") + "ip-api: proxy=" + pu.proxy + ", hosting=" + pu.hosting;
            if (rowsOut != null) rowsOut.add(row);
            if (evidenceOut != null) evidenceOut.add(row);
        }

        // Also record WARP / ip-api proxy facts when triggered
        if (eg != null && ("on".equalsIgnoreCase(eg.warp) || "plus".equalsIgnoreCase(eg.warp))) {
            if (evidenceOut != null) evidenceOut.add("[红] Cloudflare WARP 公共共享出口");
        }
        if (pu.ipApiOk && pu.proxy && evidenceOut != null) {
            evidenceOut.add("[红] ip-api 标记 proxy=true");
        }
        return t;
    }

    private static void analyzePurityFacts(ScanModels.ScanReport report, ScanModels.EgressResult eg, ScanModels.PurityResult pu) {
        RiskTally tally = tallyThirdPartyChecks(pu, eg, report.riskCheckRows, report.sharedRiskEvidence);
        report.riskChecksPassed = tally.passed;
        report.riskChecksFailed = tally.failed;
        report.riskChecksTotal = tally.total;

        boolean warp = "on".equalsIgnoreCase(eg.warp) || "plus".equalsIgnoreCase(eg.warp);
        boolean drift = "DRIFT".equals(eg.consistencyStatus);
        boolean hasVpsClues = !pu.matchedPtrKeywords.isEmpty() || pu.companyAsnMismatch;

        // Objective fact summary grade (zero invented 0-100 score!)
        if (tally.total == 0) {
            report.purityGrade = pu.skippedIpv6Only ? "纯 IPv6（无 IPv4 风控库）" : "风控源超时";
            report.sharedRiskLevel = "UNKNOWN";
        } else if (tally.failed == 0 && !warp && !pu.proxy) {
            report.purityGrade = tally.passed + "/" + tally.total + " 权威风控全绿";
            report.sharedRiskLevel = (drift || (pu.hosting && !pu.ippureResidential)) ? "MED" : "LOW";
        } else if (tally.failed == 1 && !pu.googleBlocked && !pu.blackboxFlagged && pu.dnsblHits == 0 && !pu.proxyCheckProxy) {
            report.purityGrade = tally.passed + "/" + tally.total + " 绿（1 项轻度告警）";
            report.sharedRiskLevel = "MED";
        } else {
            report.purityGrade = tally.failed + "/" + tally.total + " 项风控标红";
            report.sharedRiskLevel = "HIGH";
        }

        // Objective IP attribute classification (facts only, not a score)
        if (pu.skippedIpv6Only) {
            report.nodeArchetype = "纯 IPv6 出口";
        } else if (warp) {
            report.nodeArchetype = "Cloudflare WARP 共享出口";
        } else if (pu.proxyCheckProxy || pu.blackboxFlagged || pu.proxy) {
            report.nodeArchetype = "已收录代理 / VPN 出口";
        } else if (!pu.hosting && hasVpsClues) {
            report.nodeArchetype = "ISP 段租用 VPS（PTR/公司暴露）";
        } else if (pu.hosting) {
            report.nodeArchetype = "数据中心 / 机房 IP";
        } else if (pu.mobile) {
            report.nodeArchetype = "移动蜂窝网络 IP";
        } else if (pu.ippureOk && pu.ippureResidential) {
            report.nodeArchetype = "原生住宅 / 商宽 ISP";
        } else {
            report.nodeArchetype = "常规 ISP 出口";
        }

        // Record factual notes into scoreDeductions (reused as factual alert bullets)
        if (!pu.matchedPtrKeywords.isEmpty()) {
            report.scoreDeductions.add("PTR 含机房关键词 " + pu.matchedPtrKeywords + "（" + pu.ptrHostname + "）");
        }
        if (pu.companyAsnMismatch) {
            report.scoreDeductions.add("租用公司 (" + pu.companyName + ") 与 ASN (" + pu.asn + ") 不同");
        }
        if (pu.ippureBroadcast || eg.geoConflict) {
            report.scoreDeductions.add("检测到广播 IP 或多库国家冲突");
        }
        if ("LEAK".equals(report.dns.leakStatus)) {
            report.scoreDeductions.add("DNS 跨区泄漏：" + report.dns.dnsIp + "（" + report.dns.dnsGeo + "）");
        }
        if (drift) {
            report.scoreDeductions.add("国际出口 IP 漂移：" + eg.uniqueIntlIps);
        }
        if (report.latency.failCount > 0) {
            report.scoreDeductions.add("HTTPS 测速失败 " + report.latency.failCount + "/" + report.latency.totalCount + " 次");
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
                ai.reasons.add("独立分流生效" + (!effCc.isEmpty() ? "（实际出口 " + effCc + " / " + effIp + "）" : ""));
            }

            // Pick raw risk tally on effective exit IP
            ScanModels.PurityResult refPurity = report.purity;
            if (ai.isSplitRouted && ai.splitPurity != null && ai.splitPurity.hasAnyCoreEvidence) {
                refPurity = ai.splitPurity;
            }
            RiskTally refTally = tallyThirdPartyChecks(refPurity, ai.isSplitRouted ? null : report.egress, null, null);
            ai.effectiveRiskFails = refTally.failed;
            ai.effectiveRiskTotal = refTally.total;

            if (unsupportedCountry) {
                ai.statusBadge = "地区不支持";
                ai.ratingLabel = "地区不支持";
                ai.score = 0;
                ai.reasons.add("官方地区限制：当前出口 " + effCc + " 不在支持列表");
                continue;
            }

            if (ai.geoBlockedByEndpoint) {
                ai.statusBadge = "端点拦截";
                ai.ratingLabel = "端点拦截";
                ai.score = 0;
                ai.reasons.add(ai.endpointNote.isEmpty() ? "API 端点返回地区拦截" : ai.endpointNote);
                continue;
            }

            if (!ai.webReachable && !ai.apiReachable) {
                ai.statusBadge = "不可达";
                ai.ratingLabel = "不可达";
                ai.score = 0;
                ai.reasons.add("Web 与 API 端点均连接失败或超时");
                continue;
            }

            // Reachable in supported region — report pure third-party risk counts + endpoint facts!
            ai.reasons.add("地区支持：" + (effCc.isEmpty() ? "分流可达" : effCc));
            ai.reasons.add("端点实测：Web HTTP " + ai.webHttpCode + " (" + ai.webLatencyMs + "ms) / API HTTP "
                    + ai.apiHttpCode + " (" + ai.apiLatencyMs + "ms)");
            if (refTally.total > 0) {
                ai.reasons.add("第三方风控：" + refTally.passed + "/" + refTally.total + " 绿灯"
                        + (refTally.failed > 0 ? "（" + refTally.failed + " 项标红）" : ""));
            }
            if (refPurity != null && refPurity.ippureOk) {
                ai.reasons.add("IPPure 欺诈分：" + refPurity.ippureFraudScore + "/100");
            }
            if (refPurity != null && refPurity.proxyCheckOk) {
                ai.reasons.add("ProxyCheck：proxy=" + (refPurity.proxyCheckProxy ? "yes" : "no")
                        + ", risk=" + refPurity.proxyCheckRisk + "/100");
            }
            if (refPurity != null && (!refPurity.matchedPtrKeywords.isEmpty() || refPurity.companyAsnMismatch || refPurity.hosting)) {
                ai.reasons.add("IP 类型提示：非家庭宽带（" + (refPurity.hosting ? "数据中心机房" : "租用 ISP 段 VPS") + "）");
            }
            if ("LEAK".equals(report.dns.leakStatus)) {
                ai.reasons.add("网络告警：存在跨区 DNS 泄漏");
            }
            if ("Claude".equalsIgnoreCase(name) && report.deviceEnv != null && report.deviceEnv.envMismatch) {
                ai.reasons.add("端侧提醒：手机原生 App 可读系统时区/SIM，当前与出口国家不同");
            }

            if (!ai.apiReachable) {
                ai.statusBadge = "API异常";
                ai.ratingLabel = "API异常";
                ai.score = 1;
            } else if (refTally.failed >= 2) {
                ai.statusBadge = "可达·高风险";
                ai.ratingLabel = "可达·高风险";
                ai.score = 1;
            } else if (refTally.failed == 1 || "LEAK".equals(report.dns.leakStatus)) {
                ai.statusBadge = "可达·有告警";
                ai.ratingLabel = "可达·有告警";
                ai.score = 2;
            } else {
                ai.statusBadge = "可达·风控全绿";
                ai.ratingLabel = "可达·风控全绿";
                ai.score = 3;
            }
        }
    }

    private static void buildDiagnosis(ScanModels.ScanReport report) {
        List<ScanModels.DiagnosisItem> items = report.diagnosisItems;
        if (report.offline || report.egress.primaryIp.isEmpty()) {
            addDiag(items, "HIGH", "无有效公网出口", "所有出口探测源均未连接成功，请检查网络或代理状态。");
            return;
        }
        ScanModels.PurityResult pu = report.purity;
        if (pu.googleBlocked) {
            addDiag(items, "HIGH", "Google 搜索实时拦截（万人骑共享强信号）", pu.googleStatusNote);
        }
        if ((pu.ippureOk && pu.ippureFraudScore >= 30)
                || (pu.proxyCheckOk && (pu.proxyCheckProxy || pu.proxyCheckRisk >= 33))
                || pu.blackboxFlagged
                || pu.sfsAppears) {
            addDiag(items, "HIGH", "第三方反滥用/代理库命中告警",
                    "IPPure=" + (pu.ippureOk ? pu.ippureFraudScore + "/100" : "--")
                            + " · ProxyCheck=" + (pu.proxyCheckOk ? ("proxy=" + pu.proxyCheckProxy + ", risk=" + pu.proxyCheckRisk) : "--")
                            + " · Blackbox=" + (pu.blackboxOk ? (pu.blackboxFlagged ? "Y" : "N") : "--")
                            + " · StopForumSpam=" + (pu.sfsOk ? pu.sfsFrequency : "--"));
        }
        if ("LEAK".equals(report.dns.leakStatus)) {
            addDiag(items, "HIGH", "检测到 DNS 跨区泄漏",
                    "权威 DNS 出口为 " + report.dns.dnsIp + "（" + report.dns.dnsGeo + "），与代理出口 "
                            + report.egress.countryCode + " 不一致。");
        }
        if (pu.dnsblHits > 0) {
            addDiag(items, "HIGH", "DNSBL 黑名单命中 " + pu.dnsblHits + "/" + pu.dnsblChecked,
                    "该 IP 被公开反滥用黑名单收录。");
        }
        if (!pu.hosting && (!pu.matchedPtrKeywords.isEmpty() || pu.companyAsnMismatch)) {
            addDiag(items, "MED", "IP 属性识别：租用 ISP 段的 VPS（非真家宽）",
                    "PTR=" + pu.ptrHostname + (pu.companyName.isEmpty() ? "" : " · Company=" + pu.companyName)
                            + " · ASN=" + pu.asn + "。");
        } else if (pu.hosting) {
            addDiag(items, "LOW", "IP 属性识别：数据中心机房段",
                    "ip-api 标记为 hosting=true（" + pu.isp + "）。");
        }
        if ("DRIFT".equals(report.egress.consistencyStatus)) {
            addDiag(items, "MED", "国际多源出口 IP 不一致",
                    "检测到的国际出口 IP：" + report.egress.uniqueIntlIps);
        } else if ("SPLIT_CN".equals(report.egress.consistencyStatus)) {
            addDiag(items, "OK", "国内外分流生效",
                    "国际源走海外节点，国内源直连国内 IP。");
        }
        if (report.latency.failCount > 0 || report.latency.avgMs > 1500) {
            addDiag(items, "LOW", "延迟偏高或存在断流",
                    "3 次独立 HTTPS TTFB 平均 " + report.latency.avgMs + "ms，失败 " + report.latency.failCount + " 次。");
        }
        if (report.deviceEnv != null && report.deviceEnv.envMismatch && !report.deviceEnv.mismatchNotes.isEmpty()) {
            addDiag(items, "LOW", "手机端侧环境提醒（纯参考）",
                    String.join("；", report.deviceEnv.mismatchNotes));
        }
        if (report.riskChecksTotal > 0 && report.riskChecksFailed == 0) {
            addDiag(items, "OK", "第三方风控库 " + report.riskChecksPassed + "/" + report.riskChecksTotal + " 全部绿灯",
                    "IPPure、ProxyCheck、Blackbox、StopForumSpam、DNSBL、Google 实测均未命中高风险告警。");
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
