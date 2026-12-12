package cn.netpure.app.scoring;

import cn.netpure.app.model.ScanModels;

import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Deterministic, pure-network IP purity & AI compatibility scoring engine (v1.1.0).
 * Local phone timezone/locale/SIM are NEVER deducted from network IP purity scores.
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
        report.completenessPercent = computeCompleteness(report);

        ScanModels.EgressResult eg = report.egress;
        ScanModels.PurityResult pu = report.purity;

        boolean missingPrimary = report.offline || eg.primaryIp.isEmpty();
        boolean missingCorePurity = (pu == null) || (!pu.skippedIpv6Only && !pu.hasAnyCoreEvidence);

        if (missingPrimary || missingCorePurity) {
            report.purityScore = null;
            report.purityGrade = missingPrimary ? "无法连接" : "数据不足";
            report.nodeArchetype = missingPrimary ? "无公网出口" : "核心风控库不可达";
            report.sharedRiskLevel = "UNKNOWN";
            report.sharedRiskEvidence.add(missingPrimary ? "未获取到公网出口 IP，跳过风控评级" : "核心风控库均不可达，无法可靠评分");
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

    private static boolean isProxyTypeFlagged(String type) {
        if (type == null || type.isEmpty()) return false;
        String low = type.toLowerCase(Locale.US);
        return low.contains("vpn") || low.contains("tor") || low.contains("proxy") || low.contains("compromised");
    }

    private static void scorePurity(ScanModels.ScanReport report, ScanModels.EgressResult eg, ScanModels.PurityResult pu) {
        int maxCap = pu.skippedIpv6Only ? 85 : 100;
        int abusePenalty = 0;

        if (pu.skippedIpv6Only) {
            report.scoreDeductions.add("仅 IPv6 出口：跳过 IPv4 黑名单维度，总分上限 85");
        }

        // === A. Real Web Anti-Abuse, Fraud Score & Shared Proxy Risk (Core weight, cap -68) ===
        if (pu.ippureOk && pu.ippureFraudScore >= 0) {
            if (pu.ippureFraudScore >= 75) {
                abusePenalty += 28;
                report.scoreDeductions.add("IPPure 欺诈分极高：" + pu.ippureFraudScore + "/100（-28）");
                report.sharedRiskEvidence.add("IPPure fraudScore=" + pu.ippureFraudScore + "（极高风险/高度滥用）");
            } else if (pu.ippureFraudScore >= 50) {
                abusePenalty += 20;
                report.scoreDeductions.add("IPPure 欺诈分偏高：" + pu.ippureFraudScore + "/100（-20）");
                report.sharedRiskEvidence.add("IPPure fraudScore=" + pu.ippureFraudScore + "（高风险）");
            } else if (pu.ippureFraudScore >= 30) {
                abusePenalty += 12;
                report.scoreDeductions.add("IPPure 欺诈分中等：" + pu.ippureFraudScore + "/100（-12）");
                report.sharedRiskEvidence.add("IPPure fraudScore=" + pu.ippureFraudScore + "（中度风险）");
            } else if (pu.ippureFraudScore >= 15) {
                abusePenalty += 5;
                report.scoreDeductions.add("IPPure 欺诈分轻度偏高：" + pu.ippureFraudScore + "/100（-5）");
                report.sharedRiskEvidence.add("IPPure fraudScore=" + pu.ippureFraudScore + "（轻度风险）");
            } else {
                report.sharedRiskEvidence.add("IPPure 欺诈分 " + pu.ippureFraudScore + "/100（纯净）");
            }
        }

        boolean proxyFlaggedByPc = pu.proxyCheckOk && (pu.proxyCheckProxy || isProxyTypeFlagged(pu.proxyCheckType));
        if (pu.proxyCheckOk) {
            if (proxyFlaggedByPc) {
                abusePenalty += 22;
                report.scoreDeductions.add("ProxyCheck 识别为代理/VPN（type=" + pu.proxyCheckType + "，-22）");
                report.sharedRiskEvidence.add("ProxyCheck 命中代理库（" + pu.proxyCheckType + ", risk=" + pu.proxyCheckRisk + "）");
            }
            if (pu.proxyCheckRisk >= 66) {
                abusePenalty += 12;
                report.scoreDeductions.add("ProxyCheck 风险分极高：" + pu.proxyCheckRisk + "/100（-12）");
            } else if (pu.proxyCheckRisk >= 33) {
                abusePenalty += 6;
                report.scoreDeductions.add("ProxyCheck 风险分偏高：" + pu.proxyCheckRisk + "/100（-6）");
            }
            if (pu.proxyCheckDevicesIp >= 3 || pu.proxyCheckDevicesSubnet >= 20) {
                abusePenalty += 8;
                report.scoreDeductions.add("ProxyCheck 观测到高并发共享设备（同IP:" + pu.proxyCheckDevicesIp
                        + " / 同段:" + pu.proxyCheckDevicesSubnet + "，-8）");
                report.sharedRiskEvidence.add("同IP/同段观测到多人共享代理设备（" + pu.proxyCheckDevicesIp + "/" + pu.proxyCheckDevicesSubnet + "）");
            } else if (!proxyFlaggedByPc && pu.proxyCheckRisk >= 0 && pu.proxyCheckRisk < 20) {
                report.sharedRiskEvidence.add("ProxyCheck 干净（proxy=no, risk=" + pu.proxyCheckRisk + "）");
            }
        }

        if (pu.blackboxOk) {
            if (pu.blackboxFlagged) {
                abusePenalty += 14;
                report.scoreDeductions.add("IPInfo Blackbox 标记为公开代理/滥用出口（-14）");
                report.sharedRiskEvidence.add("Blackbox 代理/滥用库命中（Y）");
            } else {
                report.sharedRiskEvidence.add("Blackbox 未命中（N）");
            }
        }

        if (pu.sfsOk && pu.sfsAppears) {
            int sfsPen = pu.sfsFrequency >= 10 ? 14 : 7;
            abusePenalty += sfsPen;
            report.scoreDeductions.add("StopForumSpam 垃圾滥用库命中（频次 " + pu.sfsFrequency + "，-" + sfsPen + "）");
            report.sharedRiskEvidence.add("StopForumSpam 命中（频次 " + pu.sfsFrequency + "）");
        }

        if (pu.googleCheckOk) {
            if (pu.googleBlocked) {
                abusePenalty += 18;
                report.scoreDeductions.add(pu.googleStatusNote + "（典型高共享节点特征，-18）");
                report.sharedRiskEvidence.add("Google Search 实时触发 429 / 人机验证（高并发共享）");
            } else {
                report.sharedRiskEvidence.add("Google Search 实时放行（无 429/验证码）");
            }
        }

        if (pu.dnsblHits > 0) {
            int pen = Math.min(30, pu.dnsblHits * 12);
            abusePenalty += pen;
            report.scoreDeductions.add("公开 DNSBL 黑名单命中 " + pu.dnsblHits + " 条（-" + pen + "）");
            report.sharedRiskEvidence.add("DNSBL 黑名单命中 " + pu.dnsblHits + "/" + Math.max(1, pu.dnsblChecked) + " 条");
        } else if (pu.dnsblChecked > 0) {
            report.sharedRiskEvidence.add("DNSBL 邮件黑名单 0/" + pu.dnsblChecked + " 命中");
        }

        if (pu.proxy && !proxyFlaggedByPc) {
            abusePenalty += 16;
            report.scoreDeductions.add("ip-api 标记为 Proxy/代理节点（-16）");
            report.sharedRiskEvidence.add("ip-api proxy=true");
        }

        boolean warp = "on".equalsIgnoreCase(eg.warp) || "plus".equalsIgnoreCase(eg.warp);
        if (warp) {
            abusePenalty += 12;
            report.scoreDeductions.add("检测到 Cloudflare WARP 共享出口（-12）");
            report.sharedRiskEvidence.add("Cloudflare WARP 公共出口（高并发共享）");
        }

        int cappedAbusePenalty = Math.min(68, abusePenalty);
        int score = maxCap - cappedAbusePenalty;

        // === B. Static IP Type & Route Quality (Separates native residential 92-100 from clean VPS 76-86) ===
        boolean hasVpsClues = !pu.matchedPtrKeywords.isEmpty() || pu.companyAsnMismatch;
        if (pu.hosting && !pu.ippureResidential) {
            score -= 20;
            report.scoreDeductions.add("标准数据中心/机房段 IP（非家庭宽带，-20）");
        } else if (hasVpsClues) {
            score -= 14;
            String why = !pu.matchedPtrKeywords.isEmpty()
                    ? ("PTR 含机房词 " + pu.matchedPtrKeywords)
                    : ("租用公司 " + pu.companyName + " 与 ASN 不同");
            report.scoreDeductions.add("租用 ISP 段的 VPS（" + why + "，非真家宽 -14）");
        }

        if (pu.ippureBroadcast || eg.geoConflict) {
            score -= 8;
            report.scoreDeductions.add("检测到广播 IP 或多库国家归属冲突（-8）");
        }

        if ("LEAK".equals(report.dns.leakStatus)) {
            score -= 12;
            report.scoreDeductions.add("检测到跨区 DNS 泄漏：" + report.dns.dnsIp + "（-12）");
        }

        boolean drift = "DRIFT".equals(eg.consistencyStatus);
        if (drift) {
            score -= 10;
            report.scoreDeductions.add("多源检测出现出口 IP 漂移 / 负载均衡（-10）");
            report.sharedRiskEvidence.add("出口 IP 不一致（存在节点漂移/中转）");
        }

        if (report.latency.totalCount > 0) {
            if (report.latency.failCount > 0) {
                score -= 8;
                report.scoreDeductions.add("HTTPS 测速出现断流/失败 " + report.latency.failCount + "/" + report.latency.totalCount + " 次（-8）");
            }
            if (report.latency.avgMs > 1500) {
                score -= 5;
                report.scoreDeductions.add("平均 HTTPS 延迟偏高（" + report.latency.avgMs + "ms，-5）");
            } else if (report.latency.avgMs > 800) {
                score -= 2;
                report.scoreDeductions.add("平均 HTTPS 延迟一般（" + report.latency.avgMs + "ms，-2）");
            }
        }

        // NOTE: Local device timezone/locale/SIM are intentionally NOT deducted from network IP purity!
        score = Math.max(0, Math.min(maxCap, score));
        report.purityScore = score;

        if (score >= 85) {
            report.purityGrade = pu.skippedIpv6Only ? "高纯净·IPv6简化" : "高纯净";
        } else if (score >= 65) {
            report.purityGrade = pu.skippedIpv6Only ? "良好·IPv6简化" : "良好";
        } else if (score >= 45) {
            report.purityGrade = pu.skippedIpv6Only ? "一般·IPv6简化" : "一般（有瑕疵/轻度共享）";
        } else {
            report.purityGrade = pu.skippedIpv6Only ? "较差·IPv6简化" : "较差（高风险/高度共享）";
        }

        // Shared / Abuse risk level based strictly on real abuse/shared signals
        boolean highAbuse = pu.dnsblHits >= 1
                || proxyFlaggedByPc
                || pu.blackboxFlagged
                || pu.googleBlocked
                || pu.ippureFraudScore >= 50
                || pu.proxyCheckRisk >= 66
                || (pu.sfsAppears && pu.sfsFrequency >= 5)
                || pu.proxy
                || warp
                || pu.proxyCheckDevicesIp >= 3
                || pu.proxyCheckDevicesSubnet >= 20;

        boolean medAbuse = pu.ippureFraudScore >= 20
                || pu.proxyCheckRisk >= 25
                || pu.sfsAppears
                || drift
                || (pu.hosting && !pu.ippureResidential);

        if (highAbuse) {
            report.sharedRiskLevel = "HIGH";
        } else if (medAbuse) {
            report.sharedRiskLevel = "MED";
        } else {
            report.sharedRiskLevel = "LOW";
        }

        // Honest, accurate Node Archetype
        if (pu.skippedIpv6Only) {
            report.nodeArchetype = "纯 IPv6 出口";
        } else if (highAbuse) {
            report.nodeArchetype = "高风险共享 / 代理节点";
        } else if (!pu.hosting && hasVpsClues) {
            report.nodeArchetype = "LOW".equals(report.sharedRiskLevel)
                    ? "独享优质 VPS（租用 ISP 段）"
                    : "伪装家宽 VPS（轻中风险）";
        } else if (pu.hosting) {
            report.nodeArchetype = "LOW".equals(report.sharedRiskLevel)
                    ? "干净机房 VPS"
                    : "数据中心 / 机房节点";
        } else if (pu.mobile) {
            report.nodeArchetype = "疑似移动蜂窝原生";
        } else {
            report.nodeArchetype = "疑似原生家宽 / ISP";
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

            int basePenalty = computeBaseNetworkPenalty(report, refPurity);
            double mult = "Claude".equalsIgnoreCase(name) ? 1.25 : ("GPT".equalsIgnoreCase(name) ? 1.0 : 0.75);
            int score = 100 - (int) Math.round(basePenalty * mult);

            if (refPurity != null && refPurity.skippedIpv6Only) {
                score = Math.min(score, 85);
            }
            if (report.purityScore == null && refPurity == report.purity) {
                score = Math.min(score, 68);
                ai.reasons.add("核心风控库数据不足，评分保守封顶");
            }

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
                int latPen = "Claude".equalsIgnoreCase(name) ? 6 : 4;
                score -= latPen;
                ai.reasons.add("高延迟 (" + report.latency.avgMs + "ms) 易影响流式响应");
            }

            if (refPurity != null) {
                if (refPurity.ippureOk && refPurity.ippureFraudScore >= 30) {
                    ai.reasons.add("IPPure 欺诈分偏高（" + refPurity.ippureFraudScore + "/100）");
                }
                if (refPurity.proxyCheckOk && (refPurity.proxyCheckProxy || refPurity.proxyCheckRisk >= 50)) {
                    ai.reasons.add("ProxyCheck 风险预警（proxy=" + refPurity.proxyCheckProxy + ", risk=" + refPurity.proxyCheckRisk + "）");
                }
                if (refPurity.googleBlocked) {
                    ai.reasons.add("出口已触发 Google 429/验证码，表明高并发共享严重");
                }
                if (refPurity.dnsblHits > 0) {
                    ai.reasons.add("IP 命中 " + refPurity.dnsblHits + " 条公开黑名单");
                }
                if (refPurity.hosting && !refPurity.ippureResidential) {
                    ai.reasons.add("数据中心机房 IP（严风控场景略逊于原生住宅）");
                } else if (!refPurity.matchedPtrKeywords.isEmpty() || refPurity.companyAsnMismatch) {
                    ai.reasons.add("租用 ISP 段的独享 VPS（风控干净但 PTR 可看出非家用宽带）");
                }
            }
            if ("LEAK".equals(report.dns.leakStatus)) {
                ai.reasons.add("存在跨区 DNS 泄漏，建议开启远程 DNS 接管");
            }
            // Informational note only (zero score deduction!)
            if ("Claude".equalsIgnoreCase(name) && report.deviceEnv != null && report.deviceEnv.envMismatch) {
                ai.reasons.add("提示（不扣分）：手机原生 App 会读取系统时区/SIM，当前与出口国家不同");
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

    private static int computeBaseNetworkPenalty(ScanModels.ScanReport report, ScanModels.PurityResult pu) {
        int abuse = 0;
        int staticPen = 0;
        if (pu != null && pu.hasAnyCoreEvidence) {
            if (pu.ippureOk && pu.ippureFraudScore >= 0) {
                if (pu.ippureFraudScore >= 75) abuse += 28;
                else if (pu.ippureFraudScore >= 50) abuse += 20;
                else if (pu.ippureFraudScore >= 30) abuse += 12;
                else if (pu.ippureFraudScore >= 15) abuse += 5;
            }
            boolean pcFlag = pu.proxyCheckOk && (pu.proxyCheckProxy || isProxyTypeFlagged(pu.proxyCheckType));
            if (pcFlag) abuse += 22;
            if (pu.proxyCheckRisk >= 66) abuse += 12;
            else if (pu.proxyCheckRisk >= 33) abuse += 6;
            if (pu.proxyCheckDevicesIp >= 3 || pu.proxyCheckDevicesSubnet >= 20) abuse += 8;
            if (pu.blackboxFlagged) abuse += 14;
            if (pu.sfsAppears) abuse += (pu.sfsFrequency >= 10 ? 14 : 7);
            if (pu.googleBlocked) abuse += 18;
            abuse += Math.min(30, pu.dnsblHits * 12);
            if (pu.proxy && !pcFlag) abuse += 16;

            boolean hasVpsClues = !pu.matchedPtrKeywords.isEmpty() || pu.companyAsnMismatch;
            if (pu.hosting && !pu.ippureResidential) staticPen += 20;
            else if (hasVpsClues) staticPen += 14;
            if (pu.ippureBroadcast) staticPen += 8;
        }
        if ("on".equalsIgnoreCase(report.egress.warp) || "plus".equalsIgnoreCase(report.egress.warp)) abuse += 12;
        if ("LEAK".equals(report.dns.leakStatus)) staticPen += 12;
        if ("DRIFT".equals(report.egress.consistencyStatus)) staticPen += 10;
        if (report.egress.geoConflict && (pu == null || !pu.ippureBroadcast)) staticPen += 8;
        return Math.min(68, abuse) + staticPen;
    }

    private static void buildDiagnosis(ScanModels.ScanReport report) {
        List<ScanModels.DiagnosisItem> items = report.diagnosisItems;
        if (report.offline || report.egress.primaryIp.isEmpty()) {
            addDiag(items, "HIGH", "无有效公网出口", "所有出口探测源均未连接成功，请检查网络或代理状态。");
            return;
        }
        ScanModels.PurityResult pu = report.purity;
        if (pu.googleBlocked) {
            addDiag(items, "HIGH", "Google 实时风控拦截（典型万人骑共享节点）",
                    pu.googleStatusNote + "，说明同 IP 并发请求极高或已有大量风控记录。");
        }
        if ((pu.ippureOk && pu.ippureFraudScore >= 50) || (pu.proxyCheckOk && (pu.proxyCheckProxy || pu.proxyCheckRisk >= 66)) || pu.blackboxFlagged) {
            addDiag(items, "HIGH", "多风控库识别为高风险 / 共享代理 IP",
                    "IPPure 欺诈分=" + pu.ippureFraudScore + "，ProxyCheck proxy=" + pu.proxyCheckProxy
                            + " (risk=" + pu.proxyCheckRisk + ")，Blackbox=" + (pu.blackboxFlagged ? "Y" : "N") + "。");
        }
        if ("LEAK".equals(report.dns.leakStatus)) {
            addDiag(items, "HIGH", "检测到 DNS 跨区泄漏",
                    "当前 DNS 出口为 " + report.dns.dnsIp + "（" + report.dns.dnsGeo + "），与代理出口 "
                            + report.egress.countryCode + " 不一致，建议开启远程 DNS / DoH 接管。");
        }
        if (pu.dnsblHits > 0) {
            addDiag(items, "HIGH", "出口 IP 已被公开黑名单收录",
                    "命中 " + pu.dnsblHits + " 条 DNSBL，历史存在滥用或高并发共享。");
        }
        if (!pu.hosting && (!pu.matchedPtrKeywords.isEmpty() || pu.companyAsnMismatch)) {
            if ("LOW".equals(report.sharedRiskLevel)) {
                addDiag(items, "OK", "高质量独享 VPS（挂在 ISP 段下）",
                        "虽然 PTR (" + pu.ptrHostname + ") 暴露了 VPS 属性，但各大风控/欺诈库和 Google 均评为极低风险，明显干净于普通共享机场。");
            } else {
                addDiag(items, "MED", "租用 ISP 段的 VPS（存在轻中度风控记录）",
                        "PTR (" + pu.ptrHostname + ") 或租用公司 (" + pu.companyName + ") 偏离 ASN，且存在一定共享/滥用信号。");
            }
        }
        if ("DRIFT".equals(report.egress.consistencyStatus)) {
            addDiag(items, "MED", "多源出口 IP 漂移",
                    "多个国际检测接口返回不同出口 IP，说明背后存在多出口负载均衡或动态转发。");
        } else if ("SPLIT_CN".equals(report.egress.consistencyStatus)) {
            addDiag(items, "OK", "国内外分流规则生效",
                    "国际接口走海外节点，国内接口直连国内 IP，分流配置正常。");
        }
        if (report.latency.failCount > 0 || report.latency.avgMs > 1500) {
            addDiag(items, "LOW", "隧道延迟偏高或存在断流",
                    "3 次独立 HTTPS 探测平均 " + report.latency.avgMs + "ms（失败 " + report.latency.failCount + " 次）。");
        }
        if (report.deviceEnv != null && report.deviceEnv.envMismatch && !report.deviceEnv.mismatchNotes.isEmpty()) {
            addDiag(items, "LOW", "端侧环境参考提醒（不扣网络分）",
                    String.join("；", report.deviceEnv.mismatchNotes) + "。该项不影响网络纯净度评分，仅提示原生 App 可能会读取本地系统区域。");
        }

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
            addDiag(items, "OK", "网络节点纯净健康", "未发现黑名单、欺诈高分、Google 拦截或 DNS 泄漏。");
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
