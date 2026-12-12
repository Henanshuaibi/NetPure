import cn.netpure.app.model.ScanModels;
import cn.netpure.app.probe.ProbeParsers;
import cn.netpure.app.scoring.ScoringEngine;
import cn.netpure.app.storage.HistoryCodec;
import cn.netpure.app.storage.ReportFormatter;
import cn.netpure.app.util.MiniJson;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public class NetPureUnitTest {

    private static int passed = 0;

    private static void assertTrue(boolean cond, String msg) {
        if (!cond) {
            throw new AssertionError("ASSERT FAILED: " + msg);
        }
        passed++;
    }

    private static void assertEquals(Object expected, Object actual, String msg) {
        if (expected == null ? actual != null : !expected.equals(actual)) {
            throw new AssertionError("ASSERT FAILED [" + msg + "]: expected=" + expected + ", actual=" + actual);
        }
        passed++;
    }

    private static void testMiniJsonRoundTrip() {
        String sample = "{\"ip\":\"128.22.151.26\",\"ok\":true,\"score\":56.5,\"empty\":null,"
                + "\"msg\":\"日本 \\/ 大阪\\n\\u51c0\\u8109\",\"arr\":[1,\"two\",false,{\"nested\":42}]}";
        Map<String, Object> map = MiniJson.parseObject(sample);
        assertEquals("128.22.151.26", MiniJson.str(map, "ip"), "ip string");
        assertTrue(MiniJson.bool(map, "ok", false), "ok bool");
        assertEquals(56.5, MiniJson.numDouble(map, "score", 0.0), "score double");
        assertEquals("", MiniJson.str(map, "empty"), "null str safe");
        assertEquals("日本 / 大阪\n净脉", MiniJson.str(map, "msg"), "unicode & slash escape");

        List<Object> arr = MiniJson.list(map, "arr");
        assertEquals(4, arr.size(), "array size");
        @SuppressWarnings("unchecked")
        Map<String, Object> nested = (Map<String, Object>) arr.get(3);
        assertEquals(42, MiniJson.numInt(nested, "nested", 0), "nested int");

        Map<String, Object> built = new LinkedHashMap<>();
        built.put("note", "节点\"测试\"\\路径");
        built.put("tags", Arrays.asList("JP", "VPS"));
        String dumped = MiniJson.stringify(built);
        Map<String, Object> reparsed = MiniJson.parseObject(dumped);
        assertEquals("节点\"测试\"\\路径", MiniJson.str(reparsed, "note"), "stringify roundtrip");
        assertEquals(2, MiniJson.list(reparsed, "tags").size(), "tags roundtrip");
    }

    private static void testScanModelsDefaults() {
        ScanModels.ScanReport report = new ScanModels.ScanReport();
        assertTrue(report.egress != null, "egress initialized");
        assertTrue(report.purity != null, "purity initialized");
        assertTrue(report.dns != null, "dns initialized");
        assertTrue(report.latency != null, "latency initialized");
        assertTrue(report.deviceEnv != null, "deviceEnv initialized");
        assertTrue(report.aiServices != null, "aiServices initialized");
        assertEquals(null, report.purityScore, "default purityScore nullable");
    }

    private static void testParsersRealPayloads() {
        String cfTrace = "fl=455f175\nh=1.1.1.1\nip=128.22.151.26\nts=1796984218.000\n"
                + "colo=KIX\nloc=JP\ntls=TLSv1.3\nwarp=off\n";
        ScanModels.EgressSourceResult cf = ProbeParsers.parseCloudflareTrace(cfTrace, "Cloudflare 1.1.1.1", 420);
        assertTrue(cf.success, "cf trace success");
        assertEquals("128.22.151.26", cf.ip, "cf ip");
        assertEquals("JP", cf.countryCode, "cf loc");
        assertEquals("KIX", cf.colo, "cf colo");

        String ipApiIsJson = "{\"ip\":\"128.22.151.26\",\"hostname\":\"h128-22-151-26.ablenetvps.ne.jp\","
                + "\"is_bogon\":false,\"company\":\"K&K Corporation Ltd.\",\"asn\":\"AS17511 OPTAGE Inc.\","
                + "\"city\":\"Amagasaki\",\"region\":\"Hyōgo\",\"country\":\"Japan\"}";
        ScanModels.EgressSourceResult apiIs = ProbeParsers.parseIpApiIs(ipApiIsJson, 500);
        assertTrue(apiIs.success, "ipapi.is success");
        assertEquals("JP", apiIs.countryCode, "ipapi.is country map");
        assertEquals("K&K Corporation Ltd.", apiIs.company, "ipapi.is company");
        assertEquals("h128-22-151-26.ablenetvps.ne.jp", apiIs.hostname, "ipapi.is hostname");

        List<String> kw = ProbeParsers.matchVpsPtrKeywords("h128-22-151-26.ablenetvps.ne.jp");
        assertTrue(kw.contains("ablenet") && kw.contains("vps"), "PTR detects ablenet & vps");
        assertTrue(ProbeParsers.isCompanyAsnMismatch("K&K Corporation Ltd.", "OPTAGE Inc.", "OPTAGE Inc."),
                "company vs asn mismatch detected");
        assertTrue(!ProbeParsers.isCompanyAsnMismatch("OPTAGE Inc.", "AS17511 OPTAGE Inc.", "OPTAGE Inc."),
                "same org not flagged mismatch");
        assertTrue(!ProbeParsers.isCompanyAsnMismatch("K-Opticom Corporation", "OPTAGE Inc.", "OPTAGE Inc."),
                "known K-Opticom alias not flagged");

        assertEquals("26.151.22.128", ProbeParsers.reverseIpv4("128.22.151.26"), "reverse IPv4");
        assertEquals(null, ProbeParsers.reverseIpv4("240e:428::1"), "reverse rejects IPv6");

        String dnsblClean = "{\"Status\":3,\"Question\":[{\"name\":\"26.151.22.128.bl.spamcop.net\",\"type\":1}]}";
        ScanModels.DnsblItem cleanItem = ProbeParsers.parseDohDnsbl(dnsblClean, "bl.spamcop.net", "SpamCop", 120);
        assertEquals("CLEAN", cleanItem.status, "dnsbl NXDOMAIN clean");

        String dnsblHit = "{\"Status\":0,\"Answer\":[{\"name\":\"2.0.0.127.bl.spamcop.net\",\"type\":1,\"data\":\"127.0.0.2\"}]}";
        ScanModels.DnsblItem hitItem = ProbeParsers.parseDohDnsbl(dnsblHit, "bl.spamcop.net", "SpamCop", 120);
        assertEquals("LISTED", hitItem.status, "dnsbl 127.0.0.2 listed");

        String ednsJson = "{\"dns\":{\"geo\":\"China - ASN for TIANJIN Provincial Net of CT\",\"ip\":\"123.151.122.34\"}}";
        ScanModels.DnsResult dns = ProbeParsers.parseEdns(ednsJson, 300);
        assertTrue(dns.ednsOk, "edns ok");
        assertEquals("123.151.122.34", dns.dnsIp, "edns dns ip");
        assertEquals("CN", dns.dnsCountryCode, "edns geo country CN");

        assertTrue(ProbeParsers.isFakeIpAddress("172.19.0.28"), "172.19 Fake-IP detected");
        assertTrue(ProbeParsers.isFakeIpAddress("198.18.0.5"), "198.18 Fake-IP detected");
        assertTrue(!ProbeParsers.isFakeIpAddress("1.1.1.1"), "1.1.1.1 not Fake-IP");
    }

    private static void testEgressDomesticFallbackAndAiClassifiers() {
        List<ScanModels.EgressSourceResult> list = new ArrayList<>();
        ScanModels.EgressSourceResult intlFail = new ScanModels.EgressSourceResult();
        intlFail.sourceName = "Cloudflare 1.1.1.1";
        intlFail.regionGroup = "INTL";
        intlFail.success = false;
        list.add(intlFail);

        String biliJson = "{\"code\":0,\"message\":\"OK\",\"data\":{\"addr\":\"123.151.122.34\",\"country\":\"中国\",\"province\":\"天津\",\"city\":\"天津\",\"isp\":\"电信\"}}";
        ScanModels.EgressSourceResult bili = ProbeParsers.parseBilibiliZone(biliJson, 150);
        list.add(bili);

        ScanModels.EgressResult agg = ProbeParsers.aggregateEgress(list);
        assertEquals("123.151.122.34", agg.primaryIp, "domestic fallback primary IP");
        assertTrue(agg.usedDomesticFallback, "marked usedDomesticFallback");
        assertEquals("CN", agg.countryCode, "fallback country CN");

        ProbeParsers.AiEndpointVerdict geminiDenied = ProbeParsers.classifyAiEndpoint("Gemini", 403,
                "{\"error\":{\"code\":403,\"message\":\"Permission denied on the service.\",\"status\":\"PERMISSION_DENIED\"}}");
        assertTrue(geminiDenied.reachable && !geminiDenied.geoBlocked, "Gemini 403 PERMISSION_DENIED is reachable");

        ProbeParsers.AiEndpointVerdict geminiGeo = ProbeParsers.classifyAiEndpoint("Gemini", 403,
                "{\"error\":{\"code\":403,\"message\":\"User location is not supported for the API use.\"}}");
        assertTrue(geminiGeo.geoBlocked, "Gemini User location not supported is geo-blocked");

        ProbeParsers.AiEndpointVerdict openai401 = ProbeParsers.classifyAiEndpoint("GPT", 401,
                "{\"error\":{\"message\":\"Missing bearer authentication in header\"}}");
        assertTrue(openai401.reachable && !openai401.geoBlocked, "OpenAI 401 is reachable");

        ProbeParsers.AiEndpointVerdict openaiGeo = ProbeParsers.classifyAiEndpoint("GPT", 403,
                "{\"error\":{\"code\":\"unsupported_country_region_territory\"}}");
        assertTrue(openaiGeo.geoBlocked, "OpenAI unsupported_country is geo-blocked");

        ProbeParsers.AiEndpointVerdict claude405 = ProbeParsers.classifyAiEndpoint("Claude", 405,
                "{\"type\":\"error\",\"error\":{\"type\":\"invalid_request_error\",\"message\":\"Method Not Allowed\"}}");
        assertTrue(claude405.reachable && !claude405.geoBlocked, "Claude 405 is reachable");
    }

    private static ScanModels.ScanReport buildSampleDisguisedOsakaReport() {
        ScanModels.ScanReport r = new ScanModels.ScanReport();
        r.id = "scan-1";
        r.timestampMs = 1797000000000L;
        r.nodeNote = "测试大阪节点";

        r.egress.primaryIp = "128.22.151.26";
        r.egress.primaryIpType = "IPv4";
        r.egress.countryCode = "JP";
        r.egress.countryName = "Japan";
        r.egress.region = "Osaka";
        r.egress.city = "Osaka";
        r.egress.asn = "AS17511 OPTAGE Inc.";
        r.egress.company = "K&K Corporation Ltd.";
        r.egress.hostname = "h128-22-151-26.ablenetvps.ne.jp";
        r.egress.colo = "KIX";
        r.egress.consistencyStatus = "UNIFIED";
        r.egress.consistencyLabel = "全局统一出口";

        r.purity.targetIp = "128.22.151.26";
        r.purity.ipApiOk = true;
        r.purity.hasAnyCoreEvidence = true;
        r.purity.hosting = false;
        r.purity.proxy = false;
        r.purity.isp = "OPTAGE Inc.";
        r.purity.org = "OPTAGE Inc.";
        r.purity.asn = "AS17511 OPTAGE Inc.";
        r.purity.ptrHostname = "h128-22-151-26.ablenetvps.ne.jp";
        r.purity.matchedPtrKeywords.addAll(ProbeParsers.matchVpsPtrKeywords(r.purity.ptrHostname));
        r.purity.companyName = "K&K Corporation Ltd.";
        r.purity.companyAsnMismatch = true;
        r.purity.dnsblChecked = 5;
        r.purity.dnsblHits = 0;

        r.dns.ednsOk = true;
        r.dns.dnsIp = "123.151.122.34";
        r.dns.dnsGeo = "China - ASN for TIANJIN Provincial Net of CT";
        r.dns.dnsCountryCode = "CN";
        r.dns.fakeIpDetected = true;
        r.dns.fakeIpSample = "172.19.0.28";
        r.dns.leakStatus = "LEAK";
        r.dns.leakLabel = "检测到 DNS 泄漏";

        r.latency.totalCount = 3;
        r.latency.minMs = 1400;
        r.latency.avgMs = 1620;
        r.latency.maxMs = 1900;
        r.latency.jitterMs = 500;
        r.latency.colo = "KIX";

        r.deviceEnv.vpnActive = true;
        r.deviceEnv.timezoneId = "Asia/Shanghai";
        r.deviceEnv.localeTag = "zh-CN";
        r.deviceEnv.simCountryIso = "cn";
        r.deviceEnv.envMismatch = true;
        r.deviceEnv.mismatchNotes.add("时区 Asia/Shanghai 与出口 JP 不一致");
        ScanModels.LocalIpv6Info v6 = new ScanModels.LocalIpv6Info();
        v6.ifaceName = "rmnet_data7";
        v6.address = "240e:428:542a:60fd:c8a4:c6ff:fe3e:67c0";
        v6.resolvedLocation = "中国 天津市 中国电信";
        v6.resolvedCountryCode = "CN";
        r.deviceEnv.localIpv6List.add(v6);

        ScanModels.AiServiceResult claude = new ScanModels.AiServiceResult();
        claude.serviceName = "Claude";
        claude.webReachable = true;
        claude.webHttpCode = 200;
        claude.apiReachable = true;
        claude.apiHttpCode = 405;
        claude.traceIp = "128.22.151.26";
        claude.traceLoc = "JP";
        claude.traceColo = "KIX";
        r.aiServices.add(claude);

        ScanModels.AiServiceResult gpt = new ScanModels.AiServiceResult();
        gpt.serviceName = "GPT";
        gpt.webReachable = true;
        gpt.webHttpCode = 200;
        gpt.apiReachable = true;
        gpt.apiHttpCode = 401;
        gpt.traceIp = "128.22.151.26";
        gpt.traceLoc = "JP";
        gpt.traceColo = "KIX";
        r.aiServices.add(gpt);

        ScanModels.AiServiceResult gemini = new ScanModels.AiServiceResult();
        gemini.serviceName = "Gemini";
        gemini.webReachable = true;
        gemini.webHttpCode = 200;
        gemini.apiReachable = true;
        gemini.apiHttpCode = 403;
        r.aiServices.add(gemini);

        return r;
    }

    private static void testScoringDegradationAndAiSplitRouting() {
        // 1. Clean self-hosted VPS (e.g. ABLENET on OPTAGE) vs heavily-shared airport
        ScanModels.ScanReport cleanVps = buildSampleDisguisedOsakaReport();
        cleanVps.dns.leakStatus = "CLEAN";
        cleanVps.dns.leakLabel = "DNS 归属一致（无泄漏）";
        cleanVps.latency.avgMs = 540;
        cleanVps.purity.ippureOk = true;
        cleanVps.purity.ippureFraudScore = 3;
        cleanVps.purity.ippureResidential = true;
        cleanVps.purity.proxyCheckOk = true;
        cleanVps.purity.proxyCheckProxy = false;
        cleanVps.purity.proxyCheckType = "Business";
        cleanVps.purity.proxyCheckRisk = 0;
        cleanVps.purity.blackboxOk = true;
        cleanVps.purity.blackboxFlagged = false;
        cleanVps.purity.sfsOk = true;
        cleanVps.purity.sfsAppears = false;
        cleanVps.purity.googleCheckOk = true;
        cleanVps.purity.googleBlocked = false;

        // Verify local phone timezone/SIM mismatch causes ZERO score deduction
        cleanVps.deviceEnv.envMismatch = true;
        ScoringEngine.evaluate(cleanVps);
        int scoreWithEnvMismatch = cleanVps.purityScore;
        int claudeWithMismatch = cleanVps.aiServices.get(0).score;

        cleanVps.deviceEnv.envMismatch = false;
        ScoringEngine.evaluate(cleanVps);
        assertEquals(cleanVps.purityScore, scoreWithEnvMismatch, "timezone/SIM mismatch must deduct 0 points from purity");
        assertEquals(cleanVps.aiServices.get(0).score, claudeWithMismatch, "timezone/SIM mismatch must deduct 0 points from AI score");
        assertTrue(cleanVps.purityScore >= 80 && cleanVps.purityScore <= 88,
                "clean dedicated VPS sits realistically in 80-88 band: " + cleanVps.purityScore);
        assertEquals("LOW", cleanVps.sharedRiskLevel, "clean dedicated VPS has LOW shared risk");
        assertTrue(cleanVps.nodeArchetype.contains("独享优质 VPS"), "archetype recognizes clean dedicated VPS");

        // Native clean residential ISP sits above dedicated VPS (92-100)
        ScanModels.ScanReport nativeRes = buildSampleDisguisedOsakaReport();
        nativeRes.dns.leakStatus = "CLEAN";
        nativeRes.latency.avgMs = 220;
        nativeRes.purity.hosting = false;
        nativeRes.purity.matchedPtrKeywords.clear();
        nativeRes.purity.companyAsnMismatch = false;
        nativeRes.purity.ippureOk = true;
        nativeRes.purity.ippureFraudScore = 0;
        nativeRes.purity.ippureResidential = true;
        nativeRes.purity.proxyCheckOk = true;
        nativeRes.purity.proxyCheckProxy = false;
        nativeRes.purity.proxyCheckRisk = 0;
        ScoringEngine.evaluate(nativeRes);
        assertTrue(nativeRes.purityScore >= 95 && nativeRes.purityScore > cleanVps.purityScore,
                "native residential (" + nativeRes.purityScore + ") ranks clearly above dedicated VPS (" + cleanVps.purityScore + ")");

        // 2. Heavily shared airport node must score far lower than clean dedicated VPS
        ScanModels.ScanReport sharedAirport = buildSampleDisguisedOsakaReport();
        sharedAirport.dns.leakStatus = "CLEAN";
        sharedAirport.latency.avgMs = 300;
        sharedAirport.purity.hosting = true;
        sharedAirport.purity.matchedPtrKeywords.clear();
        sharedAirport.purity.companyAsnMismatch = false;
        sharedAirport.purity.ippureOk = true;
        sharedAirport.purity.ippureFraudScore = 68;
        sharedAirport.purity.ippureResidential = false;
        sharedAirport.purity.proxyCheckOk = true;
        sharedAirport.purity.proxyCheckProxy = true;
        sharedAirport.purity.proxyCheckType = "VPN";
        sharedAirport.purity.proxyCheckRisk = 75;
        sharedAirport.purity.proxyCheckDevicesSubnet = 80;
        sharedAirport.purity.blackboxOk = true;
        sharedAirport.purity.blackboxFlagged = true;
        sharedAirport.purity.googleCheckOk = true;
        sharedAirport.purity.googleBlocked = true;
        sharedAirport.purity.googleStatusNote = "触发 Google 风控拦截（HTTP 429）";
        ScoringEngine.evaluate(sharedAirport);
        assertTrue(sharedAirport.purityScore <= 30, "heavily shared airport scores low (<=30): " + sharedAirport.purityScore);
        assertEquals("HIGH", sharedAirport.sharedRiskLevel, "shared airport has HIGH shared risk");
        assertTrue(cleanVps.purityScore - sharedAirport.purityScore >= 60, "clear gap between dedicated VPS and shared airport");

        // 3. New anti-abuse parsers unit check
        ScanModels.PurityResult pTest = new ScanModels.PurityResult();
        ProbeParsers.parseIpPure("{\"ip\":\"128.22.151.26\",\"fraudScore\":3,\"isResidential\":true,\"isBroadcast\":false}", pTest);
        assertTrue(pTest.ippureOk && pTest.ippureFraudScore == 3 && pTest.ippureResidential, "parseIpPure");
        ProbeParsers.parseProxyCheck("{\"status\":\"ok\",\"185.220.101.1\":{\"proxy\":\"yes\",\"type\":\"TOR\",\"risk\":100,\"devices\":{\"address\":1,\"subnet\":152}}}", "185.220.101.1", pTest);
        assertTrue(pTest.proxyCheckOk && pTest.proxyCheckProxy && pTest.proxyCheckRisk == 100 && pTest.proxyCheckDevicesSubnet == 152, "parseProxyCheck");
        ProbeParsers.parseBlackbox("Y\n", pTest);
        assertTrue(pTest.blackboxOk && pTest.blackboxFlagged, "parseBlackbox Y");
        ProbeParsers.parseStopForumSpam("{\"success\":1,\"ip\":{\"appears\":1,\"frequency\":84}}", pTest);
        assertTrue(pTest.sfsOk && pTest.sfsAppears && pTest.sfsFrequency == 84, "parseStopForumSpam");
        ProbeParsers.classifyGoogleSearchRisk(302, "https://www.google.com/sorry/index?continue=...", "", pTest);
        assertTrue(pTest.googleCheckOk && pTest.googleBlocked, "classifyGoogleSearchRisk sorry redirect");

        // Review Focus #2: Primary exit HK + Claude split-routed to clean US IP
        ScanModels.ScanReport split = new ScanModels.ScanReport();
        split.egress.primaryIp = "1.2.3.4";
        split.egress.primaryIpType = "IPv4";
        split.egress.countryCode = "HK";
        split.purity.targetIp = "1.2.3.4";
        split.purity.hasAnyCoreEvidence = true;
        split.purity.dnsblChecked = 5;
        split.dns.leakStatus = "CLEAN";
        split.latency.totalCount = 3;
        split.latency.avgMs = 180;

        ScanModels.AiServiceResult claudeSplit = new ScanModels.AiServiceResult();
        claudeSplit.serviceName = "Claude";
        claudeSplit.webReachable = true;
        claudeSplit.webHttpCode = 200;
        claudeSplit.apiReachable = true;
        claudeSplit.apiHttpCode = 405;
        claudeSplit.traceIp = "23.45.67.89";
        claudeSplit.traceLoc = "US";
        claudeSplit.splitPurity = new ScanModels.PurityResult();
        claudeSplit.splitPurity.targetIp = "23.45.67.89";
        claudeSplit.splitPurity.hasAnyCoreEvidence = true;
        claudeSplit.splitPurity.dnsblChecked = 5;
        split.aiServices.add(claudeSplit);

        ScoringEngine.evaluate(split);
        assertTrue(claudeSplit.isSplitRouted, "Claude marked split routed");
        assertTrue(claudeSplit.score >= 85, "Split-routed clean US Claude not blocked by HK main exit: " + claudeSplit.score);

        // Review Focus #3: Core PurityProbe all failed -> null score ("--")
        ScanModels.ScanReport noEvidence = new ScanModels.ScanReport();
        noEvidence.egress.primaryIp = "9.9.9.9";
        noEvidence.egress.primaryIpType = "IPv4";
        noEvidence.purity.targetIp = "9.9.9.9";
        noEvidence.purity.hasAnyCoreEvidence = false;
        ScoringEngine.evaluate(noEvidence);
        assertEquals(null, noEvidence.purityScore, "no core purity evidence yields null score");
        assertEquals("数据不足", noEvidence.purityGrade, "no evidence grade");

        // Review Focus #4: IPv6-only egress capped at 85
        ScanModels.ScanReport v6Only = new ScanModels.ScanReport();
        v6Only.egress.primaryIp = "2001:db8::1";
        v6Only.egress.primaryIpType = "IPv6";
        v6Only.egress.countryCode = "JP";
        v6Only.purity.targetIp = "2001:db8::1";
        v6Only.purity.skippedIpv6Only = true;
        v6Only.latency.totalCount = 3;
        v6Only.latency.avgMs = 150;
        ScoringEngine.evaluate(v6Only);
        assertTrue(v6Only.purityScore != null && v6Only.purityScore <= 85, "IPv6-only score capped at 85");
        assertTrue(v6Only.purityGrade.contains("IPv6"), "IPv6-only grade marked");
    }

    private static void testHistoryCodecAndReportMasking() {
        ScanModels.ScanReport r = buildSampleDisguisedOsakaReport();
        ScoringEngine.evaluate(r);

        List<ScanModels.ScanReport> list = Arrays.asList(r);
        String json = HistoryCodec.toJson(list);
        List<ScanModels.ScanReport> decoded = HistoryCodec.fromJson(json);
        assertEquals(1, decoded.size(), "history decoded count");
        ScanModels.ScanReport d = decoded.get(0);
        assertEquals("测试大阪节点", d.nodeNote, "nodeNote preserved");
        assertEquals("128.22.151.26", d.egress.primaryIp, "egress primaryIp preserved");
        assertEquals(r.purityScore, d.purityScore, "purityScore preserved");
        assertEquals(3, d.aiServices.size(), "aiServices preserved");
        assertEquals("240e:428:542a:60fd:c8a4:c6ff:fe3e:67c0", d.deviceEnv.localIpv6List.get(0).address, "local IPv6 preserved");

        String masked = ReportFormatter.formatReport(r, true);
        assertTrue(!masked.contains("128.22.151.26"), "masked report hides full IPv4");
        assertTrue(masked.contains("128.22.*.*"), "masked report shows masked IPv4");
        assertTrue(!masked.contains("c8a4:c6ff:fe3e:67c0"), "masked report hides local IPv6 suffix");

        String full = ReportFormatter.formatReport(r, false);
        assertTrue(full.contains("128.22.151.26"), "full report contains exact IPv4");
        assertTrue(full.contains("240e:428:542a:60fd:c8a4:c6ff:fe3e:67c0"), "full report contains exact local IPv6");
    }

    public static void main(String[] args) {
        testMiniJsonRoundTrip();
        testScanModelsDefaults();
        testParsersRealPayloads();
        testEgressDomesticFallbackAndAiClassifiers();
        testScoringDegradationAndAiSplitRouting();
        testHistoryCodecAndReportMasking();
        System.out.println("ALL TESTS PASSED (" + passed + " assertions)");
    }
}
