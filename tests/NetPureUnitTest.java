import cn.netpure.app.model.ScanModels;
import cn.netpure.app.probe.ProbeParsers;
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

    public static void main(String[] args) {
        testMiniJsonRoundTrip();
        testScanModelsDefaults();
        testParsersRealPayloads();
        testEgressDomesticFallbackAndAiClassifiers();
        System.out.println("ALL TESTS PASSED (" + passed + " assertions)");
    }
}
