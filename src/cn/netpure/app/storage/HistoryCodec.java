package cn.netpure.app.storage;

import cn.netpure.app.model.ScanModels;
import cn.netpure.app.util.MiniJson;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Pure JDK 8 JSON serializer/deserializer for persisting full deep ScanReports (max 20 entries).
 */
public final class HistoryCodec {

    public static final int MAX_HISTORY = 20;

    private HistoryCodec() {}

    public static String toJson(List<ScanModels.ScanReport> reports) {
        List<Object> arr = new ArrayList<>();
        if (reports != null) {
            int limit = Math.min(reports.size(), MAX_HISTORY);
            for (int i = 0; i < limit; i++) {
                arr.add(reportToMap(reports.get(i)));
            }
        }
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("version", 1);
        root.put("items", arr);
        return MiniJson.stringify(root);
    }

    @SuppressWarnings("unchecked")
    public static List<ScanModels.ScanReport> fromJson(String json) {
        List<ScanModels.ScanReport> out = new ArrayList<>();
        if (json == null || json.trim().isEmpty()) {
            return out;
        }
        try {
            Map<String, Object> root = MiniJson.parseObject(json);
            List<Object> items = MiniJson.list(root, "items");
            for (Object o : items) {
                if (o instanceof Map) {
                    out.add(mapToReport((Map<String, Object>) o));
                }
            }
        } catch (Exception ignored) {
        }
        return out;
    }

    private static Map<String, Object> reportToMap(ScanModels.ScanReport r) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", r.id);
        m.put("timestampMs", r.timestampMs);
        m.put("nodeNote", r.nodeNote);
        m.put("offline", r.offline);
        m.put("purityScore", r.purityScore);
        m.put("riskChecksPassed", r.riskChecksPassed);
        m.put("riskChecksTotal", r.riskChecksTotal);
        m.put("riskChecksFailed", r.riskChecksFailed);
        m.put("riskCheckRows", new ArrayList<Object>(r.riskCheckRows));
        m.put("purityGrade", r.purityGrade);
        m.put("nodeArchetype", r.nodeArchetype);
        m.put("sharedRiskLevel", r.sharedRiskLevel);
        m.put("completenessPercent", r.completenessPercent);
        m.put("scoreDeductions", new ArrayList<Object>(r.scoreDeductions));
        m.put("sharedRiskEvidence", new ArrayList<Object>(r.sharedRiskEvidence));

        List<Object> diagArr = new ArrayList<>();
        for (ScanModels.DiagnosisItem d : r.diagnosisItems) {
            Map<String, Object> dm = new LinkedHashMap<>();
            dm.put("severity", d.severity);
            dm.put("title", d.title);
            dm.put("detail", d.detail);
            diagArr.add(dm);
        }
        m.put("diagnosisItems", diagArr);
        m.put("egress", egressToMap(r.egress));
        m.put("purity", purityToMap(r.purity));
        m.put("dns", dnsToMap(r.dns));
        m.put("latency", latencyToMap(r.latency));
        m.put("deviceEnv", deviceEnvToMap(r.deviceEnv));

        List<Object> aiArr = new ArrayList<>();
        for (ScanModels.AiServiceResult ai : r.aiServices) {
            aiArr.add(aiToMap(ai));
        }
        m.put("aiServices", aiArr);
        return m;
    }

    private static Map<String, Object> egressToMap(ScanModels.EgressResult eg) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("primaryIp", eg.primaryIp);
        m.put("primaryIpType", eg.primaryIpType);
        m.put("usedDomesticFallback", eg.usedDomesticFallback);
        m.put("countryCode", eg.countryCode);
        m.put("countryName", eg.countryName);
        m.put("region", eg.region);
        m.put("city", eg.city);
        m.put("asn", eg.asn);
        m.put("isp", eg.isp);
        m.put("company", eg.company);
        m.put("hostname", eg.hostname);
        m.put("colo", eg.colo);
        m.put("warp", eg.warp);
        m.put("publicIpv6", eg.publicIpv6);
        m.put("consistencyStatus", eg.consistencyStatus);
        m.put("consistencyLabel", eg.consistencyLabel);
        m.put("uniqueIntlIps", new ArrayList<Object>(eg.uniqueIntlIps));
        m.put("uniqueCnIps", new ArrayList<Object>(eg.uniqueCnIps));
        m.put("geoConflict", eg.geoConflict);
        List<Object> srcs = new ArrayList<>();
        for (ScanModels.EgressSourceResult s : eg.sources) {
            Map<String, Object> sm = new LinkedHashMap<>();
            sm.put("sourceName", s.sourceName);
            sm.put("regionGroup", s.regionGroup);
            sm.put("success", s.success);
            sm.put("ip", s.ip);
            sm.put("countryCode", s.countryCode);
            sm.put("countryName", s.countryName);
            sm.put("region", s.region);
            sm.put("city", s.city);
            sm.put("isp", s.isp);
            sm.put("asn", s.asn);
            sm.put("company", s.company);
            sm.put("hostname", s.hostname);
            sm.put("colo", s.colo);
            sm.put("warp", s.warp);
            sm.put("latencyMs", s.latencyMs);
            sm.put("error", s.error);
            srcs.add(sm);
        }
        m.put("sources", srcs);
        return m;
    }

    private static Map<String, Object> purityToMap(ScanModels.PurityResult pu) {
        Map<String, Object> m = new LinkedHashMap<>();
        if (pu == null) {
            return m;
        }
        m.put("targetIp", pu.targetIp);
        m.put("skippedIpv6Only", pu.skippedIpv6Only);
        m.put("ipApiOk", pu.ipApiOk);
        m.put("mobile", pu.mobile);
        m.put("proxy", pu.proxy);
        m.put("hosting", pu.hosting);
        m.put("countryCode", pu.countryCode);
        m.put("region", pu.region);
        m.put("city", pu.city);
        m.put("isp", pu.isp);
        m.put("org", pu.org);
        m.put("asn", pu.asn);
        m.put("ptrHostname", pu.ptrHostname);
        m.put("matchedPtrKeywords", new ArrayList<Object>(pu.matchedPtrKeywords));
        m.put("companyAsnMismatch", pu.companyAsnMismatch);
        m.put("companyName", pu.companyName);
        m.put("rdapName", pu.rdapName);
        m.put("rdapCidr", pu.rdapCidr);
        m.put("rdapCountry", pu.rdapCountry);
        m.put("dnsblHits", pu.dnsblHits);
        m.put("dnsblChecked", pu.dnsblChecked);
        m.put("ippureOk", pu.ippureOk);
        m.put("ippureFraudScore", pu.ippureFraudScore);
        m.put("ippureResidential", pu.ippureResidential);
        m.put("ippureBroadcast", pu.ippureBroadcast);
        m.put("proxyCheckOk", pu.proxyCheckOk);
        m.put("proxyCheckProxy", pu.proxyCheckProxy);
        m.put("proxyCheckType", pu.proxyCheckType);
        m.put("proxyCheckRisk", pu.proxyCheckRisk);
        m.put("proxyCheckDevicesIp", pu.proxyCheckDevicesIp);
        m.put("proxyCheckDevicesSubnet", pu.proxyCheckDevicesSubnet);
        m.put("blackboxOk", pu.blackboxOk);
        m.put("blackboxFlagged", pu.blackboxFlagged);
        m.put("sfsOk", pu.sfsOk);
        m.put("sfsAppears", pu.sfsAppears);
        m.put("sfsFrequency", pu.sfsFrequency);
        m.put("googleCheckOk", pu.googleCheckOk);
        m.put("googleBlocked", pu.googleBlocked);
        m.put("googleStatusNote", pu.googleStatusNote);
        m.put("hasAnyCoreEvidence", pu.hasAnyCoreEvidence);
        List<Object> bl = new ArrayList<>();
        for (ScanModels.DnsblItem d : pu.dnsblItems) {
            Map<String, Object> dm = new LinkedHashMap<>();
            dm.put("zone", d.zone);
            dm.put("label", d.label);
            dm.put("status", d.status);
            dm.put("answer", d.answer);
            dm.put("latencyMs", d.latencyMs);
            bl.add(dm);
        }
        m.put("dnsblItems", bl);
        return m;
    }

    private static Map<String, Object> dnsToMap(ScanModels.DnsResult dns) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("ednsOk", dns.ednsOk);
        m.put("dnsIp", dns.dnsIp);
        m.put("dnsGeo", dns.dnsGeo);
        m.put("dnsCountryCode", dns.dnsCountryCode);
        m.put("ednsIp", dns.ednsIp);
        m.put("ednsGeo", dns.ednsGeo);
        m.put("fakeIpDetected", dns.fakeIpDetected);
        m.put("fakeIpSample", dns.fakeIpSample);
        m.put("leakStatus", dns.leakStatus);
        m.put("leakLabel", dns.leakLabel);
        m.put("latencyMs", dns.latencyMs);
        m.put("error", dns.error);
        return m;
    }

    private static Map<String, Object> latencyToMap(ScanModels.LatencyResult lat) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("minMs", lat.minMs);
        m.put("avgMs", lat.avgMs);
        m.put("maxMs", lat.maxMs);
        m.put("jitterMs", lat.jitterMs);
        m.put("failCount", lat.failCount);
        m.put("totalCount", lat.totalCount);
        m.put("colo", lat.colo);
        m.put("ratingLabel", lat.ratingLabel);
        List<Object> samples = new ArrayList<>();
        for (ScanModels.LatencySample s : lat.samples) {
            Map<String, Object> sm = new LinkedHashMap<>();
            sm.put("index", s.index);
            sm.put("success", s.success);
            sm.put("ttfbMs", s.ttfbMs);
            sm.put("colo", s.colo);
            sm.put("error", s.error);
            samples.add(sm);
        }
        m.put("samples", samples);
        return m;
    }

    private static Map<String, Object> deviceEnvToMap(ScanModels.DeviceEnvResult env) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("hasNetwork", env.hasNetwork);
        m.put("vpnActive", env.vpnActive);
        m.put("vpnInterfaces", new ArrayList<Object>(env.vpnInterfaces));
        m.put("physicalInterfaces", new ArrayList<Object>(env.physicalInterfaces));
        m.put("timezoneId", env.timezoneId);
        m.put("localeTag", env.localeTag);
        m.put("simCountryIso", env.simCountryIso);
        m.put("networkCountryIso", env.networkCountryIso);
        m.put("networkOperator", env.networkOperator);
        m.put("envMismatch", env.envMismatch);
        m.put("mismatchNotes", new ArrayList<Object>(env.mismatchNotes));
        List<Object> v6 = new ArrayList<>();
        for (ScanModels.LocalIpv6Info info : env.localIpv6List) {
            Map<String, Object> im = new LinkedHashMap<>();
            im.put("ifaceName", info.ifaceName);
            im.put("address", info.address);
            im.put("resolvedLocation", info.resolvedLocation);
            im.put("resolvedCountryCode", info.resolvedCountryCode);
            im.put("resolvedIsp", info.resolvedIsp);
            v6.add(im);
        }
        m.put("localIpv6List", v6);
        return m;
    }

    private static Map<String, Object> aiToMap(ScanModels.AiServiceResult ai) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("serviceName", ai.serviceName);
        m.put("webReachable", ai.webReachable);
        m.put("webHttpCode", ai.webHttpCode);
        m.put("webLatencyMs", ai.webLatencyMs);
        m.put("traceIp", ai.traceIp);
        m.put("traceLoc", ai.traceLoc);
        m.put("traceColo", ai.traceColo);
        m.put("apiReachable", ai.apiReachable);
        m.put("apiHttpCode", ai.apiHttpCode);
        m.put("apiLatencyMs", ai.apiLatencyMs);
        m.put("geoBlockedByEndpoint", ai.geoBlockedByEndpoint);
        m.put("endpointNote", ai.endpointNote);
        m.put("isSplitRouted", ai.isSplitRouted);
        m.put("effectiveCountryCode", ai.effectiveCountryCode);
        m.put("effectiveIp", ai.effectiveIp);
        m.put("score", ai.score);
        m.put("ratingLabel", ai.ratingLabel);
        m.put("statusBadge", ai.statusBadge);
        m.put("effectiveRiskFails", ai.effectiveRiskFails);
        m.put("effectiveRiskTotal", ai.effectiveRiskTotal);
        m.put("reasons", new ArrayList<Object>(ai.reasons));
        if (ai.splitPurity != null) {
            m.put("splitPurity", purityToMap(ai.splitPurity));
        }
        return m;
    }

    @SuppressWarnings("unchecked")
    private static ScanModels.ScanReport mapToReport(Map<String, Object> m) {
        ScanModels.ScanReport r = new ScanModels.ScanReport();
        r.id = MiniJson.str(m, "id");
        r.timestampMs = MiniJson.numLong(m, "timestampMs", 0L);
        r.nodeNote = MiniJson.str(m, "nodeNote");
        r.offline = MiniJson.bool(m, "offline", false);
        Object scoreObj = m.get("purityScore");
        r.purityScore = (scoreObj instanceof Number) ? ((Number) scoreObj).intValue() : null;
        r.riskChecksPassed = MiniJson.numInt(m, "riskChecksPassed", 0);
        r.riskChecksTotal = MiniJson.numInt(m, "riskChecksTotal", 0);
        r.riskChecksFailed = MiniJson.numInt(m, "riskChecksFailed", 0);
        copyStrings(MiniJson.list(m, "riskCheckRows"), r.riskCheckRows);
        r.purityGrade = MiniJson.str(m, "purityGrade");
        r.nodeArchetype = MiniJson.str(m, "nodeArchetype");
        r.sharedRiskLevel = MiniJson.str(m, "sharedRiskLevel");
        r.completenessPercent = MiniJson.numInt(m, "completenessPercent", 0);
        copyStrings(MiniJson.list(m, "scoreDeductions"), r.scoreDeductions);
        copyStrings(MiniJson.list(m, "sharedRiskEvidence"), r.sharedRiskEvidence);

        for (Object o : MiniJson.list(m, "diagnosisItems")) {
            if (o instanceof Map) {
                Map<String, Object> dm = (Map<String, Object>) o;
                ScanModels.DiagnosisItem d = new ScanModels.DiagnosisItem();
                d.severity = MiniJson.str(dm, "severity");
                d.title = MiniJson.str(dm, "title");
                d.detail = MiniJson.str(dm, "detail");
                r.diagnosisItems.add(d);
            }
        }
        r.egress = mapToEgress(MiniJson.obj(m, "egress"));
        r.purity = mapToPurity(MiniJson.obj(m, "purity"));
        r.dns = mapToDns(MiniJson.obj(m, "dns"));
        r.latency = mapToLatency(MiniJson.obj(m, "latency"));
        r.deviceEnv = mapToDeviceEnv(MiniJson.obj(m, "deviceEnv"));
        for (Object o : MiniJson.list(m, "aiServices")) {
            if (o instanceof Map) {
                r.aiServices.add(mapToAi((Map<String, Object>) o));
            }
        }
        return r;
    }

    @SuppressWarnings("unchecked")
    private static ScanModels.EgressResult mapToEgress(Map<String, Object> m) {
        ScanModels.EgressResult eg = new ScanModels.EgressResult();
        eg.primaryIp = MiniJson.str(m, "primaryIp");
        eg.primaryIpType = MiniJson.str(m, "primaryIpType");
        eg.usedDomesticFallback = MiniJson.bool(m, "usedDomesticFallback", false);
        eg.countryCode = MiniJson.str(m, "countryCode");
        eg.countryName = MiniJson.str(m, "countryName");
        eg.region = MiniJson.str(m, "region");
        eg.city = MiniJson.str(m, "city");
        eg.asn = MiniJson.str(m, "asn");
        eg.isp = MiniJson.str(m, "isp");
        eg.company = MiniJson.str(m, "company");
        eg.hostname = MiniJson.str(m, "hostname");
        eg.colo = MiniJson.str(m, "colo");
        eg.warp = MiniJson.str(m, "warp");
        eg.publicIpv6 = MiniJson.str(m, "publicIpv6");
        eg.consistencyStatus = MiniJson.str(m, "consistencyStatus");
        eg.consistencyLabel = MiniJson.str(m, "consistencyLabel");
        copyStrings(MiniJson.list(m, "uniqueIntlIps"), eg.uniqueIntlIps);
        copyStrings(MiniJson.list(m, "uniqueCnIps"), eg.uniqueCnIps);
        eg.geoConflict = MiniJson.bool(m, "geoConflict", false);
        for (Object o : MiniJson.list(m, "sources")) {
            if (o instanceof Map) {
                Map<String, Object> sm = (Map<String, Object>) o;
                ScanModels.EgressSourceResult s = new ScanModels.EgressSourceResult();
                s.sourceName = MiniJson.str(sm, "sourceName");
                s.regionGroup = MiniJson.str(sm, "regionGroup");
                s.success = MiniJson.bool(sm, "success", false);
                s.ip = MiniJson.str(sm, "ip");
                s.countryCode = MiniJson.str(sm, "countryCode");
                s.countryName = MiniJson.str(sm, "countryName");
                s.region = MiniJson.str(sm, "region");
                s.city = MiniJson.str(sm, "city");
                s.isp = MiniJson.str(sm, "isp");
                s.asn = MiniJson.str(sm, "asn");
                s.company = MiniJson.str(sm, "company");
                s.hostname = MiniJson.str(sm, "hostname");
                s.colo = MiniJson.str(sm, "colo");
                s.warp = MiniJson.str(sm, "warp");
                s.latencyMs = MiniJson.numLong(sm, "latencyMs", 0L);
                s.error = MiniJson.str(sm, "error");
                eg.sources.add(s);
            }
        }
        return eg;
    }

    @SuppressWarnings("unchecked")
    private static ScanModels.PurityResult mapToPurity(Map<String, Object> m) {
        ScanModels.PurityResult pu = new ScanModels.PurityResult();
        pu.targetIp = MiniJson.str(m, "targetIp");
        pu.skippedIpv6Only = MiniJson.bool(m, "skippedIpv6Only", false);
        pu.ipApiOk = MiniJson.bool(m, "ipApiOk", false);
        pu.mobile = MiniJson.bool(m, "mobile", false);
        pu.proxy = MiniJson.bool(m, "proxy", false);
        pu.hosting = MiniJson.bool(m, "hosting", false);
        pu.countryCode = MiniJson.str(m, "countryCode");
        pu.region = MiniJson.str(m, "region");
        pu.city = MiniJson.str(m, "city");
        pu.isp = MiniJson.str(m, "isp");
        pu.org = MiniJson.str(m, "org");
        pu.asn = MiniJson.str(m, "asn");
        pu.ptrHostname = MiniJson.str(m, "ptrHostname");
        copyStrings(MiniJson.list(m, "matchedPtrKeywords"), pu.matchedPtrKeywords);
        pu.companyAsnMismatch = MiniJson.bool(m, "companyAsnMismatch", false);
        pu.companyName = MiniJson.str(m, "companyName");
        pu.rdapName = MiniJson.str(m, "rdapName");
        pu.rdapCidr = MiniJson.str(m, "rdapCidr");
        pu.rdapCountry = MiniJson.str(m, "rdapCountry");
        pu.dnsblHits = MiniJson.numInt(m, "dnsblHits", 0);
        pu.dnsblChecked = MiniJson.numInt(m, "dnsblChecked", 0);
        pu.ippureOk = MiniJson.bool(m, "ippureOk", false);
        pu.ippureFraudScore = MiniJson.numInt(m, "ippureFraudScore", -1);
        pu.ippureResidential = MiniJson.bool(m, "ippureResidential", false);
        pu.ippureBroadcast = MiniJson.bool(m, "ippureBroadcast", false);
        pu.proxyCheckOk = MiniJson.bool(m, "proxyCheckOk", false);
        pu.proxyCheckProxy = MiniJson.bool(m, "proxyCheckProxy", false);
        pu.proxyCheckType = MiniJson.str(m, "proxyCheckType");
        pu.proxyCheckRisk = MiniJson.numInt(m, "proxyCheckRisk", -1);
        pu.proxyCheckDevicesIp = MiniJson.numInt(m, "proxyCheckDevicesIp", 0);
        pu.proxyCheckDevicesSubnet = MiniJson.numInt(m, "proxyCheckDevicesSubnet", 0);
        pu.blackboxOk = MiniJson.bool(m, "blackboxOk", false);
        pu.blackboxFlagged = MiniJson.bool(m, "blackboxFlagged", false);
        pu.sfsOk = MiniJson.bool(m, "sfsOk", false);
        pu.sfsAppears = MiniJson.bool(m, "sfsAppears", false);
        pu.sfsFrequency = MiniJson.numInt(m, "sfsFrequency", 0);
        pu.googleCheckOk = MiniJson.bool(m, "googleCheckOk", false);
        pu.googleBlocked = MiniJson.bool(m, "googleBlocked", false);
        pu.googleStatusNote = MiniJson.str(m, "googleStatusNote");
        pu.hasAnyCoreEvidence = MiniJson.bool(m, "hasAnyCoreEvidence", false);
        for (Object o : MiniJson.list(m, "dnsblItems")) {
            if (o instanceof Map) {
                Map<String, Object> dm = (Map<String, Object>) o;
                ScanModels.DnsblItem d = new ScanModels.DnsblItem();
                d.zone = MiniJson.str(dm, "zone");
                d.label = MiniJson.str(dm, "label");
                d.status = MiniJson.str(dm, "status");
                d.answer = MiniJson.str(dm, "answer");
                d.latencyMs = MiniJson.numLong(dm, "latencyMs", 0L);
                pu.dnsblItems.add(d);
            }
        }
        return pu;
    }

    private static ScanModels.DnsResult mapToDns(Map<String, Object> m) {
        ScanModels.DnsResult d = new ScanModels.DnsResult();
        d.ednsOk = MiniJson.bool(m, "ednsOk", false);
        d.dnsIp = MiniJson.str(m, "dnsIp");
        d.dnsGeo = MiniJson.str(m, "dnsGeo");
        d.dnsCountryCode = MiniJson.str(m, "dnsCountryCode");
        d.ednsIp = MiniJson.str(m, "ednsIp");
        d.ednsGeo = MiniJson.str(m, "ednsGeo");
        d.fakeIpDetected = MiniJson.bool(m, "fakeIpDetected", false);
        d.fakeIpSample = MiniJson.str(m, "fakeIpSample");
        d.leakStatus = MiniJson.str(m, "leakStatus");
        d.leakLabel = MiniJson.str(m, "leakLabel");
        d.latencyMs = MiniJson.numLong(m, "latencyMs", 0L);
        d.error = MiniJson.str(m, "error");
        return d;
    }

    @SuppressWarnings("unchecked")
    private static ScanModels.LatencyResult mapToLatency(Map<String, Object> m) {
        ScanModels.LatencyResult l = new ScanModels.LatencyResult();
        l.minMs = MiniJson.numLong(m, "minMs", 0L);
        l.avgMs = MiniJson.numLong(m, "avgMs", 0L);
        l.maxMs = MiniJson.numLong(m, "maxMs", 0L);
        l.jitterMs = MiniJson.numLong(m, "jitterMs", 0L);
        l.failCount = MiniJson.numInt(m, "failCount", 0);
        l.totalCount = MiniJson.numInt(m, "totalCount", 0);
        l.colo = MiniJson.str(m, "colo");
        l.ratingLabel = MiniJson.str(m, "ratingLabel");
        for (Object o : MiniJson.list(m, "samples")) {
            if (o instanceof Map) {
                Map<String, Object> sm = (Map<String, Object>) o;
                ScanModels.LatencySample s = new ScanModels.LatencySample();
                s.index = MiniJson.numInt(sm, "index", 0);
                s.success = MiniJson.bool(sm, "success", false);
                s.ttfbMs = MiniJson.numLong(sm, "ttfbMs", 0L);
                s.colo = MiniJson.str(sm, "colo");
                s.error = MiniJson.str(sm, "error");
                l.samples.add(s);
            }
        }
        return l;
    }

    @SuppressWarnings("unchecked")
    private static ScanModels.DeviceEnvResult mapToDeviceEnv(Map<String, Object> m) {
        ScanModels.DeviceEnvResult env = new ScanModels.DeviceEnvResult();
        env.hasNetwork = MiniJson.bool(m, "hasNetwork", true);
        env.vpnActive = MiniJson.bool(m, "vpnActive", false);
        copyStrings(MiniJson.list(m, "vpnInterfaces"), env.vpnInterfaces);
        copyStrings(MiniJson.list(m, "physicalInterfaces"), env.physicalInterfaces);
        env.timezoneId = MiniJson.str(m, "timezoneId");
        env.localeTag = MiniJson.str(m, "localeTag");
        env.simCountryIso = MiniJson.str(m, "simCountryIso");
        env.networkCountryIso = MiniJson.str(m, "networkCountryIso");
        env.networkOperator = MiniJson.str(m, "networkOperator");
        env.envMismatch = MiniJson.bool(m, "envMismatch", false);
        copyStrings(MiniJson.list(m, "mismatchNotes"), env.mismatchNotes);
        for (Object o : MiniJson.list(m, "localIpv6List")) {
            if (o instanceof Map) {
                Map<String, Object> im = (Map<String, Object>) o;
                ScanModels.LocalIpv6Info info = new ScanModels.LocalIpv6Info();
                info.ifaceName = MiniJson.str(im, "ifaceName");
                info.address = MiniJson.str(im, "address");
                info.resolvedLocation = MiniJson.str(im, "resolvedLocation");
                info.resolvedCountryCode = MiniJson.str(im, "resolvedCountryCode");
                info.resolvedIsp = MiniJson.str(im, "resolvedIsp");
                env.localIpv6List.add(info);
            }
        }
        return env;
    }

    private static ScanModels.AiServiceResult mapToAi(Map<String, Object> m) {
        ScanModels.AiServiceResult ai = new ScanModels.AiServiceResult();
        ai.serviceName = MiniJson.str(m, "serviceName");
        ai.webReachable = MiniJson.bool(m, "webReachable", false);
        ai.webHttpCode = MiniJson.numInt(m, "webHttpCode", 0);
        ai.webLatencyMs = MiniJson.numLong(m, "webLatencyMs", 0L);
        ai.traceIp = MiniJson.str(m, "traceIp");
        ai.traceLoc = MiniJson.str(m, "traceLoc");
        ai.traceColo = MiniJson.str(m, "traceColo");
        ai.apiReachable = MiniJson.bool(m, "apiReachable", false);
        ai.apiHttpCode = MiniJson.numInt(m, "apiHttpCode", 0);
        ai.apiLatencyMs = MiniJson.numLong(m, "apiLatencyMs", 0L);
        ai.geoBlockedByEndpoint = MiniJson.bool(m, "geoBlockedByEndpoint", false);
        ai.endpointNote = MiniJson.str(m, "endpointNote");
        ai.isSplitRouted = MiniJson.bool(m, "isSplitRouted", false);
        ai.effectiveCountryCode = MiniJson.str(m, "effectiveCountryCode");
        ai.effectiveIp = MiniJson.str(m, "effectiveIp");
        ai.score = MiniJson.numInt(m, "score", 0);
        ai.ratingLabel = MiniJson.str(m, "ratingLabel");
        ai.statusBadge = MiniJson.str(m, "statusBadge");
        if (ai.statusBadge.isEmpty()) ai.statusBadge = ai.ratingLabel;
        ai.effectiveRiskFails = MiniJson.numInt(m, "effectiveRiskFails", 0);
        ai.effectiveRiskTotal = MiniJson.numInt(m, "effectiveRiskTotal", 0);
        copyStrings(MiniJson.list(m, "reasons"), ai.reasons);
        Map<String, Object> sp = MiniJson.obj(m, "splitPurity");
        if (!sp.isEmpty()) {
            ai.splitPurity = mapToPurity(sp);
        }
        return ai;
    }

    private static void copyStrings(List<Object> src, List<String> dst) {
        for (Object o : src) {
            if (o != null) {
                dst.add(String.valueOf(o));
            }
        }
    }
}
