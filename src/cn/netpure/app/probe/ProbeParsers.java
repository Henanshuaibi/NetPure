package cn.netpure.app.probe;

import cn.netpure.app.model.ScanModels;
import cn.netpure.app.util.MiniJson;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Pure static parsers and classifiers for all network endpoints (host-testable, zero Android deps).
 */
public final class ProbeParsers {

    private ProbeParsers() {}

    public static final class AiEndpointVerdict {
        public final boolean reachable;
        public final boolean geoBlocked;
        public final String note;

        public AiEndpointVerdict(boolean reachable, boolean geoBlocked, String note) {
            this.reachable = reachable;
            this.geoBlocked = geoBlocked;
            this.note = note;
        }
    }

    private static final List<String> VPS_PTR_KEYWORDS = Arrays.asList(
            "vps", "cloud", "server", "hosting", "datacenter", "colo", "proxy", "vpn", "compute",
            "ablenet", "vultr", "linode", "digitalocean", "hetzner", "ovh", "aws", "amazonaws",
            "googleusercontent", "azure", "alibaba", "aliyun", "tencent", "oracle", "sakura",
            "conoha", "kagoya", "bandwagon", "dmit"
    );

    private static final Set<String> CORP_STOP_WORDS = new HashSet<>(Arrays.asList(
            "inc", "ltd", "llc", "corp", "corporation", "co", "limited", "gmbh", "kk",
            "kabushiki", "kaisha", "group", "network", "networks", "telecom", "communications",
            "technology", "technologies", "the", "of", "and"
    ));

    private static final Map<String, String> COUNTRY_MAP = buildCountryMap();

    private static Map<String, String> buildCountryMap() {
        Map<String, String> m = new LinkedHashMap<>();
        m.put("china", "CN"); m.put("中国", "CN"); m.put("cn", "CN"); m.put("prc", "CN");
        m.put("japan", "JP"); m.put("日本", "JP"); m.put("jp", "JP");
        m.put("united states", "US"); m.put("usa", "US"); m.put("us", "US"); m.put("美国", "US");
        m.put("hong kong", "HK"); m.put("香港", "HK"); m.put("hk", "HK");
        m.put("taiwan", "TW"); m.put("台湾", "TW"); m.put("tw", "TW");
        m.put("macau", "MO"); m.put("macao", "MO"); m.put("澳门", "MO"); m.put("mo", "MO");
        m.put("singapore", "SG"); m.put("新加坡", "SG"); m.put("sg", "SG");
        m.put("south korea", "KR"); m.put("korea", "KR"); m.put("republic of korea", "KR"); m.put("韩国", "KR"); m.put("kr", "KR");
        m.put("united kingdom", "GB"); m.put("uk", "GB"); m.put("gb", "GB"); m.put("英国", "GB");
        m.put("germany", "DE"); m.put("德国", "DE"); m.put("de", "DE");
        m.put("france", "FR"); m.put("法国", "FR"); m.put("fr", "FR");
        m.put("netherlands", "NL"); m.put("荷兰", "NL"); m.put("nl", "NL");
        m.put("canada", "CA"); m.put("加拿大", "CA"); m.put("ca", "CA");
        m.put("australia", "AU"); m.put("澳大利亚", "AU"); m.put("au", "AU");
        m.put("russia", "RU"); m.put("俄罗斯", "RU"); m.put("ru", "RU");
        m.put("india", "IN"); m.put("印度", "IN"); m.put("in", "IN");
        m.put("malaysia", "MY"); m.put("马来西亚", "MY"); m.put("my", "MY");
        m.put("thailand", "TH"); m.put("泰国", "TH"); m.put("th", "TH");
        m.put("vietnam", "VN"); m.put("越南", "VN"); m.put("vn", "VN");
        m.put("philippines", "PH"); m.put("菲律宾", "PH"); m.put("ph", "PH");
        m.put("indonesia", "ID"); m.put("印尼", "ID"); m.put("印度尼西亚", "ID"); m.put("id", "ID");
        m.put("turkey", "TR"); m.put("türkiye", "TR"); m.put("土耳其", "TR"); m.put("tr", "TR");
        m.put("brazil", "BR"); m.put("巴西", "BR"); m.put("br", "BR");
        return Collections.unmodifiableMap(m);
    }

    public static String countryNameToIso(String nameOrCode) {
        if (nameOrCode == null) {
            return "";
        }
        String trimmed = nameOrCode.trim();
        if (trimmed.isEmpty()) {
            return "";
        }
        if (trimmed.length() == 2 && isAsciiLetter(trimmed.charAt(0)) && isAsciiLetter(trimmed.charAt(1))) {
            return trimmed.toUpperCase(Locale.US);
        }
        String lower = trimmed.toLowerCase(Locale.US);
        String direct = COUNTRY_MAP.get(lower);
        if (direct != null) {
            return direct;
        }
        for (Map.Entry<String, String> entry : COUNTRY_MAP.entrySet()) {
            String key = entry.getKey();
            if (key.length() > 2 && lower.startsWith(key)) {
                return entry.getValue();
            }
        }
        return "";
    }

    private static boolean isAsciiLetter(char c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
    }

    public static ScanModels.EgressSourceResult parseCloudflareTrace(String body, String sourceName, long latencyMs) {
        ScanModels.EgressSourceResult r = new ScanModels.EgressSourceResult();
        r.sourceName = sourceName;
        r.regionGroup = "INTL";
        r.latencyMs = latencyMs;
        if (body == null || body.trim().isEmpty()) {
            r.error = "empty body";
            return r;
        }
        String[] lines = body.split("\\r?\\n");
        for (String line : lines) {
            int eq = line.indexOf('=');
            if (eq <= 0) {
                continue;
            }
            String k = line.substring(0, eq).trim();
            String v = line.substring(eq + 1).trim();
            if ("ip".equals(k)) {
                r.ip = v;
            } else if ("loc".equals(k)) {
                r.countryCode = v.toUpperCase(Locale.US);
                r.countryName = r.countryCode;
            } else if ("colo".equals(k)) {
                r.colo = v;
            } else if ("warp".equals(k)) {
                r.warp = v;
            } else if ("tls".equals(k)) {
                r.tlsVersion = v;
            }
        }
        r.success = !r.ip.isEmpty();
        if (!r.success) {
            r.error = "missing ip";
        }
        return r;
    }

    public static ScanModels.EgressSourceResult parseIpInfo(String json, long latencyMs) {
        ScanModels.EgressSourceResult r = new ScanModels.EgressSourceResult();
        r.sourceName = "ipinfo.io";
        r.regionGroup = "INTL";
        r.latencyMs = latencyMs;
        try {
            Map<String, Object> m = MiniJson.parseObject(json);
            r.ip = MiniJson.str(m, "ip").trim();
            r.hostname = MiniJson.str(m, "hostname").trim();
            r.city = MiniJson.str(m, "city").trim();
            r.region = MiniJson.str(m, "region").trim();
            r.countryCode = countryNameToIso(MiniJson.str(m, "country"));
            r.countryName = r.countryCode;
            r.asn = MiniJson.str(m, "org").trim();
            r.isp = r.asn;
            r.success = !r.ip.isEmpty();
            if (!r.success) {
                r.error = "missing ip";
            }
        } catch (Exception e) {
            r.error = e.getMessage();
        }
        return r;
    }

    public static ScanModels.EgressSourceResult parseIpWho(String json, long latencyMs) {
        ScanModels.EgressSourceResult r = new ScanModels.EgressSourceResult();
        r.sourceName = "ipwho.is";
        r.regionGroup = "INTL";
        r.latencyMs = latencyMs;
        try {
            Map<String, Object> m = MiniJson.parseObject(json);
            boolean ok = MiniJson.bool(m, "success", true);
            r.ip = MiniJson.str(m, "ip").trim();
            r.countryCode = countryNameToIso(MiniJson.str(m, "country_code"));
            r.countryName = MiniJson.str(m, "country").trim();
            r.region = MiniJson.str(m, "region").trim();
            r.city = MiniJson.str(m, "city").trim();
            Map<String, Object> conn = MiniJson.obj(m, "connection");
            int asnNum = MiniJson.numInt(conn, "asn", 0);
            String org = MiniJson.str(conn, "org").trim();
            String isp = MiniJson.str(conn, "isp").trim();
            r.isp = isp.isEmpty() ? org : isp;
            r.asn = asnNum > 0 ? ("AS" + asnNum + (org.isEmpty() ? "" : " " + org)) : org;
            r.success = ok && !r.ip.isEmpty();
            if (!r.success) {
                r.error = MiniJson.str(m, "message");
            }
        } catch (Exception e) {
            r.error = e.getMessage();
        }
        return r;
    }

    public static ScanModels.EgressSourceResult parseIpApiIs(String json, long latencyMs) {
        ScanModels.EgressSourceResult r = new ScanModels.EgressSourceResult();
        r.sourceName = "ipapi.is";
        r.regionGroup = "INTL";
        r.latencyMs = latencyMs;
        try {
            Map<String, Object> m = MiniJson.parseObject(json);
            r.ip = MiniJson.str(m, "ip").trim();
            r.hostname = MiniJson.str(m, "hostname").trim();
            r.company = MiniJson.str(m, "company").trim();
            r.asn = MiniJson.str(m, "asn").trim();
            r.countryName = MiniJson.str(m, "country").trim();
            r.countryCode = countryNameToIso(r.countryName);
            r.region = MiniJson.str(m, "region").trim();
            r.city = MiniJson.str(m, "city").trim();
            r.bogon = MiniJson.bool(m, "is_bogon", false);
            r.success = !r.ip.isEmpty();
            if (!r.success) {
                r.error = "missing ip";
            }
        } catch (Exception e) {
            r.error = e.getMessage();
        }
        return r;
    }

    public static ScanModels.EgressSourceResult parseIpipCn(String json, long latencyMs) {
        ScanModels.EgressSourceResult r = new ScanModels.EgressSourceResult();
        r.sourceName = "myip.ipip.net";
        r.regionGroup = "CN";
        r.latencyMs = latencyMs;
        try {
            Map<String, Object> m = MiniJson.parseObject(json);
            Map<String, Object> data = MiniJson.obj(m, "data");
            r.ip = MiniJson.str(data, "ip").trim();
            List<Object> loc = MiniJson.list(data, "location");
            if (loc.size() > 0 && loc.get(0) != null) {
                r.countryName = String.valueOf(loc.get(0)).trim();
                r.countryCode = countryNameToIso(r.countryName);
            }
            if (loc.size() > 1 && loc.get(1) != null) {
                r.region = String.valueOf(loc.get(1)).trim();
            }
            if (loc.size() > 2 && loc.get(2) != null) {
                r.city = String.valueOf(loc.get(2)).trim();
            }
            if (loc.size() > 4 && loc.get(4) != null) {
                r.isp = String.valueOf(loc.get(4)).trim();
            }
            r.success = !r.ip.isEmpty();
            if (!r.success) {
                r.error = "missing ip";
            }
        } catch (Exception e) {
            r.error = e.getMessage();
        }
        return r;
    }

    public static ScanModels.EgressSourceResult parseBilibiliZone(String json, long latencyMs) {
        ScanModels.EgressSourceResult r = new ScanModels.EgressSourceResult();
        r.sourceName = "Bilibili Zone";
        r.regionGroup = "CN";
        r.latencyMs = latencyMs;
        try {
            Map<String, Object> m = MiniJson.parseObject(json);
            Map<String, Object> data = MiniJson.obj(m, "data");
            r.ip = MiniJson.str(data, "addr").trim();
            r.countryName = MiniJson.str(data, "country").trim();
            r.countryCode = countryNameToIso(r.countryName);
            r.region = MiniJson.str(data, "province").trim();
            r.city = MiniJson.str(data, "city").trim();
            r.isp = MiniJson.str(data, "isp").trim();
            r.success = !r.ip.isEmpty();
            if (!r.success) {
                r.error = "missing addr";
            }
        } catch (Exception e) {
            r.error = e.getMessage();
        }
        return r;
    }

    public static ScanModels.EgressSourceResult parseQqIp2City(String json, long latencyMs) {
        ScanModels.EgressSourceResult r = new ScanModels.EgressSourceResult();
        r.sourceName = "腾讯 ip2city";
        r.regionGroup = "CN";
        r.latencyMs = latencyMs;
        try {
            Map<String, Object> m = MiniJson.parseObject(json);
            r.ip = MiniJson.str(m, "ip").trim();
            r.countryName = MiniJson.str(m, "country").trim();
            r.countryCode = countryNameToIso(r.countryName);
            r.region = MiniJson.str(m, "province").trim();
            r.city = MiniJson.str(m, "city").trim();
            r.success = !r.ip.isEmpty();
            if (!r.success) {
                r.error = MiniJson.str(m, "errMsg");
            }
        } catch (Exception e) {
            r.error = e.getMessage();
        }
        return r;
    }

    public static ScanModels.EgressSourceResult parseIpifyV6(String json, long latencyMs) {
        ScanModels.EgressSourceResult r = new ScanModels.EgressSourceResult();
        r.sourceName = "api6.ipify.org";
        r.regionGroup = "IPV6";
        r.latencyMs = latencyMs;
        try {
            Map<String, Object> m = MiniJson.parseObject(json);
            String ip = MiniJson.str(m, "ip").trim();
            if (ip.contains(":")) {
                r.ip = ip;
                r.success = true;
            } else {
                r.error = ip.isEmpty() ? "no ipv6" : "returned v4 only";
            }
        } catch (Exception e) {
            r.error = e.getMessage();
        }
        return r;
    }

    public static ScanModels.EgressResult aggregateEgress(List<ScanModels.EgressSourceResult> sources) {
        ScanModels.EgressResult out = new ScanModels.EgressResult();
        if (sources != null) {
            out.sources.addAll(sources);
        }

        List<ScanModels.EgressSourceResult> intlOk = new ArrayList<>();
        List<ScanModels.EgressSourceResult> cnOk = new ArrayList<>();
        Set<String> intlIps = new LinkedHashSet<>();
        Set<String> cnIps = new LinkedHashSet<>();

        for (ScanModels.EgressSourceResult s : out.sources) {
            if (!s.success || s.ip.isEmpty()) {
                continue;
            }
            if ("IPV6".equals(s.regionGroup)) {
                out.publicIpv6 = s.ip;
            } else if ("CN".equals(s.regionGroup)) {
                cnOk.add(s);
                cnIps.add(s.ip);
            } else {
                intlOk.add(s);
                intlIps.add(s.ip);
            }
        }

        out.uniqueIntlIps.addAll(intlIps);
        out.uniqueCnIps.addAll(cnIps);

        List<ScanModels.EgressSourceResult> primaryPool = intlOk;
        if (intlOk.isEmpty() && !cnOk.isEmpty()) {
            primaryPool = cnOk;
            out.usedDomesticFallback = true;
        }

        String primaryIp = pickMajorityIp(primaryPool,
                Arrays.asList("Cloudflare 1.1.1.1", "ipapi.is", "ipinfo.io", "ipwho.is",
                        "myip.ipip.net", "Bilibili Zone", "腾讯 ip2city"));
        if (!primaryIp.isEmpty()) {
            out.primaryIp = primaryIp;
            out.primaryIpType = primaryIp.contains(":") ? "IPv6" : "IPv4";
        } else if (!out.publicIpv6.isEmpty()) {
            out.primaryIp = out.publicIpv6;
            out.primaryIpType = "IPv6";
        }

        // Enrich metadata from successful sources matching primaryIp
        Set<String> countryCodes = new LinkedHashSet<>();
        for (ScanModels.EgressSourceResult s : out.sources) {
            if (!s.success) {
                continue;
            }
            if (out.primaryIp.equals(s.ip) && !"IPV6".equals(s.regionGroup)) {
                if (!s.countryCode.isEmpty()) {
                    countryCodes.add(s.countryCode);
                }
                if (out.countryCode.isEmpty() && !s.countryCode.isEmpty()) {
                    out.countryCode = s.countryCode;
                }
                if ((out.countryName.isEmpty() || out.countryName.length() == 2) && !s.countryName.isEmpty()) {
                    out.countryName = s.countryName;
                }
                if (out.region.isEmpty() && !s.region.isEmpty()) {
                    out.region = s.region;
                }
                if (out.city.isEmpty() && !s.city.isEmpty()) {
                    out.city = s.city;
                }
                if (out.asn.isEmpty() && !s.asn.isEmpty()) {
                    out.asn = s.asn;
                }
                if (out.isp.isEmpty() && !s.isp.isEmpty()) {
                    out.isp = s.isp;
                }
                if (out.company.isEmpty() && !s.company.isEmpty()) {
                    out.company = s.company;
                }
                if (out.hostname.isEmpty() && !s.hostname.isEmpty()) {
                    out.hostname = s.hostname;
                }
                if (out.colo.isEmpty() && !s.colo.isEmpty()) {
                    out.colo = s.colo;
                }
                if (out.warp.isEmpty() && !s.warp.isEmpty()) {
                    out.warp = s.warp;
                }
            }
        }
        out.geoConflict = countryCodes.size() > 1;

        if (out.primaryIp.isEmpty()) {
            out.consistencyStatus = "OFFLINE";
            out.consistencyLabel = "未获取到公网出口";
        } else if (intlIps.size() > 1) {
            out.consistencyStatus = "DRIFT";
            out.consistencyLabel = "国际多出口漂移 / 负载均衡";
        } else if (intlIps.size() == 1 && !cnOk.isEmpty() && hasCnCountry(cnOk) && !hasCnCountry(intlOk)) {
            out.consistencyStatus = "SPLIT_CN";
            out.consistencyLabel = "国内外分流（直连规则生效）";
        } else if (cnIps.size() > 1 && intlOk.isEmpty()) {
            out.consistencyStatus = "DRIFT";
            out.consistencyLabel = "国内多出口漂移";
        } else if (intlIps.size() == 1 && cnIps.size() == 1 && !intlIps.iterator().next().equals(cnIps.iterator().next())) {
            out.consistencyStatus = "DRIFT";
            out.consistencyLabel = "国内外节点出口不一致";
        } else if (out.usedDomesticFallback) {
            out.consistencyStatus = "UNIFIED";
            out.consistencyLabel = "仅国内源可达（直连/未开代理）";
        } else {
            out.consistencyStatus = "UNIFIED";
            out.consistencyLabel = "全局统一出口";
        }
        return out;
    }

    private static boolean hasCnCountry(List<ScanModels.EgressSourceResult> list) {
        for (ScanModels.EgressSourceResult s : list) {
            if ("CN".equalsIgnoreCase(s.countryCode)) {
                return true;
            }
        }
        return false;
    }

    private static String pickMajorityIp(List<ScanModels.EgressSourceResult> pool, List<String> priorityNames) {
        if (pool == null || pool.isEmpty()) {
            return "";
        }
        Map<String, Integer> counts = new LinkedHashMap<>();
        for (ScanModels.EgressSourceResult s : pool) {
            counts.put(s.ip, counts.getOrDefault(s.ip, 0) + 1);
        }
        int maxCount = 0;
        for (int c : counts.values()) {
            if (c > maxCount) {
                maxCount = c;
            }
        }
        Set<String> tied = new LinkedHashSet<>();
        for (Map.Entry<String, Integer> e : counts.entrySet()) {
            if (e.getValue() == maxCount) {
                tied.add(e.getKey());
            }
        }
        for (String name : priorityNames) {
            for (ScanModels.EgressSourceResult s : pool) {
                if (name.equals(s.sourceName) && tied.contains(s.ip)) {
                    return s.ip;
                }
            }
        }
        return tied.iterator().next();
    }

    public static String reverseIpv4(String ipv4) {
        if (ipv4 == null) {
            return null;
        }
        String trimmed = ipv4.trim();
        if (trimmed.contains(":")) {
            return null;
        }
        String[] parts = trimmed.split("\\.");
        if (parts.length != 4) {
            return null;
        }
        for (String p : parts) {
            if (p.isEmpty() || p.length() > 3) {
                return null;
            }
            try {
                int v = Integer.parseInt(p);
                if (v < 0 || v > 255) {
                    return null;
                }
            } catch (NumberFormatException e) {
                return null;
            }
        }
        return parts[3] + "." + parts[2] + "." + parts[1] + "." + parts[0];
    }

    public static void parseIpApiFields(String json, ScanModels.PurityResult target) {
        if (target == null || json == null || json.trim().isEmpty()) {
            return;
        }
        try {
            Map<String, Object> m = MiniJson.parseObject(json);
            if (!"success".equalsIgnoreCase(MiniJson.str(m, "status"))) {
                return;
            }
            target.ipApiOk = true;
            target.hasAnyCoreEvidence = true;
            target.mobile = MiniJson.bool(m, "mobile", false);
            target.proxy = MiniJson.bool(m, "proxy", false);
            target.hosting = MiniJson.bool(m, "hosting", false);
            String cc = countryNameToIso(MiniJson.str(m, "countryCode"));
            if (!cc.isEmpty()) {
                target.countryCode = cc;
            }
            target.region = MiniJson.str(m, "regionName").trim();
            target.city = MiniJson.str(m, "city").trim();
            target.isp = MiniJson.str(m, "isp").trim();
            target.org = MiniJson.str(m, "org").trim();
            target.asn = MiniJson.str(m, "as").trim();
            String rev = MiniJson.str(m, "reverse").trim();
            if (!rev.isEmpty() && target.ptrHostname.isEmpty()) {
                target.ptrHostname = rev;
            }
        } catch (Exception ignored) {
        }
    }

    public static String parseDohPtr(String json) {
        if (json == null || json.trim().isEmpty()) {
            return "";
        }
        try {
            Map<String, Object> m = MiniJson.parseObject(json);
            if (MiniJson.numInt(m, "Status", -1) != 0) {
                return "";
            }
            List<Object> ans = MiniJson.list(m, "Answer");
            for (Object item : ans) {
                if (item instanceof Map) {
                    @SuppressWarnings("unchecked")
                    Map<String, Object> rec = (Map<String, Object>) item;
                    String data = MiniJson.str(rec, "data").trim();
                    if (!data.isEmpty()) {
                        return data.endsWith(".") ? data.substring(0, data.length() - 1) : data;
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return "";
    }

    public static ScanModels.DnsblItem parseDohDnsbl(String json, String zone, String label, long latencyMs) {
        ScanModels.DnsblItem item = new ScanModels.DnsblItem();
        item.zone = zone;
        item.label = label;
        item.latencyMs = latencyMs;
        if (json == null || json.trim().isEmpty()) {
            item.status = "UNKNOWN";
            return item;
        }
        try {
            Map<String, Object> m = MiniJson.parseObject(json);
            int status = MiniJson.numInt(m, "Status", -1);
            if (status == 3) {
                item.status = "CLEAN";
                return item;
            }
            if (status == 0) {
                List<Object> ans = MiniJson.list(m, "Answer");
                for (Object obj : ans) {
                    if (obj instanceof Map) {
                        @SuppressWarnings("unchecked")
                        Map<String, Object> rec = (Map<String, Object>) obj;
                        String data = MiniJson.str(rec, "data").trim();
                        if (data.startsWith("127.")) {
                            item.status = "LISTED";
                            item.answer = data;
                            return item;
                        }
                    }
                }
                item.status = "CLEAN";
                return item;
            }
        } catch (Exception ignored) {
        }
        item.status = "UNKNOWN";
        return item;
    }

    public static void parseRdap(String json, ScanModels.PurityResult target) {
        if (target == null || json == null || json.trim().isEmpty()) {
            return;
        }
        try {
            Map<String, Object> m = MiniJson.parseObject(json);
            String name = MiniJson.str(m, "name").trim();
            if (name.isEmpty()) {
                name = MiniJson.str(m, "handle").trim();
            }
            String country = MiniJson.str(m, "country").trim();
            StringBuilder cidrSb = new StringBuilder();
            List<Object> cidrs = MiniJson.list(m, "cidr0_cidrs");
            for (Object c : cidrs) {
                if (c instanceof Map) {
                    @SuppressWarnings("unchecked")
                    Map<String, Object> cm = (Map<String, Object>) c;
                    String p = MiniJson.str(cm, "v4prefix");
                    if (p.isEmpty()) {
                        p = MiniJson.str(cm, "v6prefix");
                    }
                    int len = MiniJson.numInt(cm, "length", -1);
                    if (!p.isEmpty() && len >= 0) {
                        if (cidrSb.length() > 0) {
                            cidrSb.append(", ");
                        }
                        cidrSb.append(p).append('/').append(len);
                    }
                }
            }
            if (!name.isEmpty() || cidrSb.length() > 0) {
                target.hasAnyCoreEvidence = true;
                target.rdapName = name;
                target.rdapCountry = country;
                target.rdapCidr = cidrSb.toString();
            }
        } catch (Exception ignored) {
        }
    }

    public static List<String> matchVpsPtrKeywords(String ptr) {
        List<String> matched = new ArrayList<>();
        if (ptr == null || ptr.trim().isEmpty()) {
            return matched;
        }
        String lower = ptr.toLowerCase(Locale.US);
        for (String kw : VPS_PTR_KEYWORDS) {
            if (lower.contains(kw)) {
                matched.add(kw);
            }
        }
        return matched;
    }

    public static boolean isCompanyAsnMismatch(String company, String asnOrg, String isp) {
        if (company == null || company.trim().isEmpty()) {
            return false;
        }
        String ref = (asnOrg == null ? "" : asnOrg) + " " + (isp == null ? "" : isp);
        if (ref.trim().isEmpty()) {
            return false;
        }
        String compLow = company.toLowerCase(Locale.US);
        String refLow = ref.toLowerCase(Locale.US);
        // Known brand rename alias (K-Opticom -> OPTAGE)
        if ((compLow.contains("opticom") && refLow.contains("optage"))
                || (compLow.contains("optage") && refLow.contains("opticom"))) {
            return false;
        }
        Set<String> compTokens = tokenizeOrg(compLow);
        Set<String> refTokens = tokenizeOrg(refLow);
        if (compTokens.isEmpty() || refTokens.isEmpty()) {
            return false;
        }
        for (String t : compTokens) {
            for (String rt : refTokens) {
                if (t.equals(rt) || (t.length() >= 4 && rt.contains(t)) || (rt.length() >= 4 && t.contains(rt))) {
                    return false;
                }
            }
        }
        return true;
    }

    private static Set<String> tokenizeOrg(String text) {
        String cleaned = text.replaceAll("as\\d+", " ").replaceAll("[^a-z0-9\\s]", " ");
        String[] parts = cleaned.split("\\s+");
        Set<String> out = new LinkedHashSet<>();
        for (String p : parts) {
            if (p.length() >= 2 && !CORP_STOP_WORDS.contains(p)) {
                out.add(p);
            }
        }
        if (out.isEmpty()) {
            String compact = text.replaceAll("as\\d+", " ").replaceAll("[^a-z0-9]", "");
            if (!compact.isEmpty()) {
                out.add(compact);
            }
        }
        return out;
    }

    public static ScanModels.DnsResult parseEdns(String json, long latencyMs) {
        ScanModels.DnsResult res = new ScanModels.DnsResult();
        res.latencyMs = latencyMs;
        try {
            Map<String, Object> m = MiniJson.parseObject(json);
            Map<String, Object> dns = MiniJson.obj(m, "dns");
            res.dnsIp = MiniJson.str(dns, "ip").trim();
            res.dnsGeo = MiniJson.str(dns, "geo").trim();
            res.dnsCountryCode = extractCountryFromGeo(res.dnsGeo);
            Map<String, Object> edns = MiniJson.obj(m, "edns");
            if (!edns.isEmpty()) {
                res.ednsIp = MiniJson.str(edns, "ip").trim();
                res.ednsGeo = MiniJson.str(edns, "geo").trim();
            }
            res.ednsOk = !res.dnsIp.isEmpty();
            if (!res.ednsOk) {
                res.error = "missing dns.ip";
            }
        } catch (Exception e) {
            res.error = e.getMessage();
        }
        return res;
    }

    public static String extractCountryFromGeo(String geo) {
        if (geo == null || geo.trim().isEmpty()) {
            return "";
        }
        int dash = geo.indexOf(" - ");
        String prefix = dash > 0 ? geo.substring(0, dash).trim() : geo.trim();
        return countryNameToIso(prefix);
    }

    public static boolean isFakeIpAddress(String ip) {
        if (ip == null) {
            return false;
        }
        String[] parts = ip.trim().split("\\.");
        if (parts.length != 4) {
            return false;
        }
        try {
            int a = Integer.parseInt(parts[0]);
            int b = Integer.parseInt(parts[1]);
            if (a == 10) {
                return true;
            }
            if (a == 198 && (b == 18 || b == 19)) {
                return true;
            }
            if (a == 172 && b >= 16 && b <= 31) {
                return true;
            }
        } catch (NumberFormatException ignored) {
            return false;
        }
        return false;
    }

    public static boolean parseZxincIpv6(String json, ScanModels.LocalIpv6Info target) {
        if (target == null || json == null || json.trim().isEmpty()) {
            return false;
        }
        try {
            Map<String, Object> m = MiniJson.parseObject(json);
            Map<String, Object> data = MiniJson.obj(m, "data");
            String loc = MiniJson.str(data, "location").replace('\t', ' ').replaceAll("\\s+", " ").trim();
            String country = MiniJson.str(data, "country").replace('\t', ' ').replaceAll("\\s+", " ").trim();
            String local = MiniJson.str(data, "local").replace('\t', ' ').replaceAll("\\s+", " ").trim();
            if (!loc.isEmpty() || !country.isEmpty()) {
                target.resolvedLocation = loc.isEmpty() ? country : loc;
                target.resolvedIsp = local;
                if (target.resolvedLocation.contains("中国")) {
                    target.resolvedCountryCode = "CN";
                }
                return true;
            }
        } catch (Exception ignored) {
        }
        return false;
    }

    public static AiEndpointVerdict classifyAiEndpoint(String serviceName, int httpCode, String body) {
        String lower = body == null ? "" : body.toLowerCase(Locale.US);
        if (httpCode <= 0) {
            return new AiEndpointVerdict(false, false, "连接失败或超时");
        }
        if ("Claude".equalsIgnoreCase(serviceName)) {
            if (lower.contains("not available") || lower.contains("unsupported") || lower.contains("country") && httpCode == 403) {
                return new AiEndpointVerdict(false, true, "HTTP " + httpCode + " 地区受限");
            }
            if (httpCode == 405 || httpCode == 401 || httpCode == 400 || httpCode == 200) {
                return new AiEndpointVerdict(true, false, "HTTP " + httpCode + " API 端点可达");
            }
            if (httpCode == 403) {
                return new AiEndpointVerdict(false, true, "HTTP 403 访问被拦截");
            }
            return new AiEndpointVerdict(httpCode < 500, false, "HTTP " + httpCode);
        }
        if ("GPT".equalsIgnoreCase(serviceName)) {
            if (lower.contains("unsupported_country") || lower.contains("not available in your country")) {
                return new AiEndpointVerdict(false, true, "HTTP " + httpCode + " 地区不支持");
            }
            if (httpCode == 401 || httpCode == 200 || httpCode == 405) {
                return new AiEndpointVerdict(true, false, "HTTP " + httpCode + " API 端点可达");
            }
            if (httpCode == 403) {
                return new AiEndpointVerdict(false, true, "HTTP 403 访问被拦截");
            }
            return new AiEndpointVerdict(httpCode < 500, false, "HTTP " + httpCode);
        }
        // Gemini
        if (lower.contains("user location is not supported")) {
            return new AiEndpointVerdict(false, true, "HTTP " + httpCode + " 地区不支持");
        }
        if (httpCode == 403 && (lower.contains("permission_denied") || lower.contains("access_denied") || lower.contains("api key"))) {
            return new AiEndpointVerdict(true, false, "HTTP 403 端点可达（仅缺 API Key）");
        }
        if (httpCode == 200 || httpCode == 401 || httpCode == 400) {
            return new AiEndpointVerdict(true, false, "HTTP " + httpCode + " 端点可达");
        }
        return new AiEndpointVerdict(httpCode < 500 && httpCode != 403, httpCode == 403, "HTTP " + httpCode);
    }

    public static void parseIpPure(String json, ScanModels.PurityResult target) {
        if (target == null || json == null || json.trim().isEmpty()) {
            return;
        }
        try {
            Map<String, Object> m = MiniJson.parseObject(json);
            String ip = MiniJson.str(m, "ip").trim();
            int fraud = MiniJson.numInt(m, "fraudScore", -1);
            if (!ip.isEmpty() && fraud >= 0) {
                target.ippureOk = true;
                target.hasAnyCoreEvidence = true;
                target.ippureFraudScore = fraud;
                target.ippureResidential = MiniJson.bool(m, "isResidential", false);
                target.ippureBroadcast = MiniJson.bool(m, "isBroadcast", false);
            }
        } catch (Exception ignored) {
        }
    }

    public static void parseProxyCheck(String json, String targetIp, ScanModels.PurityResult target) {
        if (target == null || targetIp == null || json == null || json.trim().isEmpty()) {
            return;
        }
        try {
            Map<String, Object> root = MiniJson.parseObject(json);
            if (!"ok".equalsIgnoreCase(MiniJson.str(root, "status"))) {
                return;
            }
            Map<String, Object> entry = MiniJson.obj(root, targetIp);
            if (entry.isEmpty()) {
                return;
            }
            target.proxyCheckOk = true;
            target.hasAnyCoreEvidence = true;
            target.proxyCheckProxy = "yes".equalsIgnoreCase(MiniJson.str(entry, "proxy").trim());
            target.proxyCheckType = MiniJson.str(entry, "type").trim();
            target.proxyCheckRisk = MiniJson.numInt(entry, "risk", -1);
            Map<String, Object> devs = MiniJson.obj(entry, "devices");
            if (!devs.isEmpty()) {
                target.proxyCheckDevicesIp = MiniJson.numInt(devs, "address", 0);
                target.proxyCheckDevicesSubnet = MiniJson.numInt(devs, "subnet", 0);
            }
            String host = MiniJson.str(entry, "hostname").trim();
            if (!host.isEmpty() && target.ptrHostname.isEmpty()) {
                target.ptrHostname = host;
            }
        } catch (Exception ignored) {
        }
    }

    public static void parseBlackbox(String body, ScanModels.PurityResult target) {
        if (target == null || body == null) {
            return;
        }
        String trimmed = body.trim().toUpperCase(Locale.US);
        if ("Y".equals(trimmed) || "N".equals(trimmed)) {
            target.blackboxOk = true;
            target.hasAnyCoreEvidence = true;
            target.blackboxFlagged = "Y".equals(trimmed);
        }
    }

    public static void parseStopForumSpam(String json, ScanModels.PurityResult target) {
        if (target == null || json == null || json.trim().isEmpty()) {
            return;
        }
        try {
            Map<String, Object> root = MiniJson.parseObject(json);
            if (MiniJson.numInt(root, "success", 0) != 1) {
                return;
            }
            Map<String, Object> ipObj = MiniJson.obj(root, "ip");
            if (ipObj.isEmpty()) {
                return;
            }
            target.sfsOk = true;
            target.hasAnyCoreEvidence = true;
            target.sfsAppears = MiniJson.numInt(ipObj, "appears", 0) > 0;
            target.sfsFrequency = MiniJson.numInt(ipObj, "frequency", 0);
        } catch (Exception ignored) {
        }
    }

    public static void classifyGoogleSearchRisk(int httpCode, String finalUrl, String body, ScanModels.PurityResult target) {
        if (target == null || httpCode <= 0) {
            return;
        }
        String locLow = finalUrl == null ? "" : finalUrl.toLowerCase(Locale.US);
        String bodyLow = body == null ? "" : body.toLowerCase(Locale.US);
        target.googleCheckOk = true;
        if (httpCode == 429 || locLow.contains("/sorry/") || bodyLow.contains("unusual traffic") || bodyLow.contains("/sorry/index")) {
            target.googleBlocked = true;
            target.googleStatusNote = "触发 Google 风控拦截（HTTP " + httpCode + " / Sorry 验证码）";
        } else if (httpCode >= 200 && httpCode < 400) {
            target.googleBlocked = false;
            target.googleStatusNote = "Google 搜索正常放行（HTTP " + httpCode + "，无验证码拦截）";
        } else {
            target.googleBlocked = false;
            target.googleStatusNote = "Google 返回 HTTP " + httpCode;
        }
    }
}
