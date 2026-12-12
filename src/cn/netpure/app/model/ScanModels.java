package cn.netpure.app.model;

import java.util.ArrayList;
import java.util.List;

/**
 * Pure Java POJOs representing all six probe modules, scoring output,
 * node diagnosis, and history metadata.
 */
public final class ScanModels {

    private ScanModels() {}

    public static final class EgressSourceResult {
        public String sourceName = "";
        public String regionGroup = ""; // INTL, CN, IPV6
        public boolean success;
        public String ip = "";
        public String countryCode = "";
        public String countryName = "";
        public String region = "";
        public String city = "";
        public String isp = "";
        public String asn = "";
        public String company = "";
        public String hostname = "";
        public String colo = "";
        public String warp = "";
        public String tlsVersion = "";
        public boolean bogon;
        public long latencyMs;
        public String error = "";
    }

    public static final class EgressResult {
        public List<EgressSourceResult> sources = new ArrayList<>();
        public String primaryIp = "";
        public String primaryIpType = ""; // IPv4, IPv6, ""
        public boolean usedDomesticFallback;
        public String countryCode = "";
        public String countryName = "";
        public String region = "";
        public String city = "";
        public String asn = "";
        public String isp = "";
        public String company = "";
        public String hostname = "";
        public String colo = "";
        public String warp = "";
        public String publicIpv6 = "";
        public String consistencyStatus = "OFFLINE"; // UNIFIED, SPLIT_CN, DRIFT, OFFLINE
        public String consistencyLabel = "未检测";
        public List<String> uniqueIntlIps = new ArrayList<>();
        public List<String> uniqueCnIps = new ArrayList<>();
        public boolean geoConflict;
    }

    public static final class DnsblItem {
        public String zone = "";
        public String label = "";
        public String status = "UNKNOWN"; // CLEAN, LISTED, UNKNOWN
        public String answer = "";
        public long latencyMs;
    }

    public static final class PurityResult {
        public String targetIp = "";
        public boolean skippedIpv6Only;
        public boolean ipApiOk;
        public boolean mobile;
        public boolean proxy;
        public boolean hosting;
        public String countryCode = "";
        public String region = "";
        public String city = "";
        public String isp = "";
        public String org = "";
        public String asn = "";
        public String ptrHostname = "";
        public List<String> matchedPtrKeywords = new ArrayList<>();
        public boolean companyAsnMismatch;
        public String companyName = "";
        public String rdapName = "";
        public String rdapCidr = "";
        public String rdapCountry = "";
        public List<DnsblItem> dnsblItems = new ArrayList<>();
        public int dnsblHits;
        public int dnsblChecked;
        // Web anti-abuse & fraud risk sources (v1.1.0)
        public boolean ippureOk;
        public int ippureFraudScore = -1; // 0..100, -1 unknown
        public boolean ippureResidential;
        public boolean ippureBroadcast;
        public boolean proxyCheckOk;
        public boolean proxyCheckProxy;
        public String proxyCheckType = "";
        public int proxyCheckRisk = -1; // 0..100, -1 unknown
        public int proxyCheckDevicesIp;
        public int proxyCheckDevicesSubnet;
        public boolean blackboxOk;
        public boolean blackboxFlagged;
        public boolean sfsOk;
        public boolean sfsAppears;
        public int sfsFrequency;
        public boolean googleCheckOk;
        public boolean googleBlocked;
        public String googleStatusNote = "";
        public boolean hasAnyCoreEvidence;
    }

    public static final class DnsResult {
        public boolean ednsOk;
        public String dnsIp = "";
        public String dnsGeo = "";
        public String dnsCountryCode = "";
        public String ednsIp = "";
        public String ednsGeo = "";
        public boolean fakeIpDetected;
        public String fakeIpSample = "";
        public String leakStatus = "UNKNOWN"; // CLEAN, PUBLIC_DNS, LEAK, UNKNOWN
        public String leakLabel = "未完成";
        public long latencyMs;
        public String error = "";
    }

    public static final class LatencySample {
        public int index;
        public boolean success;
        public long ttfbMs;
        public String colo = "";
        public String error = "";
    }

    public static final class LatencyResult {
        public List<LatencySample> samples = new ArrayList<>();
        public long minMs;
        public long avgMs;
        public long maxMs;
        public long jitterMs;
        public int failCount;
        public int totalCount;
        public String colo = "";
        public String ratingLabel = "未测试";
    }

    public static final class LocalIpv6Info {
        public String ifaceName = "";
        public String address = "";
        public String resolvedLocation = "";
        public String resolvedCountryCode = "";
        public String resolvedIsp = "";
    }

    public static final class DeviceEnvResult {
        public boolean hasNetwork = true;
        public boolean vpnActive;
        public List<String> vpnInterfaces = new ArrayList<>();
        public List<String> physicalInterfaces = new ArrayList<>();
        public List<LocalIpv6Info> localIpv6List = new ArrayList<>();
        public String timezoneId = "";
        public String localeTag = "";
        public String simCountryIso = "";
        public String networkCountryIso = "";
        public String networkOperator = "";
        public boolean envMismatch;
        public List<String> mismatchNotes = new ArrayList<>();
    }

    public static final class AiServiceResult {
        public String serviceName = ""; // Claude, GPT, Gemini
        public boolean webReachable;
        public int webHttpCode;
        public long webLatencyMs;
        public String traceIp = "";
        public String traceLoc = "";
        public String traceColo = "";
        public boolean apiReachable;
        public int apiHttpCode;
        public long apiLatencyMs;
        public boolean geoBlockedByEndpoint;
        public String endpointNote = "";
        public boolean isSplitRouted;
        public String effectiveCountryCode = "";
        public String effectiveIp = "";
        public PurityResult splitPurity; // nullable
        public int score; // legacy compat
        public String ratingLabel = "未评估";
        public String statusBadge = "待测"; // 可用, 可用·有风险, 地区不支持, 端点拦截, 不可达
        public int effectiveRiskFails;
        public int effectiveRiskTotal;
        public List<String> reasons = new ArrayList<>();
    }

    public static final class DiagnosisItem {
        public String severity = "OK"; // HIGH, MED, LOW, OK
        public String title = "";
        public String detail = "";
    }

    public static final class ScanReport {
        public String id = "";
        public long timestampMs;
        public String nodeNote = "";
        public boolean offline;
        public EgressResult egress = new EgressResult();
        public PurityResult purity = new PurityResult();
        public DnsResult dns = new DnsResult();
        public LatencyResult latency = new LatencyResult();
        public DeviceEnvResult deviceEnv = new DeviceEnvResult();
        public List<AiServiceResult> aiServices = new ArrayList<>();
        public Integer purityScore; // legacy compat (unused in v2.0 UI)
        public int riskChecksPassed;
        public int riskChecksTotal;
        public int riskChecksFailed;
        public List<String> riskCheckRows = new ArrayList<>();
        public String purityGrade = "待检测";
        public String nodeArchetype = "";
        public String sharedRiskLevel = "UNKNOWN"; // LOW, MED, HIGH, UNKNOWN
        public int completenessPercent;
        public List<String> scoreDeductions = new ArrayList<>();
        public List<String> sharedRiskEvidence = new ArrayList<>();
        public List<DiagnosisItem> diagnosisItems = new ArrayList<>();
    }
}
