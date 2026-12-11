package cn.netpure.app.probe;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.telephony.TelephonyManager;

import cn.netpure.app.model.ScanModels;
import cn.netpure.app.util.MiniJson;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.util.Collections;
import java.util.Enumeration;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TimeZone;

/**
 * Inspects local Android network environment (VPN, physical NIC IPv6, timezone, locale, SIM/carrier ISO)
 * using only non-sensitive APIs (ACCESS_NETWORK_STATE + standard Java/Telephony getters).
 */
public final class DeviceEnvProbe {

    private DeviceEnvProbe() {}

    public static boolean hasActiveNetwork(Context ctx) {
        if (ctx == null) {
            return true;
        }
        try {
            ConnectivityManager cm = (ConnectivityManager) ctx.getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm == null) {
                return true;
            }
            Network active = cm.getActiveNetwork();
            if (active == null) {
                return false;
            }
            NetworkCapabilities caps = cm.getNetworkCapabilities(active);
            return caps != null && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET);
        } catch (Exception ignored) {
            return true;
        }
    }

    public static ScanModels.DeviceEnvResult run(Context ctx, boolean resolveLocalIpv6, String exitCountryCode) {
        ScanModels.DeviceEnvResult res = new ScanModels.DeviceEnvResult();
        res.hasNetwork = hasActiveNetwork(ctx);
        res.timezoneId = TimeZone.getDefault().getID();
        res.localeTag = Locale.getDefault().toLanguageTag();

        if (ctx != null) {
            try {
                ConnectivityManager cm = (ConnectivityManager) ctx.getSystemService(Context.CONNECTIVITY_SERVICE);
                if (cm != null) {
                    Network active = cm.getActiveNetwork();
                    if (active != null) {
                        NetworkCapabilities caps = cm.getNetworkCapabilities(active);
                        if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                            res.vpnActive = true;
                        }
                    }
                    for (Network net : cm.getAllNetworks()) {
                        NetworkCapabilities caps = cm.getNetworkCapabilities(net);
                        if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                            res.vpnActive = true;
                        }
                    }
                }
            } catch (Exception ignored) {
            }

            try {
                TelephonyManager tm = (TelephonyManager) ctx.getSystemService(Context.TELEPHONY_SERVICE);
                if (tm != null) {
                    res.simCountryIso = safeUpper(tm.getSimCountryIso());
                    res.networkCountryIso = safeUpper(tm.getNetworkCountryIso());
                    String op = tm.getNetworkOperatorName();
                    res.networkOperator = op == null ? "" : op.trim();
                }
            } catch (Exception ignored) {
            }
        }

        Set<String> seenPrefixes = new LinkedHashSet<>();
        try {
            Enumeration<NetworkInterface> ifaces = NetworkInterface.getNetworkInterfaces();
            if (ifaces != null) {
                for (NetworkInterface nif : Collections.list(ifaces)) {
                    if (!nif.isUp() || nif.isLoopback()) {
                        continue;
                    }
                    String name = nif.getName();
                    if (name == null) {
                        continue;
                    }
                    String low = name.toLowerCase(Locale.US);
                    if (low.startsWith("tun") || low.startsWith("wg") || low.startsWith("ppp")) {
                        res.vpnActive = true;
                        res.vpnInterfaces.add(name);
                        continue;
                    }
                    if (low.startsWith("wlan") || low.startsWith("rmnet") || low.startsWith("ccmni") || low.startsWith("eth")) {
                        res.physicalInterfaces.add(name);
                        for (InetAddress addr : Collections.list(nif.getInetAddresses())) {
                            if (addr instanceof Inet6Address && !addr.isLinkLocalAddress()
                                    && !addr.isLoopbackAddress() && !addr.isMulticastAddress()
                                    && !addr.isSiteLocalAddress()) {
                                String hostAddr = stripScope(addr.getHostAddress());
                                if (isUniqueLocalIpv6(hostAddr)) {
                                    continue;
                                }
                                String prefix = prefixKey(hostAddr);
                                if (!seenPrefixes.contains(prefix) && res.localIpv6List.size() < 2) {
                                    seenPrefixes.add(prefix);
                                    ScanModels.LocalIpv6Info info = new ScanModels.LocalIpv6Info();
                                    info.ifaceName = name;
                                    info.address = hostAddr;
                                    if (resolveLocalIpv6) {
                                        lookupLocalIpv6(info);
                                    }
                                    res.localIpv6List.add(info);
                                }
                            }
                        }
                    }
                }
            }
        } catch (Exception ignored) {
        }

        evaluateMismatch(res, exitCountryCode);
        return res;
    }

    public static void evaluateMismatch(ScanModels.DeviceEnvResult res, String exitCountryCode) {
        if (res == null) {
            return;
        }
        res.mismatchNotes.clear();
        res.envMismatch = false;
        String exitCc = exitCountryCode == null ? "" : exitCountryCode.trim().toUpperCase(Locale.US);
        if (exitCc.isEmpty()) {
            return;
        }

        if ("Asia/Shanghai".equalsIgnoreCase(res.timezoneId) && !"CN".equals(exitCc)) {
            res.envMismatch = true;
            res.mismatchNotes.add("系统时区 " + res.timezoneId + " 与出口国家 " + exitCc + " 不一致");
        }
        if (!res.simCountryIso.isEmpty() && !res.simCountryIso.equals(exitCc)) {
            res.envMismatch = true;
            res.mismatchNotes.add("SIM 国家码 " + res.simCountryIso + " 与出口国家 " + exitCc + " 不一致");
        }
        for (ScanModels.LocalIpv6Info v6 : res.localIpv6List) {
            if (!v6.resolvedCountryCode.isEmpty() && !v6.resolvedCountryCode.equalsIgnoreCase(exitCc)) {
                res.envMismatch = true;
                res.mismatchNotes.add("物理网卡 " + v6.ifaceName + " 公网 IPv6 归属 " + v6.resolvedLocation + " 与出口 " + exitCc + " 不一致");
            }
        }
    }

    private static void lookupLocalIpv6(ScanModels.LocalIpv6Info info) {
        HttpUtil.Response r = HttpUtil.get("https://ip.zxinc.org/api.php?type=json&ip=" + info.address, 4000, 5000, false);
        if (r.isOk() && ProbeParsers.parseZxincIpv6(r.body, info)) {
            return;
        }
        HttpUtil.Response fb = HttpUtil.get("https://ipinfo.io/" + info.address + "/json", 4000, 5000, false);
        if (fb.isOk()) {
            try {
                Map<String, Object> m = MiniJson.parseObject(fb.body);
                String cc = ProbeParsers.countryNameToIso(MiniJson.str(m, "country"));
                String city = MiniJson.str(m, "city");
                String region = MiniJson.str(m, "region");
                if (!cc.isEmpty()) {
                    info.resolvedCountryCode = cc;
                    info.resolvedLocation = (cc + " " + region + " " + city).trim();
                    info.resolvedIsp = MiniJson.str(m, "org");
                }
            } catch (Exception ignored) {
            }
        }
    }

    private static String stripScope(String addr) {
        int idx = addr.indexOf('%');
        return idx > 0 ? addr.substring(0, idx) : addr;
    }

    private static boolean isUniqueLocalIpv6(String addr) {
        String low = addr.toLowerCase(Locale.US);
        return low.startsWith("fc") || low.startsWith("fd");
    }

    private static String prefixKey(String addr) {
        String[] parts = addr.split(":");
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < Math.min(3, parts.length); i++) {
            if (i > 0) sb.append(':');
            sb.append(parts[i]);
        }
        return sb.toString();
    }

    private static String safeUpper(String s) {
        return s == null ? "" : s.trim().toUpperCase(Locale.US);
    }
}
