package cn.netpure.app.probe;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;

/**
 * Lightweight HttpURLConnection helper:
 * - Follows up to 4 redirects manually (supports cross-protocol http <-> https)
 * - Reads error streams on 4xx/5xx so API geo-block JSON payloads are preserved
 * - Caps read size at 64KB to prevent giant HTML CSP headers from wasting memory
 */
public final class HttpUtil {

    private static final int MAX_BODY_BYTES = 65536;
    private static final String USER_AGENT = "NetPure/1.0 (Android)";

    private HttpUtil() {}

    public static final class Response {
        public int code;
        public String body = "";
        public long ttfbMs;
        public String finalUrl = "";
        public String error = "";

        public boolean isOk() {
            return code >= 200 && code < 300;
        }
    }

    public static Response get(String url, int connectMs, int readMs, boolean noKeepAlive) {
        return request("GET", url, connectMs, readMs, noKeepAlive, 4, USER_AGENT);
    }

    public static Response getNoRedirect(String url, int connectMs, int readMs, String customUa) {
        return request("GET", url, connectMs, readMs, false, 0,
                (customUa == null || customUa.isEmpty()) ? USER_AGENT : customUa);
    }

    public static Response headOrGet(String url, int connectMs, int readMs) {
        return request("GET", url, connectMs, readMs, false, 4, USER_AGENT);
    }

    private static Response request(String method, String targetUrl, int connectMs, int readMs,
                                    boolean noKeepAlive, int maxRedirects, String userAgent) {
        Response res = new Response();
        res.finalUrl = targetUrl;
        String currentUrl = targetUrl;
        long startNs = System.nanoTime();

        for (int hop = 0; hop <= maxRedirects; hop++) {
            HttpURLConnection conn = null;
            try {
                URL url = new URL(currentUrl);
                conn = (HttpURLConnection) url.openConnection();
                conn.setRequestMethod(method);
                conn.setConnectTimeout(connectMs);
                conn.setReadTimeout(readMs);
                conn.setUseCaches(false);
                conn.setInstanceFollowRedirects(false);
                conn.setRequestProperty("User-Agent", userAgent);
                conn.setRequestProperty("Accept", "application/json, text/plain, */*");
                if (noKeepAlive) {
                    conn.setRequestProperty("Connection", "close");
                }

                conn.connect();
                int code = conn.getResponseCode();
                res.ttfbMs = (System.nanoTime() - startNs) / 1_000_000L;
                res.code = code;
                res.finalUrl = currentUrl;

                if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308) {
                    String location = conn.getHeaderField("Location");
                    if (location != null && !location.trim().isEmpty()) {
                        if (hop < maxRedirects) {
                            URL base = new URL(currentUrl);
                            currentUrl = new URL(base, location.trim()).toString();
                            continue;
                        } else {
                            res.finalUrl = location.trim();
                            return res;
                        }
                    }
                }

                InputStream stream = code >= 400 ? conn.getErrorStream() : conn.getInputStream();
                if (stream == null && code >= 400) {
                    stream = conn.getInputStream();
                }
                if (stream != null) {
                    res.body = readLimitedUtf8(stream, MAX_BODY_BYTES);
                }
                return res;
            } catch (Exception e) {
                res.ttfbMs = (System.nanoTime() - startNs) / 1_000_000L;
                res.error = e.getClass().getSimpleName() + (e.getMessage() == null ? "" : ": " + e.getMessage());
                return res;
            } finally {
                if (conn != null) {
                    conn.disconnect();
                }
            }
        }
        res.error = "Too many redirects";
        return res;
    }

    private static String readLimitedUtf8(InputStream in, int maxBytes) throws IOException {
        try (InputStream is = in) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int total = 0;
            int n;
            while (total < maxBytes && (n = is.read(buf, 0, Math.min(buf.length, maxBytes - total))) != -1) {
                out.write(buf, 0, n);
                total += n;
            }
            return new String(out.toByteArray(), StandardCharsets.UTF_8);
        }
    }
}
