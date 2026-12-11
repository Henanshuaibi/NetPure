import cn.netpure.app.model.ScanModels;
import cn.netpure.app.util.MiniJson;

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

    public static void main(String[] args) {
        testMiniJsonRoundTrip();
        testScanModelsDefaults();
        System.out.println("ALL TESTS PASSED (" + passed + " assertions)");
    }
}
