package com.promedia.efristest;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import javax.crypto.Cipher;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.*;

public class EfrisT104Probe {

    private static final String API_UAT_URL = "https://efristest.ura.go.ug/efrisws/ws/taapp/getInformation";

    // --- YOUR REGISTRATION DETAILS ---
    private static final String TIN         = "1003501532";
    private static final String DEVICE_NO   = "1003501532_01";
    private static final String USER_NAME   = "admin";
    private static final String DEVICE_MAC  = "FFFFFFFFFFFF";

    // From your notes
    private static final String BRN         = "172708";                // important
    private static final String TAXPAYER_ID = "322640704990020448";    // from earlier echo

    public static void main(String[] args) {
        try {
            ProbeResult r = callT104_v3_andExtractAES();

            java.lang.System.out.println("\n==== T104 v3 RESULT ====");
            java.lang.System.out.println("HTTP Status: " + r.httpStatus);
            java.lang.System.out.println("ReturnCode : " + r.returnCode);
            java.lang.System.out.println("ReturnMsg  : " + r.returnMessage);

            if (r.innerContentJson != null) {
                java.lang.System.out.println("\n-- Decoded data.content (inner JSON) --");
                java.lang.System.out.println(pretty(r.innerContentJson));
            } else {
                java.lang.System.out.println("\n(No inner content JSON present.)");
            }

            if (r.aesKeyRaw != null) {
                java.lang.System.out.println("\n-- AES key obtained from T104 --");
                java.lang.System.out.println("Base64: " + Base64.getEncoder().encodeToString(r.aesKeyRaw));
                java.lang.System.out.println("Hex   : " + toHex(r.aesKeyRaw));
            } else {
                java.lang.System.out.println("\n(No AES key field present in inner content.)");
            }

        } catch (Exception e) {
            java.lang.System.err.println("T104 probe failed: " + e.getMessage());
            e.printStackTrace();
        }
    }

    private static ProbeResult callT104_v3_andExtractAES() throws Exception {
        ObjectMapper mapper = new ObjectMapper();

        // --- globalInfo (v3 S2S) ---
        ObjectNode global = mapper.createObjectNode();
        global.put("appId", "AP04"); // v3 S2S appId
        global.put("version", "1.1.20191201");
        global.put("dataExchangeId", UUID.randomUUID().toString().replace("-", ""));
        global.put("interfaceCode", "T104");
        global.put("requestCode", "TP");
        String reqTime = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss"));
        global.put("requestTime", reqTime);
        global.put("responseCode", "TA");
        global.put("userName", USER_NAME);
        global.put("deviceMAC", DEVICE_MAC);
        global.put("deviceNo", DEVICE_NO);
        global.put("tin", TIN);
        global.put("brn", BRN);
        global.put("taxpayerID", TAXPAYER_ID);
        global.put("longitude", "0.0");
        global.put("latitude", "0.0");
        global.put("agentType", "0");

        // --- data (encryptCode=0) with identity content (Base64 of JSON) ---
        ObjectNode identity = mapper.createObjectNode();
        identity.put("tin", TIN);
        identity.put("deviceNo", DEVICE_NO);
        identity.put("brn", BRN);
        identity.put("taxpayerID", TAXPAYER_ID);

        String contentB64 = Base64.getEncoder().encodeToString(
                mapper.writeValueAsBytes(identity)
        );

        ObjectNode data = mapper.createObjectNode();
        data.put("content", contentB64);
        ObjectNode desc = mapper.createObjectNode();
        desc.put("codeType", "0");
        desc.put("encryptCode", "0");
        desc.put("zipCode", "0");
        data.set("dataDescription", desc);

        // Two common v3 signature inputs:
        String[] toSignCandidates = new String[] {
            global.get("appId").asText() + "|" + global.get("interfaceCode").asText() + "|" + global.get("requestTime").asText(),
            contentB64
        };

        Exception last = null;
        for (int i = 0; i < toSignCandidates.length; i++) {
            String toSign = toSignCandidates[i];
            String sigB64 = SignatureUtil.generateSignature(toSign);

            ObjectNode root = mapper.createObjectNode();
            ObjectNode dataWithSig = data.deepCopy();
            dataWithSig.put("signature", sigB64);
            root.set("data", dataWithSig);
            root.set("globalInfo", global);
            root.set("returnStateInfo", mapper.createObjectNode());

            String reqJson = mapper.writeValueAsString(root);

            java.lang.System.out.println("[T104] (sigTry" + (i + 1) + ") toSign=" + truncate(toSign, 140));
            java.lang.System.out.println("[T104] (sigTry" + (i + 1) + ") signature=" + truncate(sigB64, 160));

            HttpResult http = postJson(API_UAT_URL, reqJson);
            printHeaders(http.headers);
            java.lang.System.out.println("[T104] HTTP " + http.status);
            java.lang.System.out.println(prettyOrRaw(http.body));

            JsonNode resp = mapper.readTree(http.body);
            JsonNode rsi = resp.path("returnStateInfo");
            String rc = rsi.hasNonNull("returnCode") ? rsi.get("returnCode").asText() : "";
            String rm = rsi.hasNonNull("returnMessage") ? rsi.get("returnMessage").asText() : "";

            java.lang.System.out.println("[T104] returnCode=" + rc + ", returnMessage=" + rm);

            boolean ok = "00".equals(rc) || "0000".equals(rc);
            if (!ok) { last = new IllegalStateException("T104 failed: " + rc + " - " + rm); continue; }

            JsonNode dataNode = resp.path("data");
            if (dataNode.hasNonNull("content")) {
                String content64 = dataNode.get("content").asText();
                String innerJson = new String(Base64.getDecoder().decode(content64), StandardCharsets.UTF_8);

                JsonNode inner = mapper.readTree(innerJson);
                String encKeyB64 = firstNonBlank(inner, "passowrdDes", "passwordDes", "passwordDES", "symmetricKey", "key");

                byte[] aesRaw = null;
                if (encKeyB64 != null && !encKeyB64.isBlank()) {
                    byte[] encKeyBytes = Base64.getDecoder().decode(encKeyB64);
                    aesRaw = rsaDecryptPkcs1(encKeyBytes);
                }

                return new ProbeResult(http.status, rc, rm, innerJson, aesRaw);
            } else {
                last = new IllegalStateException("Success but no data.content present.");
            }
        }

        throw new IllegalStateException("T104 v3 finished without a key: " +
                (last != null ? last.getMessage() : "unknown"));
    }

    // ---------- helpers ----------

    private static class ProbeResult {
        final int httpStatus;
        final String returnCode;
        final String returnMessage;
        final String innerContentJson;
        final byte[] aesKeyRaw;
        ProbeResult(int httpStatus, String returnCode, String returnMessage,
                    String innerContentJson, byte[] aesKeyRaw) {
            this.httpStatus = httpStatus;
            this.returnCode = returnCode;
            this.returnMessage = returnMessage;
            this.innerContentJson = innerContentJson;
            this.aesKeyRaw = aesKeyRaw;
        }
    }

    private static class HttpResult {
        final int status;
        final String body;
        final Map<String, List<String>> headers;
        HttpResult(int status, String body, Map<String, List<String>> headers) {
            this.status = status; this.body = body; this.headers = headers;
        }
    }

    private static HttpResult postJson(String urlStr, String json) throws Exception {
        URL url = new URL(urlStr);
        HttpURLConnection c = (HttpURLConnection) url.openConnection();
        c.setRequestMethod("POST");
        c.setRequestProperty("Content-Type", "application/json; charset=utf-8");
        c.setRequestProperty("Accept", "application/json");
        c.setRequestProperty("User-Agent", "efris-probe/1.0");
        c.setDoOutput(true);
        c.setConnectTimeout(30000);
        c.setReadTimeout(60000);

        try (OutputStream os = c.getOutputStream()) {
            os.write(json.getBytes(StandardCharsets.UTF_8));
        }

        int code = c.getResponseCode();
        StringBuilder sb = new StringBuilder();
        try (BufferedReader br = new BufferedReader(new InputStreamReader(
                (code >= 200 && code < 300) ? c.getInputStream() : c.getErrorStream(),
                StandardCharsets.UTF_8))) {
            String line;
            while ((line = br.readLine()) != null) sb.append(line);
        }
        return new HttpResult(code, sb.toString(), c.getHeaderFields());
    }

    private static byte[] rsaDecryptPkcs1(byte[] ciphertext) throws Exception {
        PrivateKey privateKey = SignatureUtil.loadPrivateKeyForDecrypt();
        Cipher cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        cipher.init(Cipher.DECRYPT_MODE, privateKey);
        return cipher.doFinal(ciphertext);
    }

    private static String firstNonBlank(JsonNode obj, String... names) {
        if (obj == null) return null;
        for (String n : names) {
            if (obj.hasNonNull(n)) {
                String v = obj.get(n).asText();
                if (v != null && !v.isBlank()) return v;
            }
        }
        return null;
    }

    private static void printHeaders(Map<String, List<String>> headers) {
        if (headers == null) return;
        for (var e : headers.entrySet()) {
            String k = e.getKey();
            for (String v : e.getValue()) {
                java.lang.System.out.println("[HDR] " + (k == null ? "(status)" : k) + ": " + v);
            }
        }
    }

    private static String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b: bytes) sb.append(String.format("%02x", b));
        return sb.toString();
    }

    private static String truncate(String s, int max) {
        if (s == null) return "";
        if (s.length() <= max) return s;
        return s.substring(0, max) + "...(truncated)";
    }

    private static String pretty(String json) {
        try {
            ObjectMapper m = new ObjectMapper();
            return m.writerWithDefaultPrettyPrinter().writeValueAsString(m.readTree(json));
        } catch (Exception e) {
            return json;
        }
    }

    private static String prettyOrRaw(String maybeJson) {
        try {
            ObjectMapper m = new ObjectMapper();
            return m.writerWithDefaultPrettyPrinter().writeValueAsString(m.readTree(maybeJson));
        } catch (Exception ignore) {
            return maybeJson;
        }
    }
}