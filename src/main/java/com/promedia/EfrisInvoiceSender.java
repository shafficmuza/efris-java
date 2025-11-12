import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.promedia.efristest.SignatureUtil;


import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.FileWriter;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public class EfrisInvoiceSender {

    // ====== CONFIG ======
    private static final String API_UAT_URL = "https://efristest.ura.go.ug/efrisws/ws/taapp/getInformation";

    private static final String YOUR_TIN        = "1003501532";
    private static final String YOUR_DEVICE_NO  = "1003501532_01";
    private static final String YOUR_USER_NAME  = "admin";
    private static final String YOUR_DEVICE_MAC = "FFFFFFFFFFFF";
    private static final String YOUR_BRN        = "172708"; // <- IMPORTANT: your actual branch number
    private static final String YOUR_TAXPAYER_ID = "1"; // <- confirm this matches portal
    //private static final String YOUR_TAXPAYER_ID = "322640704990020448";

    // Some deployments expect APP04 (official) but others accept AP04; we try both.
    private static final String[] APP_IDS = new String[] {"AP04", "AP04"};

    // dynamic AES key (Base64 of raw bytes)
    private static String CURRENT_AES_KEY = null;

    // Fixed IV for AES/CBC demo (EFRIS doesn’t require a random IV here)
    private static final byte[] ZERO_IV_16 = new byte[16];

    public static void main(String[] args) {
        try {
            // 1) T104 → obtain DAILY AES key
            CURRENT_AES_KEY = getSymmetricKeyFromT104();
            if (CURRENT_AES_KEY == null || CURRENT_AES_KEY.isBlank()) {
                throw new IllegalStateException("Failed to obtain AES key from T104.");
            }

            // 2) Build a sample T102 (or your target interface) using that key
            String requestBody = createEfrisRequestBody();
            savePayloadToFile("Request", "payload.json", requestBody);
            System.out.println("--- Request Payload Saved to Request/payload.json ---");

            // 3) Send
            String response = sendPostRequest(requestBody);
            savePayloadToFile("Response", "response.json", response);
            System.out.println("\n--- Response Body Saved to Response/response.json ---");

        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    // ====== Build a (dummy) encrypted business request (e.g., T102) ======
    private static String createEfrisRequestBody() throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        ObjectNode rootNode = mapper.createObjectNode();
        ObjectNode dataNode = mapper.createObjectNode();

        String innerPayload = generateInnerInvoicePayload();

        String encryptedContent = encryptAesCbcPkcs5ToBase64(innerPayload, CURRENT_AES_KEY, ZERO_IV_16);
        String signatureOverCiphertext = SignatureUtil.generateSignature(encryptedContent);

        dataNode.put("content", encryptedContent);
        dataNode.put("signature", signatureOverCiphertext);

        ObjectNode dataDescriptionNode = mapper.createObjectNode();
        dataDescriptionNode.put("codeType", "0");
        dataDescriptionNode.put("encryptCode", "1");
        dataDescriptionNode.put("zipCode", "0");
        dataNode.set("dataDescription", dataDescriptionNode);
        rootNode.set("data", dataNode);

        ObjectNode globalInfoNode = mapper.createObjectNode();
        globalInfoNode.put("appId", "AP04"); // T102 uses AP01 per tech doc
        globalInfoNode.put("version", "1.1.20191201");
        globalInfoNode.put("dataExchangeId", UUID.randomUUID().toString().replaceAll("-", ""));
        globalInfoNode.put("interfaceCode", "T102");
        globalInfoNode.put("requestCode", "TP");
        globalInfoNode.put("requestTime", LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")));
        globalInfoNode.put("responseCode", "TA");
        globalInfoNode.put("userName", YOUR_USER_NAME);
        globalInfoNode.put("deviceMAC", YOUR_DEVICE_MAC);
        globalInfoNode.put("deviceNo", YOUR_DEVICE_NO);
        globalInfoNode.put("tin", YOUR_TIN);
        globalInfoNode.put("brn", YOUR_BRN);
        globalInfoNode.put("taxpayerID", YOUR_TAXPAYER_ID);
        globalInfoNode.put("longitude", "0.0");
        globalInfoNode.put("latitude", "0.0");
        rootNode.set("globalInfo", globalInfoNode);

        rootNode.set("returnStateInfo", mapper.createObjectNode());

        return mapper.writerWithDefaultPrettyPrinter().writeValueAsString(rootNode);
    }

    private static String generateInnerInvoicePayload() {
        return "{\n" +
            "  \"invoiceUpload\": [\n" +
            "    {\n" +
            "      \"sellerTin\": \"" + YOUR_TIN + "\",\n" +
            "      \"buyerTin\": \"BUYER_TIN_IF_ANY\",\n" +
            "      \"invoiceNo\": \"INV" + System.currentTimeMillis() + "\",\n" +
            "      \"currency\": \"UGX\",\n" +
            "      \"totalAmount\": 200.00,\n" +
            "      \"taxAmount\": 180.00,\n" +
            "      \"invoiceItems\": [\n" +
            "        {\n" +
            "          \"itemCode\": \"BREAD01\",\n" +
            "          \"itemName\": \"BREAD 1KG\",\n" +
            "          \"quantity\": 1.0,\n" +
            "          \"unitPrice\": 200.00,\n" +
            "          \"taxRate\": 0.18,\n" +
            "          \"total\": 200.00\n" +
            "        }\n" +
            "      ],\n" +
            "      \"payWay\": \"Cash\"\n" +
            "    }\n" +
            "  ]\n" +
            "}";
    }

    private static String sendPostRequest(String requestBody) throws Exception {
        URL url = new URL(API_UAT_URL);
        HttpURLConnection conn = (HttpURLConnection) url.openConnection();
        conn.setRequestMethod("POST");
        conn.setRequestProperty("Content-Type", "application/json; utf-8");
        conn.setRequestProperty("Accept", "application/json");
        conn.setDoOutput(true);

        try (OutputStream os = conn.getOutputStream()) {
            os.write(requestBody.getBytes(StandardCharsets.UTF_8));
        }

        int responseCode = conn.getResponseCode();
        StringBuilder response = new StringBuilder();
        try (BufferedReader br = new BufferedReader(new InputStreamReader(
                (responseCode >= 200 && responseCode < 300) ? conn.getInputStream() : conn.getErrorStream(),
                StandardCharsets.UTF_8))) {
            String responseLine;
            while ((responseLine = br.readLine()) != null) response.append(responseLine.trim());
        }
        return response.toString();
    }

    private static void savePayloadToFile(String directoryName, String fileName, String content) throws Exception {
        Path directoryPath = Paths.get(directoryName);
        if (!Files.exists(directoryPath)) {
            Files.createDirectories(directoryPath);
            System.out.println("Created directory: " + directoryPath.toAbsolutePath());
        }
        Path filePath = directoryPath.resolve(fileName);
        try (FileWriter fileWriter = new FileWriter(filePath.toFile())) {
            fileWriter.write(content);
        }
    }

    // ====== T104: Get AES key ======
   private static String getSymmetricKeyFromT104() throws Exception {
    Exception lastEx = null;
    StringBuilder summary = new StringBuilder();

    final String appId = "AP04"; // <- your env rejects APP04 with code 30; use AP04 here

    try {
        String key = getSymmetricKey_T104_V3(appId, summary);
        saveText("Response", "t104_response.json",
                 (key != null && !key.isBlank())
                 ? ("OK. AES key obtained (Base64). Attempts:\n" + summary.toString())
                 : ("All T104 attempts done but no key.\n" + summary.toString()));
        if (key != null && !key.isBlank()) return key;
    } catch (Exception ex) {
        lastEx = ex;
    }

    saveText("Response", "t104_response.json",
             "All T104 variants failed. See individual *_request_*.json and *_response_*.json for details.\n" +
             summary.toString());
    throw new IllegalStateException("All T104 variants failed. Check Response/t104_response.json for details.", lastEx);
}

private static String getSymmetricKey_T104_V3(String appId, StringBuilder summary) throws Exception {
    ObjectMapper mapper = new ObjectMapper();

    // --- globalInfo for S2S v3 ---
    ObjectNode global = mapper.createObjectNode();
    global.put("appId", appId);
    global.put("version", "1.1.20191201");
    String dataExchangeId = UUID.randomUUID().toString().replaceAll("-", "");
    global.put("dataExchangeId", dataExchangeId);
    global.put("interfaceCode", "T104");
    global.put("requestCode", "TP");
    String reqTime = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss"));
    global.put("requestTime", reqTime);
    global.put("responseCode", "TA");
    global.put("userName", YOUR_USER_NAME);
    global.put("deviceMAC", YOUR_DEVICE_MAC);
    global.put("deviceNo", YOUR_DEVICE_NO);
    global.put("tin", YOUR_TIN);
    global.put("brn", YOUR_BRN); // "172708"
    global.put("taxpayerID", YOUR_TAXPAYER_ID);
    global.put("longitude", "0.0");
    global.put("latitude", "0.0");
    global.put("agentType", "0");

    // identity payload (unencrypted)
    ObjectNode identity = mapper.createObjectNode();
    identity.put("tin", YOUR_TIN);
    identity.put("deviceNo", YOUR_DEVICE_NO);
    identity.put("brn", YOUR_BRN);
    identity.put("taxpayerID", YOUR_TAXPAYER_ID);
    String contentB64 = Base64.getEncoder().encodeToString(mapper.writeValueAsBytes(identity));

    ObjectNode data = mapper.createObjectNode();
    data.put("content", contentB64);
    ObjectNode desc = mapper.createObjectNode();
    desc.put("codeType", "0");
    desc.put("encryptCode", "0");
    desc.put("zipCode", "0");
    data.set("dataDescription", desc);

    // ******** KEY CHANGE: include dataExchangeId as primary signature format ********
    String s1 = global.get("appId").asText() + "|" +
                global.get("dataExchangeId").asText() + "|" +
                global.get("interfaceCode").asText() + "|" +
                global.get("requestTime").asText();
    String s2 = global.get("appId").asText() + "|" +
                global.get("interfaceCode").asText() + "|" +
                global.get("requestTime").asText();
    String s3 = contentB64;

    String[] toSignChoices = new String[] { s1, s2, s3 };

    Exception last = null;
    for (int i = 0; i < toSignChoices.length; i++) {
        String toSign = toSignChoices[i];
        String sigB64 = SignatureUtil.generateSignature(toSign);
        data.put("signature", sigB64);

        ObjectNode root = mapper.createObjectNode();
        root.set("data", data);
        root.set("globalInfo", global);
        root.set("returnStateInfo", mapper.createObjectNode());

        String reqJson = mapper.writerWithDefaultPrettyPrinter().writeValueAsString(root);
        String reqName = "t104_request_V3_" + appId + "_sigTry" + (i + 1) + ".json";
        saveText("Request", reqName, reqJson);

        HttpResult http = postJsonWithStatus(reqJson);
        String respName = "t104_response_V3_" + appId + "_sigTry" + (i + 1) + ".json";
        saveText("Response", respName, prettyOrRaw(http.body));

        debugHeaders(http.headers);

        String line = "[T104][" + appId + "][sigTry=" + (i + 1) + "] HTTP " + http.status + "  ";
        JsonNode respNode = mapper.readTree(http.body);
        JsonNode rsi = respNode.get("returnStateInfo");
        if (rsi != null && rsi.hasNonNull("returnCode")) {
            String rc = rsi.get("returnCode").asText("");
            String rm = rsi.hasNonNull("returnMessage") ? rsi.get("returnMessage").asText("") : "";
            System.out.println("[T104] returnCode=" + rc + ", returnMessage=" + rm);
            line += "returnCode=" + rc + ", returnMessage=" + rm + "  ";
            boolean ok = "0000".equals(rc) || "00".equals(rc);
            if (!ok) {
                last = new IllegalStateException("T104 failed: " + rc + " - " + rm);
                summary.append(line).append("(no key)\n");
                continue;
            }
        }

        String aesKeyBase64 = tryExtractKeyFromResponse(respNode);
        if (aesKeyBase64 != null) {
            summary.append(line).append("(key extracted)\n");
            return aesKeyBase64;
        } else {
            last = new IllegalStateException("T104 content present but no encrypted key field.");
            summary.append(line).append("(content present but no key)\n");
        }
    }

    throw new IllegalStateException("T104 " + appId + " finished without a key: " + (last != null ? last.getMessage() : "unknown"));
}
    
    
    
    
    
    
    private static String tryExtractKeyFromResponse(JsonNode respNode) throws Exception {
        ObjectMapper mapper = new ObjectMapper();

        // 1) content path (typical)
        JsonNode dataNode = respNode.get("data");
        if (dataNode != null) {
            // 1a) try in content
            if (dataNode.hasNonNull("content")) {
                String content64 = dataNode.get("content").asText("");
                if (!content64.isBlank()) {
                    String contentJson = new String(Base64.getDecoder().decode(content64), StandardCharsets.UTF_8);
                    JsonNode contentObj = mapper.readTree(contentJson);
                    String encKeyB64 = firstNonBlank(contentObj,
                            "passowrdDes", "passwordDes", "passwordDES", "symmetricKey", "key");
                    if (encKeyB64 != null && !encKeyB64.isBlank()) {
                        byte[] encKeyBytes = Base64.getDecoder().decode(encKeyB64);
                        byte[] rawAesBytes = rsaDecryptPkcs1(encKeyBytes);
                        return Base64.getEncoder().encodeToString(rawAesBytes);
                    }
                }
            }
            // 1b) try directly under data (just in case some envs return it there)
            String encKeyB64 = firstNonBlank(dataNode,
                    "passowrdDes", "passwordDes", "passwordDES", "symmetricKey", "key");
            if (encKeyB64 != null && !encKeyB64.isBlank()) {
                byte[] encKeyBytes = Base64.getDecoder().decode(encKeyB64);
                byte[] rawAesBytes = rsaDecryptPkcs1(encKeyBytes);
                return Base64.getEncoder().encodeToString(rawAesBytes);
            }
        }
        return null;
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

    private static String prettyOrRaw(String maybeJson) {
        try {
            ObjectMapper m = new ObjectMapper();
            return m.writerWithDefaultPrettyPrinter().writeValueAsString(m.readTree(maybeJson));
        } catch (Exception ignore) {
            return maybeJson;
        }
    }

    private static void saveText(String dir, String file, String content) {
        try {
            Path p = Paths.get(dir);
            if (!Files.exists(p)) Files.createDirectories(p);
            Files.writeString(p.resolve(file), content, StandardCharsets.UTF_8);
        } catch (Exception ignore) {}
    }

    private static void debugHeaders(Map<String, List<String>> headers) {
        if (headers == null) return;
        for (var e : headers.entrySet()) {
            String k = e.getKey();
            for (String v : e.getValue()) {
                System.out.println("[HDR] " + (k == null ? "(status)" : k) + ": " + v);
            }
        }
    }

    // ---------- HTTP helper ----------
    private static class HttpResult {
        final int status;
        final String body;
        final Map<String, List<String>> headers;
        HttpResult(int status, String body, Map<String, List<String>> headers) {
            this.status = status; this.body = body; this.headers = headers;
        }
    }

    private static HttpResult postJsonWithStatus(String json) throws Exception {
        URL url = new URL(API_UAT_URL);
        HttpURLConnection conn = (HttpURLConnection) url.openConnection();
        conn.setRequestMethod("POST");
        conn.setRequestProperty("Content-Type", "application/json; charset=utf-8");
        conn.setRequestProperty("Accept", "application/json");
        conn.setRequestProperty("User-Agent", "efristest-client/1.0");
        conn.setConnectTimeout(30000);
        conn.setReadTimeout(60000);
        conn.setDoOutput(true);

        try (OutputStream os = conn.getOutputStream()) {
            os.write(json.getBytes(StandardCharsets.UTF_8));
        }

        int rc = conn.getResponseCode();
        StringBuilder sb = new StringBuilder();
        try (BufferedReader br = new BufferedReader(new InputStreamReader(
                (rc >= 200 && rc < 300) ? conn.getInputStream() : conn.getErrorStream(),
                StandardCharsets.UTF_8))) {
            String line;
            while ((line = br.readLine()) != null) sb.append(line);
        }
        return new HttpResult(rc, sb.toString(), conn.getHeaderFields());
    }

    // ---------- Crypto helpers ----------
    private static String encryptAesCbcPkcs5ToBase64(String plainJson, String base64Key, byte[] iv16) throws Exception {
        byte[] keyBytes = Base64.getDecoder().decode(base64Key);
        if (!(keyBytes.length == 16 || keyBytes.length == 24 || keyBytes.length == 32)) {
            throw new IllegalArgumentException("AES key must be 16/24/32 bytes. Got " + keyBytes.length);
        }
        SecretKeySpec keySpec = new SecretKeySpec(keyBytes, "AES");
        IvParameterSpec ivSpec = new IvParameterSpec(iv16);
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, keySpec, ivSpec);
        byte[] enc = cipher.doFinal(plainJson.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(enc);
    }

    private static byte[] rsaDecryptPkcs1(byte[] ciphertext) throws Exception {
        java.security.PrivateKey privateKey = SignatureUtil.loadPrivateKeyForDecrypt();
        Cipher cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        cipher.init(Cipher.DECRYPT_MODE, privateKey);
        return cipher.doFinal(ciphertext);
    }
}