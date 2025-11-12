package com.promedia.efristest;

import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Signature;
import java.util.Base64;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import java.security.Security;
import java.nio.file.Paths;

public class SignatureUtil {

    // KEYSTORE DETAILS: REPLACE WITH YOUR ACTUAL KEY DETAILS
    private static final String KEYSTORE_FOLDER = "keystore";
    private static final String KEYSTORE_FILENAME = "senteonline.p12"; // <-- Your filename
    private static final String KEYSTORE_PASSWORD = "123456";               // <-- Your p12 password
    private static final String KEY_ALIAS = "senteonline";                // <-- Your key alias

    static {
        Security.addProvider(new BouncyCastleProvider());
    }

    /** Default (kept for T102): SHA256withRSA */
    public static String generateSignature(String dataToSign) throws Exception {
        return generateSignatureWithAlg(dataToSign, "SHA256withRSA");
    }

    /** NEW: allow choosing algorithm, e.g., SHA1withRSA for T104 */
    public static String generateSignatureWithAlg(String dataToSign, String algorithm) throws Exception {
        PrivateKey privateKey = loadPrivateKey();
        Signature rsaSignature = Signature.getInstance(algorithm, "BC");
        rsaSignature.initSign(privateKey);
        rsaSignature.update(dataToSign.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        byte[] signatureBytes = rsaSignature.sign();
        return Base64.getEncoder().encodeToString(signatureBytes);
    }

    // === expose the same private key for decrypt ===
    public static PrivateKey loadPrivateKeyForDecrypt() throws Exception {
        return loadPrivateKey();
    }

    // Internal: load PKCS12 private key
    private static PrivateKey loadPrivateKey() throws Exception {
        String cwd = Paths.get("").toAbsolutePath().toString();
        String fullPath = cwd + File.separator + KEYSTORE_FOLDER + File.separator + KEYSTORE_FILENAME;

        File keystoreFile = new File(fullPath);
        if (!keystoreFile.exists()) {
            System.err.println("Keystore file not found at: " + fullPath);
            throw new Exception("Keystore file not found. Check if the 'keystore' folder exists in your project root.");
        }

        try (InputStream is = new FileInputStream(keystoreFile)) {
            KeyStore ks = KeyStore.getInstance("PKCS12");
            ks.load(is, KEYSTORE_PASSWORD.toCharArray());

            PrivateKey privateKey = (PrivateKey) ks.getKey(KEY_ALIAS, KEYSTORE_PASSWORD.toCharArray());
            if (privateKey == null) {
                throw new Exception("Private key not found in keystore for alias: " + KEY_ALIAS + ". Check alias/password.");
            }
            return privateKey;
        }
    }
    
    
    // Add this to SignatureUtil.java
public static String generateSignatureSHA1(String dataToSign) throws Exception {
    PrivateKey privateKey = loadPrivateKey();
    Signature rsaSignature = Signature.getInstance("SHA1withRSA", "BC");
    rsaSignature.initSign(privateKey);
    rsaSignature.update(dataToSign.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    byte[] signatureBytes = rsaSignature.sign();
    return java.util.Base64.getEncoder().encodeToString(signatureBytes);
}
}