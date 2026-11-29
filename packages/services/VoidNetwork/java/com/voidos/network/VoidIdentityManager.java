package com.voidos.network;

import android.util.Base64;
import android.util.Log;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;

public class VoidIdentityManager {
    private static final String TAG = "VoidIdentityManager";
    private static final String KEY_DIR = "/data/system/voidos/keys";
    private static final String PRIV_KEY_FILE = KEY_DIR + "/node.priv";
    private static final String PUB_KEY_FILE = KEY_DIR + "/node.pub";
    private static final String EC_CURVE = "secp256r1";
    private static final String SIGN_ALGO = "SHA256withECDSA";

    private KeyPair mNodeKeyPair;
    private String mNodeId;

    public VoidIdentityManager() {
        initializeIdentity();
    }

    private synchronized void initializeIdentity() {
        try {
            File dir = new File(KEY_DIR);
            if (!dir.exists()) {
                dir.mkdirs();
            }

            File privFile = new File(PRIV_KEY_FILE);
            File pubFile = new File(PUB_KEY_FILE);

            if (privFile.exists() && pubFile.exists()) {
                mNodeKeyPair = loadKeyPair(privFile, pubFile);
            } else {
                mNodeKeyPair = generateNewKeyPair();
                saveKeyPair(mNodeKeyPair, privFile, pubFile);
            }

            if (mNodeKeyPair != null) {
                mNodeId = deriveNodeId(mNodeKeyPair.getPublic());
            }
        } catch (Exception e) {
            Log.e(TAG, "Identity initialization failed", e);
        }
    }

    private KeyPair generateNewKeyPair() throws Exception {
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("EC");
        ECGenParameterSpec ecSpec = new ECGenParameterSpec(EC_CURVE);
        keyGen.initialize(ecSpec, new SecureRandom());
        return keyGen.generateKeyPair();
    }

    private void saveKeyPair(KeyPair pair, File privFile, File pubFile) throws Exception {
        try (FileOutputStream fosPriv = new FileOutputStream(privFile)) {
            fosPriv.write(pair.getPrivate().getEncoded());
        }
        privFile.setReadable(false, false);
        privFile.setReadable(true, true);
        privFile.setWritable(false, false);
        privFile.setWritable(true, true);

        try (FileOutputStream fosPub = new FileOutputStream(pubFile)) {
            fosPub.write(pair.getPublic().getEncoded());
        }
        pubFile.setReadable(true, false);
        pubFile.setWritable(false, false);
        pubFile.setWritable(true, true);
    }

    private KeyPair loadKeyPair(File privFile, File pubFile) throws Exception {
        byte[] privBytes = readAllBytes(privFile);
        byte[] pubBytes = readAllBytes(pubFile);

        KeyFactory keyFactory = KeyFactory.getInstance("EC");
        PrivateKey privateKey = keyFactory.generatePrivate(new PKCS8EncodedKeySpec(privBytes));
        PublicKey publicKey = keyFactory.generatePublic(new X509EncodedKeySpec(pubBytes));

        return new KeyPair(publicKey, privateKey);
    }

    private byte[] readAllBytes(File file) throws Exception {
        byte[] data = new byte[(int) file.length()];
        try (FileInputStream fis = new FileInputStream(file)) {
            int offset = 0;
            int read;
            while (offset < data.length && (read = fis.read(data, offset, data.length - offset)) != -1) {
                offset += read;
            }
        }
        return data;
    }

    public String deriveNodeId(PublicKey publicKey) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] hash = digest.digest(publicKey.getEncoded());
        StringBuilder hex = new StringBuilder();
        for (int i = 0; i < 16; i++) {
            hex.append(String.format("%02x", hash[i]));
        }
        return hex.toString();
    }

    public String getNodeId() {
        return mNodeId;
    }

    public String getEncodedPublicKey() {
        if (mNodeKeyPair == null) {
            return null;
        }
        return Base64.encodeToString(mNodeKeyPair.getPublic().getEncoded(), Base64.NO_WRAP);
    }

    public String getEncodedPrivateKey() {
        if (mNodeKeyPair == null) {
            return null;
        }
        return Base64.encodeToString(mNodeKeyPair.getPrivate().getEncoded(), Base64.NO_WRAP);
    }

    public String signPayload(String payload) {
        if (mNodeKeyPair == null || payload == null) {
            return null;
        }
        try {
            Signature signature = Signature.getInstance(SIGN_ALGO);
            signature.initSign(mNodeKeyPair.getPrivate(), new SecureRandom());
            signature.update(payload.getBytes(StandardCharsets.UTF_8));
            return Base64.encodeToString(signature.sign(), Base64.NO_WRAP);
        } catch (Exception e) {
            Log.e(TAG, "Payload signing failed", e);
            return null;
        }
    }

    public boolean verifyPayload(String payload, String signatureBase64, String senderPubKeyBase64) {
        if (payload == null || signatureBase64 == null || senderPubKeyBase64 == null) {
            return false;
        }
        try {
            byte[] pubBytes = Base64.decode(senderPubKeyBase64, Base64.NO_WRAP);
            KeyFactory keyFactory = KeyFactory.getInstance("EC");
            PublicKey senderPubKey = keyFactory.generatePublic(new X509EncodedKeySpec(pubBytes));

            Signature signature = Signature.getInstance(SIGN_ALGO);
            signature.initVerify(senderPubKey);
            signature.update(payload.getBytes(StandardCharsets.UTF_8));

            byte[] sigBytes = Base64.decode(signatureBase64, Base64.NO_WRAP);
            return signature.verify(sigBytes);
        } catch (Exception e) {
            Log.e(TAG, "Signature verification error", e);
            return false;
        }
    }
}
