package com.voidos.network;

import android.util.Base64;
import android.util.Log;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public class VoidMessageStore {
    private static final String TAG = "VoidMessageStore";
    private static final String STORE_DIR = "/data/system/voidos";
    private static final String STORE_FILE = STORE_DIR + "/inbox.enc";
    private static final String CIPHER_ALGO = "AES/GCM/NoPadding";
    private static final int GCM_IV_LENGTH = 12;
    private static final int GCM_TAG_LENGTH = 128;

    private final SecretKey mStorageKey;
    private final SecureRandom mSecureRandom = new SecureRandom();

    public static class StoredMessage {
        public final String senderId;
        public final String body;
        public final long timestampMs;

        public StoredMessage(String senderId, String body, long timestampMs) {
            this.senderId = senderId;
            this.body = body;
            this.timestampMs = timestampMs;
        }
    }

    public VoidMessageStore(String nodeId, String privateKeyBase64) {
        mStorageKey = deriveStorageKey(nodeId, privateKeyBase64);
    }

    private SecretKey deriveStorageKey(String nodeId, String privateKeyBase64) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            if (nodeId != null) {
                digest.update(nodeId.getBytes(StandardCharsets.UTF_8));
            }
            if (privateKeyBase64 != null) {
                digest.update(privateKeyBase64.getBytes(StandardCharsets.UTF_8));
            }
            byte[] keyBytes = digest.digest();
            return new SecretKeySpec(keyBytes, "AES");
        } catch (Exception e) {
            Log.e(TAG, "Storage key derivation failed", e);
            return null;
        }
    }

    public synchronized void saveMessage(String senderId, String body) {
        if (mStorageKey == null || senderId == null || body == null) {
            return;
        }
        try {
            List<StoredMessage> current = loadMessages();
            current.add(new StoredMessage(senderId, body, System.currentTimeMillis()));

            JSONArray arr = new JSONArray();
            for (StoredMessage item : current) {
                JSONObject obj = new JSONObject();
                obj.put("src", item.senderId);
                obj.put("msg", item.body);
                obj.put("ts", item.timestampMs);
                arr.put(obj);
            }

            byte[] plainBytes = arr.toString().getBytes(StandardCharsets.UTF_8);
            byte[] iv = new byte[GCM_IV_LENGTH];
            mSecureRandom.nextBytes(iv);

            Cipher cipher = Cipher.getInstance(CIPHER_ALGO);
            cipher.init(Cipher.ENCRYPT_MODE, mStorageKey, new GCMParameterSpec(GCM_TAG_LENGTH, iv));
            byte[] cipherBytes = cipher.doFinal(plainBytes);

            byte[] combined = new byte[iv.length + cipherBytes.length];
            System.arraycopy(iv, 0, combined, 0, iv.length);
            System.arraycopy(cipherBytes, 0, combined, iv.length, cipherBytes.length);

            File dir = new File(STORE_DIR);
            if (!dir.exists()) {
                dir.mkdirs();
            }
            File outFile = new File(STORE_FILE);
            try (FileOutputStream fos = new FileOutputStream(outFile)) {
                fos.write(Base64.encodeToString(combined, Base64.NO_WRAP).getBytes(StandardCharsets.UTF_8));
            }
            outFile.setReadable(false, false);
            outFile.setReadable(true, true);
            outFile.setWritable(false, false);
            outFile.setWritable(true, true);
        } catch (Exception e) {
            Log.e(TAG, "Failed to persist message", e);
        }
    }

    public synchronized List<StoredMessage> loadMessages() {
        List<StoredMessage> result = new ArrayList<>();
        if (mStorageKey == null) {
            return result;
        }
        File file = new File(STORE_FILE);
        if (!file.exists() || file.length() == 0) {
            return result;
        }
        try {
            byte[] rawFileBytes = new byte[(int) file.length()];
            try (FileInputStream fis = new FileInputStream(file)) {
                int offset = 0;
                int read;
                while (offset < rawFileBytes.length
                        && (read = fis.read(rawFileBytes, offset, rawFileBytes.length - offset)) != -1) {
                    offset += read;
                }
            }
            String encoded = new String(rawFileBytes, StandardCharsets.UTF_8).trim();
            byte[] combined = Base64.decode(encoded, Base64.NO_WRAP);
            if (combined.length <= GCM_IV_LENGTH) {
                return result;
            }

            byte[] iv = Arrays.copyOfRange(combined, 0, GCM_IV_LENGTH);
            byte[] cipherBytes = Arrays.copyOfRange(combined, GCM_IV_LENGTH, combined.length);

            Cipher cipher = Cipher.getInstance(CIPHER_ALGO);
            cipher.init(Cipher.DECRYPT_MODE, mStorageKey, new GCMParameterSpec(GCM_TAG_LENGTH, iv));
            byte[] plainBytes = cipher.doFinal(cipherBytes);

            JSONArray arr = new JSONArray(new String(plainBytes, StandardCharsets.UTF_8));
            for (int i = 0; i < arr.length(); i++) {
                JSONObject obj = arr.optJSONObject(i);
                if (obj != null) {
                    String src = obj.optString("src", null);
                    String msg = obj.optString("msg", null);
                    long ts = obj.optLong("ts", 0L);
                    if (src != null && msg != null) {
                        result.add(new StoredMessage(src, msg, ts));
                    }
                }
            }
        } catch (Exception e) {
            Log.e(TAG, "Failed to load stored messages", e);
        }
        return result;
    }
}
