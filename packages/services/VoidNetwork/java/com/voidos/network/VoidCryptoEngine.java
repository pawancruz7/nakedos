package com.voidos.network;

import android.util.Base64;
import android.util.Log;

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public class VoidCryptoEngine {
    private static final String TAG = "VoidCryptoEngine";
    private static final String AGREEMENT_ALGO = "ECDH";
    private static final String CIPHER_ALGO = "AES/GCM/NoPadding";
    private static final int GCM_IV_LENGTH = 12;
    private static final int GCM_TAG_LENGTH = 128;

    private final SecureRandom mSecureRandom = new SecureRandom();

    public SecretKey deriveSharedKey(String localPrivKeyBase64, String remotePubKeyBase64, String contextSalt) {
        if (localPrivKeyBase64 == null || remotePubKeyBase64 == null) {
            return null;
        }
        try {
            byte[] privBytes = Base64.decode(localPrivKeyBase64, Base64.NO_WRAP);
            byte[] pubBytes = Base64.decode(remotePubKeyBase64, Base64.NO_WRAP);

            KeyFactory keyFactory = KeyFactory.getInstance("EC");
            PrivateKey privateKey = keyFactory.generatePrivate(new PKCS8EncodedKeySpec(privBytes));
            PublicKey publicKey = keyFactory.generatePublic(new X509EncodedKeySpec(pubBytes));

            KeyAgreement keyAgreement = KeyAgreement.getInstance(AGREEMENT_ALGO);
            keyAgreement.init(privateKey, mSecureRandom);
            keyAgreement.doPhase(publicKey, true);
            byte[] sharedSecret = keyAgreement.generateSecret();

            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            if (contextSalt != null && !contextSalt.isEmpty()) {
                digest.update(contextSalt.getBytes(StandardCharsets.UTF_8));
            }
            byte[] keyMaterial = digest.digest(sharedSecret);
            Arrays.fill(sharedSecret, (byte) 0);

            return new SecretKeySpec(keyMaterial, "AES");
        } catch (Exception e) {
            Log.e(TAG, "Shared key derivation failed", e);
            return null;
        }
    }

    public String encryptMessage(String plainText, SecretKey sessionKey) {
        if (plainText == null || sessionKey == null) {
            return null;
        }
        try {
            byte[] iv = new byte[GCM_IV_LENGTH];
            mSecureRandom.nextBytes(iv);

            Cipher cipher = Cipher.getInstance(CIPHER_ALGO);
            GCMParameterSpec spec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
            cipher.init(Cipher.ENCRYPT_MODE, sessionKey, spec);

            byte[] cipherText = cipher.doFinal(plainText.getBytes(StandardCharsets.UTF_8));
            byte[] combined = new byte[iv.length + cipherText.length];
            System.arraycopy(iv, 0, combined, 0, iv.length);
            System.arraycopy(cipherText, 0, combined, iv.length, cipherText.length);

            return Base64.encodeToString(combined, Base64.NO_WRAP);
        } catch (Exception e) {
            Log.e(TAG, "Message encryption failed", e);
            return null;
        }
    }

    public String decryptMessage(String cipherPayloadBase64, SecretKey sessionKey) {
        if (cipherPayloadBase64 == null || sessionKey == null) {
            return null;
        }
        try {
            byte[] combined = Base64.decode(cipherPayloadBase64, Base64.NO_WRAP);
            if (combined.length <= GCM_IV_LENGTH) {
                return null;
            }

            byte[] iv = Arrays.copyOfRange(combined, 0, GCM_IV_LENGTH);
            byte[] cipherText = Arrays.copyOfRange(combined, GCM_IV_LENGTH, combined.length);

            Cipher cipher = Cipher.getInstance(CIPHER_ALGO);
            GCMParameterSpec spec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
            cipher.init(Cipher.DECRYPT_MODE, sessionKey, spec);

            byte[] plainBytes = cipher.doFinal(cipherText);
            return new String(plainBytes, StandardCharsets.UTF_8);
        } catch (Exception e) {
            Log.e(TAG, "Message decryption or auth failed", e);
            return null;
        }
    }
}
