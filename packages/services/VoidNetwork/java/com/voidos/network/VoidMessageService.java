package com.voidos.network;

import android.app.Service;
import android.content.Intent;
import android.os.Binder;
import android.os.IBinder;
import android.util.Log;

import org.json.JSONException;
import org.json.JSONObject;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import javax.crypto.SecretKey;

public class VoidMessageService extends Service {
    private static final String TAG = "VoidMessageService";
    public static final String ACTION_MESSAGE_RECEIVED = "com.voidos.network.ACTION_MESSAGE_RECEIVED";
    public static final String EXTRA_SENDER_ID = "sender_id";
    public static final String EXTRA_MESSAGE_BODY = "message_body";

    private final IBinder mBinder = new LocalBinder();
    private final ExecutorService mWorkerExecutor = Executors.newSingleThreadExecutor();
    private final Map<String, String> mPeerPublicKeys = new ConcurrentHashMap<>();

    private VoidIdentityManager mIdentityManager;
    private VoidCryptoEngine mCryptoEngine;
    private VoidNetworkManager mNetworkManager;

    public class LocalBinder extends Binder {
        public VoidMessageService getService() {
            return VoidMessageService.this;
        }
    }

    @Override
    public void onCreate() {
        super.onCreate();
        mIdentityManager = new VoidIdentityManager();
        mCryptoEngine = new VoidCryptoEngine();
        mNetworkManager = new VoidNetworkManager(this, this::handleIncomingFrameFromTransport);
        Log.i(TAG, "VoidMessageService started for node: " + mIdentityManager.getNodeId());
    }

    @Override
    public IBinder onBind(Intent intent) {
        return mBinder;
    }

    public String getLocalNodeId() {
        return mIdentityManager != null ? mIdentityManager.getNodeId() : null;
    }

    public String getLocalPublicKey() {
        return mIdentityManager != null ? mIdentityManager.getEncodedPublicKey() : null;
    }

    public void registerPeerPublicKey(String peerNodeId, String peerPublicKeyBase64) {
        if (peerNodeId != null && peerPublicKeyBase64 != null) {
            mPeerPublicKeys.put(peerNodeId, peerPublicKeyBase64);
        }
    }

    public boolean sendEncryptedMessage(String targetNodeId, String plainText, String localPrivateKeyBase64) {
        String packet = buildEncryptedPacket(targetNodeId, plainText, localPrivateKeyBase64);
        if (packet == null || mNetworkManager == null) {
            return false;
        }
        mNetworkManager.broadcastPacket(packet);
        return true;
    }

    public String buildEncryptedPacket(String targetNodeId, String plainText, String localPrivateKeyBase64) {
        if (targetNodeId == null || plainText == null) {
            return null;
        }
        String peerPubKey = mPeerPublicKeys.get(targetNodeId);
        if (peerPubKey == null) {
            Log.w(TAG, "Missing public key for target node: " + targetNodeId);
            return null;
        }

        SecretKey sessionKey = mCryptoEngine.deriveSharedKey(
                localPrivateKeyBase64,
                peerPubKey,
                mIdentityManager.getNodeId() + ":" + targetNodeId
        );
        if (sessionKey == null) {
            return null;
        }

        String cipherPayload = mCryptoEngine.encryptMessage(plainText, sessionKey);
        if (cipherPayload == null) {
            return null;
        }

        String signature = mIdentityManager.signPayload(cipherPayload);
        if (signature == null) {
            return null;
        }

        try {
            JSONObject packet = new JSONObject();
            packet.put("v", 1);
            packet.put("src", mIdentityManager.getNodeId());
            packet.put("dst", targetNodeId);
            packet.put("pub", mIdentityManager.getEncodedPublicKey());
            packet.put("payload", cipherPayload);
            packet.put("sig", signature);
            return packet.toString();
        } catch (JSONException e) {
            Log.e(TAG, "Packet serialization failed", e);
            return null;
        }
    }

    private void handleIncomingFrameFromTransport(String rawFrame) {
        handleIncomingFrame(rawFrame, null);
    }

    public void handleIncomingFrame(String rawFrame, String localPrivateKeyBase64) {
        if (rawFrame == null || rawFrame.isEmpty()) {
            return;
        }
        mWorkerExecutor.execute(() -> {
            try {
                JSONObject packet = new JSONObject(rawFrame);
                String senderId = packet.optString("src", null);
                String targetId = packet.optString("dst", null);
                String senderPubKey = packet.optString("pub", null);
                String cipherPayload = packet.optString("payload", null);
                String signature = packet.optString("sig", null);

                if (senderId == null || targetId == null || senderPubKey == null || cipherPayload == null || signature == null) {
                    return;
                }

                if (!mIdentityManager.verifyPayload(cipherPayload, signature, senderPubKey)) {
                    Log.w(TAG, "Invalid signature from node: " + senderId);
                    return;
                }

                mPeerPublicKeys.putIfAbsent(senderId, senderPubKey);

                if (!targetId.equals(mIdentityManager.getNodeId())) {
                    relayPacket(rawFrame);
                    return;
                }

                SecretKey sessionKey = mCryptoEngine.deriveSharedKey(
                        localPrivateKeyBase64,
                        senderPubKey,
                        senderId + ":" + targetId
                );
                String plainText = mCryptoEngine.decryptMessage(cipherPayload, sessionKey);
                if (plainText != null) {
                    dispatchMessageToSystemUi(senderId, plainText);
                }
            } catch (Exception e) {
                Log.e(TAG, "Incoming frame processing failed", e);
            }
        });
    }

    private void relayPacket(String rawFrame) {
        if (mNetworkManager != null) {
            mNetworkManager.broadcastPacket(rawFrame);
        }
    }

    private void dispatchMessageToSystemUi(String senderId, String plainText) {
        Intent intent = new Intent(ACTION_MESSAGE_RECEIVED);
        intent.putExtra(EXTRA_SENDER_ID, senderId);
        intent.putExtra(EXTRA_MESSAGE_BODY, plainText);
        sendBroadcast(intent);
    }

    @Override
    public void onDestroy() {
        super.onDestroy();
        if (mNetworkManager != null) {
            mNetworkManager.shutdown();
        }
        mWorkerExecutor.shutdownNow();
    }
}
