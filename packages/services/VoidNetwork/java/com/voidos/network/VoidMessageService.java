package com.voidos.network;

import android.app.Service;
import android.content.Intent;
import android.os.Binder;
import android.os.IBinder;
import android.util.Log;

import org.json.JSONException;
import org.json.JSONObject;

import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import javax.crypto.SecretKey;

public class VoidMessageService extends Service {
    private static final String TAG = "VoidMessageService";
    public static final String ACTION_MESSAGE_RECEIVED = "com.voidos.network.ACTION_MESSAGE_RECEIVED";
    public static final String EXTRA_SENDER_ID = "sender_id";
    public static final String EXTRA_MESSAGE_BODY = "message_body";
    private static final int DEFAULT_TTL = 6;

    private final IBinder mBinder = new LocalBinder();
    private final ExecutorService mWorkerExecutor = Executors.newSingleThreadExecutor();
    private final Map<String, String> mPeerPublicKeys = new ConcurrentHashMap<>();
    private final Set<String> mSeenPacketIds = ConcurrentHashMap.newKeySet();

    private VoidIdentityManager mIdentityManager;
    private VoidCryptoEngine mCryptoEngine;
    private VoidNetworkManager mNetworkManager;
    private VoidMessageStore mMessageStore;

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
        mMessageStore = new VoidMessageStore(
                mIdentityManager.getNodeId(),
                mIdentityManager.getEncodedPrivateKey()
        );
        mNetworkManager = new VoidNetworkManager(this, this::handleIncomingFrameFromTransport);
        announceIdentity();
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

    public List<VoidMessageStore.StoredMessage> getPersistedMessages() {
        if (mMessageStore == null) {
            return Collections.emptyList();
        }
        return mMessageStore.loadMessages();
    }

    public void registerPeerPublicKey(String peerNodeId, String peerPublicKeyBase64) {
        if (peerNodeId != null && peerPublicKeyBase64 != null) {
            mPeerPublicKeys.put(peerNodeId, peerPublicKeyBase64);
        }
    }

    public void announceIdentity() {
        if (mIdentityManager == null || mNetworkManager == null) {
            return;
        }
        String nodeId = mIdentityManager.getNodeId();
        String pubKey = mIdentityManager.getEncodedPublicKey();
        if (nodeId == null || pubKey == null) {
            return;
        }
        String sig = mIdentityManager.signPayload(nodeId + ":" + pubKey);
        if (sig == null) {
            return;
        }
        try {
            String pktId = UUID.randomUUID().toString();
            mSeenPacketIds.add(pktId);
            JSONObject beacon = new JSONObject();
            beacon.put("v", 1);
            beacon.put("id", pktId);
            beacon.put("ttl", DEFAULT_TTL);
            beacon.put("type", "announce");
            beacon.put("src", nodeId);
            beacon.put("pub", pubKey);
            beacon.put("sig", sig);
            mNetworkManager.broadcastPacket(beacon.toString());
        } catch (JSONException e) {
            Log.e(TAG, "Identity beacon build failed", e);
        }
    }

    public boolean sendEncryptedMessage(String targetNodeId, String plainText) {
        String privKey = mIdentityManager != null ? mIdentityManager.getEncodedPrivateKey() : null;
        return sendEncryptedMessage(targetNodeId, plainText, privKey);
    }

    public boolean sendEncryptedMessage(String targetNodeId, String plainText, String localPrivateKeyBase64) {
        String effectivePrivKey = (localPrivateKeyBase64 != null && !localPrivateKeyBase64.isEmpty())
                ? localPrivateKeyBase64
                : (mIdentityManager != null ? mIdentityManager.getEncodedPrivateKey() : null);
        String packet = buildEncryptedPacket(targetNodeId, plainText, effectivePrivKey);
        if (packet == null || mNetworkManager == null) {
            return false;
        }
        mNetworkManager.broadcastPacket(packet);
        return true;
    }

    public String buildEncryptedPacket(String targetNodeId, String plainText, String localPrivateKeyBase64) {
        if (targetNodeId == null || plainText == null || localPrivateKeyBase64 == null) {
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
            String pktId = UUID.randomUUID().toString();
            mSeenPacketIds.add(pktId);
            JSONObject packet = new JSONObject();
            packet.put("v", 1);
            packet.put("id", pktId);
            packet.put("ttl", DEFAULT_TTL);
            packet.put("type", "msg");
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
        String privKey = mIdentityManager != null ? mIdentityManager.getEncodedPrivateKey() : null;
        handleIncomingFrame(rawFrame, privKey);
    }

    public void handleIncomingFrame(String rawFrame, String localPrivateKeyBase64) {
        if (rawFrame == null || rawFrame.isEmpty()) {
            return;
        }
        mWorkerExecutor.execute(() -> {
            try {
                JSONObject packet = new JSONObject(rawFrame);
                String pktId = packet.optString("id", null);
                int ttl = packet.optInt("ttl", 0);
                if (pktId != null && !mSeenPacketIds.add(pktId)) {
                    return;
                }
                if (ttl <= 0) {
                    return;
                }

                String type = packet.optString("type", "msg");
                String senderId = packet.optString("src", null);
                String senderPubKey = packet.optString("pub", null);
                String signature = packet.optString("sig", null);

                if (senderId == null || senderPubKey == null || signature == null) {
                    return;
                }
                if (senderId.equals(mIdentityManager.getNodeId())) {
                    return;
                }

                if ("announce".equals(type)) {
                    if (mIdentityManager.verifyPayload(senderId + ":" + senderPubKey, signature, senderPubKey)) {
                        registerPeerPublicKey(senderId, senderPubKey);
                        relayPacket(packet, ttl - 1);
                    }
                    return;
                }

                String targetId = packet.optString("dst", null);
                String cipherPayload = packet.optString("payload", null);
                if (targetId == null || cipherPayload == null) {
                    return;
                }

                if (!mIdentityManager.verifyPayload(cipherPayload, signature, senderPubKey)) {
                    Log.w(TAG, "Invalid signature from node: " + senderId);
                    return;
                }

                mPeerPublicKeys.putIfAbsent(senderId, senderPubKey);

                if (!targetId.equals(mIdentityManager.getNodeId())) {
                    relayPacket(packet, ttl - 1);
                    return;
                }

                String effectivePrivKey = (localPrivateKeyBase64 != null && !localPrivateKeyBase64.isEmpty())
                        ? localPrivateKeyBase64
                        : mIdentityManager.getEncodedPrivateKey();
                SecretKey sessionKey = mCryptoEngine.deriveSharedKey(
                        effectivePrivKey,
                        senderPubKey,
                        senderId + ":" + targetId
                );
                String plainText = mCryptoEngine.decryptMessage(cipherPayload, sessionKey);
                if (plainText != null) {
                    if (mMessageStore != null) {
                        mMessageStore.saveMessage(senderId, plainText);
                    }
                    dispatchMessageToSystemUi(senderId, plainText);
                }
            } catch (Exception e) {
                Log.e(TAG, "Incoming frame processing failed", e);
            }
        });
    }

    private void relayPacket(JSONObject packet, int nextTtl) {
        if (nextTtl <= 0 || mNetworkManager == null) {
            return;
        }
        try {
            packet.put("ttl", nextTtl);
            mNetworkManager.broadcastPacket(packet.toString());
        } catch (JSONException e) {
            Log.e(TAG, "Relay packet update failed", e);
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
