package com.voidos.launcher;

import android.app.Activity;
import android.content.BroadcastReceiver;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.ServiceConnection;
import android.graphics.Color;
import android.os.Bundle;
import android.os.IBinder;
import android.view.Gravity;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import com.voidos.network.VoidMessageService;
import com.voidos.network.VoidMessageStore;

import java.util.List;

public class MainActivity extends Activity {
    private VoidMessageService mMessageService;
    private boolean mBound = false;
    private boolean mHistoryLoaded = false;

    private TextView mNodeIdView;
    private TextView mInboxView;
    private EditText mTargetIdInput;
    private EditText mMessageInput;

    private final BroadcastReceiver mMessageReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            if (VoidMessageService.ACTION_MESSAGE_RECEIVED.equals(intent.getAction())) {
                String senderId = intent.getStringExtra(VoidMessageService.EXTRA_SENDER_ID);
                String body = intent.getStringExtra(VoidMessageService.EXTRA_MESSAGE_BODY);
                appendInboxLine("[" + senderId + "]: " + body);
            }
        }
    };

    private final ServiceConnection mConnection = new ServiceConnection() {
        @Override
        public void onServiceConnected(ComponentName className, IBinder service) {
            VoidMessageService.LocalBinder binder = (VoidMessageService.LocalBinder) service;
            mMessageService = binder.getService();
            mBound = true;
            mMessageService.announceIdentity();
            String localId = mMessageService.getLocalNodeId();
            mNodeIdView.setText("Node ID: " + (localId != null ? localId : "Initializing"));
            loadPersistedHistory();
        }

        @Override
        public void onServiceDisconnected(ComponentName arg0) {
            mBound = false;
            mMessageService = null;
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(Color.BLACK);
        root.setPadding(32, 48, 32, 32);

        TextView titleView = new TextView(this);
        titleView.setText("VoidOS");
        titleView.setTextColor(Color.WHITE);
        titleView.setTextSize(26.0f);
        titleView.setGravity(Gravity.CENTER);

        mNodeIdView = new TextView(this);
        mNodeIdView.setText("Node ID: Loading");
        mNodeIdView.setTextColor(Color.parseColor("#00FF66"));
        mNodeIdView.setTextSize(13.0f);
        mNodeIdView.setGravity(Gravity.CENTER);
        mNodeIdView.setPadding(0, 12, 0, 24);

        mTargetIdInput = new EditText(this);
        mTargetIdInput.setHint("Target Node ID");
        mTargetIdInput.setTextColor(Color.WHITE);
        mTargetIdInput.setHintTextColor(Color.GRAY);
        mTargetIdInput.setSingleLine(true);

        mMessageInput = new EditText(this);
        mMessageInput.setHint("Encrypted message");
        mMessageInput.setTextColor(Color.WHITE);
        mMessageInput.setHintTextColor(Color.GRAY);
        mMessageInput.setSingleLine(true);

        Button sendButton = new Button(this);
        sendButton.setText("Transmit");
        sendButton.setOnClickListener(v -> handleSendClick());

        mInboxView = new TextView(this);
        mInboxView.setText("System Mesh Ready\n");
        mInboxView.setTextColor(Color.LTGRAY);
        mInboxView.setTextSize(13.0f);

        ScrollView scrollView = new ScrollView(this);
        scrollView.addView(mInboxView);

        LinearLayout.LayoutParams scrollParams = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1.0f);
        scrollParams.topMargin = 20;

        root.addView(titleView);
        root.addView(mNodeIdView);
        root.addView(mTargetIdInput);
        root.addView(mMessageInput);
        root.addView(sendButton);
        root.addView(scrollView, scrollParams);

        setContentView(root);
    }

    private void loadPersistedHistory() {
        if (mHistoryLoaded || mMessageService == null) {
            return;
        }
        mHistoryLoaded = true;
        List<VoidMessageStore.StoredMessage> history = mMessageService.getPersistedMessages();
        for (VoidMessageStore.StoredMessage item : history) {
            appendInboxLine("[" + item.senderId + "]: " + item.body);
        }
    }

    private void handleSendClick() {
        String targetId = mTargetIdInput.getText().toString().trim();
        String msg = mMessageInput.getText().toString().trim();
        if (targetId.isEmpty() || msg.isEmpty()) {
            return;
        }
        if (mBound && mMessageService != null) {
            boolean sent = mMessageService.sendEncryptedMessage(targetId, msg);
            if (sent) {
                appendInboxLine("[Out -> " + targetId + "]: " + msg);
                mMessageInput.setText("");
            } else {
                appendInboxLine("[Err -> " + targetId + "]: Peer key unavailable");
            }
        }
    }

    private void appendInboxLine(String line) {
        runOnUiThread(() -> mInboxView.append(line + "\n"));
    }

    @Override
    protected void onStart() {
        super.onStart();
        Intent serviceIntent = new Intent(this, VoidMessageService.class);
        startService(serviceIntent);
        bindService(serviceIntent, mConnection, Context.BIND_AUTO_CREATE);
        registerReceiver(mMessageReceiver, new IntentFilter(VoidMessageService.ACTION_MESSAGE_RECEIVED));
    }

    @Override
    protected void onStop() {
        super.onStop();
        unregisterReceiver(mMessageReceiver);
        if (mBound) {
            unbindService(mConnection);
            mBound = false;
        }
    }

    @Override
    public void onBackPressed() {
    }
}
