package com.roarnet.app;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.Intent;
import android.os.Build;
import android.os.IBinder;

import androidx.core.app.NotificationCompat;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;

public final class ResidentialProxyService extends Service {

    public static final String ACTION_START =
        "com.roarnet.app.RESIDENTIAL_PROXY_START";
    public static final String ACTION_STOP =
        "com.roarnet.app.RESIDENTIAL_PROXY_STOP";

    private static final String TAG = "RoarNetResidential";
    private static final String CHANNEL_ID = "roarnet_residential_proxy";
    private static final int NOTIFICATION_ID = 3186;
    private static final String GATEWAY = "http://127.0.0.1:3182";

    private final AtomicBoolean running = new AtomicBoolean(false);
    private Thread worker;

    private volatile String accessToken = "";
    private volatile String deviceId = "";
    private volatile String activeSessionId = "";

    @Override
    public void onCreate() {
        super.onCreate();
        createNotificationChannel();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? ACTION_START : intent.getAction();

        if (ACTION_STOP.equals(action)) {
            stopServiceWork();
            stopForeground(true);
            stopSelf();
            return START_NOT_STICKY;
        }

        if (intent != null) {
            accessToken = intent.getStringExtra("access_token");
            deviceId = intent.getStringExtra("device_id");
        }

        if (!validCredentials() ||
            !hasResidentialConsentForDevice(deviceId)) {
            stopServiceWork();
            stopSelf();
            return START_NOT_STICKY;
        }

        startForeground(NOTIFICATION_ID, buildNotification());

        if (running.compareAndSet(false, true)) {
            worker = new Thread(this::runResidentialAgent,
                "RoarNet-Residential-Agent");
            worker.setDaemon(true);
            worker.start();
        }

        return START_NOT_STICKY;
    }

    private boolean validCredentials() {
        return accessToken != null &&
            accessToken.length() >= 20 &&
            accessToken.length() <= 4096 &&
            deviceId != null &&
            deviceId.matches(
                "(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
            );
    }

    private boolean hasResidentialConsentForDevice(String expectedDeviceId) {
        if (expectedDeviceId == null || expectedDeviceId.isEmpty()) {
            return false;
        }

        android.content.SharedPreferences prefs = getSharedPreferences(
            "roarnet_residential_proxy",
            MODE_PRIVATE
        );

        return prefs.getBoolean("consent_accepted", false) &&
            expectedDeviceId.equals(
                prefs.getString("consent_device_id", "")
            );
    }

    private void runResidentialAgent() {
        try {
            while (running.get()) {
                if (!hasResidentialConsentForDevice(deviceId)) {
                    break;
                }

                try {
                    JSONObject request = new JSONObject();
                    request.put("deviceId", deviceId);

                    JSONObject response = gatewayPost(
                        "/agent/residential-proxy/next",
                        request,
                        null
                    );

                    JSONObject assignment = response.optJSONObject("assignment");

                    if (assignment == null ||
                        !assignment.optString("status").equals("AUTHORIZED")) {
                        sleepQuietly(1200);
                        continue;
                    }

                    processAssignment(assignment);

                } catch (Exception error) {
                    android.util.Log.w(TAG,
                        "Residential agent cycle failed: " +
                        String.valueOf(error.getMessage()));
                    sleepQuietly(1800);
                }
            }
        } finally {
            closeActiveTunnel();
            running.set(false);
            stopForeground(true);
            stopSelf();
        }
    }

    private void processAssignment(JSONObject assignment) {
        String sessionId = assignment.optString("sessionId", "");
        String host = assignment.optString("destinationHost", "");
        String channelToken = assignment.optString("deviceChannelToken", "");
        int port = assignment.optInt("destinationPort", 0);
        String protocol = assignment.optString("protocol", "");

        if (!sessionId.matches(
                "(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}") ||
            host.isEmpty() ||
            channelToken.length() < 32 ||
            !"tcp".equalsIgnoreCase(protocol) ||
            (port != 80 && port != 443)) {
            android.util.Log.w(TAG, "Rejected invalid Residential assignment.");
            return;
        }

        long expiresAt = assignment.optLong(
            "expiresAt", System.currentTimeMillis() + 600000L);

        activeSessionId = sessionId;
        boolean activated = false;
        boolean failed = false;
        boolean expired = false;

        try {
            residentialLifecycle(sessionId, "CONNECTING", null);

            if (!ParticipantTcpTunnel.open(
                    sessionId, "residential_proxy", host, port)) {
                throw new IllegalStateException("TCP_OPEN_FAILED");
            }

            residentialLifecycle(sessionId, "ACTIVE", null);
            activated = true;

            while (running.get() &&
                   System.currentTimeMillis() < expiresAt &&
                   hasResidentialConsentForDevice(deviceId) &&
                   ParticipantTcpTunnel.isActive(sessionId)) {

                JSONObject receivePayload = agentPayload(sessionId);
                receivePayload.put("maxItems", 8);

                JSONObject received = gatewayPost(
                    "/agent/residential-proxy/receive",
                    receivePayload,
                    channelToken
                );

                JSONObject result = received.optJSONObject("result");
                JSONArray items = result == null
                    ? new JSONArray()
                    : result.optJSONArray("items");

                if (items != null) {
                    for (int i = 0; i < items.length(); i++) {
                        JSONObject item = items.optJSONObject(i);
                        if (item == null) continue;

                        String chunkId = item.optString("id", "");
                        String leaseId = item.optString("leaseId", "");
                        String encoded = item.optString("data", "");

                        if (chunkId.isEmpty() ||
                            leaseId.isEmpty() ||
                            encoded.isEmpty()) continue;

                        byte[] bytes = android.util.Base64.decode(
                            encoded, android.util.Base64.DEFAULT);

                        if (bytes.length == 0 || bytes.length > 65536) {
                            throw new IllegalStateException(
                                "RESIDENTIAL_CHUNK_SIZE_REJECTED");
                        }

                        ParticipantTcpTunnel.send(sessionId, bytes);

                        JSONObject ack = agentPayload(sessionId);
                        ack.put("chunkId", chunkId);
                        ack.put("leaseId", leaseId);

                        gatewayPost(
                            "/agent/residential-proxy/ack",
                            ack,
                            channelToken
                        );
                    }
                }

                List<String> outgoing = ParticipantTcpTunnel.receive(
                    sessionId, 8);

                for (String encoded : outgoing) {
                    if (encoded == null || encoded.isEmpty()) continue;

                    JSONObject send = agentPayload(sessionId);
                    send.put("chunkId", UUID.randomUUID().toString());
                    send.put("data", encoded);

                    gatewayPost(
                        "/agent/residential-proxy/send",
                        send,
                        channelToken
                    );
                }

                sleepQuietly(100);
            }

            expired = System.currentTimeMillis() >= expiresAt;

        } catch (Exception error) {
            failed = true;
            android.util.Log.w(TAG,
                "Residential session ended: " +
                String.valueOf(error.getMessage()));
        } finally {
            ParticipantTcpTunnel.close(sessionId);

            try {
                if (expired && activated && !failed) {
                    residentialLifecycle(sessionId, "EXPIRED", null);
                } else if (!running.get() ||
                           !hasResidentialConsentForDevice(deviceId)) {
                    residentialLifecycle(sessionId, "CANCELLED", null);
                } else {
                    residentialLifecycle(
                        sessionId,
                        "FAILED",
                        "RESIDENTIAL_AGENT_SESSION_FAILED"
                    );
                }
            } catch (Exception lifecycleError) {
                android.util.Log.e(TAG,
                    "Residential lifecycle finalization failed: " +
                    String.valueOf(lifecycleError.getMessage()));
            }

            activeSessionId = "";
        }
    }

    // ROARNET_RESIDENTIAL_ANDROID_LIFECYCLE_V1
    private void residentialLifecycle(
        String sessionId,
        String targetStatus,
        String failureCode
    ) throws Exception {
        JSONObject payload = agentPayload(sessionId);
        payload.put("targetStatus", targetStatus);

        if ("ACTIVE".equals(targetStatus)) {
            payload.put("connected", true);
        }

        if ("FAILED".equals(targetStatus)) {
            payload.put(
                "failureCode",
                failureCode == null
                    ? "RESIDENTIAL_AGENT_SESSION_FAILED"
                    : failureCode
            );
        }

        gatewayPost(
            "/agent/residential-proxy/lifecycle",
            payload,
            null
        );
    }
    // END ROARNET_RESIDENTIAL_ANDROID_LIFECYCLE_V1

    private JSONObject agentPayload(String sessionId) throws Exception {
        JSONObject payload = new JSONObject();
        payload.put("deviceId", deviceId);
        payload.put("sessionId", sessionId);
        return payload;
    }

    private JSONObject gatewayPost(
        String route,
        JSONObject payload,
        String channelToken
    ) throws Exception {

        HttpURLConnection connection = null;

        try {
            URL url = new URL(GATEWAY + route);
            connection = (HttpURLConnection) url.openConnection();
            connection.setRequestMethod("POST");
            connection.setConnectTimeout(8000);
            connection.setReadTimeout(12000);
            connection.setDoOutput(true);
            connection.setRequestProperty(
                "Authorization", "Bearer " + accessToken);
            connection.setRequestProperty(
                "Content-Type", "application/json; charset=utf-8");

            if (channelToken != null && !channelToken.isEmpty()) {
                connection.setRequestProperty(
                    "x-roarnet-residential-channel-token", channelToken);
            }

            byte[] body = payload.toString().getBytes(
                StandardCharsets.UTF_8);

            connection.setFixedLengthStreamingMode(body.length);

            try (OutputStream output = connection.getOutputStream()) {
                output.write(body);
                output.flush();
            }

            int status = connection.getResponseCode();
            InputStream stream = status >= 200 && status < 300
                ? connection.getInputStream()
                : connection.getErrorStream();

            StringBuilder text = new StringBuilder();

            if (stream != null) {
                try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(stream, StandardCharsets.UTF_8))) {
                    String line;
                    while ((line = reader.readLine()) != null) {
                        text.append(line);
                    }
                }
            }

            JSONObject response = text.length() == 0
                ? new JSONObject()
                : new JSONObject(text.toString());

            if (status < 200 || status >= 300 ||
                !response.optBoolean("success", false)) {
                throw new IllegalStateException(
                    "GATEWAY_HTTP_" + status + ":" +
                    response.optString("error", "REQUEST_FAILED"));
            }

            return response;

        } finally {
            if (connection != null) connection.disconnect();
        }
    }

    private void closeActiveTunnel() {
        String sessionId = activeSessionId;
        if (sessionId != null && !sessionId.isEmpty()) {
            ParticipantTcpTunnel.close(sessionId);
            activeSessionId = "";
        }
    }

    private void sleepQuietly(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException error) {
            Thread.currentThread().interrupt();
            running.set(false);
        }
    }

    private void createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel channel = new NotificationChannel(
                CHANNEL_ID,
                "RoarNet Residential Proxy",
                NotificationManager.IMPORTANCE_LOW
            );
            channel.setDescription(
                "حالة خدمة مشاركة الاتصال السكني");

            NotificationManager manager =
                getSystemService(NotificationManager.class);

            if (manager != null) {
                manager.createNotificationChannel(channel);
            }
        }
    }

    private Notification buildNotification() {
        return new NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("RoarNet Residential Proxy")
            .setContentText("الخدمة مفعّلة؛ تنتظر طلب اتصال مصرح")
            .setSmallIcon(android.R.drawable.stat_notify_sync)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .build();
    }

    private void stopServiceWork() {
        running.set(false);

        Thread current = worker;
        if (current != null) {
            current.interrupt();
            worker = null;
        }

        closeActiveTunnel();
        accessToken = "";
        deviceId = "";
    }

    @Override
    public void onDestroy() {
        stopServiceWork();
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
