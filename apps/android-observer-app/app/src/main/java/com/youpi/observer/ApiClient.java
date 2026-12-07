package com.youpi.observer;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;
import android.util.Log;

import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

public class ApiClient {
    private static final String TAG = "MittoPayApiClient";
    private static final String PREFS_NAME = "mittopay_gateway_prefs";
    private static final String LEGACY_PREFS_NAME = "youpi_gateway_prefs";
    private final SharedPreferences prefs;
    private final Context context;

    public ApiClient(Context context) {
        this.context = context.getApplicationContext();
        SharedPreferences primaryPrefs = this.context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
        // Fallback to legacy prefs if already paired prior to Mitto Pay branding
        if (!primaryPrefs.contains("device_id")) {
            SharedPreferences legacyPrefs = this.context.getSharedPreferences(LEGACY_PREFS_NAME, Context.MODE_PRIVATE);
            if (legacyPrefs.contains("device_id")) {
                primaryPrefs.edit()
                    .putString("base_url", legacyPrefs.getString("base_url", "http://10.0.2.2:6100"))
                    .putString("device_id", legacyPrefs.getString("device_id", null))
                    .putString("signing_key", legacyPrefs.getString("signing_key", null))
                    .putString("merchant_id", legacyPrefs.getString("merchant_id", null))
                    .apply();
            }
        }
        this.prefs = primaryPrefs;
    }

    public boolean isPaired() {
        return prefs.getString("device_id", null) != null && prefs.getString("signing_key", null) != null;
    }

    public String getBaseUrl() {
        return prefs.getString("base_url", "http://10.0.2.2:6100");
    }

    public String getDeviceId() {
        return prefs.getString("device_id", "-");
    }

    public boolean pair(String baseUrl, String enrollmentToken, String deviceName) {
        return pair(baseUrl, enrollmentToken, deviceName, "00000000-0000-0000-0000-000000000001", "v1", 0);
    }

    public boolean pair(String baseUrl, String enrollmentToken, String deviceName, String merchantId, String version, long expiresAt) {
        String cleanUrl = baseUrl.replaceAll("/+$", "");
        boolean isV2Token = "v2".equalsIgnoreCase(version) || (enrollmentToken != null && enrollmentToken.startsWith("ypair_"));
        if (isV2Token) {
            return pairV2(cleanUrl, enrollmentToken, deviceName);
        }
        String endpoint = cleanUrl + "/api/v1/pollers/android/pair";

        try {
            JSONObject body = new JSONObject();
            body.put("version", version != null ? version : "v1");
            body.put("enrollmentToken", enrollmentToken);
            body.put("merchantId", merchantId != null ? merchantId : "00000000-0000-0000-0000-000000000001");
            if (expiresAt > 0) body.put("expiresAt", expiresAt);
            body.put("deviceName", deviceName != null && !deviceName.isEmpty() ? deviceName : Build.MODEL);
            body.put("deviceModel", Build.MANUFACTURER + " " + Build.MODEL);

            String response = postJson(endpoint, body.toString(), null, null, null);
            if (response == null) return false;

            JSONObject json = new JSONObject(response);
            if (json.optBoolean("paired", false) || json.has("deviceId")) {
                String deviceId = json.getString("deviceId");
                String signingKey = json.getString("signingKey");

                prefs.edit()
                    .putString("base_url", cleanUrl)
                    .putString("device_id", deviceId)
                    .putString("signing_key", signingKey)
                    .putString("merchant_id", merchantId)
                    .putString("api_version", "v1")
                    .apply();

                Log.i(TAG, "Device paired successfully: " + deviceId);
                return true;
            }
        } catch (Exception e) {
            Log.e(TAG, "Pairing error: " + e.getMessage(), e);
        }
        return false;
    }

    public boolean pairV2(String cleanUrl, String pairToken, String deviceName) {
        String endpoint = cleanUrl + "/api/v2/observers/android/pair";
        try {
            JSONObject body = new JSONObject();
            body.put("pairToken", pairToken);
            body.put("deviceName", deviceName != null && !deviceName.isEmpty() ? deviceName : Build.MODEL);
            body.put("deviceModel", Build.MANUFACTURER + " " + Build.MODEL);
            body.put("captureMode", BuildConfig.ENABLE_SMS_RECEIVER ? "SIDELOAD_SMS" : "NOTIFICATION_LISTENER");
            body.put("appFlavor", BuildConfig.APP_FLAVOR);

            String response = postJson(endpoint, body.toString(), null, null, null);
            if (response == null) return false;

            JSONObject json = new JSONObject(response);
            JSONObject deviceObj = json.optJSONObject("device");
            String deviceSecret = json.optString("deviceSecret", "");
            if (deviceObj != null && !deviceSecret.isEmpty()) {
                String deviceId = deviceObj.getString("id");
                String merchantId = deviceObj.optString("merchantId", "");
                prefs.edit()
                    .putString("base_url", cleanUrl)
                    .putString("device_id", deviceId)
                    .putString("signing_key", deviceSecret)
                    .putString("merchant_id", merchantId)
                    .putString("api_version", "v2")
                    .apply();
                Log.i(TAG, "V2 Device paired successfully: " + deviceId);
                return true;
            }
        } catch (Exception e) {
            Log.e(TAG, "V2 Pairing error: " + e.getMessage(), e);
        }
        return false;
    }

    public boolean sendSms(String sender, String body, long timestamp) {
        return sendSms(sender, body, timestamp, null);
    }

    public boolean sendSms(String sender, String body, long timestamp, String clientMessageId) {
        if (!isPaired()) return false;
        if ("v2".equals(prefs.getString("api_version", "v1"))) {
            return sendV2Event("SMS", sender, null, body, null, timestamp, clientMessageId);
        }

        String deviceId = prefs.getString("device_id", null);
        String signingKey = prefs.getString("signing_key", null);
        String baseUrl = getBaseUrl();
        String endpoint = baseUrl + "/api/v1/observers/sms";

        try {
            String tsStr = String.valueOf(timestamp > 0 ? timestamp : System.currentTimeMillis());
            JSONObject json = new JSONObject();
            json.put("deviceId", deviceId);
            if (clientMessageId != null && !clientMessageId.isEmpty()) {
                json.put("clientMessageId", clientMessageId);
            }
            json.put("sender", sender != null ? sender : "UNKNOWN");
            json.put("body", body != null ? body : "");
            json.put("timestamp", Long.parseLong(tsStr));

            String bodyString = json.toString();
            String sigPayload = bodyString + ":" + tsStr;
            String signature = calculateHmacSha256(sigPayload, signingKey);

            String response = postJson(endpoint, bodyString, deviceId, tsStr, signature);
            Log.i(TAG, "SMS dispatched to Mitto Pay Gateway: " + (response != null ? "OK" : "FAILED"));
            return response != null;
        } catch (Exception e) {
            Log.e(TAG, "sendSms error: " + e.getMessage(), e);
        }
        return false;
    }

    public boolean sendHeartbeat() {
        if (!isPaired()) return false;
        if ("v2".equals(prefs.getString("api_version", "v1"))) {
            return sendV2SignedPost("/api/v2/observers/android/heartbeat", "{}");
        }

        String deviceId = prefs.getString("device_id", null);
        String baseUrl = getBaseUrl();
        String endpoint = baseUrl + "/api/v1/pollers/android/heartbeat";

        try {
            JSONObject json = new JSONObject();
            json.put("deviceId", deviceId);
            json.put("timestamp", System.currentTimeMillis());
            json.put("batteryPercent", 100);
            json.put("isCharging", true);

            String response = postJson(endpoint, json.toString(), deviceId, null, null);
            return response != null;
        } catch (Exception e) {
            Log.e(TAG, "Heartbeat error: " + e.getMessage());
        }
        return false;
    }

    public boolean sendObservation(long amountPaise, double amount, String bankRef, String senderVpa, String title, String text, String packageName) {
        if (!isPaired()) return false;
        if ("v2".equals(prefs.getString("api_version", "v1"))) {
            return sendV2Event("NOTIFICATION", packageName, title, text, bankRef, System.currentTimeMillis(), null);
        }

        String deviceId = prefs.getString("device_id", null);
        String signingKey = prefs.getString("signing_key", null);
        String baseUrl = getBaseUrl();
        String endpoint = baseUrl + "/api/v1/pollers/android/events";

        try {
            String tsStr = String.valueOf(System.currentTimeMillis());
            JSONObject raw = new JSONObject();
            raw.put("title", title != null ? title : "");
            raw.put("text", text != null ? text : "");
            if (packageName != null && !packageName.isEmpty()) {
                raw.put("package", packageName);
            }

            JSONObject json = new JSONObject();
            json.put("deviceId", deviceId);
            json.put("amountPaise", amountPaise);
            json.put("amount", amount);
            json.put("bankReferenceNumber", bankRef);
            json.put("senderVpa", senderVpa);
            json.put("observedAt", System.currentTimeMillis());
            json.put("rawNotification", raw);

            String bodyString = json.toString();
            String sigPayload = bodyString + ":" + tsStr;
            String signature = calculateHmacSha256(sigPayload, signingKey);

            String response = postJson(endpoint, bodyString, deviceId, tsStr, signature);
            return response != null;
        } catch (Exception e) {
            Log.e(TAG, "sendObservation error: " + e.getMessage());
        }
        return false;
    }

    public boolean sendObservation(long amountPaise, double amount, String bankRef, String senderVpa, String title, String text) {
        return sendObservation(amountPaise, amount, bankRef, senderVpa, title, text, null);
    }

    public void unpair() {
        prefs.edit().remove("device_id").remove("signing_key").remove("api_version").apply();
    }

    private boolean sendV2Event(String signalKind, String sourceName, String title, String text, String utr, long observedAtMs, String clientMessageId) {
        try {
            JSONObject json = new JSONObject();
            json.put("signalKind", signalKind);
            if ("NOTIFICATION".equals(signalKind)) {
                json.put("packageName", sourceName != null ? sourceName : "");
                if (title != null) json.put("title", title);
                json.put("text", text != null ? text : "");
            } else {
                json.put("sender", sourceName != null ? sourceName : "UNKNOWN");
                json.put("text", text != null ? text : "");
            }
            if (utr != null && !utr.isEmpty()) json.put("utr", utr);
            json.put("observedAt", observedAtMs > 0 ? observedAtMs : System.currentTimeMillis());
            if (clientMessageId != null && !clientMessageId.isEmpty()) json.put("clientMessageId", clientMessageId);
            return sendV2SignedPost("/api/v2/observers/android/events", json.toString());
        } catch (Exception e) {
            Log.e(TAG, "sendV2Event error: " + e.getMessage());
            return false;
        }
    }

    private boolean sendV2SignedPost(String path, String jsonBody) {
        String deviceId = prefs.getString("device_id", null);
        String signingKey = prefs.getString("signing_key", null);
        if (deviceId == null || signingKey == null) return false;
        try {
            String tsStr = String.valueOf(System.currentTimeMillis());
            String bodyHash = sha256Hex(jsonBody != null ? jsonBody : "");
            String canonical = tsStr + ".POST." + path + "." + bodyHash;
            String sig = calculateHmacSha256(canonical, signingKey);
            HttpURLConnection conn = (HttpURLConnection) new URL(getBaseUrl() + path).openConnection();
            conn.setRequestMethod("POST");
            conn.setRequestProperty("Content-Type", "application/json; charset=utf-8");
            conn.setRequestProperty("Accept", "application/json");
            conn.setRequestProperty("X-Device-Id", deviceId);
            conn.setRequestProperty("X-Device-Timestamp", tsStr);
            conn.setRequestProperty("X-Device-Signature", sig);
            conn.setConnectTimeout(10000);
            conn.setReadTimeout(10000);
            conn.setDoOutput(true);
            byte[] input = (jsonBody != null ? jsonBody : "").getBytes(StandardCharsets.UTF_8);
            try (OutputStream os = conn.getOutputStream()) {
                os.write(input, 0, input.length);
            }
            int code = conn.getResponseCode();
            conn.disconnect();
            return code >= 200 && code < 300;
        } catch (Exception e) {
            Log.e(TAG, "V2 post " + path + " failed: " + e.getMessage());
            return false;
        }
    }

    private String sha256Hex(String input) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] hash = digest.digest((input != null ? input : "").getBytes(StandardCharsets.UTF_8));
        StringBuilder sb = new StringBuilder();
        for (byte b : hash) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    private String postJson(String urlString, String jsonBody, String deviceId, String timestamp, String signature) {
        HttpURLConnection conn = null;
        try {
            URL url = new URL(urlString);
            conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("POST");
            conn.setRequestProperty("Content-Type", "application/json; charset=utf-8");
            conn.setRequestProperty("Accept", "application/json");
            conn.setConnectTimeout(10000);
            conn.setReadTimeout(10000);
            conn.setDoOutput(true);

            if (deviceId != null) {
                conn.setRequestProperty("X-Device-Id", deviceId);
            }
            if (timestamp != null) {
                conn.setRequestProperty("X-Timestamp", timestamp);
            }
            if (signature != null) {
                conn.setRequestProperty("X-Signature", signature);
            }

            byte[] input = jsonBody.getBytes(StandardCharsets.UTF_8);
            try (OutputStream os = conn.getOutputStream()) {
                os.write(input, 0, input.length);
            }

            int code = conn.getResponseCode();
            InputStream is = (code >= 200 && code < 300) ? conn.getInputStream() : conn.getErrorStream();
            if (is == null) return null;

            StringBuilder sb = new StringBuilder();
            try (BufferedReader br = new BufferedReader(new InputStreamReader(is, StandardCharsets.UTF_8))) {
                String line;
                while ((line = br.readLine()) != null) {
                    sb.append(line);
                }
            }

            return (code >= 200 && code < 300) ? sb.toString() : null;
        } catch (Exception e) {
            Log.e(TAG, "postJson to " + urlString + " failed: " + e.getMessage());
            return null;
        } finally {
            if (conn != null) {
                conn.disconnect();
            }
        }
    }

    private String calculateHmacSha256(String data, String key) throws Exception {
        Mac sha256_HMAC = Mac.getInstance("HmacSHA256");
        SecretKeySpec secret_key = new SecretKeySpec(key.getBytes(StandardCharsets.UTF_8), "HmacSHA256");
        sha256_HMAC.init(secret_key);
        byte[] rawHmac = sha256_HMAC.doFinal(data.getBytes(StandardCharsets.UTF_8));
        StringBuilder result = new StringBuilder();
        for (byte b : rawHmac) {
            result.append(String.format("%02x", b));
        }
        return result.toString();
    }
}
