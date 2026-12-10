// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.content.Context;
import android.hardware.Sensor;
import android.hardware.SensorEvent;
import android.hardware.SensorEventListener;
import android.hardware.SensorManager;
import android.os.Handler;
import android.os.HandlerThread;

import java.io.DataInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.concurrent.ArrayBlockingQueue;

/**
 * The client end of ikernel's hardware bridge (kernel/hostlink.h, PanelLink.PORT + 4):
 * - Streams Android SensorManager accelerometer, gyroscope and device orientation events
 *   to ikernel's IOHIDEventService queues.
 * - Receives 8-byte 'IDBR' brightness updates from guest BrightnessSystemClient to adjust
 *   the Android display window brightness.
 */
final class HardwareLink implements SensorEventListener {
    static final int PORT = PanelLink.PORT + 4;
    static final String SOCKET_SUFFIX = "hw";
    private static final int SENSOR_MAGIC = 0x4E534449;      // 'IDSN'
    private static final int BRIGHTNESS_MAGIC = 0x52424449;  // 'IDBR'
    private static final int SENSOR_ACCEL = 1;
    private static final int SENSOR_GYRO = 2;
    private static final int SENSOR_ORIENTATION = 3;

    private static final float RAD_TO_DEG = (float) (180.0 / Math.PI);
    private static final long MIN_SENSOR_INTERVAL_NS = 30_000_000L;  // ~33 Hz cap per sensor

    interface BrightnessListener {
        void onBrightness(float normalizedLevel);
    }

    private final Context context;
    private final ArrayBlockingQueue<byte[]> outgoing = new ArrayBlockingQueue<>(128);
    private volatile boolean running;
    private volatile HostSocket socket;
    private volatile BrightnessListener brightnessListener;

    private Thread writerThread;
    private HandlerThread sensorThread;
    private SensorManager sensorManager;

    private long lastAccelNs;
    private long lastGyroNs;
    private int lastOrientation;

    HardwareLink(Context context) {
        this.context = context.getApplicationContext();
    }

    void setBrightnessListener(BrightnessListener listener) {
        this.brightnessListener = listener;
    }

    synchronized void start() {
        if (running) return;
        running = true;
        outgoing.clear();
        lastAccelNs = 0;
        lastGyroNs = 0;
        lastOrientation = 0;

        registerSensors();

        writerThread = new Thread(this::writeLoop, "hw-link");
        writerThread.start();
    }

    synchronized void stop() {
        if (!running) return;
        running = false;
        unregisterSensors();
        HostSocket s = socket;
        if (s != null) s.close();
        if (writerThread != null) {
            writerThread.interrupt();
            writerThread = null;
        }
        outgoing.clear();
    }

    private void registerSensors() {
        sensorManager = (SensorManager) context.getSystemService(Context.SENSOR_SERVICE);
        if (sensorManager == null) return;
        Sensor accel = sensorManager.getDefaultSensor(Sensor.TYPE_ACCELEROMETER);
        Sensor gyro = sensorManager.getDefaultSensor(Sensor.TYPE_GYROSCOPE);
        if (accel == null && gyro == null) return;
        sensorThread = new HandlerThread("hw-sensors");
        sensorThread.start();
        Handler handler = new Handler(sensorThread.getLooper());
        final int periodUs = 25_000;  // 40 Hz hardware sampling
        if (accel != null) sensorManager.registerListener(this, accel, periodUs, handler);
        if (gyro != null) sensorManager.registerListener(this, gyro, periodUs, handler);
    }

    private void unregisterSensors() {
        if (sensorManager != null) {
            sensorManager.unregisterListener(this);
            sensorManager = null;
        }
        if (sensorThread != null) {
            sensorThread.quitSafely();
            sensorThread = null;
        }
    }

    @Override
    public void onSensorChanged(SensorEvent event) {
        if (!running || socket == null || event == null || event.values == null || event.values.length < 3) return;
        int type = event.sensor.getType();
        if (type == Sensor.TYPE_ACCELEROMETER) {
            if (event.timestamp - lastAccelNs < MIN_SENSOR_INTERVAL_NS) return;
            lastAccelNs = event.timestamp;
            // Android reports m/s^2 with +gravity; Apple CoreMotion/IOHID uses g-units with opposite sign.
            float ax = -event.values[0] / SensorManager.GRAVITY_EARTH;
            float ay = -event.values[1] / SensorManager.GRAVITY_EARTH;
            float az = -event.values[2] / SensorManager.GRAVITY_EARTH;
            enqueue(sensorPacket(SENSOR_ACCEL, ax, ay, az), false);
            maybeSendOrientation(ax, ay, az);
        } else if (type == Sensor.TYPE_GYROSCOPE) {
            if (event.timestamp - lastGyroNs < MIN_SENSOR_INTERVAL_NS) return;
            lastGyroNs = event.timestamp;
            // Android reports rad/s; Apple IOHIDGyroEventData uses deg/s.
            float gx = event.values[0] * RAD_TO_DEG;
            float gy = event.values[1] * RAD_TO_DEG;
            float gz = event.values[2] * RAD_TO_DEG;
            enqueue(sensorPacket(SENSOR_GYRO, gx, gy, gz), false);
        }
    }

    @Override
    public void onAccuracyChanged(Sensor sensor, int accuracy) {
        // Not needed.
    }

    private void maybeSendOrientation(float ax, float ay, float az) {
        int orient = 0;
        if (ay < -0.72f) orient = 1;       // Portrait
        else if (ay > 0.72f) orient = 2;   // PortraitUpsideDown
        else if (ax < -0.72f) orient = 3;  // LandscapeLeft
        else if (ax > 0.72f) orient = 4;   // LandscapeRight
        else if (az < -0.85f && Math.abs(ax) < 0.45f && Math.abs(ay) < 0.45f) orient = 5;  // FaceUp
        else if (az > 0.85f && Math.abs(ax) < 0.45f && Math.abs(ay) < 0.45f) orient = 6;   // FaceDown
        if (orient != 0 && orient != lastOrientation) {
            lastOrientation = orient;
            byte[] pkt = ByteBuffer.allocate(20).order(ByteOrder.LITTLE_ENDIAN)
                    .putInt(SENSOR_MAGIC)
                    .putInt(SENSOR_ORIENTATION)
                    .putInt(orient)
                    .putInt(0)
                    .putInt(0)
                    .array();
            enqueue(pkt, true);
        }
    }

    private static byte[] sensorPacket(int kind, float x, float y, float z) {
        return ByteBuffer.allocate(20).order(ByteOrder.LITTLE_ENDIAN)
                .putInt(SENSOR_MAGIC)
                .putInt(kind)
                .putFloat(x)
                .putFloat(y)
                .putFloat(z)
                .array();
    }

    private void enqueue(byte[] pkt, boolean important) {
        if (socket == null) return;
        if (!outgoing.offer(pkt) && important) {
            outgoing.poll();
            outgoing.offer(pkt);
        }
    }

    private void readBackChannel(HostSocket s) {
        byte[] msg = new byte[8];
        try {
            DataInputStream in = new DataInputStream(s.getInputStream());
            while (running && socket == s) {
                in.readFully(msg);
                ByteBuffer b = ByteBuffer.wrap(msg).order(ByteOrder.LITTLE_ENDIAN);
                int magic = b.getInt();
                int milli = b.getInt();
                if (magic == BRIGHTNESS_MAGIC && milli >= 0 && milli <= 1000) {
                    BrightnessListener listener = brightnessListener;
                    if (listener != null) listener.onBrightness(Math.max(0.01f, Math.min(1.0f, milli / 1000.0f)));
                }
            }
        } catch (IOException ignored) {
            // Peer closed or stopped.
        }
    }

    private void writeLoop() {
        while (running) {
            Thread rxThread = null;
            try (HostSocket s = HostSocket.connect(SOCKET_SUFFIX, PORT)) {
                outgoing.clear();
                socket = s;
                rxThread = new Thread(() -> readBackChannel(s), "hw-link-rx");
                rxThread.setDaemon(true);
                rxThread.start();
                OutputStream out = s.getOutputStream();
                while (running) {
                    byte[] pkt = outgoing.take();
                    out.write(pkt);
                    out.flush();
                }
            } catch (InterruptedException e) {
                return;
            } catch (IOException e) {
                // ikernel hardware link not up yet or restarted: retry.
            } finally {
                socket = null;
                if (rxThread != null) rxThread.interrupt();
            }
            try {
                Thread.sleep(500);
            } catch (InterruptedException e) {
                return;
            }
        }
    }
}
