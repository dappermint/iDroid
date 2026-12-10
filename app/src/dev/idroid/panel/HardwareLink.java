// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.hardware.Sensor;
import android.hardware.SensorEvent;
import android.hardware.SensorEventListener;
import android.hardware.SensorManager;
import android.os.BatteryManager;
import android.os.Build;
import android.os.Handler;
import android.os.HandlerThread;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.concurrent.ArrayBlockingQueue;

/**
 * The client end of ikernel's hardware bridge (kernel/hostlink.h, PanelLink.PORT + 4):
 * streams real Android battery state (ACTION_BATTERY_CHANGED) and motion sensors
 * (SensorManager accelerometer & gyroscope) to ikernel so IOPMPowerSource and
 * IOHIDEventService reflect live hardware values.
 */
final class HardwareLink implements SensorEventListener {
    static final int PORT = PanelLink.PORT + 4;
    private static final int BATTERY_MAGIC = 0x54424449;  // 'IDBT'
    private static final int SENSOR_MAGIC = 0x4E534449;   // 'IDSN'
    private static final int SENSOR_ACCEL = 1;
    private static final int SENSOR_GYRO = 2;
    private static final int SENSOR_ORIENTATION = 3;

    private static final float RAD_TO_DEG = (float) (180.0 / Math.PI);
    private static final long MIN_SENSOR_INTERVAL_NS = 30_000_000L;  // ~33 Hz cap per sensor

    private final Context context;
    private final ArrayBlockingQueue<byte[]> outgoing = new ArrayBlockingQueue<>(128);
    private volatile boolean running;
    private volatile Socket socket;
    private volatile byte[] lastBatteryPacket;

    private Thread writerThread;
    private HandlerThread sensorThread;
    private SensorManager sensorManager;
    private BroadcastReceiver batteryReceiver;
    private boolean receiverRegistered;

    private long lastAccelNs;
    private long lastGyroNs;
    private int lastOrientation;

    HardwareLink(Context context) {
        this.context = context.getApplicationContext();
    }

    synchronized void start() {
        if (running) return;
        running = true;
        outgoing.clear();
        lastAccelNs = 0;
        lastGyroNs = 0;
        lastOrientation = 0;

        registerBattery();
        registerSensors();

        writerThread = new Thread(this::writeLoop, "hw-link");
        writerThread.start();
    }

    synchronized void stop() {
        if (!running) return;
        running = false;
        unregisterSensors();
        unregisterBattery();
        Socket s = socket;
        if (s != null) {
            try { s.close(); } catch (IOException ignored) { }
        }
        if (writerThread != null) {
            writerThread.interrupt();
            writerThread = null;
        }
        outgoing.clear();
    }

    private void registerBattery() {
        batteryReceiver = new BroadcastReceiver() {
            @Override
            public void onReceive(Context c, Intent intent) {
                if (intent != null) handleBatteryIntent(intent);
            }
        };
        IntentFilter filter = new IntentFilter(Intent.ACTION_BATTERY_CHANGED);
        Intent sticky;
        if (Build.VERSION.SDK_INT >= 33) {
            sticky = context.registerReceiver(batteryReceiver, filter, Context.RECEIVER_NOT_EXPORTED);
        } else {
            sticky = context.registerReceiver(batteryReceiver, filter);
        }
        receiverRegistered = true;
        if (sticky != null) handleBatteryIntent(sticky);
    }

    private void unregisterBattery() {
        if (receiverRegistered && batteryReceiver != null) {
            try {
                context.unregisterReceiver(batteryReceiver);
            } catch (IllegalArgumentException ignored) { }
        }
        receiverRegistered = false;
        batteryReceiver = null;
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

    private void handleBatteryIntent(Intent intent) {
        int rawLevel = intent.getIntExtra(BatteryManager.EXTRA_LEVEL, -1);
        int scale = intent.getIntExtra(BatteryManager.EXTRA_SCALE, 100);
        int level = (rawLevel >= 0 && scale > 0) ? Math.max(0, Math.min(100, (rawLevel * 100) / scale)) : 100;

        int status = intent.getIntExtra(BatteryManager.EXTRA_STATUS, -1);
        int plugged = intent.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0);
        boolean present = intent.getBooleanExtra(BatteryManager.EXTRA_PRESENT, true);
        int voltage = intent.getIntExtra(BatteryManager.EXTRA_VOLTAGE, 4000);
        if (voltage > 0 && voltage < 100) voltage *= 1000;  // guard V vs mV
        int tempDeciC = intent.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, 250);
        int tempCentiC = tempDeciC * 10;

        boolean isCharging = status == BatteryManager.BATTERY_STATUS_CHARGING;
        boolean externalConnected = plugged != 0;
        boolean fullyCharged = status == BatteryManager.BATTERY_STATUS_FULL || (externalConnected && level >= 100);

        int flags = (isCharging ? 1 : 0)
                | (externalConnected ? 2 : 0)
                | (fullyCharged ? 4 : 0)
                | (present ? 8 : 0)
                | ((plugged & 0xFFFF) << 16);

        byte[] pkt = ByteBuffer.allocate(20).order(ByteOrder.LITTLE_ENDIAN)
                .putInt(BATTERY_MAGIC)
                .putInt(level)
                .putInt(flags)
                .putInt(voltage)
                .putInt(tempCentiC)
                .array();
        lastBatteryPacket = pkt;
        enqueue(pkt, true);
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

    private void writeLoop() {
        while (running) {
            try (Socket s = new Socket()) {
                s.connect(new InetSocketAddress("127.0.0.1", PORT), 1000);
                s.setTcpNoDelay(true);
                outgoing.clear();
                socket = s;
                OutputStream out = s.getOutputStream();
                byte[] initBattery = lastBatteryPacket;
                if (initBattery != null) {
                    out.write(initBattery);
                    out.flush();
                }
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
            }
            try {
                Thread.sleep(500);
            } catch (InterruptedException e) {
                return;
            }
        }
    }
}
