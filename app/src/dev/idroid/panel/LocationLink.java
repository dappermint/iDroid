// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.Manifest;
import android.content.Context;
import android.content.pm.PackageManager;
import android.location.Location;
import android.location.LocationListener;
import android.location.LocationManager;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.HandlerThread;
import android.util.Log;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.concurrent.ArrayBlockingQueue;

/**
 * The client end of ikernel's GPS bridge (kernel/hostlink.h, PanelLink.PORT + 6):
 * activates Android LocationManager ONLY while locationd holds /dev/idroid-gps open
 * and location permission is granted, streaming 72-byte 'IDGP' location fixes.
 */
final class LocationLink {
    static final int PORT = PanelLink.PORT + 6;
    static final String SOCKET_SUFFIX = "gps";
    private static final String TAG = "iDroidGPS";
    private static final int GPS_MAGIC = 0x50474449;  // 'IDGP'
    private static final int FLAG_VALID = 1 << 0;
    private static final int FLAG_ALT = 1 << 1;
    private static final int FLAG_SPEED = 1 << 2;
    private static final int FLAG_COURSE = 1 << 3;

    private final Context context;
    private final Object permLock = new Object();
    private final ArrayBlockingQueue<byte[]> outgoing = new ArrayBlockingQueue<>(16);
    private volatile boolean running;
    private volatile HostSocket socket;
    private Thread thread;
    private HandlerThread locThread;
    private Handler locHandler;

    LocationLink(Context context) {
        this.context = context.getApplicationContext();
    }

    synchronized void start() {
        if (running) return;
        running = true;
        locThread = new HandlerThread("gps-link-loc");
        locThread.start();
        locHandler = new Handler(locThread.getLooper());
        thread = new Thread(this::runLoop, "gps-link");
        thread.start();
    }

    synchronized void stop() {
        if (!running) return;
        running = false;
        HostSocket s = socket;
        if (s != null) s.close();
        synchronized (permLock) {
            permLock.notifyAll();
        }
        if (thread != null) {
            thread.interrupt();
            thread = null;
        }
        if (locThread != null) {
            locThread.quitSafely();
            locThread = null;
            locHandler = null;
        }
        outgoing.clear();
    }

    void onPermissionChanged() {
        if (!running) return;
        if (hasLocationPermission()) {
            synchronized (permLock) {
                permLock.notifyAll();
            }
        } else {
            HostSocket s = socket;
            if (s != null) s.close();
        }
    }

    private boolean hasLocationPermission() {
        return context.checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED
                || context.checkSelfPermission(Manifest.permission.ACCESS_COARSE_LOCATION) == PackageManager.PERMISSION_GRANTED;
    }

    private static byte[] encodeFix(Location loc) {
        int flags = FLAG_VALID;
        double alt = 0.0;
        double vAcc = -1.0;
        if (loc.hasAltitude()) {
            flags |= FLAG_ALT;
            alt = loc.getAltitude();
            if (Build.VERSION.SDK_INT >= 26 && loc.hasVerticalAccuracy()) {
                vAcc = loc.getVerticalAccuracyMeters();
            }
        }
        double speed = -1.0;
        if (loc.hasSpeed()) {
            flags |= FLAG_SPEED;
            speed = loc.getSpeed();
        }
        double course = -1.0;
        if (loc.hasBearing()) {
            flags |= FLAG_COURSE;
            course = loc.getBearing();
        }
        double hAcc = loc.hasAccuracy() ? loc.getAccuracy() : 15.0;
        long timeMs = loc.getTime() > 0 ? loc.getTime() : System.currentTimeMillis();

        return ByteBuffer.allocate(72).order(ByteOrder.LITTLE_ENDIAN)
                .putInt(GPS_MAGIC)
                .putInt(flags)
                .putDouble(loc.getLatitude())
                .putDouble(loc.getLongitude())
                .putDouble(alt)
                .putDouble(hAcc)
                .putDouble(vAcc)
                .putDouble(speed)
                .putDouble(course)
                .putLong(timeMs)
                .array();
    }

    private void enqueueFix(Location loc) {
        if (loc == null || !running || socket == null) return;
        byte[] pkt = encodeFix(loc);
        if (!outgoing.offer(pkt)) {
            outgoing.poll();
            outgoing.offer(pkt);
        }
    }

    private void runLoop() {
        while (running) {
            if (!hasLocationPermission()) {
                synchronized (permLock) {
                    if (!running) return;
                    try {
                        permLock.wait(2000);
                    } catch (InterruptedException e) {
                        return;
                    }
                }
                continue;
            }

            LocationManager lm = (LocationManager) context.getSystemService(Context.LOCATION_SERVICE);
            LocationListener listener = null;
            try (HostSocket s = HostSocket.connect(SOCKET_SUFFIX, PORT)) {
                outgoing.clear();
                socket = s;
                if (lm != null && locHandler != null) {
                    listener = new LocationListener() {
                        @Override
                        public void onLocationChanged(Location location) {
                            enqueueFix(location);
                        }

                        @Override
                        public void onStatusChanged(String provider, int status, Bundle extras) { }

                        @Override
                        public void onProviderEnabled(String provider) { }

                        @Override
                        public void onProviderDisabled(String provider) { }
                    };
                    final LocationListener finalListener = listener;
                    final LocationManager finalLm = lm;
                    locHandler.post(() -> registerProviders(finalLm, finalListener));
                }
                OutputStream out = s.getOutputStream();
                while (running && hasLocationPermission()) {
                    byte[] pkt = outgoing.take();
                    out.write(pkt);
                    out.flush();
                }
            } catch (InterruptedException e) {
                return;
            } catch (IOException | SecurityException e) {
                // Guest /dev/idroid-gps closed or permission revoked.
            } finally {
                socket = null;
                if (lm != null && listener != null) {
                    final LocationListener finalListener = listener;
                    final LocationManager finalLm = lm;
                    Handler h = locHandler;
                    if (h != null) {
                        h.post(() -> {
                            try {
                                finalLm.removeUpdates(finalListener);
                            } catch (SecurityException | IllegalArgumentException ignored) { }
                        });
                    }
                }
            }
            try {
                Thread.sleep(1000);
            } catch (InterruptedException e) {
                return;
            }
        }
    }

    private void registerProviders(LocationManager lm, LocationListener listener) {
        if (!running || !hasLocationPermission()) return;
        Location bestLast = null;
        try {
            if (Build.VERSION.SDK_INT >= 31 && lm.hasProvider(LocationManager.FUSED_PROVIDER)) {
                Location last = lm.getLastKnownLocation(LocationManager.FUSED_PROVIDER);
                if (last != null) bestLast = last;
                lm.requestLocationUpdates(LocationManager.FUSED_PROVIDER, 2000L, 1.0f, listener, locThread.getLooper());
            } else {
                String[] providers = { LocationManager.GPS_PROVIDER, LocationManager.NETWORK_PROVIDER };
                for (String p : providers) {
                    if (!lm.isProviderEnabled(p)) continue;
                    Location last = lm.getLastKnownLocation(p);
                    if (last != null && (bestLast == null || last.getTime() > bestLast.getTime())) {
                        bestLast = last;
                    }
                    lm.requestLocationUpdates(p, 2000L, 1.0f, listener, locThread.getLooper());
                }
            }
            if (bestLast != null) enqueueFix(bestLast);
        } catch (SecurityException | IllegalArgumentException e) {
            Log.w(TAG, "cannot register location updates", e);
        }
    }
}
