// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.Manifest;
import android.app.Activity;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Bundle;
import android.view.KeyEvent;
import android.view.WindowInsets;
import android.view.WindowInsetsController;
import android.view.WindowManager;
import android.window.BackEvent;
import android.window.OnBackAnimationCallback;
import android.window.OnBackInvokedDispatcher;

import java.util.ArrayList;
import java.util.List;

/**
 * The iPhone that runs on this device: boots it (Kernel) and shows its screen, on the whole
 * of this one's, with its sound. The Android volume keys are the phone's volume keys; there
 * is no side button (iOS is set not to lock: tools/fwprep/data.go).
 */
public final class MainActivity extends Activity {
    static final String PREFS = "idroid_prefs";
    static final String PREF_ASKED_PREFIX = "perm_asked_";
    private static final int REQ_PERMISSIONS = 101;
    private static final int REQ_CAMERA_ON_USE = 102;

    private PanelLink link;
    private AudioLink sound;
    private HardwareLink hardware;
    private CameraLink camera;
    private LocationLink location;
    private PanelView panel;
    private HomeReady homeReady;
    private boolean promptedOnLaunch;
    private boolean promptedCameraOnUse;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        if (Setup.needed(this)) {  // a device not set up yet: the guide first
            startActivity(new android.content.Intent(this, SetupActivity.class));
            finish();
            return;
        }
        BatteryLink.start(this);  // the phone's battery, for the iOS running here
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        // The whole screen, under the system bars (hidden, onWindowFocusChanged) and around
        // a camera cutout, as the phone's own panel goes around its.
        WindowManager.LayoutParams attrs = getWindow().getAttributes();
        attrs.layoutInDisplayCutoutMode = WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_SHORT_EDGES;
        getWindow().setAttributes(attrs);
        if (android.os.Build.VERSION.SDK_INT >= 30) getWindow().setDecorFitsSystemWindows(false);

        panel = new PanelView(this);
        link = new PanelLink(panel);
        panel.setLink(link);
        homeReady = new HomeReady(this, panel);
        setContentView(panel);
        if (Build.VERSION.SDK_INT >= 34) followBackGestures();
        else if (Build.VERSION.SDK_INT >= 33) takeBack();
        if (savedInstanceState == null) Installer.handle(this, getIntent());  // IPA files (InstallActivity)
        UpdateCheck.onLaunch(this);  // a newer release on GitHub: offered in a dialog
    }

    private void requestUnaskedPermissions() {
        if (promptedOnLaunch) return;
        promptedOnLaunch = true;
        SharedPreferences prefs = getSharedPreferences(PREFS, MODE_PRIVATE);
        List<String> want = new ArrayList<>();
        List<String> candidates = new ArrayList<>();
        candidates.add(Manifest.permission.CAMERA);
        candidates.add(Manifest.permission.RECORD_AUDIO);
        candidates.add(Manifest.permission.ACCESS_FINE_LOCATION);
        if (Build.VERSION.SDK_INT >= 33) candidates.add(Manifest.permission.POST_NOTIFICATIONS);
        for (String perm : candidates) {
            if (checkSelfPermission(perm) != PackageManager.PERMISSION_GRANTED
                    && !prefs.getBoolean(PREF_ASKED_PREFIX + perm, false)) {
                want.add(perm);
            }
        }
        if (want.isEmpty()) return;
        SharedPreferences.Editor ed = prefs.edit();
        for (String perm : want) ed.putBoolean(PREF_ASKED_PREFIX + perm, true);
        ed.apply();
        requestPermissions(want.toArray(new String[0]), REQ_PERMISSIONS);
    }

    private void requestCameraPermissionOnUse() {
        runOnUiThread(() -> {
            if (isFinishing() || isDestroyed() || promptedCameraOnUse) return;
            if (checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) return;
            SharedPreferences prefs = getSharedPreferences(PREFS, MODE_PRIVATE);
            boolean asked = prefs.getBoolean(PREF_ASKED_PREFIX + Manifest.permission.CAMERA, false);
            if (asked && !shouldShowRequestPermissionRationale(Manifest.permission.CAMERA)) return;
            promptedCameraOnUse = true;
            prefs.edit().putBoolean(PREF_ASKED_PREFIX + Manifest.permission.CAMERA, true).apply();
            requestPermissions(new String[] { Manifest.permission.CAMERA }, REQ_CAMERA_ON_USE);
        });
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == REQ_PERMISSIONS || requestCode == REQ_CAMERA_ON_USE) {
            if (camera != null) camera.onPermissionChanged();
            if (sound != null) sound.onPermissionChanged();
            if (location != null) location.onPermissionChanged();
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (camera != null) camera.onPermissionChanged();
        if (sound != null) sound.onPermissionChanged();
        if (location != null) location.onPermissionChanged();
    }

    @Override
    protected void onNewIntent(android.content.Intent intent) {
        super.onNewIntent(intent);
        Installer.handle(this, intent);
    }

    /** A back with no gesture to follow: nothing on iOS; with no iOS on the panel, out of the app. */
    private void backWithoutGesture() {
        if (!panel.showsIos()) moveTaskToBack(true);
    }

    /**
     * Android's back gesture from the left edge is iOS's, as it happens: the system tells how
     * the finger moves from the moment it takes the gesture, and the panel's finger moves with
     * it (PanelView.backStart). One from the right edge (iOS has none there) and a back with
     * no gesture (the button, which gets onBackInvoked alone) are backWithoutGesture: nothing,
     * or with no iOS on the panel, out of the app.
     */
    @android.annotation.TargetApi(34)
    private void followBackGestures() {
        getOnBackInvokedDispatcher().registerOnBackInvokedCallback(OnBackInvokedDispatcher.PRIORITY_DEFAULT,
                new OnBackAnimationCallback() {
                    private boolean following;  // a gesture under way, which iOS takes

                    @Override
                    public void onBackStarted(BackEvent e) {
                        // iOS has no back from the right edge: that one ends in backWithoutGesture.
                        following = e.getSwipeEdge() != BackEvent.EDGE_RIGHT && panel.backStart(e.getTouchX(), e.getTouchY());
                    }

                    @Override
                    public void onBackProgressed(BackEvent e) {
                        if (following) panel.backMove(e.getTouchX(), e.getTouchY());
                    }

                    @Override
                    public void onBackCancelled() {
                        if (following) panel.backEnd(false);
                        following = false;
                    }

                    @Override
                    public void onBackInvoked() {
                        boolean wasFollowing = following;
                        following = false;
                        if (wasFollowing) panel.backEnd(true);
                        else backWithoutGesture();
                    }
                });
    }

    /** Android 13: back is a callback, with nothing of the gesture before its end. */
    @android.annotation.TargetApi(33)
    private void takeBack() {
        getOnBackInvokedDispatcher().registerOnBackInvokedCallback(OnBackInvokedDispatcher.PRIORITY_DEFAULT,
                this::backWithoutGesture);
    }

    @Override
    public boolean dispatchKeyEvent(KeyEvent e) {
        // Before Android 13 back is a key (from 13 on, onCreate's callback has it), with nothing
        // of the gesture before its end.
        if (e.getKeyCode() == KeyEvent.KEYCODE_BACK) {
            if (e.getAction() == KeyEvent.ACTION_UP && !e.isCanceled()) backWithoutGesture();
            return true;
        }
        int usage;
        switch (e.getKeyCode()) {
            case KeyEvent.KEYCODE_VOLUME_UP: usage = PanelLink.USAGE_VOLUME_UP; break;
            case KeyEvent.KEYCODE_VOLUME_DOWN: usage = PanelLink.USAGE_VOLUME_DOWN; break;
            default: return super.dispatchKeyEvent(e);
        }
        if (e.getRepeatCount() == 0 && (e.getAction() == KeyEvent.ACTION_DOWN || e.getAction() == KeyEvent.ACTION_UP))
            link.key(usage, e.getAction() == KeyEvent.ACTION_DOWN);
        return true;
    }

    @Override
    public void onWindowFocusChanged(boolean hasFocus) {
        super.onWindowFocusChanged(hasFocus);
        if (!hasFocus) return;
        WindowInsetsController c = getWindow().getInsetsController();
        if (c != null) {
            c.hide(WindowInsets.Type.systemBars());
            c.setSystemBarsBehavior(WindowInsetsController.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE);
        }
    }

    @Override
    protected void onStart() {
        super.onStart();
        final android.content.Context app = getApplicationContext();
        HostSocket.setTcpFallback(new java.io.File(Kernel.home(app), "tcp-hostlink").exists());
        new Thread(() -> {  // (it looks for a running system over the host link first)
            boolean first = Setup.firstBoot(app);  // before the boot: it makes what tells
            Kernel.State state = Kernel.boot(app);
            homeReady.start();  // after the boot: a new one has removed what the last said
            if (state == Kernel.State.FAILED)
                panel.setStatus(app.getString(R.string.status_failed), app.getString(R.string.status_failed_detail));
            else if (first)
                panel.setStatus(app.getString(R.string.status_first_boot), app.getString(R.string.status_first_boot_detail));
        }, "boot").start();
        link.start();
        sound = new AudioLink(this);
        sound.start();
        hardware = new HardwareLink(this);
        hardware.setBrightnessListener(level -> runOnUiThread(() -> {
            if (isFinishing() || isDestroyed()) return;
            WindowManager.LayoutParams lp = getWindow().getAttributes();
            lp.screenBrightness = level;
            getWindow().setAttributes(lp);
        }));
        hardware.start();
        camera = new CameraLink(this);
        camera.setOnPermissionNeeded(this::requestCameraPermissionOnUse);
        camera.start();
        location = new LocationLink(this);
        location.start();
        requestUnaskedPermissions();
    }

    @Override
    protected void onStop() {
        if (location != null) location.stop();
        if (camera != null) camera.stop();
        if (hardware != null) hardware.stop();
        if (sound != null) sound.stop();
        if (link != null) link.stop();
        if (homeReady != null) homeReady.stop();
        link = new PanelLink(panel);
        panel.setLink(link);
        super.onStop();
    }
}
