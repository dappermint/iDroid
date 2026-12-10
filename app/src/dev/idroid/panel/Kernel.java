// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.content.Context;
import android.system.ErrnoException;
import android.system.Os;
import android.util.Log;

import java.io.File;
import java.io.IOException;

/**
 * iOS on this device: ikernel (the native library libikernel.so of this package, an
 * executable) running the firmware in the app's data directory, launchd first. Its
 * processes are children of the app's process and share its identity and sandbox. So is
 * the GPU's host (Gpu), started before them where the device has a GPU for it.
 */
final class Kernel {
    private static final String TAG = "iDroid";
    private static Process process;  // the first ikernel process (launchd), if this app process started it

    enum State { NO_FIRMWARE, RUNNING, FAILED }

    private Kernel() { }

    static File home(Context c) {
        return c.getFilesDir();
    }

    /** Is the firmware's root file system in place (scripts/demo.sh puts it there)? */
    static boolean hasFirmware(Context c) {
        return new File(home(c), "root/sbin/launchd").exists();
    }

    /** Boots iOS unless it is running already (from this or an earlier app process). */
    static synchronized State boot(Context c) {
        if (!hasFirmware(c)) return State.NO_FIRMWARE;
        if (process != null && process.isAlive()) {
            HostSocket.setTcpFallback(false);
            return State.RUNNING;
        }
        File home = home(c);
        if (panelAnswers(home)) return State.RUNNING;
        HostSocket.setTcpFallback(false);
        killAll();  // what is left of a boot that no longer serves the panel
        HomeReady.forget(c);  // the new system says again when its Home Screen is up
        String ikernel = c.getApplicationInfo().nativeLibraryDir + "/libikernel.so";
        java.util.List<String> cmd = new java.util.ArrayList<>();
        cmd.add(ikernel);
        cmd.add("--panel-socket");
        cmd.add(BuildConfig.HOST_SOCKET_PREFIX);
        cmd.add("--root");
        cmd.add(new File(home, "root").getPath());
        cmd.add("--battery-socket");
        cmd.add(BatteryLink.socketPath(c).getPath());
        GuestFiles.install(c, new File(home, "root"));  // the speaker's driver, the app installer, shims, an 8-bit framebuffer
        for (String rule : new String[] {
                "Camera=/usr/lib/idroid/libidroid-camera-app.dylib",
                "locationd=/usr/lib/idroid/libidroid-locationd.dylib",
                "backboardd=/usr/lib/idroid/libidroid-brightness.dylib",
                "SpringBoard=/usr/lib/idroid/libidroid-brightness.dylib",
                "mobileactivationd=/usr/lib/idroid/libidroid-activation.dylib",
                "akd=/usr/lib/idroid/libidroid-akd.dylib",
                "appstored=/usr/lib/idroid/libidroid-appstored.dylib",
                "CollectionsPoster=/usr/lib/idroid/libidroid-wallpaper.dylib",
                "MercuryPosterExtension=/usr/lib/idroid/libidroid-wallpaper.dylib",
        }) {
            cmd.add("--inject");
            cmd.add(rule);
        }
        cmd.addAll(Gpu.start(c, home));  // hardware rendering, where the GPU's host starts
        cmd.addAll(lines(new File(home, "ikernel.args")));
        java.util.List<String> program = lines(new File(home, "ikernel.run"));
        if (program.isEmpty()) cmd.add("/sbin/launchd"); else cmd.addAll(program);
        try {
            process = new ProcessBuilder(cmd)
                    .directory(home)
                    .redirectErrorStream(true)
                    .redirectOutput(new File(home, "ikernel.log"))
                    .start();
            Log.i(TAG, "booted: " + ikernel);
            return State.RUNNING;
        } catch (IOException e) {
            Log.e(TAG, "cannot start ikernel", e);
            return State.FAILED;
        }
    }

    /**
     * For debugging, two files beside the root, absent normally, one argument per line:
     * ikernel.args, options for ikernel (tracing and the like), and ikernel.run, a guest
     * program and its arguments to run instead of launchd (a test, in the app's sandbox).
     * (A third, gpu-host.args, is the GPU's host's: Gpu.)
     */
    static java.util.List<String> lines(File f) {
        java.util.List<String> args = new java.util.ArrayList<>();
        if (!f.exists()) return args;
        try (java.io.BufferedReader r = new java.io.BufferedReader(new java.io.FileReader(f))) {
            for (String line; (line = r.readLine()) != null; )
                if (!line.trim().isEmpty()) args.add(line.trim());
        } catch (IOException e) {
            Log.w(TAG, "cannot read " + f, e);
        }
        return args;
    }

    /** Powers the phone off: ends every guest process. */
    static synchronized void shutdown() {
        killAll();
        process = null;
    }

    private static boolean panelAnswers(File home) {
        if (HostSocket.probeUnix(PanelLink.SOCKET_SUFFIX)) {
            HostSocket.setTcpFallback(false);
            return true;
        }
        if (new File(home, "tcp-hostlink").exists() && HostSocket.probeTcp(PanelLink.PORT, 300)) {
            HostSocket.setTcpFallback(true);
            return true;
        }
        return false;
    }

    /**
     * Ends what a boot left: iOS's processes at once, then the GPU's host with SIGTERM, which it
     * takes as a quiesce, writing its pipeline cache, so the next boot does not compile again what
     * this one did (seconds of stalls on a driver whose creates are slow). A host that has not
     * ended in HOST_EXIT_MS is killed. Not on the main thread: boot's callers run it on their own.
     */
    private static void killAll() {
        File[] entries = new File("/proc").listFiles();
        if (entries == null) return;
        int self = android.os.Process.myPid();
        java.util.List<Integer> hosts = new java.util.ArrayList<>();
        for (File e : entries) {
            int pid;
            try {
                pid = Integer.parseInt(e.getName());
            } catch (NumberFormatException x) {
                continue;
            }
            if (pid == self) continue;
            try {
                String exe = Os.readlink("/proc/" + pid + "/exe");
                if (exe.endsWith("/libikernel.so")) {
                    android.os.Process.killProcess(pid);
                } else if (exe.endsWith("/" + Gpu.HOST)) {
                    hosts.add(pid);
                } else {
                    for (String program : Gpu.PROGRAMS)
                        if (exe.endsWith("/" + program)) android.os.Process.killProcess(pid);
                }
            } catch (ErrnoException x) {
                // not ours, or gone
            }
        }
        for (int pid : hosts) {
            try {
                Os.kill(pid, android.system.OsConstants.SIGTERM);
            } catch (ErrnoException x) {
                // gone
            }
        }
        long deadline = android.os.SystemClock.uptimeMillis() + HOST_EXIT_MS;
        for (int pid : hosts) {
            while (new File("/proc/" + pid).exists() && android.os.SystemClock.uptimeMillis() < deadline) {
                try {
                    Thread.sleep(50);
                } catch (InterruptedException x) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
            if (new File("/proc/" + pid).exists()) android.os.Process.killProcess(pid);
        }
    }

    /**
     * How long the GPU's host may take to write its caches and end (killAll): past its own quiesce
     * deadline (2.5 s, gpu-host.cpp's exit_on_sigterm), so that a quiesce that takes its whole
     * time still reaches the last write.
     */
    private static final long HOST_EXIT_MS = 3000;
}
