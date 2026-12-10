// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.net.Credentials;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.os.Process;

import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;

/**
 * Client transport for ikernel's five hostlink channels (panel, audio, mic, hw, camera):
 * connects over Android's abstract AF_UNIX LocalSocket (@<prefix>.<suffix>) and verifies
 * peer UID == Process.myUid() via SO_PEERCRED. Optional loopback TCP fallback is only used
 * when explicitly enabled for an external ADB-launched ikernel (files/tcp-hostlink).
 */
final class HostSocket implements Closeable {
    private static volatile boolean tcpFallback;

    private final LocalSocket local;
    private final Socket tcp;

    private HostSocket(LocalSocket local) {
        this.local = local;
        this.tcp = null;
    }

    private HostSocket(Socket tcp) {
        this.local = null;
        this.tcp = tcp;
    }

    static void setTcpFallback(boolean enabled) {
        tcpFallback = enabled;
    }

    static boolean isTcpFallbackEnabled() {
        return tcpFallback;
    }

    /** Abstract namespace socket name (without leading NUL or '@') matching hostlink.cpp. */
    static String abstractName(String suffix) {
        String prefix = BuildConfig.HOST_SOCKET_PREFIX;
        if (prefix.startsWith("@")) prefix = prefix.substring(1);
        return prefix + "." + suffix;
    }

    static HostSocket connect(String suffix, int tcpPort) throws IOException {
        return connect(suffix, tcpPort, tcpFallback);
    }

    static HostSocket connect(String suffix, int tcpPort, boolean allowTcpFallback) throws IOException {
        LocalSocket ls = new LocalSocket(LocalSocket.SOCKET_STREAM);
        try {
            // 1-arg connect(): 2-arg LocalSocket.connect(addr, timeout) throws UnsupportedOperationException on Android.
            ls.connect(new LocalSocketAddress(abstractName(suffix), LocalSocketAddress.Namespace.ABSTRACT));
            Credentials cred = ls.getPeerCredentials();
            if (cred == null || cred.getUid() != Process.myUid()) {
                throw new IOException("hostlink peer uid mismatch");
            }
            return new HostSocket(ls);
        } catch (IOException | RuntimeException e) {
            closeLocal(ls);
            if (!allowTcpFallback || tcpPort <= 0) {
                if (e instanceof IOException) throw (IOException) e;
                throw new IOException(e);
            }
        }
        Socket s = new Socket();
        try {
            s.connect(new InetSocketAddress("127.0.0.1", tcpPort), 1000);
            s.setTcpNoDelay(true);
            return new HostSocket(s);
        } catch (IOException e) {
            try { s.close(); } catch (IOException ignored) { }
            throw e;
        }
    }

    static boolean probeUnix(String suffix) {
        try (HostSocket s = connect(suffix, 0, false)) {
            return s.isUnix();
        } catch (IOException e) {
            return false;
        }
    }

    static boolean probeTcp(int tcpPort, int timeoutMs) {
        if (tcpPort <= 0) return false;
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress("127.0.0.1", tcpPort), timeoutMs);
            return s.isConnected();
        } catch (IOException e) {
            return false;
        }
    }

    boolean isUnix() {
        return local != null;
    }

    InputStream getInputStream() throws IOException {
        return local != null ? local.getInputStream() : tcp.getInputStream();
    }

    OutputStream getOutputStream() throws IOException {
        return local != null ? local.getOutputStream() : tcp.getOutputStream();
    }

    void setSendBufferSize(int size) throws IOException {
        if (local != null) local.setSendBufferSize(size);
        else tcp.setSendBufferSize(size);
    }

    void setSoTimeout(int timeoutMs) throws IOException {
        if (local != null) local.setSoTimeout(timeoutMs);
        else tcp.setSoTimeout(timeoutMs);
    }

    @Override
    public void close() {
        if (local != null) {
            closeLocal(local);
        } else if (tcp != null) {
            try { tcp.close(); } catch (IOException ignored) { }
        }
    }

    /**
     * Shuts down both directions before closing so any thread blocked in InputStream.read()
     * or OutputStream.write() wakes up immediately across Android API 26-36.
     */
    private static void closeLocal(LocalSocket ls) {
        try { ls.shutdownInput(); } catch (IOException | RuntimeException ignored) { }
        try { ls.shutdownOutput(); } catch (IOException | RuntimeException ignored) { }
        try { ls.close(); } catch (IOException | RuntimeException ignored) { }
    }
}
