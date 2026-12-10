// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.annotation.TargetApi;
import android.content.Context;
import android.net.ConnectivityManager;
import android.net.DnsResolver;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.RouteInfo;
import android.os.Build;
import android.os.CancellationSignal;
import android.system.ErrnoException;
import android.system.Os;
import android.util.Log;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Host-shared networking bridge for iOS inside iDroid:
 *   1. Runs a local UDP + TCP DNS forwarder on 127.0.0.1 (and [::1] when available) that
 *      resolves raw DNS wire queries via Android's DnsResolver.rawQuery (API 29+, honoring
 *      Private DNS / VPN / DNS64) with direct upstream fallback to LinkProperties DNS servers
 *      and 8.8.8.8 / 1.1.1.1.
 *   2. Watches ConnectivityManager for active network changes and publishes the bound DNS port
 *      and active interface IPv4/netmask/gateway/IPv6/MTU into files/.netlink-state (read by
 *      kernel/bsd_net.cpp) as well as guest /private/var/run/resolv.conf.
 */
final class NetLink {
    private static final String TAG = "iDroidNet";
    /** Offset far above PanelLink/AudioLink/Hardware ports so APK variants never collide. */
    static final int DEFAULT_PORT = PanelLink.PORT + 100;
    private static final int MAX_UDP_DNS = 4096;
    private static final int MAX_TCP_DNS = 65535;
    private static final int DNS_TIMEOUT_MS = 4000;
    private static final int UPSTREAM_TIMEOUT_MS = 2500;
    private static final String STATE_FILE = ".netlink-state";

    private final Context appContext;
    private final File homeDir;
    private final ConnectivityManager cm;

    private volatile boolean running;
    private volatile int boundPort;
    private volatile boolean ipv6Bound;
    private volatile Network activeNetwork;
    private volatile List<InetAddress> upstreamDns = Collections.emptyList();

    private DatagramSocket udp4;
    private ServerSocket tcp4;
    private DatagramSocket udp6;
    private ServerSocket tcp6;
    private ExecutorService workers;
    private ConnectivityManager.NetworkCallback netCallback;

    NetLink(Context context) {
        this.appContext = context.getApplicationContext();
        this.homeDir = appContext.getFilesDir();
        this.cm = (ConnectivityManager) appContext.getSystemService(Context.CONNECTIVITY_SERVICE);
    }

    int getPort() {
        return boundPort;
    }

    synchronized void start() {
        if (running) return;
        if (!bindListeners()) {
            Log.e(TAG, "failed to bind local DNS forwarder");
            return;
        }
        running = true;
        ThreadPoolExecutor pool = new ThreadPoolExecutor(
                1, 12, 30L, TimeUnit.SECONDS,
                new LinkedBlockingQueue<>(128),
                r -> {
                    Thread t = new Thread(r, "net-dns-worker");
                    t.setDaemon(true);
                    return t;
                },
                new ThreadPoolExecutor.DiscardPolicy());
        pool.allowCoreThreadTimeOut(true);
        workers = pool;

        registerNetworkWatcher();
        refreshNetworkState();

        startThread("net-dns-udp4", () -> udpLoop(udp4));
        startThread("net-dns-tcp4", () -> tcpLoop(tcp4));
        if (udp6 != null) startThread("net-dns-udp6", () -> udpLoop(udp6));
        if (tcp6 != null) startThread("net-dns-tcp6", () -> tcpLoop(tcp6));
        Log.i(TAG, "NetLink DNS forwarder listening on 127.0.0.1:" + boundPort
                + (ipv6Bound ? " and [::1]:" + boundPort : ""));
    }

    synchronized void stop() {
        if (!running) return;
        running = false;
        if (cm != null && netCallback != null) {
            try {
                cm.unregisterNetworkCallback(netCallback);
            } catch (RuntimeException ignored) {
            }
            netCallback = null;
        }
        closeQuietly(udp4);
        closeQuietly(tcp4);
        closeQuietly(udp6);
        closeQuietly(tcp6);
        udp4 = null;
        tcp4 = null;
        udp6 = null;
        tcp6 = null;
        boundPort = 0;
        ipv6Bound = false;
        if (workers != null) {
            workers.shutdownNow();
            workers = null;
        }
        new File(homeDir, STATE_FILE).delete();
    }

    private boolean bindListeners() {
        try {
            InetAddress lo4 = InetAddress.getByAddress(new byte[]{127, 0, 0, 1});
            // Try DEFAULT_PORT first; fall back to an ephemeral port if occupied.
            if (!tryBindV4(lo4, DEFAULT_PORT) && !tryBindV4(lo4, 0)) {
                return false;
            }
            boundPort = udp4.getLocalPort();
            // Best-effort IPv6 loopback on the same port.
            try {
                InetAddress lo6 = InetAddress.getByAddress(
                        new byte[]{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1});
                DatagramSocket u6 = new DatagramSocket(null);
                u6.setReuseAddress(true);
                u6.bind(new InetSocketAddress(lo6, boundPort));
                ServerSocket t6 = new ServerSocket();
                t6.setReuseAddress(true);
                t6.bind(new InetSocketAddress(lo6, boundPort), 32);
                udp6 = u6;
                tcp6 = t6;
                ipv6Bound = true;
            } catch (IOException e) {
                closeQuietly(udp6);
                closeQuietly(tcp6);
                udp6 = null;
                tcp6 = null;
                ipv6Bound = false;
            }
            return true;
        } catch (IOException e) {
            Log.e(TAG, "loopback address error", e);
            return false;
        }
    }

    private boolean tryBindV4(InetAddress lo4, int port) {
        DatagramSocket u4 = null;
        ServerSocket t4 = null;
        try {
            u4 = new DatagramSocket(null);
            u4.setReuseAddress(true);
            u4.bind(new InetSocketAddress(lo4, port));
            int actual = u4.getLocalPort();
            t4 = new ServerSocket();
            t4.setReuseAddress(true);
            t4.bind(new InetSocketAddress(lo4, actual), 32);
            udp4 = u4;
            tcp4 = t4;
            return true;
        } catch (IOException e) {
            closeQuietly(u4);
            closeQuietly(t4);
            return false;
        }
    }

    private void registerNetworkWatcher() {
        if (cm == null) return;
        ConnectivityManager.NetworkCallback cb = new ConnectivityManager.NetworkCallback() {
            @Override
            public void onAvailable(Network network) {
                activeNetwork = network;
                refreshNetworkState();
            }

            @Override
            public void onLinkPropertiesChanged(Network network, LinkProperties lp) {
                activeNetwork = network;
                publishLinkProperties(lp);
            }

            @Override
            public void onLost(Network network) {
                if (network.equals(activeNetwork)) activeNetwork = null;
                refreshNetworkState();
            }
        };
        try {
            cm.registerDefaultNetworkCallback(cb);
            netCallback = cb;
        } catch (RuntimeException e) {
            Log.w(TAG, "cannot register NetworkCallback", e);
        }
    }

    private void refreshNetworkState() {
        LinkProperties lp = null;
        if (cm != null) {
            try {
                Network net = cm.getActiveNetwork();
                activeNetwork = net;
                if (net != null) lp = cm.getLinkProperties(net);
            } catch (RuntimeException e) {
                Log.w(TAG, "cannot query ConnectivityManager", e);
            }
        }
        publishLinkProperties(lp);
    }

    private void publishLinkProperties(LinkProperties lp) {
        List<InetAddress> dns = new ArrayList<>();
        String iface = "";
        String ipv4 = "";
        String mask = "";
        String gw = "";
        String ipv6 = "";
        int mtu = 1500;

        if (lp != null) {
            if (lp.getInterfaceName() != null) iface = lp.getInterfaceName();
            if (Build.VERSION.SDK_INT >= 29) {
                int m = Api29.getMtu(lp);
                if (m >= 576 && m <= 65535) mtu = m;
            }
            for (InetAddress a : lp.getDnsServers()) {
                if (a != null && !a.isLoopbackAddress() && !dns.contains(a)) dns.add(a);
            }
            for (LinkAddress la : lp.getLinkAddresses()) {
                InetAddress addr = la.getAddress();
                if (addr == null || addr.isLoopbackAddress() || addr.isLinkLocalAddress()) continue;
                if (addr instanceof Inet4Address && ipv4.isEmpty()) {
                    ipv4 = addr.getHostAddress();
                    mask = prefixToMask(la.getPrefixLength());
                } else if (addr instanceof Inet6Address && ipv6.isEmpty()) {
                    String s = addr.getHostAddress();
                    if (s != null) {
                        int pct = s.indexOf('%');
                        ipv6 = pct >= 0 ? s.substring(0, pct) : s;
                    }
                }
            }
            for (RouteInfo ri : lp.getRoutes()) {
                if (ri.isDefaultRoute() && ri.getGateway() instanceof Inet4Address) {
                    gw = ri.getGateway().getHostAddress();
                    break;
                }
            }
        }
        // Always append reliable fallback resolvers after Android's active link DNS.
        addFallbackDns(dns, new byte[]{8, 8, 8, 8});
        addFallbackDns(dns, new byte[]{1, 1, 1, 1});
        upstreamDns = Collections.unmodifiableList(dns);

        StringBuilder sb = new StringBuilder(256);
        sb.append("port=").append(boundPort).append('\n');
        sb.append("ipv6_dns=").append(ipv6Bound ? 1 : 0).append('\n');
        if (!iface.isEmpty()) sb.append("iface=").append(iface).append('\n');
        if (!ipv4.isEmpty()) sb.append("ipv4=").append(ipv4).append('\n');
        if (!mask.isEmpty()) sb.append("mask=").append(mask).append('\n');
        if (!gw.isEmpty()) sb.append("gw=").append(gw).append('\n');
        sb.append("mtu=").append(mtu).append('\n');
        if (!ipv6.isEmpty()) sb.append("ipv6=").append(ipv6).append('\n');
        writeAtomic(new File(homeDir, STATE_FILE), sb.toString());

        ensureGuestResolvConf();
    }

    private void ensureGuestResolvConf() {
        File root = new File(homeDir, "root");
        if (!root.isDirectory()) return;
        String content = "# Generated by iDroid NetLink\nnameserver 127.0.0.1\n";
        File varRun = new File(root, "private/var/run/resolv.conf");
        writeAtomic(varRun, content);
        // Only write private/etc/resolv.conf when it does not already exist (not even as a symlink).
        File etcResolv = new File(root, "private/etc/resolv.conf");
        if (!pathExistsOrSymlink(etcResolv)) {
            writeAtomic(etcResolv, content);
        }
    }

    private static boolean pathExistsOrSymlink(File f) {
        try {
            Os.lstat(f.getPath());
            return true;
        } catch (ErrnoException e) {
            return false;
        }
    }

    private static void writeAtomic(File target, String text) {
        try {
            File parent = target.getParentFile();
            if (parent != null && !parent.isDirectory() && !parent.mkdirs()) return;
            File tmp = new File(target.getPath() + ".new");
            try (FileOutputStream out = new FileOutputStream(tmp)) {
                out.write(text.getBytes(StandardCharsets.UTF_8));
            }
            tmp.setReadable(true, false);
            if (!tmp.renameTo(target)) tmp.delete();
        } catch (IOException e) {
            Log.w(TAG, "cannot write " + target, e);
        }
    }

    private static void addFallbackDns(List<InetAddress> out, byte[] raw) {
        try {
            InetAddress a = InetAddress.getByAddress(raw);
            if (!out.contains(a)) out.add(a);
        } catch (IOException ignored) {
        }
    }

    private static String prefixToMask(int prefix) {
        int p = Math.max(0, Math.min(32, prefix));
        int m = p == 0 ? 0 : (0xffffffff << (32 - p));
        return ((m >>> 24) & 0xff) + "." + ((m >>> 16) & 0xff) + "."
                + ((m >>> 8) & 0xff) + "." + (m & 0xff);
    }

    // ---- Listener loops ----------------------------------------------------------------

    private void udpLoop(DatagramSocket sock) {
        byte[] buf = new byte[MAX_UDP_DNS];
        while (running && !sock.isClosed()) {
            try {
                DatagramPacket pkt = new DatagramPacket(buf, buf.length);
                sock.receive(pkt);
                int len = pkt.getLength();
                if (len < 12) continue;
                byte[] query = Arrays.copyOf(pkt.getData(), len);
                SocketAddress client = pkt.getSocketAddress();
                ExecutorService pool = workers;
                if (pool != null && !pool.isShutdown()) {
                    pool.execute(() -> handleUdpQuery(sock, client, query));
                }
            } catch (IOException e) {
                if (running) Log.w(TAG, "UDP receive error", e);
            }
        }
    }

    private void handleUdpQuery(DatagramSocket sock, SocketAddress client, byte[] query) {
        byte[] resp = resolveDns(query, false);
        if (resp == null || resp.length < 12) resp = buildServFail(query);
        if (resp.length > MAX_UDP_DNS) {
            resp = Arrays.copyOf(resp, 512);
            resp[2] = (byte) (resp[2] | 0x02);  // TC bit: client should retry over TCP
        }
        try {
            sock.send(new DatagramPacket(resp, resp.length, client));
        } catch (IOException ignored) {
        }
    }

    private void tcpLoop(ServerSocket server) {
        while (running && !server.isClosed()) {
            try {
                Socket client = server.accept();
                ExecutorService pool = workers;
                if (pool != null && !pool.isShutdown()) {
                    pool.execute(() -> handleTcpClient(client));
                } else {
                    closeQuietly(client);
                }
            } catch (IOException e) {
                if (running) Log.w(TAG, "TCP accept error", e);
            }
        }
    }

    private void handleTcpClient(Socket client) {
        try (Socket s = client) {
            s.setSoTimeout(5000);
            s.setTcpNoDelay(true);
            DataInputStream in = new DataInputStream(s.getInputStream());
            DataOutputStream out = new DataOutputStream(s.getOutputStream());
            while (running) {
                int len;
                try {
                    len = in.readUnsignedShort();
                } catch (IOException eof) {
                    return;
                }
                if (len < 12 || len > MAX_TCP_DNS) return;
                byte[] query = new byte[len];
                in.readFully(query);
                byte[] resp = resolveDns(query, true);
                if (resp == null || resp.length < 12) resp = buildServFail(query);
                out.writeShort(resp.length);
                out.write(resp);
                out.flush();
            }
        } catch (IOException ignored) {
        }
    }

    // ---- Upstream DNS resolution -------------------------------------------------------

    private byte[] resolveDns(byte[] query, boolean preferTcp) {
        // 1. Prefer Android 10+ DnsResolver.rawQuery (honors Private DNS, VPN, DNS64, netd cache).
        if (Build.VERSION.SDK_INT >= 29) {
            byte[] ans = Api29.rawQuery(activeNetwork, query, DNS_TIMEOUT_MS);
            if (ans != null && ans.length >= 12) {
                ans[0] = query[0];
                ans[1] = query[1];
                return ans;
            }
        }

        // 2. Fallback: forward directly to LinkProperties DNS servers + 8.8.8.8 / 1.1.1.1.
        List<InetAddress> servers = upstreamDns;
        for (InetAddress server : servers) {
            byte[] ans = preferTcp ? forwardTcp(server, query) : forwardUdp(server, query);
            if (ans != null && ans.length >= 12) {
                ans[0] = query[0];
                ans[1] = query[1];
                return ans;
            }
        }
        return null;
    }

    private static byte[] forwardUdp(InetAddress server, byte[] query) {
        try (DatagramSocket ds = new DatagramSocket()) {
            ds.setSoTimeout(UPSTREAM_TIMEOUT_MS);
            ds.send(new DatagramPacket(query, query.length, server, 53));
            byte[] buf = new byte[MAX_UDP_DNS];
            DatagramPacket rp = new DatagramPacket(buf, buf.length);
            ds.receive(rp);
            if (rp.getLength() >= 12) return Arrays.copyOf(buf, rp.getLength());
        } catch (IOException ignored) {
        }
        return null;
    }

    private static byte[] forwardTcp(InetAddress server, byte[] query) {
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress(server, 53), UPSTREAM_TIMEOUT_MS);
            s.setSoTimeout(UPSTREAM_TIMEOUT_MS);
            DataOutputStream out = new DataOutputStream(s.getOutputStream());
            DataInputStream in = new DataInputStream(s.getInputStream());
            out.writeShort(query.length);
            out.write(query);
            out.flush();
            int len = in.readUnsignedShort();
            if (len < 12 || len > MAX_TCP_DNS) return null;
            byte[] resp = new byte[len];
            in.readFully(resp);
            return resp;
        } catch (IOException ignored) {
        }
        return null;
    }

    /** Builds a minimal RFC 1035 SERVFAIL response when offline or all upstreams fail. */
    private static byte[] buildServFail(byte[] query) {
        byte[] resp = Arrays.copyOf(query, Math.min(query.length, 512));
        if (resp.length < 12) resp = new byte[12];
        resp[0] = query.length > 0 ? query[0] : 0;
        resp[1] = query.length > 1 ? query[1] : 0;
        resp[2] = (byte) (0x80 | (query.length > 2 ? (query[2] & 0x79) : 0));  // QR=1, keep OPCODE+RD
        resp[3] = (byte) 0x82;  // RA=1, RCODE=2 (SERVFAIL)
        // Zero ANCOUNT, NSCOUNT, ARCOUNT; preserve QDCOUNT if we echoed the query body.
        if (resp.length >= 12) {
            resp[6] = 0; resp[7] = 0;
            resp[8] = 0; resp[9] = 0;
            resp[10] = 0; resp[11] = 0;
        }
        return resp;
    }

    private static void startThread(String name, Runnable task) {
        Thread t = new Thread(task, name);
        t.setDaemon(true);
        t.start();
    }

    private static void closeQuietly(DatagramSocket s) {
        if (s != null) {
            try { s.close(); } catch (RuntimeException ignored) { }
        }
    }

    private static void closeQuietly(ServerSocket s) {
        if (s != null) {
            try { s.close(); } catch (IOException ignored) { }
        }
    }

    private static void closeQuietly(Socket s) {
        if (s != null) {
            try { s.close(); } catch (IOException ignored) { }
        }
    }

    /** API 29+ helpers isolated in a nested class so API 26-28 class verification stays safe. */
    @TargetApi(29)
    private static final class Api29 {
        static int getMtu(LinkProperties lp) {
            return lp.getMtu();
        }

        static byte[] rawQuery(Network network, byte[] query, int timeoutMs) {
            CountDownLatch done = new CountDownLatch(1);
            AtomicReference<byte[]> result = new AtomicReference<>();
            CancellationSignal cancel = new CancellationSignal();
            try {
                // Run the trivial latch callback inline to avoid starving the worker pool.
                DnsResolver.getInstance().rawQuery(network, query, DnsResolver.FLAG_EMPTY,
                        Runnable::run, cancel, new DnsResolver.Callback<byte[]>() {
                            @Override
                            public void onAnswer(byte[] answer, int rcode) {
                                result.set(answer);
                                done.countDown();
                            }

                            @Override
                            public void onError(DnsResolver.DnsException error) {
                                done.countDown();
                            }
                        });
                if (!done.await(timeoutMs, TimeUnit.MILLISECONDS)) {
                    cancel.cancel();
                }
            } catch (InterruptedException e) {
                cancel.cancel();
                Thread.currentThread().interrupt();
            } catch (RuntimeException ignored) {
            }
            return result.get();
        }
    }
}
