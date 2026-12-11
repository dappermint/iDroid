// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.Manifest;
import android.content.Context;
import android.content.pm.PackageManager;
import android.media.AudioAttributes;
import android.media.AudioFormat;
import android.media.AudioRecord;
import android.media.AudioTrack;
import android.media.MediaRecorder;

import java.io.DataInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * The client end of ikernel's audio links (kernel/hostlink.h):
 * - Speaker (PORT = PanelLink.PORT + 1): plays what iOS mixes for its built-in speaker.
 * - Microphone (MIC_PORT = PanelLink.PORT + 3): streams Android AudioRecord PCM only while
 *   the guest holds /dev/idroid-audio-in open and RECORD_AUDIO permission is granted.
 */
final class AudioLink {
    static final int PORT = PanelLink.PORT + 1;
    static final int MIC_PORT = PanelLink.PORT + 3;
    static final String SOCKET_SUFFIX = "audio";
    static final String MIC_SOCKET_SUFFIX = "mic";
    private static final int FORMAT = 0x55414449;      // 'IDAU'
    private static final int MIC_FORMAT = 0x494D4449;  // 'IDMI'

    private final Context context;
    private final Object micPermLock = new Object();
    private volatile boolean running = true;
    private boolean started;
    private int port;
    private volatile HostSocket socket;
    private volatile HostSocket micSocket;
    private Thread thread;
    private Thread micThread;

    AudioLink() {
        this(null);
    }

    AudioLink(Context context) {
        this.context = context != null ? context.getApplicationContext() : null;
    }

    synchronized void start(int panelPort) {
        if (!running || started) return;
        started = true;
        port = panelPort;
        thread = new Thread(this::run, "audio-link");
        thread.start();
        if (context != null) {
            micThread = new Thread(this::runMic, "audio-in-link");
            micThread.start();
        }
    }

    synchronized void stop() {
        if (!running) return;
        running = false;
        HostSocket s = socket;
        if (s != null) s.close();
        HostSocket ms = micSocket;
        if (ms != null) ms.close();
        synchronized (micPermLock) {
            micPermLock.notifyAll();
        }
        if (thread != null) {
            thread.interrupt();
            thread = null;
        }
        if (micThread != null) {
            micThread.interrupt();
            micThread = null;
        }
    }

    void onPermissionChanged() {
        if (!running || context == null) return;
        if (context.checkSelfPermission(Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED) {
            synchronized (micPermLock) {
                micPermLock.notifyAll();
            }
        } else {
            HostSocket ms = micSocket;
            if (ms != null) ms.close();
        }
    }

    private void run() {
        byte[] header = new byte[16];
        while (running) {
            AudioTrack track = null;
            try (HostSocket s = HostSocket.connect(SOCKET_SUFFIX, port > 0 ? port + 1 : 0)) {
                synchronized (this) {
                    if (!running) break;
                    socket = s;
                }
                DataInputStream in = new DataInputStream(s.getInputStream());
                in.readFully(header);
                ByteBuffer h = ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN);
                int magic = h.getInt(), rate = h.getInt(), channels = h.getInt(), bits = h.getInt();
                if (magic != FORMAT || bits != 16 || channels < 1 || channels > 2 || rate < 8000 || rate > 192000)
                    throw new IOException("unexpected format");
                int frame = channels * 2;
                int mask = channels == 1 ? AudioFormat.CHANNEL_OUT_MONO : AudioFormat.CHANNEL_OUT_STEREO;
                int tenth = rate / 10 * frame;  // bytes in 100 ms
                track = new AudioTrack.Builder()
                        .setAudioAttributes(new AudioAttributes.Builder()
                                .setUsage(AudioAttributes.USAGE_MEDIA)
                                .setContentType(AudioAttributes.CONTENT_TYPE_MUSIC).build())
                        .setAudioFormat(new AudioFormat.Builder()
                                .setSampleRate(rate).setChannelMask(mask)
                                .setEncoding(AudioFormat.ENCODING_PCM_16BIT).build())
                        .setBufferSizeInBytes(Math.max(2 * tenth,
                                AudioTrack.getMinBufferSize(rate, mask, AudioFormat.ENCODING_PCM_16BIT)))
                        .setTransferMode(AudioTrack.MODE_STREAM)
                        .build();
                track.play();
                byte[] samples = new byte[tenth / 10];  // 10 ms
                final int target = rate * 8 / 100;      // frames the track should have ahead: 80 ms
                byte[] cushion = new byte[target * frame];  // that much silence
                float level = 0;                        // frames it has, averaged over half a second
                int written = 0;                        // frames given to it (wraps, as its position does)
                int playing = rate;                     // the rate it plays at
                while (running) {
                    in.readFully(samples);
                    int ahead = written - track.getPlaybackHeadPosition();
                    if (ahead <= 0) {
                        // Sound starts, or the track ran dry: samples arrive a cycle of the
                        // phone's mixer at a time and not evenly, so the track gets a head
                        // start, or it would run dry at every late cycle from here on.
                        written += Math.max(0, track.write(cushion, 0, cushion.length)) / frame;
                        level = target;
                    } else if (ahead * frame + in.available() > 3 * tenth) {
                        // Far behind (the track was held up): what is over 100 ms is lost,
                        // rather than the sound staying late.
                        int skip = Math.min(in.available(), ahead * frame + in.available() - tenth);
                        skip -= skip % frame;
                        while (skip > 0) skip -= in.skipBytes(Math.min(skip, samples.length));
                    }
                    // The phone's clock and this device's are not one (the emulator's differ
                    // by a thousandth): the track plays up to half a percent slower or
                    // faster, as it has less or more ahead than it should.
                    level += (ahead - level) / 50;
                    float off = Math.max(-1, Math.min(1, (level - target) / target));
                    int now = rate + Math.round(off * 10) * rate / 2000;
                    if (now != playing) {
                        track.setPlaybackRate(now);
                        playing = now;
                    }
                    int w = track.write(samples, 0, samples.length);
                    if (w < 0) throw new IOException("AudioTrack: " + w);
                    written += w / frame;
                }
            } catch (IOException | RuntimeException e) {
                // Not running yet, gone, or no way to play this: try again.
            } finally {
                synchronized (this) {
                    socket = null;
                }
                if (track != null) track.release();
            }
            try {
                Thread.sleep(500);
            } catch (InterruptedException e) {
                return;
            }
        }
    }

    private void runMic() {
        byte[] header = new byte[16];
        while (running) {
            if (context.checkSelfPermission(Manifest.permission.RECORD_AUDIO) != PackageManager.PERMISSION_GRANTED) {
                synchronized (micPermLock) {
                    if (!running) return;
                    try {
                        micPermLock.wait(1500);
                    } catch (InterruptedException e) {
                        return;
                    }
                }
                continue;
            }
            AudioRecord record = null;
            try (HostSocket s = HostSocket.connect(MIC_SOCKET_SUFFIX, port > 0 ? port + 3 : 0)) {
                micSocket = s;
                DataInputStream in = new DataInputStream(s.getInputStream());
                in.readFully(header);
                ByteBuffer h = ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN);
                int magic = h.getInt(), rate = h.getInt(), channels = h.getInt(), bits = h.getInt();
                if (magic != MIC_FORMAT || bits != 16 || channels < 1 || channels > 2 || rate < 8000 || rate > 96000)
                    throw new IOException("unexpected mic format");
                int mask = channels == 1 ? AudioFormat.CHANNEL_IN_MONO : AudioFormat.CHANNEL_IN_STEREO;
                int chunkBytes = (rate / 100) * channels * 2;  // 10 ms chunks
                int minBuf = AudioRecord.getMinBufferSize(rate, mask, AudioFormat.ENCODING_PCM_16BIT);
                if (minBuf <= 0) throw new IOException("AudioRecord unsupported: " + minBuf);
                record = new AudioRecord(
                        MediaRecorder.AudioSource.MIC,
                        rate,
                        mask,
                        AudioFormat.ENCODING_PCM_16BIT,
                        Math.max(minBuf, chunkBytes * 8));
                if (record.getState() != AudioRecord.STATE_INITIALIZED)
                    throw new IOException("AudioRecord init failed");
                record.startRecording();
                OutputStream out = s.getOutputStream();
                byte[] pcm = new byte[chunkBytes];
                while (running) {
                    int n = record.read(pcm, 0, pcm.length);
                    if (n > 0) {
                        out.write(pcm, 0, n);
                    } else if (n < 0) {
                        throw new IOException("AudioRecord read: " + n);
                    }
                }
            } catch (IOException | SecurityException | IllegalStateException e) {
                // Guest is not recording (/dev/idroid-audio-in closed), permission revoked, or mic busy.
            } finally {
                micSocket = null;
                if (record != null) {
                    try {
                        if (record.getRecordingState() == AudioRecord.RECORDSTATE_RECORDING) record.stop();
                    } catch (IllegalStateException ignored) { }
                    record.release();
                }
            }
            try {
                Thread.sleep(500);
            } catch (InterruptedException e) {
                return;
            }
        }
    }
}
