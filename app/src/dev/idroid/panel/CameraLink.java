// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.Manifest;
import android.annotation.TargetApi;
import android.content.Context;
import android.content.pm.PackageManager;
import android.graphics.ImageFormat;
import android.hardware.camera2.CameraAccessException;
import android.hardware.camera2.CameraCaptureSession;
import android.hardware.camera2.CameraCharacteristics;
import android.hardware.camera2.CameraDevice;
import android.hardware.camera2.CameraManager;
import android.hardware.camera2.CaptureRequest;
import android.hardware.camera2.params.OutputConfiguration;
import android.hardware.camera2.params.SessionConfiguration;
import android.hardware.camera2.params.StreamConfigurationMap;
import android.media.Image;
import android.media.ImageReader;
import android.os.Build;
import android.os.Handler;
import android.os.HandlerThread;
import android.util.Log;
import android.util.Range;
import android.util.Size;

import java.io.DataInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Collections;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/**
 * The client end of ikernel's camera bridge (kernel/hostlink.h, PanelLink.PORT + 5):
 * opens Android Camera2 (rear or front lens) ONLY when an iOS guest opens /dev/idroid-camera
 * and sends a START/SWITCH control command, converts YUV_420_888 to contiguous NV12 frames,
 * and streams them framed with a 32-byte 'IDCM' header. Completely closes the camera when
 * idle, on STOP, on disconnect, or if CAMERA permission has not been granted.
 */
final class CameraLink {
    static final int PORT = PanelLink.PORT + 5;
    static final String SOCKET_SUFFIX = "camera";
    private static final String TAG = "iDroidCamera";
    private static final int CTRL_MAGIC = 0x43434449;   // 'IDCC'
    private static final int FRAME_MAGIC = 0x4D434449;  // 'IDCM'
    private static final int CMD_STOP = 0;
    private static final int CMD_START = 1;
    private static final int CMD_SWITCH = 2;
    private static final int CMD_TORCH = 3;
    private static final int CAMERA_BACK = 0;
    private static final int CAMERA_FRONT = 1;
    private static final int DEFAULT_WIDTH = 1280;
    private static final int DEFAULT_HEIGHT = 720;
    private static final int HEADER_BYTES = 32;

    private final Context context;
    private volatile boolean running;
    private volatile HostSocket socket;
    private volatile Runnable onPermissionNeeded;

    private Thread ctrlThread;
    private Thread txThread;
    private HandlerThread camThread;
    private Handler camHandler;

    // Camera2 state: accessed strictly on camHandler.
    private CameraDevice cameraDevice;
    private CameraCaptureSession captureSession;
    private ImageReader imageReader;
    private boolean desiredActive;
    private int desiredCameraId = CAMERA_BACK;
    private int desiredReqW = DEFAULT_WIDTH;
    private int desiredReqH = DEFAULT_HEIGHT;
    private boolean opening;
    private int activeCameraId = -1;
    private int activeReqW;
    private int activeReqH;
    private int activeWidth;
    private int activeHeight;
    private int openGeneration;
    private boolean warnedNoPermission;
    private int desiredTorchLevel;
    private CaptureRequest.Builder activeReqBuilder;

    // Double-buffered latest-frame handoff from camHandler -> txThread (zero per-frame allocs).
    private final Object frameLock = new Object();
    private byte[] fillBuf;
    private byte[] pendingBuf;
    private byte[] sendBuf;
    private int pendingLen;
    private HostSocket pendingSocket;
    private byte[] yRowScratch;
    private byte[] uRowScratch;
    private byte[] vRowScratch;

    CameraLink(Context context) {
        this.context = context.getApplicationContext();
    }

    void setOnPermissionNeeded(Runnable callback) {
        this.onPermissionNeeded = callback;
    }

    void onPermissionChanged() {
        Handler h = camHandler;
        if (!running || h == null) return;
        h.post(() -> {
            if (!running) return;
            if (context.checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) {
                warnedNoPermission = false;
                if (desiredActive && cameraDevice == null && !opening && socket != null) {
                    openCameraOnHandler(desiredCameraId, desiredReqW, desiredReqH);
                }
            } else {
                closeCameraOnHandler(false);
            }
        });
    }

    synchronized void start() {
        if (running) return;
        running = true;
        camThread = new HandlerThread("camera-link-cb");
        camThread.start();
        camHandler = new Handler(camThread.getLooper());
        ctrlThread = new Thread(this::controlLoop, "camera-link-ctrl");
        txThread = new Thread(this::txLoop, "camera-link-tx");
        ctrlThread.start();
        txThread.start();
    }

    synchronized void stop() {
        if (!running) return;
        running = false;
        HostSocket s = socket;
        if (s != null) s.close();
        synchronized (frameLock) {
            pendingLen = 0;
            pendingSocket = null;
            frameLock.notifyAll();
        }
        if (ctrlThread != null) {
            ctrlThread.interrupt();
            ctrlThread = null;
        }
        if (txThread != null) {
            txThread.interrupt();
            txThread = null;
        }
        final Handler h = camHandler;
        final HandlerThread ht = camThread;
        camHandler = null;
        camThread = null;
        if (h != null) {
            final CountDownLatch closed = new CountDownLatch(1);
            boolean posted = h.post(() -> {
                try {
                    closeCameraOnHandler(true);
                } finally {
                    closed.countDown();
                    if (ht != null) ht.quitSafely();
                }
            });
            if (posted && Thread.currentThread() != ht) {
                try {
                    closed.await(500, TimeUnit.MILLISECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            } else if (!posted && ht != null) {
                ht.quitSafely();
            }
        } else if (ht != null) {
            ht.quitSafely();
        }
    }

    private void controlLoop() {
        byte[] cmd = new byte[16];
        while (running) {
            try (HostSocket s = HostSocket.connect(SOCKET_SUFFIX, PORT)) {
                try { s.setSendBufferSize(2 * 1024 * 1024); } catch (IOException ignored) { }
                socket = s;
                DataInputStream in = new DataInputStream(s.getInputStream());
                while (running) {
                    in.readFully(cmd);
                    ByteBuffer b = ByteBuffer.wrap(cmd).order(ByteOrder.LITTLE_ENDIAN);
                    int magic = b.getInt();
                    int op = b.getInt();
                    int camId = b.getInt();
                    int dims = b.getInt();
                    if (magic != CTRL_MAGIC) throw new IOException("bad camera control magic");
                    int reqW = (dims >>> 16) & 0xFFFF;
                    int reqH = dims & 0xFFFF;
                    if (reqW <= 0 || reqH <= 0) {
                        reqW = DEFAULT_WIDTH;
                        reqH = DEFAULT_HEIGHT;
                    }
                    final int finalOp = op;
                    final int finalCam = camId == CAMERA_FRONT ? CAMERA_FRONT : CAMERA_BACK;
                    final int finalW = reqW;
                    final int finalH = reqH;
                    final int finalDims = dims;
                    Handler h = camHandler;
                    if (h != null) {
                        h.post(() -> {
                            if (finalOp == CMD_STOP) {
                                closeCameraOnHandler(true);
                            } else if (finalOp == CMD_START || finalOp == CMD_SWITCH) {
                                openCameraOnHandler(finalCam, finalW, finalH);
                            } else if (finalOp == CMD_TORCH) {
                                applyTorchOnHandler(finalDims);
                            }
                        });
                    }
                }
            } catch (IOException e) {
                // Guest is not using /dev/idroid-camera yet, or disconnected.
            } finally {
                socket = null;
                synchronized (frameLock) {
                    pendingLen = 0;
                    pendingSocket = null;
                    frameLock.notifyAll();
                }
                Handler h = camHandler;
                if (h != null) h.post(() -> closeCameraOnHandler(true));
            }
            try {
                Thread.sleep(500);
            } catch (InterruptedException e) {
                return;
            }
        }
    }

    private void txLoop() {
        while (running) {
            int len;
            byte[] buf;
            HostSocket targetSocket;
            synchronized (frameLock) {
                while (running && (pendingLen == 0 || pendingSocket == null || pendingSocket != socket)) {
                    if (pendingSocket != null && pendingSocket != socket) {
                        pendingLen = 0;
                        pendingSocket = null;
                    }
                    try {
                        frameLock.wait(500);
                    } catch (InterruptedException e) {
                        return;
                    }
                }
                if (!running) return;
                // Swap pendingBuf into sendBuf so the camera thread can refill without blocking.
                buf = pendingBuf;
                len = pendingLen;
                targetSocket = pendingSocket;
                pendingBuf = sendBuf;
                sendBuf = buf;
                pendingLen = 0;
                pendingSocket = null;
            }
            if (targetSocket == null || targetSocket != socket || buf == null || len <= 0) continue;
            try {
                OutputStream out = targetSocket.getOutputStream();
                out.write(buf, 0, len);
                out.flush();
            } catch (IOException e) {
                targetSocket.close();
            }
        }
    }

    private void closeCameraOnHandler(boolean clearDesired) {
        ++openGeneration;
        opening = false;
        activeCameraId = -1;
        activeReqW = 0;
        activeReqH = 0;
        activeWidth = 0;
        activeHeight = 0;
        if (clearDesired) desiredActive = false;
        synchronized (frameLock) {
            pendingLen = 0;
            pendingSocket = null;
            frameLock.notifyAll();
        }
        if (captureSession != null) {
            try { captureSession.stopRepeating(); } catch (Exception ignored) { }
            try { captureSession.close(); } catch (Exception ignored) { }
            captureSession = null;
        }
        activeReqBuilder = null;
        if (cameraDevice != null) {
            try { cameraDevice.close(); } catch (Exception ignored) { }
            cameraDevice = null;
        }
        if (imageReader != null) {
            try { imageReader.setOnImageAvailableListener(null, null); } catch (Exception ignored) { }
            try { imageReader.close(); } catch (Exception ignored) { }
            imageReader = null;
        }
    }

    private void openCameraOnHandler(int camId, int reqW, int reqH) {
        if (!running) return;
        desiredActive = true;
        desiredCameraId = camId;
        desiredReqW = reqW;
        desiredReqH = reqH;
        if (context.checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            if (!warnedNoPermission) {
                warnedNoPermission = true;
                Log.w(TAG, "CAMERA permission not granted; camera bridge idle");
                Runnable cb = onPermissionNeeded;
                if (cb != null) cb.run();
            }
            closeCameraOnHandler(false);
            return;
        }
        warnedNoPermission = false;
        if ((cameraDevice != null || opening)
                && activeCameraId == camId && activeReqW == reqW && activeReqH == reqH) return;
        closeCameraOnHandler(false);

        CameraManager cm = (CameraManager) context.getSystemService(Context.CAMERA_SERVICE);
        if (cm == null) return;
        int wantFacing = camId == CAMERA_FRONT
                ? CameraCharacteristics.LENS_FACING_FRONT
                : CameraCharacteristics.LENS_FACING_BACK;
        String androidCamId = findCameraId(cm, wantFacing);
        if (androidCamId == null) {
            Log.w(TAG, "no Android camera with facing " + wantFacing);
            return;
        }
        try {
            CameraCharacteristics chars = cm.getCameraCharacteristics(androidCamId);
            Size chosen = chooseSize(chars, reqW, reqH);
            if (chosen == null) return;
            final Range<Integer> fpsRange = chooseFpsRange(chars, 30);
            final Integer afMode = chooseAfMode(chars);
            final boolean aeOn = supportsAeOn(chars);
            activeCameraId = camId;
            activeReqW = reqW;
            activeReqH = reqH;
            activeWidth = chosen.getWidth();
            activeHeight = chosen.getHeight();
            opening = true;
            final int gen = openGeneration;

            imageReader = ImageReader.newInstance(activeWidth, activeHeight, ImageFormat.YUV_420_888, 3);
            imageReader.setOnImageAvailableListener(reader -> onFrameAvailable(reader, gen), camHandler);

            cm.openCamera(androidCamId, new CameraDevice.StateCallback() {
                @Override
                public void onOpened(CameraDevice device) {
                    if (!running || gen != openGeneration) {
                        device.close();
                        return;
                    }
                    opening = false;
                    cameraDevice = device;
                    startSessionOnHandler(device, fpsRange, afMode, aeOn, gen);
                }

                @Override
                public void onDisconnected(CameraDevice device) {
                    if (gen == openGeneration) closeCameraOnHandler(false);
                    else device.close();
                }

                @Override
                public void onError(CameraDevice device, int error) {
                    Log.w(TAG, "camera error " + error + " for id " + androidCamId);
                    if (gen == openGeneration) closeCameraOnHandler(false);
                    else device.close();
                }
            }, camHandler);
        } catch (CameraAccessException | SecurityException | IllegalArgumentException e) {
            Log.w(TAG, "cannot open camera " + androidCamId, e);
            closeCameraOnHandler(false);
        }
    }

    private void startSessionOnHandler(CameraDevice device, Range<Integer> fpsRange,
            Integer afMode, boolean aeOn, int gen) {
        if (imageReader == null || gen != openGeneration) return;
        try {
            final CaptureRequest.Builder req = device.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW);
            req.addTarget(imageReader.getSurface());
            if (afMode != null) req.set(CaptureRequest.CONTROL_AF_MODE, afMode);
            if (aeOn) req.set(CaptureRequest.CONTROL_AE_MODE, CaptureRequest.CONTROL_AE_MODE_ON);
            if (fpsRange != null) req.set(CaptureRequest.CONTROL_AE_TARGET_FPS_RANGE, fpsRange);
            if (activeCameraId == CAMERA_BACK && desiredTorchLevel > 0) {
                req.set(CaptureRequest.FLASH_MODE, CaptureRequest.FLASH_MODE_TORCH);
            }
            activeReqBuilder = req;

            CameraCaptureSession.StateCallback cb = new CameraCaptureSession.StateCallback() {
                @Override
                public void onConfigured(CameraCaptureSession session) {
                    if (!running || gen != openGeneration || cameraDevice != device) {
                        session.close();
                        return;
                    }
                    captureSession = session;
                    try {
                        session.setRepeatingRequest(req.build(), null, camHandler);
                        Log.i(TAG, "streaming camera " + activeCameraId + " ("
                                + activeWidth + "x" + activeHeight + ")");
                    } catch (CameraAccessException | IllegalStateException e) {
                        Log.w(TAG, "cannot start repeating request", e);
                        closeCameraOnHandler(false);
                    }
                }

                @Override
                public void onConfigureFailed(CameraCaptureSession session) {
                    Log.w(TAG, "camera capture session configure failed");
                    if (gen == openGeneration) closeCameraOnHandler(false);
                }
            };
            if (Build.VERSION.SDK_INT >= 28) {
                createSessionApi28(device, cb);
            } else {
                createSessionLegacy(device, cb);
            }
        } catch (CameraAccessException | IllegalStateException e) {
            Log.w(TAG, "cannot create capture session", e);
            closeCameraOnHandler(false);
        }
    }

    @TargetApi(28)
    private void createSessionApi28(CameraDevice device, CameraCaptureSession.StateCallback cb)
            throws CameraAccessException {
        OutputConfiguration out = new OutputConfiguration(imageReader.getSurface());
        SessionConfiguration cfg = new SessionConfiguration(
                SessionConfiguration.SESSION_REGULAR,
                Collections.singletonList(out),
                command -> {
                    Handler h = camHandler;
                    if (h != null) h.post(command);
                },
                cb);
        device.createCaptureSession(cfg);
    }

    @SuppressWarnings("deprecation")
    private void createSessionLegacy(CameraDevice device, CameraCaptureSession.StateCallback cb)
            throws CameraAccessException {
        device.createCaptureSession(Collections.singletonList(imageReader.getSurface()), cb, camHandler);
    }

    private void onFrameAvailable(ImageReader reader, int gen) {
        Image image = null;
        try {
            image = reader.acquireLatestImage();
            HostSocket s = socket;
            if (image == null || !running || gen != openGeneration || s == null) return;
            int w = image.getWidth();
            int h = image.getHeight();
            if ((w & 1) != 0 || (h & 1) != 0 || w <= 0 || h <= 0) return;

            int ySize = w * h;
            int payloadSize = ySize + (ySize >>> 1);
            int totalSize = HEADER_BYTES + payloadSize;
            if (fillBuf == null || fillBuf.length < totalSize) fillBuf = new byte[totalSize];

            ByteBuffer hdr = ByteBuffer.wrap(fillBuf, 0, HEADER_BYTES).order(ByteOrder.LITTLE_ENDIAN);
            hdr.putInt(FRAME_MAGIC);
            hdr.putInt(activeCameraId);
            hdr.putInt(w);
            hdr.putInt(h);
            hdr.putInt(w);  // contiguous NV12 y_stride == width
            hdr.putInt(payloadSize);
            hdr.putLong(image.getTimestamp());

            if (!yuv420888ToNv12(image, fillBuf, HEADER_BYTES, w, h)) return;

            synchronized (frameLock) {
                if (!running || s != socket) return;
                byte[] swap = pendingBuf;
                pendingBuf = fillBuf;
                fillBuf = swap;
                pendingLen = totalSize;
                pendingSocket = s;
                frameLock.notifyAll();
            }
        } catch (IllegalStateException ignored) {
            // ImageReader closing concurrently.
        } finally {
            if (image != null) image.close();
        }
    }

    /**
     * Converts Android YUV_420_888 (arbitrary rowStride & pixelStride) into contiguous NV12
     * (Y plane of w*h followed by interleaved UV plane of w*(h/2)).
     */
    private boolean yuv420888ToNv12(Image image, byte[] dst, int dstOff, int w, int h) {
        Image.Plane[] planes = image.getPlanes();
        if (planes == null || planes.length < 3) return false;
        int ySize = w * h;
        if (dst.length < dstOff + ySize + (ySize >>> 1)) return false;

        // Plane 0: Y
        ByteBuffer yBuf = planes[0].getBuffer();
        int yRowStride = planes[0].getRowStride();
        int yPixelStride = planes[0].getPixelStride();
        int yLim = yBuf.limit();
        if (yPixelStride <= 0 || yRowStride <= 0) return false;
        if (yPixelStride == 1 && yRowStride == w) {
            if (ySize > yLim) return false;
            yBuf.position(0);
            yBuf.get(dst, dstOff, ySize);
        } else if (yPixelStride == 1) {
            for (int r = 0; r < h; ++r) {
                int srcPos = r * yRowStride;
                if (srcPos + w > yLim) return false;
                yBuf.position(srcPos);
                yBuf.get(dst, dstOff + r * w, w);
            }
        } else {
            int yNeed = (w - 1) * yPixelStride + 1;
            if (yRowScratch == null || yRowScratch.length < yNeed) yRowScratch = new byte[yNeed];
            for (int r = 0; r < h; ++r) {
                int srcPos = r * yRowStride;
                if (srcPos + yNeed > yLim) return false;
                yBuf.position(srcPos);
                yBuf.get(yRowScratch, 0, yNeed);
                int outRow = dstOff + r * w;
                for (int c = 0; c < w; ++c) dst[outRow + c] = yRowScratch[c * yPixelStride];
            }
        }

        // Planes 1 (U/Cb) & 2 (V/Cr) -> interleaved NV12 UV plane.
        ByteBuffer uBuf = planes[1].getBuffer();
        ByteBuffer vBuf = planes[2].getBuffer();
        int uRowStride = planes[1].getRowStride();
        int uPixelStride = planes[1].getPixelStride();
        int vRowStride = planes[2].getRowStride();
        int vPixelStride = planes[2].getPixelStride();
        if (uPixelStride <= 0 || vPixelStride <= 0 || uRowStride <= 0 || vRowStride <= 0) return false;
        int uvW = w >>> 1;
        int uvH = h >>> 1;
        int uNeed = (uvW - 1) * uPixelStride + 1;
        int vNeed = (uvW - 1) * vPixelStride + 1;
        if (uRowScratch == null || uRowScratch.length < uNeed) uRowScratch = new byte[uNeed];
        if (vRowScratch == null || vRowScratch.length < vNeed) vRowScratch = new byte[vNeed];
        int uLim = uBuf.limit();
        int vLim = vBuf.limit();
        int uvOutOff = dstOff + ySize;

        for (int r = 0; r < uvH; ++r) {
            int uPos = r * uRowStride;
            int vPos = r * vRowStride;
            if (uPos + uNeed > uLim || vPos + vNeed > vLim) return false;
            uBuf.position(uPos);
            uBuf.get(uRowScratch, 0, uNeed);
            vBuf.position(vPos);
            vBuf.get(vRowScratch, 0, vNeed);
            int outRow = uvOutOff + r * w;
            for (int c = 0; c < uvW; ++c) {
                dst[outRow + (c << 1)] = uRowScratch[c * uPixelStride];
                dst[outRow + (c << 1) + 1] = vRowScratch[c * vPixelStride];
            }
        }
        return true;
    }

    private void applyTorchOnHandler(int levelMilli) {
        desiredTorchLevel = Math.max(0, Math.min(1000, levelMilli));
        boolean on = desiredTorchLevel > 0;
        if (captureSession != null && activeReqBuilder != null && activeCameraId == CAMERA_BACK) {
            try {
                activeReqBuilder.set(CaptureRequest.FLASH_MODE,
                        on ? CaptureRequest.FLASH_MODE_TORCH : CaptureRequest.FLASH_MODE_OFF);
                captureSession.setRepeatingRequest(activeReqBuilder.build(), null, camHandler);
                return;
            } catch (CameraAccessException | IllegalStateException e) {
                Log.w(TAG, "cannot update live torch mode", e);
            }
        }
        CameraManager cm = (CameraManager) context.getSystemService(Context.CAMERA_SERVICE);
        if (cm == null) return;
        String backId = findCameraId(cm, CameraCharacteristics.LENS_FACING_BACK);
        if (backId == null) return;
        try {
            CameraCharacteristics chars = cm.getCameraCharacteristics(backId);
            Boolean hasFlash = chars.get(CameraCharacteristics.FLASH_INFO_AVAILABLE);
            if (hasFlash == null || !hasFlash) return;
            if (on && Build.VERSION.SDK_INT >= 33) {
                Integer maxLevel = chars.get(CameraCharacteristics.FLASH_INFO_STRENGTH_MAXIMUM_LEVEL);
                if (maxLevel != null && maxLevel > 1) {
                    int strength = Math.max(1, Math.min(maxLevel,
                            (int) Math.round(desiredTorchLevel * maxLevel / 1000.0)));
                    cm.turnOnTorchWithStrengthLevel(backId, strength);
                    return;
                }
            }
            cm.setTorchMode(backId, on);
        } catch (CameraAccessException | IllegalArgumentException e) {
            Log.w(TAG, "cannot set torch mode=" + on, e);
        }
    }

    private static Integer chooseAfMode(CameraCharacteristics chars) {
        int[] modes = chars.get(CameraCharacteristics.CONTROL_AF_AVAILABLE_MODES);
        if (modes == null) return null;
        boolean hasPicture = false;
        for (int m : modes) {
            if (m == CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_VIDEO) return m;
            if (m == CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE) hasPicture = true;
        }
        return hasPicture ? CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE : null;
    }

    private static boolean supportsAeOn(CameraCharacteristics chars) {
        int[] modes = chars.get(CameraCharacteristics.CONTROL_AE_AVAILABLE_MODES);
        if (modes == null) return false;
        for (int m : modes) {
            if (m == CaptureRequest.CONTROL_AE_MODE_ON) return true;
        }
        return false;
    }

    private static String findCameraId(CameraManager cm, int wantFacing) {
        try {
            String fallback = null;
            for (String id : cm.getCameraIdList()) {
                CameraCharacteristics c = cm.getCameraCharacteristics(id);
                Integer facing = c.get(CameraCharacteristics.LENS_FACING);
                if (facing != null && facing == wantFacing) return id;
                if (fallback == null) fallback = id;
            }
            return fallback;
        } catch (CameraAccessException e) {
            return null;
        }
    }

    private static Size chooseSize(CameraCharacteristics chars, int reqW, int reqH) {
        StreamConfigurationMap map = chars.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP);
        if (map == null) return null;
        Size[] sizes = map.getOutputSizes(ImageFormat.YUV_420_888);
        if (sizes == null || sizes.length == 0) return null;
        Size best = null;
        long bestScore = Long.MAX_VALUE;
        for (Size s : sizes) {
            int w = s.getWidth(), h = s.getHeight();
            if ((w & 1) != 0 || (h & 1) != 0) continue;
            if (w > 1920 || h > 1080) continue;
            long dw = Math.abs(w - reqW);
            long dh = Math.abs(h - reqH);
            long score = dw * dw + dh * dh;
            if (score < bestScore) {
                bestScore = score;
                best = s;
            }
        }
        return best != null ? best : sizes[0];
    }

    private static Range<Integer> chooseFpsRange(CameraCharacteristics chars, int targetFps) {
        Range<Integer>[] ranges = chars.get(CameraCharacteristics.CONTROL_AE_AVAILABLE_TARGET_FPS_RANGES);
        if (ranges == null || ranges.length == 0) return null;
        Range<Integer> best = null;
        for (Range<Integer> r : ranges) {
            if (r.getUpper() == targetFps) {
                if (best == null || r.getLower() > best.getLower()) best = r;
            }
        }
        return best;
    }
}
