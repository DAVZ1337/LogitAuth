package com.logit.auth;

import android.app.Activity;
import android.content.Intent;
import android.graphics.ImageFormat;
import android.hardware.camera2.CameraCaptureSession;
import android.hardware.camera2.CameraCharacteristics;
import android.hardware.camera2.CameraDevice;
import android.hardware.camera2.CameraManager;
import android.hardware.camera2.CaptureRequest;
import android.media.Image;
import android.media.ImageReader;
import android.os.Bundle;
import android.os.Handler;
import android.os.HandlerThread;
import android.view.Surface;
import android.view.TextureView;
import android.widget.FrameLayout;
import android.widget.TextView;
import android.graphics.Color;
import android.view.Gravity;
import com.google.zxing.BinaryBitmap;
import com.google.zxing.MultiFormatReader;
import com.google.zxing.PlanarYUVLuminanceSource;
import com.google.zxing.common.HybridBinarizer;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicBoolean;

public class ScanActivity extends Activity {
    private TextureView preview;
    private CameraDevice camera;
    private ImageReader reader;
    private HandlerThread thread;
    private Handler handler;
    private final AtomicBoolean done = new AtomicBoolean(false);

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        getWindow().setDecorFitsSystemWindows(false);
        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(Color.BLACK);
        preview = new TextureView(this);
        root.addView(preview, new FrameLayout.LayoutParams(-1, -1));
        TextView hint = new TextView(this);
        hint.setText("Apunta al código QR");
        hint.setTextColor(Color.WHITE);
        hint.setTextSize(16);
        hint.setGravity(Gravity.CENTER);
        FrameLayout.LayoutParams lp = new FrameLayout.LayoutParams(-1, -2);
        lp.gravity = Gravity.BOTTOM; lp.bottomMargin = 64;
        root.addView(hint, lp);
        root.setOnApplyWindowInsetsListener((v, insets) -> {
            android.graphics.Insets bars =
                    insets.getInsets(android.view.WindowInsets.Type.systemBars());
            v.setPadding(bars.left, bars.top, bars.right, bars.bottom);
            return android.view.WindowInsets.CONSUMED;
        });
        setContentView(root);
        root.requestApplyInsets();
        preview.setSurfaceTextureListener(new TextureView.SurfaceTextureListener() {
            public void onSurfaceTextureAvailable(android.graphics.SurfaceTexture s, int w, int h) { openCamera(); }
            public void onSurfaceTextureSizeChanged(android.graphics.SurfaceTexture s, int w, int h) { }
            public boolean onSurfaceTextureDestroyed(android.graphics.SurfaceTexture s) { return true; }
            public void onSurfaceTextureUpdated(android.graphics.SurfaceTexture s) { }
        });
    }

    private void openCamera() {
        thread = new HandlerThread("qr");
        thread.start();
        handler = new Handler(thread.getLooper());
        try {
            CameraManager cm = (CameraManager) getSystemService(CAMERA_SERVICE);
            String id = null;
            for (String cid : cm.getCameraIdList()) {
                Integer facing = cm.getCameraCharacteristics(cid)
                        .get(CameraCharacteristics.LENS_FACING);
                if (facing != null && facing == CameraCharacteristics.LENS_FACING_BACK) { id = cid; break; }
            }
            if (id == null && cm.getCameraIdList().length > 0) id = cm.getCameraIdList()[0];
            reader = ImageReader.newInstance(1280, 720, ImageFormat.YUV_420_888, 2);
            reader.setOnImageAvailableListener(r -> {
                Image img = r.acquireLatestImage();
                if (img == null) return;
                try { decode(img); } finally { img.close(); }
            }, handler);
            cm.openCamera(id, new CameraDevice.StateCallback() {
                public void onOpened(CameraDevice cam) {
                    camera = cam;
                    try {
                        preview.getSurfaceTexture().setDefaultBufferSize(1280, 720);
                        Surface surface = new Surface(preview.getSurfaceTexture());
                        cam.createCaptureSession(Arrays.asList(surface, reader.getSurface()),
                            new CameraCaptureSession.StateCallback() {
                                public void onConfigured(CameraCaptureSession session) {
                                    try {
                                        CaptureRequest.Builder req =
                                            cam.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW);
                                        req.addTarget(surface);
                                        req.addTarget(reader.getSurface());
                                        req.set(CaptureRequest.CONTROL_AF_MODE,
                                                CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE);
                                        session.setRepeatingRequest(req.build(), null, handler);
                                    } catch (Exception ignored) { }
                                }
                                public void onConfigureFailed(CameraCaptureSession s) { }
                            }, handler);
                    } catch (Exception ignored) { }
                }
                public void onDisconnected(CameraDevice cam) { cam.close(); }
                public void onError(CameraDevice cam, int e) { cam.close(); }
            }, handler);
        } catch (Exception e) { finish(); }
    }

    private void decode(Image img) {
        if (done.get()) return;
        try {
            Image.Plane plane = img.getPlanes()[0];
            ByteBuffer buf = plane.getBuffer();
            byte[] data = new byte[buf.remaining()];
            buf.get(data);
            int w = img.getWidth(), h = img.getHeight(), stride = plane.getRowStride();
            PlanarYUVLuminanceSource src =
                    new PlanarYUVLuminanceSource(data, stride, h, 0, 0, w, h, false);
            String text = new MultiFormatReader()
                    .decodeWithState(new BinaryBitmap(new HybridBinarizer(src))).getText();
            if (text != null && done.compareAndSet(false, true)) {
                Intent out = new Intent();
                out.putExtra("qr", text);
                setResult(RESULT_OK, out);
                runOnUiThread(this::finish);
            }
        } catch (Exception ignored) { }
    }

    @Override protected void onPause() {
        super.onPause();
        if (camera != null) { camera.close(); camera = null; }
        if (thread != null) thread.quitSafely();
    }
}
