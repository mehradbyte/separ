package ir.separ.android;

import android.content.Context;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.net.Uri;
import com.google.zxing.BinaryBitmap;
import com.google.zxing.DecodeHintType;
import com.google.zxing.LuminanceSource;
import com.google.zxing.NotFoundException;
import com.google.zxing.RGBLuminanceSource;
import com.google.zxing.Result;
import com.google.zxing.common.GlobalHistogramBinarizer;
import com.google.zxing.common.HybridBinarizer;
import com.google.zxing.qrcode.QRCodeReader;
import java.io.IOException;
import java.io.InputStream;
import java.util.EnumMap;
import java.util.Map;

/**
 * 100% offline QR code decoder from a user-picked or shared image URI.
 * Uses Android SAF / Share Sheet — ZERO Camera permission, ZERO Storage/Gallery permission.
 * Uses pure-Java ZXing QRCodeReader with safe downsampling and dual-binarizer fallback.
 */
final class QrImageScanner {

    private static final int MAX_DIM = 1400;

    private QrImageScanner() {}

    static String decodeQrFromUri(Context context, Uri uri) {
        if (context == null || uri == null) return null;
        Bitmap bmp = loadScaledBitmap(context, uri, MAX_DIM);
        if (bmp == null) return null;
        try {
            String decoded = tryDecodeBitmap(bmp);
            if (decoded != null) return decoded;

            // Second attempt at a smaller scale for dense/noisy screenshots
            if (bmp.getWidth() > 720 || bmp.getHeight() > 720) {
                Bitmap smaller = Bitmap.createScaledBitmap(
                    bmp,
                    Math.max(1, bmp.getWidth() / 2),
                    Math.max(1, bmp.getHeight() / 2),
                    true
                );
                try {
                    return tryDecodeBitmap(smaller);
                } finally {
                    if (smaller != bmp) smaller.recycle();
                }
            }
            return null;
        } finally {
            bmp.recycle();
        }
    }

    private static Bitmap loadScaledBitmap(Context context, Uri uri, int maxDim) {
        try {
            BitmapFactory.Options bounds = new BitmapFactory.Options();
            bounds.inJustDecodeBounds = true;
            try (InputStream in = context.getContentResolver().openInputStream(uri)) {
                if (in == null) return null;
                BitmapFactory.decodeStream(in, null, bounds);
            }
            if (bounds.outWidth <= 0 || bounds.outHeight <= 0) return null;

            int sample = 1;
            int maxSide = Math.max(bounds.outWidth, bounds.outHeight);
            while (maxSide / sample > maxDim) {
                sample *= 2;
            }

            BitmapFactory.Options opts = new BitmapFactory.Options();
            opts.inSampleSize = sample;
            opts.inPreferredConfig = Bitmap.Config.ARGB_8888;
            try (InputStream in = context.getContentResolver().openInputStream(uri)) {
                if (in == null) return null;
                return BitmapFactory.decodeStream(in, null, opts);
            }
        } catch (IOException | RuntimeException | OutOfMemoryError e) {
            return null;
        }
    }

    private static String tryDecodeBitmap(Bitmap bitmap) {
        int w = bitmap.getWidth();
        int h = bitmap.getHeight();
        int[] pixels = new int[w * h];
        bitmap.getPixels(pixels, 0, w, 0, 0, w, h);

        LuminanceSource source = new RGBLuminanceSource(w, h, pixels);
        Map<DecodeHintType, Object> hints = new EnumMap<>(DecodeHintType.class);
        hints.put(DecodeHintType.TRY_HARDER, Boolean.TRUE);
        hints.put(DecodeHintType.CHARACTER_SET, "UTF-8");

        QRCodeReader reader = new QRCodeReader();
        try {
            Result res = reader.decode(new BinaryBitmap(new HybridBinarizer(source)), hints);
            if (res != null && res.getText() != null) return res.getText();
        } catch (Exception ignored) {
            // Fall through to GlobalHistogramBinarizer
        } finally {
            reader.reset();
        }

        try {
            Result res = reader.decode(new BinaryBitmap(new GlobalHistogramBinarizer(source)), hints);
            if (res != null && res.getText() != null) return res.getText();
        } catch (NotFoundException ignored) {
            // Not found
        } catch (Exception ignored) {
            // Malformed QR
        } finally {
            reader.reset();
        }

        // Try inverted (white QR on dark background)
        try {
            Result res = reader.decode(new BinaryBitmap(new HybridBinarizer(source.invert())), hints);
            if (res != null && res.getText() != null) return res.getText();
        } catch (Exception ignored) {
            // Not found
        } finally {
            reader.reset();
        }
        return null;
    }
}
