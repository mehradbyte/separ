package ir.separ.android;

import android.content.Context;
import ir.separ.android.core.OfflineThreatList;
import ir.separ.android.core.SignedRulesVerifier;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;

/**
 * Private internal storage for ECDSA-P256 verified offline Threat-Rules Update Bundles (.sepr).
 * - Uses Context.getFilesDir() only: ZERO storage or network permissions required.
 * - Re-verifies the ECDSA signature against Separ's pinned public key on EVERY load.
 */
final class SignedRulesStore {

    private static final String BUNDLE_FILENAME = "separ_signed_rules.sepr";

    private SignedRulesStore() {}

    static OfflineThreatList loadActiveThreatList(Context context) {
        OfflineThreatList base = OfflineThreatList.bundledDefault();
        if (context == null) return base;
        File f = new File(context.getFilesDir(), BUNDLE_FILENAME);
        if (!f.isFile() || f.length() <= 0 || f.length() > SignedRulesVerifier.MAX_BUNDLE_BYTES) {
            return base;
        }
        try {
            byte[] raw = readAllBytesCapped(f);
            SignedRulesVerifier.VerificationResult res = SignedRulesVerifier.verifyAndMerge(
                raw,
                base,
                base.sequenceNumber
            );
            if (res.ok && res.mergedList != null) {
                return res.mergedList;
            }
            // Remove outdated (bundled is now >= stored) or tampered bundle
            //noinspection ResultOfMethodCallIgnored
            f.delete();
        } catch (IOException | RuntimeException ignored) {
            // Fall back safely to bundled default
        }
        return base;
    }

    static SignedRulesVerifier.VerificationResult importSignedBundle(Context context, InputStream in) {
        if (in == null || context == null) {
            return SignedRulesVerifier.VerificationResult.fail("فایل انتخاب‌شده قابل خواندن نبود.");
        }
        try {
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int total = 0;
            int n;
            while ((n = in.read(buf)) > 0) {
                total += n;
                if (total > SignedRulesVerifier.MAX_BUNDLE_BYTES) {
                    return SignedRulesVerifier.VerificationResult.fail("حجم فایل بیش از سقف مجاز (۲۵۶ کیلوبایت) است.");
                }
                baos.write(buf, 0, n);
            }
            byte[] raw = baos.toByteArray();
            OfflineThreatList base = OfflineThreatList.bundledDefault();
            OfflineThreatList currentActive = loadActiveThreatList(context);
            int minSeq = Math.max(base.sequenceNumber, currentActive.sequenceNumber);

            SignedRulesVerifier.VerificationResult res = SignedRulesVerifier.verifyAndMerge(raw, base, minSeq);
            if (!res.ok) {
                return res;
            }

            File tmp = new File(context.getFilesDir(), BUNDLE_FILENAME + ".tmp");
            File target = new File(context.getFilesDir(), BUNDLE_FILENAME);
            try (FileOutputStream fos = new FileOutputStream(tmp)) {
                fos.write(raw);
                fos.flush();
            }
            if (!tmp.renameTo(target)) {
                try (FileOutputStream fos = new FileOutputStream(target)) {
                    fos.write(raw);
                    fos.flush();
                }
                //noinspection ResultOfMethodCallIgnored
                tmp.delete();
            }
            return res;
        } catch (IOException | RuntimeException e) {
            return SignedRulesVerifier.VerificationResult.fail("خطا در خواندن فایل به‌روزرسانی.");
        }
    }

    private static byte[] readAllBytesCapped(File f) throws IOException {
        byte[] out = new byte[(int) f.length()];
        try (FileInputStream fis = new FileInputStream(f)) {
            int off = 0;
            while (off < out.length) {
                int r = fis.read(out, off, out.length - off);
                if (r < 0) break;
                off += r;
            }
            return out;
        }
    }
}
