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
 * Atomic, fail-closed private storage for ECDSA-P256 verified Threat-Rules Update Bundles (.sepr).
 * - Uses Context.getFilesDir() only: ZERO storage or network permissions required.
 * - Re-verifies the ECDSA signature against Separ's pinned public key on EVERY reload.
 * - Distinguishes reload after restart (`verifyForReload`) from new import (`verifyAndMerge`).
 * - Atomic swap (write tmp -> fsync -> rename) guarantees an interrupted write NEVER destroys
 *   the last valid database.
 */
final class SignedRulesStore {

    private static final String BUNDLE_FILENAME = "separ_signed_rules.sepr";
    private static final String TMP_FILENAME = "separ_signed_rules.sepr.tmp";

    private SignedRulesStore() {}

    static OfflineThreatList loadActiveThreatList(Context context) {
        OfflineThreatList base = OfflineThreatList.bundledDefault();
        if (context == null) return base;
        File dir = context.getFilesDir();
        // Clean up any orphaned tmp file from an interrupted prior write
        File orphanTmp = new File(dir, TMP_FILENAME);
        if (orphanTmp.exists()) {
            //noinspection ResultOfMethodCallIgnored
            orphanTmp.delete();
        }
        File f = new File(dir, BUNDLE_FILENAME);
        if (!f.isFile() || f.length() <= 0 || f.length() > SignedRulesVerifier.MAX_BUNDLE_BYTES) {
            return base;
        }
        try {
            byte[] raw = readAllBytesCapped(f);
            SignedRulesVerifier.VerificationResult res = SignedRulesVerifier.verifyForReload(raw, base);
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
        SetupStateStore stateStore = new SetupStateStore(context);
        File tmp = new File(context.getFilesDir(), TMP_FILENAME);
        try {
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int total = 0;
            int n;
            while ((n = in.read(buf)) > 0) {
                total += n;
                if (total > SignedRulesVerifier.MAX_BUNDLE_BYTES) {
                    String err = "حجم فایل بیش از سقف مجاز (۲۵۶ کیلوبایت) است.";
                    stateStore.saveLastRulesImportError(err);
                    return SignedRulesVerifier.VerificationResult.fail(err);
                }
                baos.write(buf, 0, n);
            }
            byte[] raw = baos.toByteArray();
            OfflineThreatList base = OfflineThreatList.bundledDefault();
            OfflineThreatList currentActive = loadActiveThreatList(context);
            int minSeq = Math.max(base.sequenceNumber, currentActive.sequenceNumber);

            SignedRulesVerifier.VerificationResult res = SignedRulesVerifier.verifyAndMerge(raw, base, minSeq);
            if (!res.ok) {
                stateStore.saveLastRulesImportError(res.errorFa == null ? "فایل معتبر نبود." : res.errorFa);
                return res;
            }

            // Atomic write: write to temp file -> flush + fsync -> rename over target
            File target = new File(context.getFilesDir(), BUNDLE_FILENAME);
            try (FileOutputStream fos = new FileOutputStream(tmp)) {
                fos.write(raw);
                fos.flush();
                try {
                    fos.getFD().sync();
                } catch (IOException ignored) {
                    // Best-effort fsync
                }
            }

            if (!tmp.renameTo(target)) {
                // Do NOT overwrite target in-place on rename failure; keep previous valid bundle intact!
                //noinspection ResultOfMethodCallIgnored
                tmp.delete();
                String err = "ذخیره‌سازی اتمیک فایل قواعد انجام نشد؛ نسخهٔ قبلی حفظ شد.";
                stateStore.saveLastRulesImportError(err);
                return SignedRulesVerifier.VerificationResult.fail(err);
            }
            stateStore.saveLastRulesImportSuccess(System.currentTimeMillis());
            return res;
        } catch (IOException | RuntimeException e) {
            if (tmp.exists()) {
                //noinspection ResultOfMethodCallIgnored
                tmp.delete();
            }
            String err = "خطا در خواندن فایل به‌روزرسانی؛ نسخهٔ قبلی حفظ شد.";
            stateStore.saveLastRulesImportError(err);
            return SignedRulesVerifier.VerificationResult.fail(err);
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
