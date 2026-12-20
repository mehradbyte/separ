# Keep all Separ manifest components and pure-Java enum names used for persistence
-keep class ir.separ.android.**Activity { *; }
-keep class ir.separ.android.**Service { *; }
-keep class ir.separ.android.**Receiver { *; }
-keep class ir.separ.android.SeparWidgetProvider { *; }
-keepclassmembers enum ir.separ.android.core.** {
    public static **[] values();
    public static ** valueOf(java.lang.String);
}
# Keep ZXing QRCodeReader cleanly while allowing R8 to strip unused 1D/Aztec/PDF417/DataMatrix codecs
-keep class com.google.zxing.qrcode.QRCodeReader { *; }
-dontwarn com.google.zxing.**
