# Keep JNI native bridge signatures intact under R8
-keep class tybuilds.two.ProbeBridge {
    public static native <methods>;
    public native <methods>;
    <init>();
}
-keep class tybuilds.two.EarlyIoBridge {
    public static native <methods>;
    public native <methods>;
    <init>();
}
-keep class tybuilds.two.TyGuard {
    public static native <methods>;
    public native <methods>;
    *;
}

# Keep AppZygote preload, AppComponentFactory & isolated probe services under R8
-keep class tybuilds.two.HbAppComponentFactory { *; }
-keep class tybuilds.two.HbZygotePreload { *; }
-keep class tybuilds.two.ProbeB2Service { *; }
-keep class tybuilds.two.ProbeIsolatedService { *; }
-keep class tybuilds.two.IoN { *; }
-keep class tybuilds.two.IoI { *; }

# Suppress harmless warnings on dynamic framework reflection targets
-dontwarn android.os.SystemProperties
-dontwarn android.security.KeyStoreManager
-dontwarn android.security.keystore.KeyStoreManager
-dontwarn android.security.keystore2.**
