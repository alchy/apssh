# APSSH Android R8 / ProGuard rules

# Preserve all native (JNI) methods and their enclosing classes
-keepclasseswithmembernames,includedescriptorclasses class * {
    native <methods>;
}

# Preserve JNI bridge and hardware keystore callback classes invoked from C++
-keep class com.autumnpartials.apssh.ApsshJni { *; }
-keep class com.autumnpartials.apssh.ApsshJni$** { *; }
-keep class com.autumnpartials.apssh.AndroidKeystoreDeviceKeys { *; }
-keep class com.autumnpartials.apssh.AndroidKeystoreDeviceKeys$** { *; }

# Preserve Parcelable implementations
-keepclassmembers class * implements android.os.Parcelable {
    public static final ** CREATOR;
}

# Preserve kotlinx.coroutines
-keepnames class kotlinx.coroutines.internal.MainDispatcherFactory {}
-keepnames class kotlinx.coroutines.CoroutineExceptionHandler {}
-keepclassmembers class kotlinx.coroutines.** {
    volatile <fields>;
}
-dontwarn kotlinx.coroutines.**
