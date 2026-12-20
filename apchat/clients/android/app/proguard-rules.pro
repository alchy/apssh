# APChat Android R8 / ProGuard rules

# Preserve all native (JNI) methods and their enclosing classes
-keepclasseswithmembernames,includedescriptorclasses class * {
    native <methods>;
}

# Preserve JNI bridge classes and hardware keystore callbacks invoked from native code
-keep class com.autumnpartials.apchat.bridge.LiveAPChatCoreAdapter { *; }
-keep class com.autumnpartials.apchat.bridge.LiveAPChatCoreAdapter$** { *; }
-keep class com.autumnpartials.apchat.bridge.AndroidKeystoreAdapter { *; }
-keep class com.autumnpartials.apchat.bridge.AndroidKeystoreAdapter$** { *; }
-keep class com.autumnpartials.apchat.bridge.TotpEnclaveService { *; }
-keep class com.autumnpartials.apchat.bridge.TotpEnclaveService$** { *; }
-keep class com.autumnpartials.apchat.bridge.TotpKeystoreKeyPort { *; }
-keep class com.autumnpartials.apchat.bridge.TotpKeystoreKeyPort$** { *; }

# Preserve AIDL interfaces and Binder stubs
-keep interface com.autumnpartials.apchat.totp.ITotpEnclave { *; }
-keep class com.autumnpartials.apchat.totp.ITotpEnclave$** { *; }
-keep class * implements android.os.IInterface { *; }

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
