# Preserve AIDL interfaces and Binder stubs for :totp-contract
-keep interface com.autumnpartials.apchat.totp.contract.ITotpEnclave { *; }
-keep class com.autumnpartials.apchat.totp.contract.ITotpEnclave$** { *; }
-keep class * implements android.os.IInterface { *; }
