# R8 / ProGuard consumer rules for :totp-enclave

-keepclasseswithmembernames,includedescriptorclasses class com.autumnpartials.apchat.totp.enclave.** {
    native <methods>;
}

-keep class com.autumnpartials.apchat.totp.enclave.TotpEnclaveService { *; }
-keep class com.autumnpartials.apchat.totp.enclave.TotpEnclaveService$** { *; }
-keep class com.autumnpartials.apchat.totp.enclave.TotpEnclaveActivity { *; }
-keep class com.autumnpartials.apchat.totp.enclave.TotpKeystoreKeyPort { *; }
-keep class com.autumnpartials.apchat.totp.enclave.TotpKeystoreKeyPort$** { *; }
