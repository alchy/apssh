package com.autumnpartials.apssh

/**
 * Nativni JNI rozhrani nad `libapssh_jni.so` (linkujici `apssh_shared` + `log`).
 * Bezpecne zachytava `UnsatisfiedLinkError`, aby unit testy mimo Android runtime mohly pouzit fallback.
 */
object ApsshJni {

    private val loadLock = Any()

    @Volatile
    private var loaded: Boolean = false

    @Volatile
    private var loadAttempted: Boolean = false

    fun ensureLoaded(): Boolean {
        if (loaded) return true
        synchronized(loadLock) {
            if (loaded) return true
            if (loadAttempted) return false
            loadAttempted = true
            loaded = try {
                System.loadLibrary("apssh_jni")
                true
            } catch (_: UnsatisfiedLinkError) {
                false
            } catch (_: Throwable) {
                false
            }
            return loaded
        }
    }

    @JvmStatic
    external fun nativeApiVersion(): Int

    @JvmStatic
    external fun nativeAccessAvailable(): Boolean

    @JvmStatic
    external fun nativeLastError(): ByteArray?

    @JvmStatic
    external fun nativeLastErrorJson(): ByteArray?

    @JvmStatic
    external fun nativeDescribeHardwareKeys(hwKeys: AndroidKeystoreDeviceKeys): ByteArray?

    @JvmStatic
    external fun nativeDeviceOpen(
        optionsJsonUtf8: ByteArray,
        hwKeys: AndroidKeystoreDeviceKeys?
    ): Long

    @JvmStatic
    external fun nativeDeviceFree(handle: Long)

    @JvmStatic
    external fun nativeDeviceDeleteHardwareKeys(handle: Long): Int

    @JvmStatic
    external fun nativeDeviceStatus(handle: Long): ByteArray?

    @JvmStatic
    external fun nativeDeviceSetSetting(handle: Long, key: String, value: String): Int

    @JvmStatic
    external fun nativeDeviceSetPrimaryPin(handle: Long, serviceKey32: ByteArray?): Int

    @JvmStatic
    external fun nativeDeviceSetSecondaryRelay(
        handle: Long,
        relay: String?,
        serviceKey32: ByteArray?
    ): Int

    @JvmStatic
    external fun nativeDeviceConnect(handle: Long): Int

    @JvmStatic
    external fun nativeDeviceWaitConnected(handle: Long, timeoutMs: Int): Int

    @JvmStatic
    external fun nativeDeviceDisconnect(handle: Long): Int

    @JvmStatic
    external fun nativeDeviceReconnectNow(handle: Long): Int

    @JvmStatic
    external fun nativeDeviceWaitEvents(handle: Long, timeoutMs: Int): ByteArray?

    // R1 registrace uctu
    @JvmStatic
    external fun nativeDeviceRegister(handle: Long, email: String): Int

    @JvmStatic
    external fun nativeDeviceCompleteRegistration(handle: Long, totpCodeUtf8: ByteArray): Int

    @JvmStatic
    external fun nativeDeviceCancelRegistration(handle: Long): Int

    // R2 parovani noveho zarizeni
    @JvmStatic
    external fun nativeDevicePairStart(handle: Long, email: String): Int

    @JvmStatic
    external fun nativeDevicePairConfirmTotp(handle: Long, totpCodeUtf8: ByteArray): Int

    @JvmStatic
    external fun nativeDevicePairConfirmCode(handle: Long): Int

    @JvmStatic
    external fun nativeDevicePairWait(handle: Long, timeoutMs: Int): ByteArray?

    @JvmStatic
    external fun nativeDevicePairDiscard(handle: Long): Int

    // R2 schvalovani ciziho zarizeni
    @JvmStatic
    external fun nativeDevicePendingRequests(handle: Long): ByteArray?

    @JvmStatic
    external fun nativeDeviceApprove(handle: Long, pairingId16: ByteArray): Int

    @JvmStatic
    external fun nativeDeviceReject(handle: Long, pairingId16: ByteArray): Int

    // Sprava a okamzite odvolani zarizeni
    @JvmStatic
    external fun nativeDeviceDevices(handle: Long): ByteArray?

    @JvmStatic
    external fun nativeDeviceRevoke(handle: Long, deviceId32: ByteArray): Int

    @JvmStatic
    external fun nativeDeviceRename(handle: Long, deviceId32: ByteArray, newName: String): Int

    @JvmStatic
    external fun nativeDeviceResetAccount(handle: Long): Int

    @JvmStatic
    external fun nativeDeviceForgetServiceKey(handle: Long): Int

    // Vzdalene spusteni SSH prikazu pres E2EE relaci
    @JvmStatic
    external fun nativeDeviceExec(
        handle: Long,
        deviceId32: ByteArray,
        requestJsonUtf8: ByteArray,
        inputBytes: ByteArray?,
        passwordUtf8: ByteArray?
    ): Array<ByteArray?>?

    @JvmStatic
    external fun nativeDeviceEndAccess(handle: Long, deviceId32: ByteArray, timeoutMs: Int): Int
}
