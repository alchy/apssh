package com.autumnpartials.apchat.bridge

import java.util.Arrays
import java.util.concurrent.locks.ReentrantReadWriteLock
import kotlin.concurrent.read
import kotlin.concurrent.write

/**
 * Production JNI adapter for the main APChat process (`:app`).
 *
 * SECURITY ISOLATION:
 * - Loads ONLY `libapchat_v2_jni.so` (linking ONLY `libapchat_v2.so`).
 * - NEVER loads `libapchat_totp.so` or `libapchat_totp_jni.so`!
 * - L-34: Marshalls ALL UTF-8 JSON/text strings as `ByteArray` (`Charsets.UTF_8`).
 * - H-14: Clears wake callback BEFORE `close()`, `wipeDevice()`, or `free()`.
 */
class LiveAPChatCoreAdapter(
    private val defaultKeystoreAdapter: AndroidKeystoreAdapter = AndroidKeystoreAdapter("apchat")
) : APChatCorePort {

    private val handleLock = ReentrantReadWriteLock()
    private var handle: Long = 0L

    override fun apiVersion(): Int = nativeApiVersion()

    override fun open(configJsonUtf8: ByteArray): Boolean =
        openWithHardwareKeys(configJsonUtf8, defaultKeystoreAdapter)

    override fun openWithHardwareKeys(
        configJsonUtf8: ByteArray,
        keystoreAdapter: AndroidKeystoreAdapter?
    ): Boolean {
        val adapter = keystoreAdapter ?: defaultKeystoreAdapter
        adapter.ensureBothKeysReady()

        val opened = nativeOpenWithKeys(configJsonUtf8, adapter)
        if (opened == 0L) {
            return false
        }
        val prev = handleLock.write {
            val old = handle
            handle = opened
            old
        }
        if (prev != 0L) {
            nativeSetWakeCallback(prev, null)
            nativeFree(prev)
        }
        return true
    }

    override fun start(): Int = handleLock.read {
        if (handle == 0L) -1 else nativeStart(handle)
    }

    override fun setWakeCallback(callback: Runnable?): Int = handleLock.read {
        if (handle == 0L) -1 else nativeSetWakeCallback(handle, callback)
    }

    override fun drainEvents(): ByteArray? = handleLock.read {
        if (handle == 0L) null else nativeDrainEvents(handle)
    }

    override fun snapshot(kind: String, paramsJsonUtf8: ByteArray?): ByteArray? = handleLock.read {
        if (handle == 0L) {
            null
        } else {
            nativeSnapshot(handle, kind.toByteArray(Charsets.UTF_8), paramsJsonUtf8)
        }
    }

    override fun dispatchIntent(action: String, paramsJsonUtf8: ByteArray): ByteArray? = handleLock.read {
        if (handle == 0L) {
            null
        } else {
            nativeDispatchIntent(handle, action.toByteArray(Charsets.UTF_8), paramsJsonUtf8)
        }
    }

    override fun onForeground(): Int = handleLock.read {
        if (handle == 0L) -1 else nativeOnForeground(handle)
    }

    override fun onBackground(): Int = handleLock.read {
        if (handle == 0L) -1 else nativeOnBackground(handle)
    }

    override fun onNetworkChanged(): Int = handleLock.read {
        if (handle == 0L) -1 else nativeOnNetworkChanged(handle)
    }

    override fun onPushWake(budgetMs: Int): Int = handleLock.read {
        if (handle == 0L) -1 else nativeOnPushWake(handle, budgetMs)
    }

    override fun blobImportFd(
        fd: Int,
        convIdHex: String,
        mimeHint: String,
        filename: String,
        caption: String
    ): ByteArray? = handleLock.read {
        if (handle == 0L) {
            null
        } else {
            nativeBlobImportFd(
                handle,
                fd,
                convIdHex.toByteArray(Charsets.UTF_8),
                mimeHint.toByteArray(Charsets.UTF_8),
                filename.toByteArray(Charsets.UTF_8),
                caption.toByteArray(Charsets.UTF_8)
            )
        }
    }

    override fun blobReaderOpen(blobIdHex: String): Long = handleLock.read {
        if (handle == 0L) 0L else nativeBlobReaderOpen(handle, blobIdHex.toByteArray(Charsets.UTF_8))
    }

    override fun blobReaderReadAt(readerHandle: Long, offset: Long, maxLen: Int): ByteArray? =
        if (readerHandle == 0L) null else nativeBlobReaderReadAt(readerHandle, offset, maxLen)

    override fun blobReaderClose(readerHandle: Long) {
        if (readerHandle != 0L) {
            nativeBlobReaderClose(readerHandle)
        }
    }

    override fun inviteParse(uriOrCode: String): ByteArray? =
        nativeInviteParse(uriOrCode.toByteArray(Charsets.UTF_8))

    override fun inviteCreate(displayName: String): ByteArray? = handleLock.read {
        if (handle == 0L) null else nativeInviteCreate(handle, displayName.toByteArray(Charsets.UTF_8))
    }

    override fun inviteAccept(
        uriOrCode: String,
        boxAHex: String,
        displayName: String
    ): ByteArray? = handleLock.read {
        if (handle == 0L) {
            null
        } else {
            nativeInviteAccept(
                handle,
                uriOrCode.toByteArray(Charsets.UTF_8),
                boxAHex.toByteArray(Charsets.UTF_8),
                displayName.toByteArray(Charsets.UTF_8)
            )
        }
    }

    override fun inviteComplete(handleHex: String, boxBHex: String): ByteArray? = handleLock.read {
        if (handle == 0L) {
            null
        } else {
            nativeInviteComplete(
                handle,
                handleHex.toByteArray(Charsets.UTF_8),
                boxBHex.toByteArray(Charsets.UTF_8)
            )
        }
    }

    override fun verifyContactSafetyCode(userFpHex: String, safetyCode: String): Int = handleLock.read {
        if (handle == 0L) {
            -1
        } else {
            nativeVerifyContactSafetyCode(
                handle,
                userFpHex.toByteArray(Charsets.UTF_8),
                safetyCode.toByteArray(Charsets.UTF_8)
            )
        }
    }

    override fun gatewayConfigure(configJsonUtf8: ByteArray): ByteArray? = handleLock.read {
        if (handle == 0L) null else nativeGatewayConfigure(handle, configJsonUtf8)
    }

    override fun registerAccount(email: String): ByteArray? = handleLock.read {
        if (handle == 0L) null else nativeRegisterAccount(handle, email.toByteArray(Charsets.UTF_8))
    }

    override fun deviceAdd(email: String): ByteArray? = handleLock.read {
        if (handle == 0L) null else nativeDeviceAdd(handle, email.toByteArray(Charsets.UTF_8))
    }

    override fun submitTotpCode(totpCodeUtf8: ByteArray): ByteArray? = try {
        handleLock.read {
            if (handle == 0L) null else nativeSubmitTotpCode(handle, totpCodeUtf8)
        }
    } finally {
        Arrays.fill(totpCodeUtf8, 0.toByte())
    }

    override fun approveDeviceAdd(pairingIdHex: String, approve: Boolean): ByteArray? = handleLock.read {
        if (handle == 0L) {
            null
        } else {
            nativeApproveDeviceAdd(handle, pairingIdHex.toByteArray(Charsets.UTF_8), approve)
        }
    }

    override fun revokeDevice(deviceIdHex: String): ByteArray? = handleLock.read {
        if (handle == 0L) null else nativeRevokeDevice(handle, deviceIdHex.toByteArray(Charsets.UTF_8))
    }

    override fun listAccountDevices(): ByteArray? = handleLock.read {
        if (handle == 0L) null else nativeListAccountDevices(handle)
    }

    override fun statusJson(): ByteArray? = handleLock.read {
        if (handle == 0L) null else nativeStatusJson(handle)
    }

    override fun close(): Int = handleLock.read {
        if (handle == 0L) {
            0
        } else {
            // H-14: Clear wake callback BEFORE close
            nativeSetWakeCallback(handle, null)
            nativeClose(handle)
        }
    }

    override fun wipeDevice(): Int = handleLock.read {
        if (handle == 0L) {
            -1
        } else {
            nativeSetWakeCallback(handle, null)
            nativeWipeDevice(handle)
        }
    }

    override fun free() {
        val toFree = handleLock.write {
            val current = handle
            handle = 0L
            current
        }
        if (toFree != 0L) {
            nativeSetWakeCallback(toFree, null)
            nativeFree(toFree)
        }
    }

    override fun lastError(): String {
        val bytes = nativeLastError() ?: return ""
        return String(bytes, Charsets.UTF_8)
    }

    override fun lastErrorJson(): String {
        val bytes = nativeLastErrorJson() ?: return ""
        return String(bytes, Charsets.UTF_8)
    }

    companion object {
        init {
            System.loadLibrary("apchat_v2_jni")
        }

        @JvmStatic
        private external fun nativeApiVersion(): Int

        @JvmStatic
        private external fun nativeOpenWithKeys(
            configJsonUtf8: ByteArray,
            keystoreAdapter: AndroidKeystoreAdapter?
        ): Long

        @JvmStatic
        private external fun nativeStart(handle: Long): Int

        @JvmStatic
        private external fun nativeSetWakeCallback(handle: Long, runnable: Runnable?): Int

        @JvmStatic
        private external fun nativeDrainEvents(handle: Long): ByteArray?

        @JvmStatic
        private external fun nativeSnapshot(
            handle: Long,
            kindUtf8: ByteArray,
            paramsJsonUtf8: ByteArray?
        ): ByteArray?

        @JvmStatic
        private external fun nativeDispatchIntent(
            handle: Long,
            actionUtf8: ByteArray,
            paramsJsonUtf8: ByteArray
        ): ByteArray?

        @JvmStatic
        private external fun nativeOnForeground(handle: Long): Int

        @JvmStatic
        private external fun nativeOnBackground(handle: Long): Int

        @JvmStatic
        private external fun nativeOnNetworkChanged(handle: Long): Int

        @JvmStatic
        private external fun nativeOnPushWake(handle: Long, budgetMs: Int): Int

        @JvmStatic
        private external fun nativeBlobImportFd(
            handle: Long,
            fd: Int,
            convIdHexUtf8: ByteArray,
            mimeHintUtf8: ByteArray,
            filenameUtf8: ByteArray,
            captionUtf8: ByteArray
        ): ByteArray?

        @JvmStatic
        private external fun nativeBlobReaderOpen(handle: Long, blobIdHexUtf8: ByteArray): Long

        @JvmStatic
        private external fun nativeBlobReaderReadAt(
            readerHandle: Long,
            offset: Long,
            maxLen: Int
        ): ByteArray?

        @JvmStatic
        private external fun nativeBlobReaderClose(readerHandle: Long)

        @JvmStatic
        private external fun nativeInviteParse(uriOrCodeUtf8: ByteArray): ByteArray?

        @JvmStatic
        private external fun nativeInviteCreate(handle: Long, displayNameUtf8: ByteArray): ByteArray?

        @JvmStatic
        private external fun nativeInviteAccept(
            handle: Long,
            uriOrCodeUtf8: ByteArray,
            boxAHexUtf8: ByteArray,
            displayNameUtf8: ByteArray
        ): ByteArray?

        @JvmStatic
        private external fun nativeInviteComplete(
            handle: Long,
            handleHexUtf8: ByteArray,
            boxBHexUtf8: ByteArray
        ): ByteArray?

        @JvmStatic
        private external fun nativeVerifyContactSafetyCode(
            handle: Long,
            userFpHexUtf8: ByteArray,
            safetyCodeUtf8: ByteArray
        ): Int

        @JvmStatic
        private external fun nativeGatewayConfigure(
            handle: Long,
            configJsonUtf8: ByteArray
        ): ByteArray?

        @JvmStatic
        private external fun nativeRegisterAccount(
            handle: Long,
            emailUtf8: ByteArray
        ): ByteArray?

        @JvmStatic
        private external fun nativeDeviceAdd(
            handle: Long,
            emailUtf8: ByteArray
        ): ByteArray?

        @JvmStatic
        private external fun nativeSubmitTotpCode(
            handle: Long,
            totpCodeUtf8: ByteArray
        ): ByteArray?

        @JvmStatic
        private external fun nativeApproveDeviceAdd(
            handle: Long,
            pairingIdHexUtf8: ByteArray,
            approve: Boolean
        ): ByteArray?

        @JvmStatic
        private external fun nativeRevokeDevice(
            handle: Long,
            deviceIdHexUtf8: ByteArray
        ): ByteArray?

        @JvmStatic
        private external fun nativeListAccountDevices(handle: Long): ByteArray?

        @JvmStatic
        private external fun nativeStatusJson(handle: Long): ByteArray?

        @JvmStatic
        private external fun nativeClose(handle: Long): Int

        @JvmStatic
        private external fun nativeWipeDevice(handle: Long): Int

        @JvmStatic
        private external fun nativeFree(handle: Long)

        @JvmStatic
        private external fun nativeLastError(): ByteArray?

        @JvmStatic
        private external fun nativeLastErrorJson(): ByteArray?
    }
}
