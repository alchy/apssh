package com.autumnpartials.apchat.bridge

import java.util.concurrent.locks.ReentrantReadWriteLock
import kotlin.concurrent.read
import kotlin.concurrent.write

/**
 * Zivy JNI adapter pro hlavni proces APChat.
 *
 * BEZPECNOSTNI IZOLACE:
 * - Nacita VYHRADNE `libapchat_jni.so` (ktera linkuje pouze `libapchat_v2.so`).
 * - NIKDY nenacita `libapchat_totp.so` ani `libapchat_totp_jni.so`!
 * - Otevirani sluzby probiha pres `apchat_v2_open_with_keys` s hardwarovym `AndroidKeystoreAdapter("apchat")`
 *   (dva oddelene EC P-256 klice v StrongBox/TEE: podpisovy + ECDH dohodovy).
 * - `handle` je chranen `ReentrantReadWriteLock` (`read` u provoznich volani, `write` u `open`/`free`).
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
        // Pred otevrenim sluzby zajistime oba HW P-256 klice v Android Keystore (fail-closed).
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
        if (handle == 0L) null else nativeSnapshot(handle, kind, paramsJsonUtf8)
    }

    override fun dispatchIntent(action: String, paramsJsonUtf8: ByteArray): ByteArray? = handleLock.read {
        if (handle == 0L) null else nativeDispatchIntent(handle, action, paramsJsonUtf8)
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
            nativeBlobImportFd(handle, fd, convIdHex, mimeHint, filename, caption)
        }
    }

    override fun blobReaderOpen(blobIdHex: String): Long = handleLock.read {
        if (handle == 0L) 0L else nativeBlobReaderOpen(handle, blobIdHex)
    }

    override fun blobReaderReadAt(readerHandle: Long, offset: Long, maxLen: Int): ByteArray? =
        if (readerHandle == 0L) null else nativeBlobReaderReadAt(readerHandle, offset, maxLen)

    override fun blobReaderClose(readerHandle: Long) {
        if (readerHandle != 0L) {
            nativeBlobReaderClose(readerHandle)
        }
    }

    override fun close(): Int = handleLock.read {
        if (handle == 0L) 0 else nativeClose(handle)
    }

    override fun wipeDevice(): Int = handleLock.read {
        if (handle == 0L) -1 else nativeWipeDevice(handle)
    }

    override fun free() {
        val toFree = handleLock.write {
            val current = handle
            handle = 0L
            current
        }
        if (toFree != 0L) {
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
            System.loadLibrary("apchat_jni")
        }

        @JvmStatic
        private external fun nativeApiVersion(): Int

        @JvmStatic
        private external fun nativeOpen(configJsonUtf8: ByteArray): Long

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
        private external fun nativeSnapshot(handle: Long, kind: String, paramsJsonUtf8: ByteArray?): ByteArray?

        @JvmStatic
        private external fun nativeDispatchIntent(handle: Long, action: String, paramsJsonUtf8: ByteArray): ByteArray?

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
            convIdHex: String,
            mimeHint: String,
            filename: String,
            caption: String
        ): ByteArray?

        @JvmStatic
        private external fun nativeBlobReaderOpen(handle: Long, blobIdHex: String): Long

        @JvmStatic
        private external fun nativeBlobReaderReadAt(readerHandle: Long, offset: Long, maxLen: Int): ByteArray?

        @JvmStatic
        private external fun nativeBlobReaderClose(readerHandle: Long)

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
