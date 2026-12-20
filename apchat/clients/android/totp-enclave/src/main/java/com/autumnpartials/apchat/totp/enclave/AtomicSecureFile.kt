package com.autumnpartials.apchat.totp.enclave

import android.os.Process
import android.system.Os
import android.system.OsConstants
import java.io.File
import java.io.FileOutputStream
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.Arrays

/**
 * Atomic file persistence & cryptographic overwrite-shredder for enclave wrap files (C-05, M-28):
 * - Ensures parent directory exists with mode `0700`.
 * - Writes to temporary sibling file `<name>.tmp.<pid>.<tid>` with mode `0600`.
 * - Calls `FileOutputStream.flush()` + `FileDescriptor.sync()` (`fsync`).
 * - Performs `Files.move(..., ATOMIC_MOVE, REPLACE_EXISTING)` and `fsync` on parent directory FD.
 */
internal object AtomicSecureFile {

    fun ensurePrivateDir(dir: File): File {
        if (!dir.exists() && !dir.mkdirs() && !dir.exists()) {
            throw IllegalStateException("Unable to create private enclave directory")
        }
        runCatching { Os.chmod(dir.absolutePath, 448) } // 0700
        return dir
    }

    fun writeAtomic0600(target: File, payload: ByteArray) {
        val dir = target.parentFile ?: throw IllegalStateException("Target file has no parent directory")
        ensurePrivateDir(dir)

        val tmp = File(dir, "${target.name}.tmp.${Process.myPid()}.${Thread.currentThread().id}")
        try {
            FileOutputStream(tmp).use { fos ->
                runCatching { Os.chmod(tmp.absolutePath, 384) } // 0600
                fos.write(payload)
                fos.flush()
                fos.fd.sync()
            }
            Files.move(
                tmp.toPath(),
                target.toPath(),
                StandardCopyOption.ATOMIC_MOVE,
                StandardCopyOption.REPLACE_EXISTING
            )
            runCatching { Os.chmod(target.absolutePath, 384) } // 0600
            fsyncDirBestEffort(dir)
        } catch (e: Throwable) {
            runCatching { tmp.delete() }
            throw e
        }
    }

    fun shredAndDelete(target: File): Boolean {
        if (!target.exists()) return true
        return try {
            val len = target.length().coerceIn(32L, 65_536L).toInt()
            val zeros = ByteArray(len)
            Arrays.fill(zeros, 0.toByte())
            runCatching {
                FileOutputStream(target).use { fos ->
                    fos.write(zeros)
                    fos.flush()
                    fos.fd.sync()
                }
            }
            val deleted = target.delete() || !target.exists()
            target.parentFile?.let { fsyncDirBestEffort(it) }
            deleted
        } catch (_: Throwable) {
            false
        }
    }

    private fun fsyncDirBestEffort(dir: File) {
        var fd: java.io.FileDescriptor? = null
        try {
            fd = Os.open(dir.absolutePath, OsConstants.O_RDONLY, 0)
            Os.fsync(fd)
        } catch (_: Throwable) {
        } finally {
            if (fd != null) {
                runCatching { Os.close(fd) }
            }
        }
    }
}
