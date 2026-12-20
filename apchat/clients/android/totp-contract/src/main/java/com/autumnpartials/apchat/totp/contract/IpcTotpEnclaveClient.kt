package com.autumnpartials.apchat.totp.contract

import android.content.ComponentName
import android.content.Context
import android.content.ServiceConnection
import android.os.IBinder
import android.os.RemoteException
import org.json.JSONObject

/**
 * Main-process IPC client binding to `TotpEnclaveService` (`:totp` process) via `ITotpEnclave.aidl`.
 * Never loads `libapchat_totp_jni.so` or `libapchat_totp.so`, and exposes zero wildcard oracle methods (M-12).
 */
class IpcTotpEnclaveClient(
    private val context: Context,
    private val onConnected: ((IpcTotpEnclaveClient) -> Unit)? = null
) : TotpEnclaveStatusPort {

    @Volatile
    private var binder: ITotpEnclave? = null

    @Volatile
    private var isBoundRequested: Boolean = false

    @Volatile
    private var lastIpcError: String = "TOTP enclave is not connected"

    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
            binder = ITotpEnclave.Stub.asInterface(service)
            lastIpcError = ""
            onConnected?.invoke(this@IpcTotpEnclaveClient)
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            binder = null
            lastIpcError = "Connection to :totp enclave was lost"
        }
    }

    fun bind() {
        val intent = TotpEnclaveIntents.createServiceIntent(context)
        isBoundRequested = try {
            context.bindService(intent, connection, Context.BIND_AUTO_CREATE)
        } catch (e: SecurityException) {
            lastIpcError = "IPC bind denied: ${e.message}"
            false
        }
    }

    fun unbind() {
        try {
            binder?.lockVault()
        } catch (_: RemoteException) {
        } catch (_: SecurityException) {
        }
        if (isBoundRequested) {
            try {
                context.unbindService(connection)
            } catch (_: IllegalArgumentException) {
            }
            isBoundRequested = false
        }
        binder = null
    }

    override fun getStatusJson(): String = try {
        binder?.statusJson ?: JSONObject().apply {
            put("vault_open", false)
            put("unlocked", false)
            put("last_error", lastIpcError)
        }.toString()
    } catch (e: RemoteException) {
        lastIpcError = "IPC error: ${e.message}"
        JSONObject().apply {
            put("vault_open", false)
            put("unlocked", false)
            put("last_error", lastIpcError)
        }.toString()
    }

    override fun lockVault(): Int = try {
        binder?.lockVault() ?: 0
    } catch (e: RemoteException) {
        lastIpcError = "IPC lock error: ${e.message}"
        -1
    }

    override fun wipeVault(): Int = try {
        val active = binder
        if (active == null) {
            lastIpcError = "IPC wipe error: :totp service not bound"
            -1
        } else {
            active.wipeVault()
        }
    } catch (e: RemoteException) {
        lastIpcError = "IPC wipe error: ${e.message}"
        -1
    }

    override fun requestGatewayTotpCode(gatewayHost: String, accountId: String): ByteArray? {
        if (gatewayHost.isBlank()) return null
        return try {
            val bytes = binder?.requestGatewayTotpCode(gatewayHost.trim(), accountId.trim())
            if (bytes != null && bytes.size == 6) bytes else null
        } catch (e: RemoteException) {
            lastIpcError = "IPC autofill error: ${e.message}"
            null
        }
    }
}
