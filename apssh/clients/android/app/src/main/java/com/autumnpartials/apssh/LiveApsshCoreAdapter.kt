package com.autumnpartials.apssh

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import org.json.JSONArray
import org.json.JSONObject
import java.util.Arrays
import java.util.concurrent.locks.ReentrantReadWriteLock
import kotlin.concurrent.read
import kotlin.concurrent.write

data class ApsshAccountDevice(
    val deviceIdHex: String,
    val name: String,
    val deviceClass: String, // "computer" | "phone"
    val isThisDevice: Boolean,
    val online: Boolean,
    val statusKnown: Boolean = true,
    val osVersion: String = "",
    val recentAddress: String = ""
)

data class ApsshPendingApproval(
    val pairingIdHex: String, // 32 hex (16 B)
    val deviceName: String,
    val deviceClass: String,
    val newDeviceIdHex: String,
    val clientAddress: String,
    val pairingCodeHex: String,
    val pairingCodeDisplay: String
) {
    fun formattedPairingCode(): String =
        pairingCodeDisplay.ifBlank { pairingCodeHex.chunked(4).joinToString(" ") }
}

data class ApsshRoutePathEntry(
    val deviceIdHex: String,
    val deviceName: String,
    val online: Boolean,
    val transportModeLabel: String,
    val relayLabel: String,
    val pinnedKeyShortHex: String,
    val endpointDetail: String
)

data class ApsshExecOutcome(
    val ok: Boolean,
    val returnCode: Int,
    val exitStatus: Int? = null,
    val exitSignal: String = "",
    val usedPassword: Boolean = false,
    val hostKeyFingerprint: String = "",
    val outputTruncated: Boolean = false,
    val stdoutText: String = "",
    val stderrText: String = "",
    val errorReason: String = "",
    val requiresPassword: Boolean = false,
    val hostKeyMismatchMitm: Boolean = false
)

/**
 * Port nad nativnim C ABI `ap_c.h` + `apssh_access_c.h` (`apssh_shared`).
 * V produkci na Androidu pouziva `LiveApsshCoreAdapter`; v unit testech mimo Android runtime
 * pouziva bezpecny `FallbackApsshCoreAdapter`.
 */
interface ApsshCorePort {
    val isNativeBacked: Boolean
    fun apiVersion(): Int
    fun isRemoteExecAvailable(): Boolean
    fun openProfile(
        profileDir: String,
        deviceName: String,
        primaryRelay: String,
        primaryPinHex: String,
        secondaryRelay: String?,
        secondaryPinHex: String?
    ): Int
    fun configureRelaysAndPins(
        deviceName: String,
        primaryRelay: String,
        primaryPinHex: String,
        secondaryRelay: String?,
        secondaryPinHex: String?,
        directMode: String = "auto"
    ): Int
    fun connect(): Int
    fun disconnect(): Int
    fun reconnectNow(): Int
    fun statusJson(): String?
    fun waitEventsJson(timeoutMs: Int): String?
    fun registerAccount(email: String): Int
    fun completeRegistration(totpCodeUtf8: ByteArray): Int
    fun cancelRegistration(): Int
    fun pairStart(email: String): Int
    fun pairConfirmTotp(totpCodeUtf8: ByteArray): Int
    fun pairConfirmCode(): Int
    fun pairWaitJson(timeoutMs: Int): String?
    fun pairDiscard(): Int
    fun pendingRequestsJson(): String?
    fun approveDevice(pairingIdHex: String): Int
    fun rejectDevice(pairingIdHex: String): Int
    fun devicesJson(): String?
    fun revokeDevice(deviceIdHex: String): Int
    fun renameDevice(deviceIdHex: String, newName: String): Int
    fun execRemoteCommand(
        deviceIdHex: String,
        command: String,
        passwordUtf8: ByteArray?,
        timeoutMs: Int = 60_000
    ): ApsshExecOutcome
    fun endRemoteAccess(deviceIdHex: String, timeoutMs: Int = 15_000): Int
    fun wipeHardwareKeysAndClose()
    fun close()
    fun lastError(): String
    fun lastErrorJson(): String
}

/**
 * Zivy JNI adapter pro Android klienta APSSH (role = `client`, trida = `phone` + schvalovatel R2 + `exec`).
 * Pouziva hardwarove klice `AndroidKeystoreDeviceKeys` (dva oddelene EC P-256 klice v StrongBox/TEE).
 */
class LiveApsshCoreAdapter(
    private val keystoreKeys: AndroidKeystoreDeviceKeys = AndroidKeystoreDeviceKeys()
) : ApsshCorePort {

    private val handleLock = ReentrantReadWriteLock()
    private var handle: Long = 0L

    override val isNativeBacked: Boolean = true

    init {
        if (!ApsshJni.ensureLoaded()) {
            throw UnsatisfiedLinkError("Nativni knihovna libapssh_jni.so neni dostupna")
        }
    }

    override fun apiVersion(): Int = ApsshJni.nativeApiVersion()

    override fun isRemoteExecAvailable(): Boolean = ApsshJni.nativeAccessAvailable()

    override fun openProfile(
        profileDir: String,
        deviceName: String,
        primaryRelay: String,
        primaryPinHex: String,
        secondaryRelay: String?,
        secondaryPinHex: String?
    ): Int {
        // Pred otevrenim profilu overime oba HW klice v Android Keystore (fail-closed)
        keystoreKeys.ensureKeysReadyAndGetDeviceId()

        val opts = JSONObject().apply {
            put("profile", profileDir)
            put("create", true)
            put("default_realm", AndroidKeystoreDeviceKeys.REALM)
            put("log", true)
            put("allow_phone_user_key", true)
            if (primaryPinHex.length == 64) {
                put("require_service_key_pin", true)
                put("primary_service_key_pin", primaryPinHex.lowercase())
            }
            if (!secondaryRelay.isNullOrBlank() && !secondaryPinHex.isNullOrBlank() && secondaryPinHex.length == 64) {
                put(
                    "secondary_relay",
                    JSONObject().apply {
                        put("relay", secondaryRelay.trim())
                        put("service_key", secondaryPinHex.lowercase())
                    }
                )
            }
        }

        val opened = ApsshJni.nativeDeviceOpen(
            opts.toString().toByteArray(Charsets.UTF_8),
            keystoreKeys
        )
        if (opened == 0L) {
            return parseLastErrorCodeOrDefault(AP_DEVICE)
        }

        val prev = handleLock.write {
            val old = handle
            handle = opened
            old
        }
        if (prev != 0L) {
            ApsshJni.nativeDeviceFree(prev)
        }

        configureRelaysAndPins(
            deviceName = deviceName,
            primaryRelay = primaryRelay,
            primaryPinHex = primaryPinHex,
            secondaryRelay = secondaryRelay,
            secondaryPinHex = secondaryPinHex
        )
        return AP_OK
    }

    override fun configureRelaysAndPins(
        deviceName: String,
        primaryRelay: String,
        primaryPinHex: String,
        secondaryRelay: String?,
        secondaryPinHex: String?,
        directMode: String
    ): Int = handleLock.read {
        if (handle == 0L) return AP_INVALID_ARGUMENT
        ApsshJni.nativeDeviceSetSetting(handle, "device_class", "phone")
        ApsshJni.nativeDeviceSetSetting(handle, "role", "client")
        ApsshJni.nativeDeviceSetSetting(handle, "realm", AndroidKeystoreDeviceKeys.REALM)
        ApsshJni.nativeDeviceSetSetting(handle, "direct", directMode)
        if (deviceName.isNotBlank()) {
            ApsshJni.nativeDeviceSetSetting(handle, "name", deviceName.trim())
        }
        if (primaryRelay.isNotBlank()) {
            val rc = ApsshJni.nativeDeviceSetSetting(handle, "relay", primaryRelay.trim())
            if (rc != AP_OK) return rc
        }
        if (primaryPinHex.length == 64) {
            val pinBytes = hexToBytesFixed(primaryPinHex, 32) ?: return AP_INVALID_ARGUMENT
            val rc = ApsshJni.nativeDeviceSetPrimaryPin(handle, pinBytes)
            if (rc != AP_OK) return rc
        }
        if (!secondaryRelay.isNullOrBlank() && !secondaryPinHex.isNullOrBlank()) {
            val secBytes = hexToBytesFixed(secondaryPinHex, 32) ?: return AP_INVALID_ARGUMENT
            val rc = ApsshJni.nativeDeviceSetSecondaryRelay(handle, secondaryRelay.trim(), secBytes)
            if (rc != AP_OK) return rc
        } else {
            ApsshJni.nativeDeviceSetSecondaryRelay(handle, null, null)
        }
        AP_OK
    }

    override fun connect(): Int = handleLock.read {
        if (handle == 0L) AP_INVALID_ARGUMENT else ApsshJni.nativeDeviceConnect(handle)
    }

    override fun disconnect(): Int = handleLock.read {
        if (handle == 0L) AP_OK else ApsshJni.nativeDeviceDisconnect(handle)
    }

    override fun reconnectNow(): Int = handleLock.read {
        if (handle == 0L) AP_INVALID_ARGUMENT else ApsshJni.nativeDeviceReconnectNow(handle)
    }

    override fun statusJson(): String? = handleLock.read {
        if (handle == 0L) null else ApsshJni.nativeDeviceStatus(handle)?.toString(Charsets.UTF_8)
    }

    override fun waitEventsJson(timeoutMs: Int): String? = handleLock.read {
        if (handle == 0L) null else ApsshJni.nativeDeviceWaitEvents(handle, timeoutMs)?.toString(Charsets.UTF_8)
    }

    override fun registerAccount(email: String): Int = handleLock.read {
        if (handle == 0L) AP_INVALID_ARGUMENT else ApsshJni.nativeDeviceRegister(handle, email.trim())
    }

    override fun completeRegistration(totpCodeUtf8: ByteArray): Int = try {
        handleLock.read {
            if (handle == 0L) AP_INVALID_ARGUMENT else ApsshJni.nativeDeviceCompleteRegistration(handle, totpCodeUtf8)
        }
    } finally {
        Arrays.fill(totpCodeUtf8, 0.toByte())
    }

    override fun cancelRegistration(): Int = handleLock.read {
        if (handle == 0L) AP_OK else ApsshJni.nativeDeviceCancelRegistration(handle)
    }

    override fun pairStart(email: String): Int = handleLock.read {
        if (handle == 0L) AP_INVALID_ARGUMENT else ApsshJni.nativeDevicePairStart(handle, email.trim())
    }

    override fun pairConfirmTotp(totpCodeUtf8: ByteArray): Int = try {
        handleLock.read {
            if (handle == 0L) AP_INVALID_ARGUMENT else ApsshJni.nativeDevicePairConfirmTotp(handle, totpCodeUtf8)
        }
    } finally {
        Arrays.fill(totpCodeUtf8, 0.toByte())
    }

    override fun pairConfirmCode(): Int = handleLock.read {
        if (handle == 0L) AP_INVALID_ARGUMENT else ApsshJni.nativeDevicePairConfirmCode(handle)
    }

    override fun pairWaitJson(timeoutMs: Int): String? = handleLock.read {
        if (handle == 0L) null else ApsshJni.nativeDevicePairWait(handle, timeoutMs)?.toString(Charsets.UTF_8)
    }

    override fun pairDiscard(): Int = handleLock.read {
        if (handle == 0L) AP_OK else ApsshJni.nativeDevicePairDiscard(handle)
    }

    override fun pendingRequestsJson(): String? = handleLock.read {
        if (handle == 0L) null else ApsshJni.nativeDevicePendingRequests(handle)?.toString(Charsets.UTF_8)
    }

    override fun approveDevice(pairingIdHex: String): Int = handleLock.read {
        if (handle == 0L) return AP_INVALID_ARGUMENT
        val pid16 = hexToBytesFixed(pairingIdHex, 16) ?: return AP_INVALID_ARGUMENT
        ApsshJni.nativeDeviceApprove(handle, pid16)
    }

    override fun rejectDevice(pairingIdHex: String): Int = handleLock.read {
        if (handle == 0L) return AP_INVALID_ARGUMENT
        val pid16 = hexToBytesFixed(pairingIdHex, 16) ?: return AP_INVALID_ARGUMENT
        ApsshJni.nativeDeviceReject(handle, pid16)
    }

    override fun devicesJson(): String? = handleLock.read {
        if (handle == 0L) null else ApsshJni.nativeDeviceDevices(handle)?.toString(Charsets.UTF_8)
    }

    override fun revokeDevice(deviceIdHex: String): Int = handleLock.read {
        if (handle == 0L) return AP_INVALID_ARGUMENT
        val dev32 = hexToBytesFixed(deviceIdHex, 32) ?: return AP_INVALID_ARGUMENT
        ApsshJni.nativeDeviceRevoke(handle, dev32)
    }

    override fun renameDevice(deviceIdHex: String, newName: String): Int = handleLock.read {
        if (handle == 0L) return AP_INVALID_ARGUMENT
        val dev32 = hexToBytesFixed(deviceIdHex, 32) ?: return AP_INVALID_ARGUMENT
        ApsshJni.nativeDeviceRename(handle, dev32, newName.trim())
    }

    override fun execRemoteCommand(
        deviceIdHex: String,
        command: String,
        passwordUtf8: ByteArray?,
        timeoutMs: Int
    ): ApsshExecOutcome {
        val pwCopy = passwordUtf8?.copyOf()
        if (passwordUtf8 != null) {
            Arrays.fill(passwordUtf8, 0.toByte())
        }
        try {
            val dev32 = hexToBytesFixed(deviceIdHex, 32)
                ?: return ApsshExecOutcome(
                    ok = false,
                    returnCode = AP_INVALID_ARGUMENT,
                    errorReason = "Neplatné 64hex ID cílového zařízení."
                )
            val reqJson = JSONObject().apply {
                put("command", command)
                put("timeout_ms", timeoutMs.coerceAtLeast(0))
                put("connect_timeout_ms", 30_000)
                put("max_output_bytes", 262_144)
            }.toString().toByteArray(Charsets.UTF_8)

            val tuple = handleLock.read {
                if (handle == 0L) {
                    null
                } else {
                    ApsshJni.nativeDeviceExec(handle, dev32, reqJson, null, pwCopy)
                }
            } ?: return ApsshExecOutcome(
                ok = false,
                returnCode = AP_IO,
                errorReason = "Zařízení APSSH není otevřeno nebo selhalo JNI volání."
            )

            val rc = tuple.getOrNull(0)?.toString(Charsets.UTF_8)?.toIntOrNull() ?: AP_INTERNAL
            if (rc == AP_OK) {
                val resObj = tuple.getOrNull(1)?.toString(Charsets.UTF_8)?.let { raw ->
                    runCatching { JSONObject(raw) }.getOrNull()
                }
                val exitStatus = if (resObj != null && !resObj.isNull("exit_status")) {
                    resObj.optInt("exit_status")
                } else {
                    null
                }
                return ApsshExecOutcome(
                    ok = true,
                    returnCode = AP_OK,
                    exitStatus = exitStatus,
                    exitSignal = resObj?.optString("exit_signal").orEmpty(),
                    usedPassword = resObj?.optBoolean("used_password", false) ?: false,
                    hostKeyFingerprint = resObj?.optString("host_key_fingerprint").orEmpty(),
                    outputTruncated = resObj?.optBoolean("output_truncated", false) ?: false,
                    stdoutText = tuple.getOrNull(2)?.toString(Charsets.UTF_8).orEmpty(),
                    stderrText = tuple.getOrNull(3)?.toString(Charsets.UTF_8).orEmpty()
                )
            }

            val rawDetail = tuple.getOrNull(4)?.toString(Charsets.UTF_8).orEmpty()
            return mapExecFailure(rc, rawDetail)
        } finally {
            if (pwCopy != null) {
                Arrays.fill(pwCopy, 0.toByte())
            }
        }
    }

    override fun endRemoteAccess(deviceIdHex: String, timeoutMs: Int): Int = handleLock.read {
        if (handle == 0L) return AP_INVALID_ARGUMENT
        val dev32 = hexToBytesFixed(deviceIdHex, 32) ?: return AP_INVALID_ARGUMENT
        ApsshJni.nativeDeviceEndAccess(handle, dev32, timeoutMs)
    }

    override fun wipeHardwareKeysAndClose() {
        val toFree = handleLock.write {
            val cur = handle
            handle = 0L
            cur
        }
        if (toFree != 0L) {
            try {
                ApsshJni.nativeDeviceDisconnect(toFree)
                ApsshJni.nativeDeviceDeleteHardwareKeys(toFree)
            } catch (_: Throwable) {
            } finally {
                ApsshJni.nativeDeviceFree(toFree)
            }
        }
        keystoreKeys.deleteKeys()
    }

    override fun close() {
        val toFree = handleLock.write {
            val cur = handle
            handle = 0L
            cur
        }
        if (toFree != 0L) {
            try {
                ApsshJni.nativeDeviceDisconnect(toFree)
            } catch (_: Throwable) {
            } finally {
                ApsshJni.nativeDeviceFree(toFree)
            }
        }
    }

    override fun lastError(): String =
        ApsshJni.nativeLastError()?.toString(Charsets.UTF_8).orEmpty()

    override fun lastErrorJson(): String =
        ApsshJni.nativeLastErrorJson()?.toString(Charsets.UTF_8).orEmpty()

    private fun parseLastErrorCodeOrDefault(fallback: Int): Int {
        val raw = lastErrorJson()
        if (raw.isBlank()) return fallback
        return runCatching { JSONObject(raw).optInt("code", fallback) }.getOrDefault(fallback)
    }
}

/**
 * Bezpecny fallback adapter mimo Android runtime (pro JUnit testy bez nativni .so knihovny).
 * Neobsahuje ZADNA falesna produkcni/mock zarizeni — zacina v cistem neregistrovanem stavu.
 */
class FallbackApsshCoreAdapter : ApsshCorePort {

    override val isNativeBacked: Boolean = false

    private var started = false
    private var connected = false
    private var registration = "unregistered"
    private var pending = "none"
    private var deviceName = "Android (apssh)"
    private var primaryRelay = ""
    private var primaryPinHex = ""
    private var secondaryRelay = ""
    private var secondaryPinHex = ""
    private var directMode = "auto"
    private var safetyCodeHex = ""
    private var pairingCodeHex = ""
    private var simulatedServerPinHex: String? = null
    private var lastErr = ""

    private val selfDeviceIdHex = "aa".repeat(32)
    private val devices = ArrayList<ApsshAccountDevice>()
    private val pendingApprovals = ArrayList<ApsshPendingApproval>()

    fun simulateServerServiceKeyForTests(serverKeyHex: String) {
        simulatedServerPinHex = serverKeyHex.lowercase()
    }

    fun enqueuePendingApprovalForTests(approval: ApsshPendingApproval) {
        pendingApprovals.add(approval)
    }

    fun addAccountDeviceForTests(device: ApsshAccountDevice) {
        devices.removeAll { it.deviceIdHex == device.deviceIdHex }
        devices.add(device)
    }

    override fun apiVersion(): Int = 10400

    override fun isRemoteExecAvailable(): Boolean = true

    override fun openProfile(
        profileDir: String,
        deviceName: String,
        primaryRelay: String,
        primaryPinHex: String,
        secondaryRelay: String?,
        secondaryPinHex: String?
    ): Int = configureRelaysAndPins(
        deviceName = deviceName,
        primaryRelay = primaryRelay,
        primaryPinHex = primaryPinHex,
        secondaryRelay = secondaryRelay,
        secondaryPinHex = secondaryPinHex
    )

    override fun configureRelaysAndPins(
        deviceName: String,
        primaryRelay: String,
        primaryPinHex: String,
        secondaryRelay: String?,
        secondaryPinHex: String?,
        directMode: String
    ): Int {
        if (deviceName.isNotBlank()) this.deviceName = deviceName.trim()
        this.primaryRelay = primaryRelay.trim()
        this.primaryPinHex = primaryPinHex.trim().lowercase()
        this.secondaryRelay = secondaryRelay?.trim().orEmpty()
        this.secondaryPinHex = secondaryPinHex?.trim()?.lowercase().orEmpty()
        this.directMode = directMode
        return AP_OK
    }

    override fun connect(): Int {
        if (primaryRelay.isBlank() || primaryPinHex.length != 64) {
            lastErr = "Chybi primarni relay nebo 64hex X25519 pin"
            return AP_INVALID_ARGUMENT
        }
        val serverKey = simulatedServerPinHex
        if (serverKey != null && !serverKey.equals(primaryPinHex, ignoreCase = true)) {
            started = false
            connected = false
            lastErr = "pin_mismatch_mitm: service_key mismatch"
            return AP_VERIFICATION_FAILED
        }
        started = true
        connected = true
        lastErr = ""
        return AP_OK
    }

    override fun disconnect(): Int {
        started = false
        connected = false
        return AP_OK
    }

    override fun reconnectNow(): Int = connect()

    override fun statusJson(): String = JSONObject().apply {
        put("device_id", selfDeviceIdHex)
        put("key_store", "fallback_jvm_test")
        put(
            "settings",
            JSONObject().apply {
                put("name", deviceName)
                put("device_class", "phone")
                put("role", "client")
                put("relay", primaryRelay)
                put("realm", "apssh")
                put("direct", directMode)
            }
        )
        put("registration", registration)
        put("started", started)
        put("link", if (connected) "open" else "stopped")
        put("connected", connected)
        put("pending", pending)
        if (safetyCodeHex.isNotBlank()) {
            put("safety_code", safetyCodeHex)
            put("safety_code_display", safetyCodeHex.chunked(4).joinToString(" "))
        }
        if (pairingCodeHex.isNotBlank()) {
            put("pairing_code", pairingCodeHex)
            put("pairing_code_display", pairingCodeHex.chunked(4).joinToString(" "))
        }
    }.toString()

    override fun waitEventsJson(timeoutMs: Int): String = "[]"

    override fun registerAccount(email: String): Int {
        if (!connected) {
            lastErr = "Spojeni k relay neni otevrene"
            return AP_IO
        }
        if (email.isBlank()) return AP_INVALID_ARGUMENT
        pending = "registration_waiting_code"
        return AP_OK
    }

    override fun completeRegistration(totpCodeUtf8: ByteArray): Int {
        val codeStr = String(totpCodeUtf8, Charsets.UTF_8).trim()
        Arrays.fill(totpCodeUtf8, 0.toByte())
        if (codeStr.length != 6 || codeStr.any { !it.isDigit() }) {
            lastErr = "bad_code"
            return AP_VERIFICATION_FAILED
        }
        registration = "registered"
        pending = "none"
        safetyCodeHex = "ab".repeat(32)
        if (devices.none { it.deviceIdHex == selfDeviceIdHex }) {
            devices.add(
                0,
                ApsshAccountDevice(
                    deviceIdHex = selfDeviceIdHex,
                    name = deviceName,
                    deviceClass = "phone",
                    isThisDevice = true,
                    online = true
                )
            )
        }
        return AP_OK
    }

    override fun cancelRegistration(): Int {
        pending = "none"
        return AP_OK
    }

    override fun pairStart(email: String): Int {
        if (!connected) {
            lastErr = "Spojeni k relay neni otevrene"
            return AP_IO
        }
        if (email.isBlank()) return AP_INVALID_ARGUMENT
        pending = "device_add_waiting_code"
        return AP_OK
    }

    override fun pairConfirmTotp(totpCodeUtf8: ByteArray): Int {
        val codeStr = String(totpCodeUtf8, Charsets.UTF_8).trim()
        Arrays.fill(totpCodeUtf8, 0.toByte())
        if (codeStr.length != 6 || codeStr.any { !it.isDigit() }) {
            lastErr = "bad_code"
            return AP_VERIFICATION_FAILED
        }
        pairingCodeHex = "cd".repeat(32)
        pending = "device_add_waiting_pairing"
        return AP_OK
    }

    override fun pairConfirmCode(): Int {
        if (pending != "device_add_waiting_pairing") return AP_INVALID_ARGUMENT
        pending = "device_add_waiting_approval"
        registration = "registered"
        safetyCodeHex = "ef".repeat(32)
        pending = "none"
        if (devices.none { it.deviceIdHex == selfDeviceIdHex }) {
            devices.add(
                0,
                ApsshAccountDevice(
                    deviceIdHex = selfDeviceIdHex,
                    name = deviceName,
                    deviceClass = "phone",
                    isThisDevice = true,
                    online = true
                )
            )
        }
        return AP_OK
    }

    override fun pairWaitJson(timeoutMs: Int): String = "[]"

    override fun pairDiscard(): Int {
        pending = "none"
        pairingCodeHex = ""
        return AP_OK
    }

    override fun pendingRequestsJson(): String {
        val arr = JSONArray()
        pendingApprovals.forEach { req ->
            arr.put(
                JSONObject().apply {
                    put("pairing_id", req.pairingIdHex)
                    put("device_name", req.deviceName)
                    put("device_class", req.deviceClass)
                    put("new_device_id", req.newDeviceIdHex)
                    put("client_address", req.clientAddress)
                    put("pairing_code", req.pairingCodeHex)
                    put("pairing_code_display", req.pairingCodeDisplay)
                }
            )
        }
        return arr.toString()
    }

    override fun approveDevice(pairingIdHex: String): Int {
        val idx = pendingApprovals.indexOfFirst { it.pairingIdHex.equals(pairingIdHex, ignoreCase = true) }
        if (idx < 0) return AP_NOT_FOUND
        val approved = pendingApprovals.removeAt(idx)
        devices.add(
            ApsshAccountDevice(
                deviceIdHex = approved.newDeviceIdHex,
                name = approved.deviceName,
                deviceClass = approved.deviceClass,
                isThisDevice = false,
                online = true,
                recentAddress = approved.clientAddress
            )
        )
        return AP_OK
    }

    override fun rejectDevice(pairingIdHex: String): Int {
        val removed = pendingApprovals.removeAll { it.pairingIdHex.equals(pairingIdHex, ignoreCase = true) }
        return if (removed) AP_OK else AP_NOT_FOUND
    }

    override fun devicesJson(): String {
        val arr = JSONArray()
        devices.forEach { dev ->
            arr.put(
                JSONObject().apply {
                    put("device_id", dev.deviceIdHex)
                    put("name", dev.name)
                    put("device_class", dev.deviceClass)
                    put("this_device", dev.isThisDevice)
                    put("status_known", dev.statusKnown)
                    put("online", dev.online)
                    if (dev.recentAddress.isNotBlank()) {
                        put(
                            "recent_addresses",
                            JSONArray().put(JSONObject().put("address", dev.recentAddress))
                        )
                    }
                }
            )
        }
        return arr.toString()
    }

    override fun revokeDevice(deviceIdHex: String): Int {
        val target = devices.find { it.deviceIdHex.equals(deviceIdHex, ignoreCase = true) }
            ?: return AP_NOT_FOUND
        if (target.isThisDevice) return AP_INVALID_ARGUMENT
        devices.remove(target)
        return AP_OK
    }

    override fun renameDevice(deviceIdHex: String, newName: String): Int {
        val idx = devices.indexOfFirst { it.deviceIdHex.equals(deviceIdHex, ignoreCase = true) }
        if (idx < 0) return AP_NOT_FOUND
        devices[idx] = devices[idx].copy(name = newName.trim())
        return AP_OK
    }

    override fun execRemoteCommand(
        deviceIdHex: String,
        command: String,
        passwordUtf8: ByteArray?,
        timeoutMs: Int
    ): ApsshExecOutcome {
        val hadPassword = passwordUtf8 != null && passwordUtf8.isNotEmpty()
        if (passwordUtf8 != null) {
            // Okamzite vynulovani vstupniho pole hesla!
            Arrays.fill(passwordUtf8, 0.toByte())
        }
        val target = devices.find { it.deviceIdHex.equals(deviceIdHex, ignoreCase = true) }
            ?: return ApsshExecOutcome(
                ok = false,
                returnCode = AP_NOT_FOUND,
                errorReason = "Cílové zařízení není v seznamu účtu nebo je offline."
            )
        if (!hadPassword) {
            return ApsshExecOutcome(
                ok = false,
                returnCode = AP_VERIFICATION_FAILED,
                errorReason = "Cílové zařízení vyžaduje přístupové heslo účtu OS.",
                requiresPassword = true
            )
        }
        return ApsshExecOutcome(
            ok = true,
            returnCode = AP_OK,
            exitStatus = 0,
            usedPassword = true,
            hostKeyFingerprint = "SHA256:${target.deviceIdHex.take(32)}",
            stdoutText = "[${target.name}] $command\nok\n"
        )
    }

    override fun endRemoteAccess(deviceIdHex: String, timeoutMs: Int): Int = AP_OK

    override fun wipeHardwareKeysAndClose() {
        close()
        devices.clear()
        pendingApprovals.clear()
        registration = "unregistered"
    }

    override fun close() {
        started = false
        connected = false
    }

    override fun lastError(): String = lastErr

    override fun lastErrorJson(): String =
        if (lastErr.isBlank()) "" else JSONObject().put("detail", lastErr).toString()
}

data class ApsshUiState(
    val isNativeCore: Boolean = false,
    val isRemoteExecAvailable: Boolean = true,
    val isBusy: Boolean = false,
    val selfDeviceIdHex: String = "",
    val keyStoreName: String = "",
    val deviceName: String = "Android (apssh)",
    val primaryRelay: String = "",
    val primaryPinHex: String = "",
    val secondaryRelay: String = "",
    val secondaryPinHex: String = "",
    val directMode: String = "auto",
    val linkPhase: String = "stopped", // connecting | open | waiting | stopped
    val isConnected: Boolean = false,
    val registrationState: String = "unregistered", // unregistered | registered | lost
    val pendingOperation: String = "none",
    val safetyCodeDisplay: String = "",
    val pairingCodeDisplay: String = "",
    val pinMismatchMitmMessage: String? = null,
    val keystoreFailureMessage: String? = null,
    val isOffline: Boolean = false,
    val offlineDetail: String = "",
    val secondaryFailoverActive: Boolean = false,
    val devices: List<ApsshAccountDevice> = emptyList(),
    val pendingApprovals: List<ApsshPendingApproval> = emptyList(),
    val routes: List<ApsshRoutePathEntry> = emptyList(),
    val selectedExecDeviceIdHex: String = "",
    val lastExecOutcome: ApsshExecOutcome? = null,
    val eventLog: List<String> = emptyList(),
    val statusBannerMessage: String? = null
)

class ApsshController(
    private val corePort: ApsshCorePort,
    private val profileDirPath: String,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO
) {
    private val _state = MutableStateFlow(
        ApsshUiState(
            isNativeCore = corePort.isNativeBacked,
            isRemoteExecAvailable = corePort.isRemoteExecAvailable()
        )
    )
    val state: StateFlow<ApsshUiState> = _state.asStateFlow()

    private val scope = CoroutineScope(SupervisorJob() + ioDispatcher)
    private var pumpJob: Job? = null

    fun initializeProfile() {
        scope.launch {
            try {
                val cur = _state.value
                val rc = corePort.openProfile(
                    profileDir = profileDirPath,
                    deviceName = cur.deviceName,
                    primaryRelay = cur.primaryRelay,
                    primaryPinHex = cur.primaryPinHex,
                    secondaryRelay = cur.secondaryRelay.ifBlank { null },
                    secondaryPinHex = cur.secondaryPinHex.ifBlank { null }
                )
                if (rc == AP_OK) {
                    refreshFromCoreLocked()
                    startEventPumpIfNeeded()
                } else {
                    handleCoreError("openProfile", rc, corePort.lastError())
                }
            } catch (e: SecurityException) {
                _state.update {
                    it.copy(
                        keystoreFailureMessage = e.message
                            ?: "Fail-closed: Android Keystore P-256 není hardwarově chráněn."
                    )
                }
            } catch (e: Throwable) {
                _state.update { it.copy(statusBannerMessage = e.message) }
            }
        }
    }

    private fun startEventPumpIfNeeded() {
        if (!corePort.isNativeBacked || pumpJob?.isActive == true) return
        pumpJob = scope.launch {
            while (isActive) {
                val rawEvents = corePort.waitEventsJson(500)
                if (!rawEvents.isNullOrBlank() && rawEvents != "[]") {
                    processEventsJsonLocked(rawEvents)
                    refreshFromCoreLocked()
                }
                delay(50L)
            }
        }
    }

    private fun processEventsJsonLocked(eventsJson: String) {
        try {
            val arr = JSONArray(eventsJson)
            for (i in 0 until arr.length()) {
                val ev = arr.optJSONObject(i) ?: continue
                val evName = ev.optString("event")
                appendLogLine(evName)
                when (evName) {
                    "connection_changed" -> {
                        val closeReason = ev.optString("close_reason")
                        val detail = ev.optString("detail")
                        if (closeReason.contains("verification", ignoreCase = true) ||
                            detail.contains("service_key", ignoreCase = true) ||
                            detail.contains("pin", ignoreCase = true)
                        ) {
                            raisePinMismatchMitm(detail.ifBlank { closeReason })
                        }
                    }
                    "operation_failed" -> {
                        val op = ev.optString("operation")
                        val err = ev.optString("error")
                        _state.update {
                            it.copy(statusBannerMessage = "Operace '$op' selhala: $err")
                        }
                    }
                    "account_lost" -> {
                        _state.update {
                            it.copy(
                                registrationState = "lost",
                                statusBannerMessage = "Relay toto zařízení v účtu nezná (odvoláno nebo účet založen znovu)."
                            )
                        }
                    }
                }
            }
        } catch (_: Exception) {
        }
    }

    private fun appendLogLine(line: String) {
        if (line.isBlank()) return
        _state.update { cur ->
            val updated = (cur.eventLog + line).takeLast(60)
            cur.copy(eventLog = updated)
        }
    }

    private fun raisePinMismatchMitm(detail: String) {
        val host = _state.value.primaryRelay.ifBlank { "relay" }
        _state.update {
            it.copy(
                isConnected = false,
                linkPhase = "stopped",
                pinMismatchMitmMessage = "X25519 service_key serveru $host neodpovídá připnutému pinu (pin_mismatch_mitm: $detail). Spojení nebylo otevřeno."
            )
        }
    }

    private fun handleCoreError(operation: String, rc: Int, detail: String) {
        if (rc == AP_VERIFICATION_FAILED &&
            (operation == "connect" ||
                detail.contains("service_key", ignoreCase = true) ||
                detail.contains("pin_mismatch", ignoreCase = true) ||
                detail.contains("pin", ignoreCase = true))
        ) {
            raisePinMismatchMitm(detail.ifBlank { "AP_VERIFICATION_FAILED" })
            return
        }
        if (rc == AP_IO || rc == AP_TIMEOUT) {
            _state.update {
                it.copy(
                    isOffline = true,
                    offlineDetail = detail.ifBlank { "Spojení k relay není dostupné ($operation)." }
                )
            }
            return
        }
        _state.update {
            it.copy(
                statusBannerMessage = detail.ifBlank { "Chyba operace $operation (kód $rc)" }
            )
        }
    }

    fun configureAndConnect(
        deviceName: String,
        primaryRelay: String,
        primaryPinHex: String,
        secondaryRelay: String,
        secondaryPinHex: String,
        directMode: String = "auto"
    ) {
        _state.update {
            it.copy(
                isBusy = true,
                deviceName = deviceName.trim().ifBlank { "Android (apssh)" },
                primaryRelay = primaryRelay.trim(),
                primaryPinHex = primaryPinHex.trim().lowercase(),
                secondaryRelay = secondaryRelay.trim(),
                secondaryPinHex = secondaryPinHex.trim().lowercase(),
                directMode = directMode,
                pinMismatchMitmMessage = null,
                isOffline = false,
                offlineDetail = ""
            )
        }
        scope.launch {
            try {
                corePort.disconnect()
                val cfgRc = corePort.configureRelaysAndPins(
                    deviceName = deviceName,
                    primaryRelay = primaryRelay,
                    primaryPinHex = primaryPinHex,
                    secondaryRelay = secondaryRelay.ifBlank { null },
                    secondaryPinHex = secondaryPinHex.ifBlank { null },
                    directMode = directMode
                )
                if (cfgRc != AP_OK) {
                    handleCoreError("configure", cfgRc, corePort.lastError())
                    return@launch
                }
                val connRc = corePort.connect()
                if (connRc != AP_OK) {
                    handleCoreError("connect", connRc, corePort.lastError())
                } else {
                    refreshFromCoreLocked()
                    startEventPumpIfNeeded()
                }
            } catch (e: SecurityException) {
                _state.update { it.copy(keystoreFailureMessage = e.message) }
            } finally {
                _state.update { it.copy(isBusy = false) }
            }
        }
    }

    fun disconnectRelay() {
        scope.launch {
            corePort.disconnect()
            refreshFromCoreLocked()
        }
    }

    fun onNetworkChanged() {
        scope.launch {
            corePort.reconnectNow()
            refreshFromCoreLocked()
        }
    }

    // ---- R1 Registrace uctu ----

    fun startRegistration(email: String) {
        _state.update { it.copy(isBusy = true, statusBannerMessage = null) }
        scope.launch {
            try {
                val rc = corePort.registerAccount(email)
                if (rc != AP_OK) {
                    handleCoreError("register", rc, corePort.lastError())
                }
                refreshFromCoreLocked()
            } finally {
                _state.update { it.copy(isBusy = false) }
            }
        }
    }

    fun completeRegistration(totpCodeBytes: ByteArray) {
        val copy = totpCodeBytes.copyOf()
        Arrays.fill(totpCodeBytes, 0.toByte())
        _state.update { it.copy(isBusy = true, statusBannerMessage = null) }
        scope.launch {
            try {
                val rc = corePort.completeRegistration(copy)
                if (rc != AP_OK) {
                    handleCoreError("completeRegistration", rc, corePort.lastError())
                } else {
                    _state.update { it.copy(statusBannerMessage = "Účet R1 byl úspěšně zaregistrován.") }
                }
                refreshFromCoreLocked()
            } finally {
                Arrays.fill(copy, 0.toByte())
                _state.update { it.copy(isBusy = false) }
            }
        }
    }

    fun cancelRegistration() {
        scope.launch {
            corePort.cancelRegistration()
            refreshFromCoreLocked()
        }
    }

    // ---- R2 Parovani tohoto telefonu ----

    fun startPairing(email: String) {
        _state.update { it.copy(isBusy = true, statusBannerMessage = null) }
        scope.launch {
            try {
                val rc = corePort.pairStart(email)
                if (rc != AP_OK) {
                    handleCoreError("pairStart", rc, corePort.lastError())
                }
                refreshFromCoreLocked()
            } finally {
                _state.update { it.copy(isBusy = false) }
            }
        }
    }

    fun confirmPairingTotp(totpCodeBytes: ByteArray) {
        val copy = totpCodeBytes.copyOf()
        Arrays.fill(totpCodeBytes, 0.toByte())
        _state.update { it.copy(isBusy = true, statusBannerMessage = null) }
        scope.launch {
            try {
                val rc = corePort.pairConfirmTotp(copy)
                if (rc != AP_OK) {
                    handleCoreError("pairConfirmTotp", rc, corePort.lastError())
                } else {
                    corePort.pairWaitJson(400)
                }
                refreshFromCoreLocked()
            } finally {
                Arrays.fill(copy, 0.toByte())
                _state.update { it.copy(isBusy = false) }
            }
        }
    }

    fun confirmPairingCode() {
        _state.update { it.copy(isBusy = true, statusBannerMessage = null) }
        scope.launch {
            try {
                val rc = corePort.pairConfirmCode()
                if (rc != AP_OK) {
                    handleCoreError("pairConfirmCode", rc, corePort.lastError())
                } else {
                    corePort.pairWaitJson(400)
                }
                refreshFromCoreLocked()
            } finally {
                _state.update { it.copy(isBusy = false) }
            }
        }
    }

    fun discardPairing() {
        scope.launch {
            corePort.pairDiscard()
            refreshFromCoreLocked()
        }
    }

    // ---- R2 Schvalovani ciziho zarizeni ----

    fun approvePendingDevice(pairingIdHex: String) {
        _state.update { it.copy(isBusy = true, statusBannerMessage = null) }
        scope.launch {
            try {
                val rc = corePort.approveDevice(pairingIdHex)
                if (rc != AP_OK) {
                    handleCoreError("approveDevice", rc, corePort.lastError())
                } else {
                    _state.update { it.copy(statusBannerMessage = "Nové zařízení bylo schváleno do účtu.") }
                }
                refreshFromCoreLocked()
            } finally {
                _state.update { it.copy(isBusy = false) }
            }
        }
    }

    fun rejectPendingDevice(pairingIdHex: String) {
        _state.update { it.copy(isBusy = true, statusBannerMessage = null) }
        scope.launch {
            try {
                val rc = corePort.rejectDevice(pairingIdHex)
                if (rc != AP_OK) {
                    handleCoreError("rejectDevice", rc, corePort.lastError())
                } else {
                    _state.update { it.copy(statusBannerMessage = "Žádost o přidání zařízení byla zamítnuta.") }
                }
                refreshFromCoreLocked()
            } finally {
                _state.update { it.copy(isBusy = false) }
            }
        }
    }

    // ---- Okamzite odvolani zarizeni ----

    fun revokeDevice(deviceIdHex: String) {
        _state.update { it.copy(isBusy = true, statusBannerMessage = null) }
        scope.launch {
            try {
                val rc = corePort.revokeDevice(deviceIdHex)
                if (rc != AP_OK) {
                    handleCoreError("revokeDevice", rc, corePort.lastError())
                } else {
                    _state.update { it.copy(statusBannerMessage = "Zařízení bylo okamžitě odvoláno ze seznamu účtu.") }
                }
                refreshFromCoreLocked()
            } finally {
                _state.update { it.copy(isBusy = false) }
            }
        }
    }

    fun selectExecDevice(deviceIdHex: String) {
        _state.update { it.copy(selectedExecDeviceIdHex = deviceIdHex) }
    }

    // ---- Vzdaleny SSH exec a ukonceni opravneni ----

    fun runRemoteCommand(deviceIdHex: String, command: String, passwordUtf8: ByteArray?) {
        val pwCopy = passwordUtf8?.takeIf { it.isNotEmpty() }?.copyOf()
        if (passwordUtf8 != null) {
            Arrays.fill(passwordUtf8, 0.toByte())
        }
        val trimmedCmd = command.trim()
        if (trimmedCmd.isEmpty()) {
            if (pwCopy != null) Arrays.fill(pwCopy, 0.toByte())
            return
        }
        _state.update { it.copy(isBusy = true, statusBannerMessage = null) }
        scope.launch {
            try {
                val outcome = corePort.execRemoteCommand(
                    deviceIdHex = deviceIdHex,
                    command = trimmedCmd,
                    passwordUtf8 = pwCopy
                )
                if (outcome.hostKeyMismatchMitm) {
                    raisePinMismatchMitm("SSH host_key_mismatch na cílovém zařízení")
                }
                _state.update {
                    it.copy(
                        selectedExecDeviceIdHex = deviceIdHex,
                        lastExecOutcome = outcome
                    )
                }
            } finally {
                if (pwCopy != null) {
                    Arrays.fill(pwCopy, 0.toByte())
                }
                _state.update { it.copy(isBusy = false) }
            }
        }
    }

    fun endRemoteAccess(deviceIdHex: String) {
        _state.update { it.copy(isBusy = true) }
        scope.launch {
            try {
                val rc = corePort.endRemoteAccess(deviceIdHex)
                if (rc == AP_OK) {
                    _state.update {
                        it.copy(statusBannerMessage = "Oprávnění tohoto telefonu na cílovém počítači bylo ukončeno.")
                    }
                } else {
                    handleCoreError("endAccess", rc, corePort.lastError())
                }
            } finally {
                _state.update { it.copy(isBusy = false) }
            }
        }
    }

    fun clearStatusBanner() {
        _state.update { it.copy(statusBannerMessage = null) }
    }

    fun clearKeystoreBanner() {
        _state.update { it.copy(keystoreFailureMessage = null) }
    }

    fun refreshNow() {
        scope.launch { refreshFromCoreLocked() }
    }

    private fun refreshFromCoreLocked() {
        val statusRaw = corePort.statusJson()
        var currentRelay = _state.value.primaryRelay
        var currentPin = _state.value.primaryPinHex
        var currentDirect = _state.value.directMode

        if (!statusRaw.isNullOrBlank()) {
            runCatching {
                val st = JSONObject(statusRaw)
                val settings = st.optJSONObject("settings")
                val relayFromCore = settings?.optString("relay").orEmpty()
                val directFromCore = settings?.optString("direct").orEmpty()
                val nameFromCore = settings?.optString("name").orEmpty()
                val pinObj = st.optJSONObject("service_pin")
                val pinKey = pinObj?.optString("service_key").orEmpty()

                if (relayFromCore.isNotBlank()) currentRelay = relayFromCore
                if (pinKey.isNotBlank()) currentPin = pinKey
                if (directFromCore.isNotBlank()) currentDirect = directFromCore

                val safetyDisp = st.optString("safety_code_display")
                    .ifBlank { st.optString("safety_code").chunked(4).joinToString(" ") }
                val pairingDisp = st.optString("pairing_code_display")
                    .ifBlank { st.optString("pairing_code").chunked(4).joinToString(" ") }

                _state.update { cur ->
                    cur.copy(
                        selfDeviceIdHex = st.optString("device_id", cur.selfDeviceIdHex),
                        keyStoreName = st.optString("key_store", cur.keyStoreName),
                        deviceName = nameFromCore.ifBlank { cur.deviceName },
                        primaryRelay = currentRelay,
                        primaryPinHex = currentPin.ifBlank { cur.primaryPinHex },
                        directMode = currentDirect.ifBlank { cur.directMode },
                        linkPhase = st.optString("link", "stopped"),
                        isConnected = st.optBoolean("connected", false),
                        registrationState = st.optString("registration", cur.registrationState),
                        pendingOperation = st.optString("pending", "none"),
                        safetyCodeDisplay = safetyDisp,
                        pairingCodeDisplay = pairingDisp,
                        isOffline = if (st.optBoolean("connected", false)) false else cur.isOffline
                    )
                }
            }
        }

        val parsedDevices = ArrayList<ApsshAccountDevice>()
        corePort.devicesJson()?.let { raw ->
            runCatching {
                val arr = JSONArray(raw)
                for (i in 0 until arr.length()) {
                    val o = arr.optJSONObject(i) ?: continue
                    val info = o.optJSONObject("device_info")
                    val recAddrs = o.optJSONArray("recent_addresses")
                    val latestAddr = recAddrs?.optJSONObject(0)?.optString("address").orEmpty()
                    parsedDevices.add(
                        ApsshAccountDevice(
                            deviceIdHex = o.optString("device_id"),
                            name = o.optString("name").ifBlank { "Zařízení" },
                            deviceClass = o.optString("device_class", "computer"),
                            isThisDevice = o.optBoolean("this_device", false),
                            online = o.optBoolean("online", false),
                            statusKnown = o.optBoolean("status_known", false),
                            osVersion = info?.optString("os_version").orEmpty(),
                            recentAddress = latestAddr
                        )
                    )
                }
            }
        }

        val parsedPending = ArrayList<ApsshPendingApproval>()
        corePort.pendingRequestsJson()?.let { raw ->
            runCatching {
                val arr = JSONArray(raw)
                for (i in 0 until arr.length()) {
                    val o = arr.optJSONObject(i) ?: continue
                    parsedPending.add(
                        ApsshPendingApproval(
                            pairingIdHex = o.optString("pairing_id"),
                            deviceName = o.optString("device_name", "Nové zařízení"),
                            deviceClass = o.optString("device_class", "computer"),
                            newDeviceIdHex = o.optString("new_device_id"),
                            clientAddress = o.optString("client_address"),
                            pairingCodeHex = o.optString("pairing_code"),
                            pairingCodeDisplay = o.optString("pairing_code_display")
                        )
                    )
                }
            }
        }

        val routes = parsedDevices
            .filterNot { it.isThisDevice }
            .map { dev ->
                val directActive = currentDirect == "auto" && dev.online && dev.recentAddress.isNotBlank()
                val activeRelayHost = if (_state.value.secondaryFailoverActive && _state.value.secondaryRelay.isNotBlank()) {
                    _state.value.secondaryRelay
                } else {
                    currentRelay.ifBlank { "relay.example.test:443" }
                }
                ApsshRoutePathEntry(
                    deviceIdHex = dev.deviceIdHex,
                    deviceName = dev.name,
                    online = dev.online,
                    transportModeLabel = when {
                        !dev.online -> "Offline (čeká na spojení)"
                        directActive -> "Přímá cesta UDP + KCP (záložní Relay)"
                        else -> "Přes Relay (Noise NK + E2EE ap/1)"
                    },
                    relayLabel = activeRelayHost,
                    pinnedKeyShortHex = currentPin.take(16).ifBlank { "nepřipnuto" },
                    endpointDetail = dev.recentAddress.ifBlank { activeRelayHost }
                )
            }

        _state.update { cur ->
            val firstRemoteId = parsedDevices.firstOrNull { !it.isThisDevice }?.deviceIdHex.orEmpty()
            val selectedId = if (cur.selectedExecDeviceIdHex.isNotBlank() &&
                parsedDevices.any { it.deviceIdHex == cur.selectedExecDeviceIdHex }
            ) {
                cur.selectedExecDeviceIdHex
            } else {
                firstRemoteId
            }
            cur.copy(
                devices = parsedDevices,
                pendingApprovals = parsedPending,
                routes = routes,
                selectedExecDeviceIdHex = selectedId
            )
        }
    }

    fun close() {
        pumpJob?.cancel()
        scope.cancel()
        corePort.close()
    }
}

internal const val AP_OK = 0
internal const val AP_INVALID_ARGUMENT = 1
internal const val AP_NOT_FOUND = 2
internal const val AP_IO = 3
internal const val AP_UNSUPPORTED = 5
internal const val AP_BUSY = 6
internal const val AP_TIMEOUT = 8
internal const val AP_DEVICE = 9
internal const val AP_INTERNAL = 10
internal const val AP_VERIFICATION_FAILED = 11

internal fun hexToBytesFixed(hex: String, expectedByteLen: Int): ByteArray? {
    val clean = hex.trim()
    if (clean.length != expectedByteLen * 2) return null
    val out = ByteArray(expectedByteLen)
    for (i in 0 until expectedByteLen) {
        val hi = Character.digit(clean[i * 2], 16)
        val lo = Character.digit(clean[i * 2 + 1], 16)
        if (hi < 0 || lo < 0) return null
        out[i] = ((hi shl 4) or lo).toByte()
    }
    return out
}

internal fun mapExecFailure(rc: Int, rawError: String): ApsshExecOutcome {
    val trimmed = rawError.trim()
    return when {
        trimmed.endsWith("password_required") -> ApsshExecOutcome(
            ok = false,
            returnCode = rc,
            errorReason = "Cílový počítač vyžaduje přístupové heslo účtu OS.",
            requiresPassword = true
        )
        trimmed.endsWith("bad_password") -> ApsshExecOutcome(
            ok = false,
            returnCode = rc,
            errorReason = "Nesprávné heslo. Po 3 chybných pokusech cíl zablokuje toto zařízení na 15 minut.",
            requiresPassword = true
        )
        trimmed.endsWith("policy_denied") -> ApsshExecOutcome(
            ok = false,
            returnCode = rc,
            errorReason = "Vzdálené příkazy jsou na cílovém počítači zakázány (allow_exec = false)."
        )
        trimmed.endsWith("verifier_unavailable") -> ApsshExecOutcome(
            ok = false,
            returnCode = rc,
            errorReason = "Cílový počítač nemá dostupné ověření hesla účtu OS."
        )
        trimmed.endsWith("host_key_mismatch") -> ApsshExecOutcome(
            ok = false,
            returnCode = rc,
            errorReason = "Klíč hostitele SSH neodpovídá ověřené E2EE relaci — spojení bylo okamžitě ukončeno!",
            hostKeyMismatchMitm = true
        )
        trimmed.contains("blocked:") -> {
            val sec = trimmed.substringAfter("blocked:").filter(Char::isDigit).toIntOrNull() ?: 900
            val mins = ((sec + 59) / 60).coerceAtLeast(1)
            ApsshExecOutcome(
                ok = false,
                returnCode = rc,
                errorReason = "Příliš mnoho chybných hesel — cílový počítač blokuje toto zařízení ještě přibližně $mins min."
            )
        }
        rc == AP_NOT_FOUND -> ApsshExecOutcome(
            ok = false,
            returnCode = rc,
            errorReason = "Cílové zařízení je offline nebo není v seznamu zařízení účtu."
        )
        rc == AP_TIMEOUT -> ApsshExecOutcome(
            ok = false,
            returnCode = rc,
            errorReason = "Vypršel časový limit spojení nebo provádění příkazu."
        )
        else -> ApsshExecOutcome(
            ok = false,
            returnCode = rc,
            errorReason = trimmed.ifBlank { "Vzdálený příkaz selhal (kód $rc)." }
        )
    }
}
