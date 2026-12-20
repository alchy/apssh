// @component apchat_totp_c
// @purpose   JNI most pro fyzicky izolovany proces :totp Android klienta APChat (libapchat_totp_jni.so) s HW KeyPortem.
// @depends   ap_c
// @thread    any
//
// Linkuje VYHRADNE libapchat_totp.so — nikdy nesmi linkovat libapchat_v2.so ani sitovou vrstvu!

#define __STDC_WANT_LIB_EXT1__ 1

#include <apchat/totp/totp_c.h>
#include <jni.h>

#ifdef __linux__
#  include <sys/prctl.h>
#endif

#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <string>
#include <vector>

namespace {

// Explicitni bezpecne nulovani citlivych bufferu (PIN, otpauth:// URI, rozbalene klice, docasne kopie).
void secureZeroMem(void* ptr, size_t len) noexcept {
    if (ptr == nullptr || len == 0) {
        return;
    }
#if defined(__STDC_LIB_EXT1__) || defined(__APPLE__)
    (void)memset_s(ptr, len, 0, len);
#else
    volatile unsigned char* p = static_cast<volatile unsigned char*>(ptr);
    while (len-- > 0) {
        *p++ = 0;
    }
    asm volatile("" ::: "memory");
#endif
}

void wipeJavaByteArray(JNIEnv* env, jbyteArray array) noexcept {
    if (env == nullptr || array == nullptr) {
        return;
    }
    const jsize len = env->GetArrayLength(array);
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        return;
    }
    if (len > 0) {
        std::vector<jbyte> zeros(static_cast<size_t>(len), 0);
        env->SetByteArrayRegion(array, 0, len, zeros.data());
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
        }
    }
}

struct JniThreadEnv {
    JavaVM* vm = nullptr;
    JNIEnv* env = nullptr;
    bool didAttach = false;

    explicit JniThreadEnv(JavaVM* javaVm) noexcept : vm(javaVm) {
        if (vm == nullptr) {
            return;
        }
        const jint status = vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6);
        if (status == JNI_EDETACHED) {
#if defined(__ANDROID__)
            if (vm->AttachCurrentThread(&env, nullptr) == JNI_OK) {
                didAttach = true;
            } else {
                env = nullptr;
            }
#else
            if (vm->AttachCurrentThread(reinterpret_cast<void**>(&env), nullptr) == JNI_OK) {
                didAttach = true;
            } else {
                env = nullptr;
            }
#endif
        } else if (status != JNI_OK) {
            env = nullptr;
        }
    }

    ~JniThreadEnv() {
        if (didAttach && vm != nullptr) {
            vm->DetachCurrentThread();
        }
    }

    JniThreadEnv(const JniThreadEnv&) = delete;
    JniThreadEnv& operator=(const JniThreadEnv&) = delete;
};

// RAII obal nad ap_buffer zajistujici 100% uvolneni pres apchat_totp_buffer_free na vsech vetvich.
struct ScopedTotpBuffer {
    ap_buffer buf{nullptr, 0};

    ScopedTotpBuffer() = default;
    ~ScopedTotpBuffer() { reset(); }

    ScopedTotpBuffer(const ScopedTotpBuffer&) = delete;
    ScopedTotpBuffer& operator=(const ScopedTotpBuffer&) = delete;

    void reset() noexcept {
        if (buf.data != nullptr || buf.size != 0) {
            apchat_totp_buffer_free(&buf);
            buf.data = nullptr;
            buf.size = 0;
        }
    }

    // Vraci UTF-8 / binarni bajty jako jbyteArray (bez NewStringUTF) s INT32_MAX guardem.
    jbyteArray toJavaByteArray(JNIEnv* env) const {
        if (buf.data == nullptr && buf.size == 0) {
            jbyteArray empty = env->NewByteArray(0);
            if (env->ExceptionCheck()) {
                env->ExceptionClear();
                return nullptr;
            }
            return empty;
        }
        if (buf.size > static_cast<size_t>(std::numeric_limits<jsize>::max())) {
            return nullptr;
        }
        const jsize len = static_cast<jsize>(buf.size);
        jbyteArray out = env->NewByteArray(len);
        if (out == nullptr || env->ExceptionCheck()) {
            if (env->ExceptionCheck()) {
                env->ExceptionClear();
            }
            return nullptr;
        }
        if (len > 0) {
            env->SetByteArrayRegion(out, 0, len, reinterpret_cast<const jbyte*>(buf.data));
            if (env->ExceptionCheck()) {
                env->ExceptionClear();
                env->DeleteLocalRef(out);
                return nullptr;
            }
        }
        return out;
    }
};

// Bezpecna kopie citliveho jbyteArray (PIN nebo otpauth:// URI) s okamzitym vynulovanim
// jak nativni kopie, tak puvodniho Java byte[] pole.
struct ScopedSecretBytes {
    std::vector<char> data;
    bool ok = true;

    ScopedSecretBytes(JNIEnv* env, jbyteArray array) {
        if (array == nullptr) {
            return;
        }
        const jsize len = env->GetArrayLength(array);
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
            ok = false;
            return;
        }
        if (len <= 0) {
            return;
        }
        data.resize(static_cast<size_t>(len));
        env->GetByteArrayRegion(array, 0, len, reinterpret_cast<jbyte*>(data.data()));
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
            secureZeroMem(data.data(), data.size());
            data.clear();
            ok = false;
            return;
        }
        wipeJavaByteArray(env, array);
    }

    ~ScopedSecretBytes() {
        if (!data.empty()) {
            secureZeroMem(data.data(), data.size());
        }
    }

    const char* ptr() const noexcept { return data.empty() ? nullptr : data.data(); }
    size_t size() const noexcept { return data.size(); }
};

struct ScopedUtfChars {
    JNIEnv* env = nullptr;
    jstring jstr = nullptr;
    const char* chars = nullptr;
    bool ok = true;

    ScopedUtfChars(JNIEnv* e, jstring s) : env(e), jstr(s) {
        if (s != nullptr) {
            chars = e->GetStringUTFChars(s, nullptr);
            if (e->ExceptionCheck() || chars == nullptr) {
                if (e->ExceptionCheck()) {
                    e->ExceptionClear();
                }
                ok = false;
                chars = nullptr;
            }
        }
    }

    ~ScopedUtfChars() {
        if (jstr != nullptr && chars != nullptr) {
            env->ReleaseStringUTFChars(jstr, chars);
        }
    }

    ScopedUtfChars(const ScopedUtfChars&) = delete;
    ScopedUtfChars& operator=(const ScopedUtfChars&) = delete;

    const char* c_str() const noexcept { return chars; }
};

// Bezpecna NUL-terminovana kopie citliveho jbyteArray (napr. qr_key_hex) bez pouziti Java String.
struct ScopedSecretCString {
    std::vector<char> data;
    bool ok = true;

    ScopedSecretCString(JNIEnv* env, jbyteArray array) {
        if (array == nullptr) {
            data.push_back('\0');
            return;
        }
        const jsize len = env->GetArrayLength(array);
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
            ok = false;
            return;
        }
        if (len <= 0) {
            data.push_back('\0');
            return;
        }
        data.resize(static_cast<size_t>(len) + 1);
        env->GetByteArrayRegion(array, 0, len, reinterpret_cast<jbyte*>(data.data()));
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
            secureZeroMem(data.data(), data.size());
            data.clear();
            ok = false;
            return;
        }
        data[static_cast<size_t>(len)] = '\0';
        wipeJavaByteArray(env, array);
    }

    ~ScopedSecretCString() {
        if (!data.empty()) {
            secureZeroMem(data.data(), data.size());
        }
    }

    const char* c_str() const noexcept { return data.empty() ? "" : data.data(); }
};

// Kopie binarniho jbyteArray (napr. sifrovany .aptotp soubor) bez mazani vstupniho Java pole.
struct ScopedBinaryBytes {
    std::vector<uint8_t> data;
    bool ok = true;

    ScopedBinaryBytes(JNIEnv* env, jbyteArray array) {
        if (array == nullptr) {
            return;
        }
        const jsize len = env->GetArrayLength(array);
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
            ok = false;
            return;
        }
        if (len <= 0) {
            return;
        }
        data.resize(static_cast<size_t>(len));
        env->GetByteArrayRegion(array, 0, len, reinterpret_cast<jbyte*>(data.data()));
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
            data.clear();
            ok = false;
        }
    }

    const uint8_t* ptr() const noexcept { return data.empty() ? nullptr : data.data(); }
    size_t size() const noexcept { return data.size(); }
};

// JNI callback kontext pro TotpKeystoreKeyPort (AES-256-GCM wrap/unwrap v Android Keystore + monotonni epoch).
struct JniTotpKeyPortContext {
    JavaVM* vm = nullptr;
    jobject globalKeyPort = nullptr;
    jmethodID wrapMid = nullptr;
    jmethodID unwrapMid = nullptr;
    jmethodID readEpochMid = nullptr;
    jmethodID writeEpochMid = nullptr;

    void releaseGlobalRef(JNIEnv* env) noexcept {
        if (globalKeyPort != nullptr && env != nullptr) {
            env->DeleteGlobalRef(globalKeyPort);
            globalKeyPort = nullptr;
        }
    }
};

int32_t jniTotpWrapKey(void* userData, const uint8_t* plainKey, size_t plainLen,
                       uint8_t* outWrapped, size_t outCapacity, size_t* outWrappedLen) {
    if (outWrappedLen != nullptr) {
        *outWrappedLen = 0;
    }
    auto* ctx = static_cast<JniTotpKeyPortContext*>(userData);
    if (ctx == nullptr || plainKey == nullptr || plainLen == 0 ||
        outWrapped == nullptr || outWrappedLen == nullptr ||
        plainLen > static_cast<size_t>(std::numeric_limits<jsize>::max())) {
        return AP_INVALID_ARGUMENT;
    }
    JniThreadEnv attached(ctx->vm);
    JNIEnv* env = attached.env;
    if (env == nullptr) {
        return AP_DEVICE;
    }

    const jsize jPlainLen = static_cast<jsize>(plainLen);
    jbyteArray jPlain = env->NewByteArray(jPlainLen);
    if (jPlain == nullptr || env->ExceptionCheck()) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return AP_INTERNAL;
    }
    env->SetByteArrayRegion(jPlain, 0, jPlainLen, reinterpret_cast<const jbyte*>(plainKey));
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        wipeJavaByteArray(env, jPlain);
        env->DeleteLocalRef(jPlain);
        return AP_INTERNAL;
    }

    auto jWrapped = static_cast<jbyteArray>(
        env->CallObjectMethod(ctx->globalKeyPort, ctx->wrapMid, jPlain));
    wipeJavaByteArray(env, jPlain);
    env->DeleteLocalRef(jPlain);

    if (env->ExceptionCheck() || jWrapped == nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        if (jWrapped != nullptr) env->DeleteLocalRef(jWrapped);
        return AP_DEVICE;
    }

    const jsize wrappedLen = env->GetArrayLength(jWrapped);
    if (env->ExceptionCheck() || wrappedLen <= 0 || static_cast<size_t>(wrappedLen) > outCapacity) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        env->DeleteLocalRef(jWrapped);
        return AP_FORMAT;
    }

    env->GetByteArrayRegion(jWrapped, 0, wrappedLen, reinterpret_cast<jbyte*>(outWrapped));
    const bool copyFailed = env->ExceptionCheck();
    if (copyFailed) {
        env->ExceptionClear();
    }
    env->DeleteLocalRef(jWrapped);
    if (copyFailed) {
        secureZeroMem(outWrapped, static_cast<size_t>(wrappedLen));
        return AP_INTERNAL;
    }
    *outWrappedLen = static_cast<size_t>(wrappedLen);
    return AP_OK;
}

int32_t jniTotpUnwrapKey(void* userData, const uint8_t* wrappedKey, size_t wrappedLen,
                         uint8_t* outPlain, size_t outCapacity) {
    auto* ctx = static_cast<JniTotpKeyPortContext*>(userData);
    if (ctx == nullptr || wrappedKey == nullptr || wrappedLen == 0 ||
        outPlain == nullptr || outCapacity == 0 ||
        wrappedLen > static_cast<size_t>(std::numeric_limits<jsize>::max())) {
        return AP_INVALID_ARGUMENT;
    }
    JniThreadEnv attached(ctx->vm);
    JNIEnv* env = attached.env;
    if (env == nullptr) {
        return AP_DEVICE;
    }

    const jsize jWrappedLen = static_cast<jsize>(wrappedLen);
    jbyteArray jWrapped = env->NewByteArray(jWrappedLen);
    if (jWrapped == nullptr || env->ExceptionCheck()) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return AP_INTERNAL;
    }
    env->SetByteArrayRegion(jWrapped, 0, jWrappedLen, reinterpret_cast<const jbyte*>(wrappedKey));
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        env->DeleteLocalRef(jWrapped);
        return AP_INTERNAL;
    }

    auto jPlain = static_cast<jbyteArray>(
        env->CallObjectMethod(ctx->globalKeyPort, ctx->unwrapMid, jWrapped));
    env->DeleteLocalRef(jWrapped);

    if (env->ExceptionCheck() || jPlain == nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        if (jPlain != nullptr) {
            wipeJavaByteArray(env, jPlain);
            env->DeleteLocalRef(jPlain);
        }
        return AP_VERIFICATION_FAILED;
    }

    const jsize plainLen = env->GetArrayLength(jPlain);
    if (env->ExceptionCheck() || plainLen <= 0 || static_cast<size_t>(plainLen) != outCapacity) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        wipeJavaByteArray(env, jPlain);
        env->DeleteLocalRef(jPlain);
        return AP_FORMAT;
    }

    env->GetByteArrayRegion(jPlain, 0, plainLen, reinterpret_cast<jbyte*>(outPlain));
    const bool copyFailed = env->ExceptionCheck();
    if (copyFailed) {
        env->ExceptionClear();
    }
    wipeJavaByteArray(env, jPlain);
    env->DeleteLocalRef(jPlain);
    if (copyFailed) {
        secureZeroMem(outPlain, outCapacity);
        return AP_INTERNAL;
    }
    return AP_OK;
}

int32_t jniTotpReadEpoch(void* userData, uint64_t* outEpoch) {
    if (outEpoch == nullptr) {
        return AP_INVALID_ARGUMENT;
    }
    *outEpoch = 0;
    auto* ctx = static_cast<JniTotpKeyPortContext*>(userData);
    if (ctx == nullptr) {
        return AP_INVALID_ARGUMENT;
    }
    JniThreadEnv attached(ctx->vm);
    JNIEnv* env = attached.env;
    if (env == nullptr) {
        return AP_DEVICE;
    }
    const jlong epoch = env->CallLongMethod(ctx->globalKeyPort, ctx->readEpochMid);
    if (env->ExceptionCheck() || epoch < 0) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return AP_IO;
    }
    *outEpoch = static_cast<uint64_t>(epoch);
    return AP_OK;
}

int32_t jniTotpWriteEpoch(void* userData, uint64_t epoch) {
    auto* ctx = static_cast<JniTotpKeyPortContext*>(userData);
    if (ctx == nullptr || epoch > static_cast<uint64_t>(std::numeric_limits<jlong>::max())) {
        return AP_INVALID_ARGUMENT;
    }
    JniThreadEnv attached(ctx->vm);
    JNIEnv* env = attached.env;
    if (env == nullptr) {
        return AP_DEVICE;
    }
    const jint rc = env->CallIntMethod(ctx->globalKeyPort, ctx->writeEpochMid, static_cast<jlong>(epoch));
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        return AP_IO;
    }
    return static_cast<int32_t>(rc);
}

void jniTotpDestroyKeyPort(void* userData) {
    auto* ctx = static_cast<JniTotpKeyPortContext*>(userData);
    if (ctx == nullptr) {
        return;
    }
    {
        JniThreadEnv attached(ctx->vm);
        ctx->releaseGlobalRef(attached.env);
    }
    delete ctx;
}

apchat_totp_vault* toVaultHandle(jlong handle) noexcept {
    return reinterpret_cast<apchat_totp_vault*>(static_cast<uintptr_t>(handle));
}

apchat_totp_multi_qr* toMultiQrHandle(jlong handle) noexcept {
    return reinterpret_cast<apchat_totp_multi_qr*>(static_cast<uintptr_t>(handle));
}

}  // namespace

extern "C" {

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM*, void*) {
#ifdef __linux__
    // Zakaze ptrace / core-dump procesu :totp s citlivym TOTP trezorem v RAM.
    (void)prctl(PR_SET_DUMPABLE, 0);
#endif
    return JNI_VERSION_1_6;
}

JNIEXPORT jint JNICALL
Java_com_autumnpartials_apchat_bridge_TotpEnclaveService_nativeApiVersion(JNIEnv*, jclass) {
    try {
        return static_cast<jint>(apchat_totp_api_version());
    } catch (...) {
        return 0;
    }
}

JNIEXPORT jlong JNICALL
Java_com_autumnpartials_apchat_bridge_TotpEnclaveService_nativeOpenWithKeyPort(
    JNIEnv* env, jclass, jstring vaultPath, jint kdfIterations, jobject keyPort) {
    try {
        ScopedUtfChars path(env, vaultPath);
        if (!path.ok || path.c_str() == nullptr) {
            return 0L;
        }
        const uint32_t iters = kdfIterations > 0 ? static_cast<uint32_t>(kdfIterations) : 0U;

        std::unique_ptr<JniTotpKeyPortContext> ctx;
        apchat_totp_key_port_callbacks callbacks{};
        const apchat_totp_key_port_callbacks* callbacksPtr = nullptr;

        if (keyPort != nullptr) {
            JavaVM* vm = nullptr;
            if (env->GetJavaVM(&vm) != JNI_OK || vm == nullptr) {
                return 0L;
            }
            jclass kpClass = env->GetObjectClass(keyPort);
            if (kpClass == nullptr || env->ExceptionCheck()) {
                if (env->ExceptionCheck()) env->ExceptionClear();
                return 0L;
            }
            const jmethodID wrapMid = env->GetMethodID(kpClass, "wrapKey", "([B)[B");
            const jmethodID unwrapMid = env->GetMethodID(kpClass, "unwrapKey", "([B)[B");
            const jmethodID readEpochMid = env->GetMethodID(kpClass, "readEpoch", "()J");
            const jmethodID writeEpochMid = env->GetMethodID(kpClass, "writeEpoch", "(J)I");
            env->DeleteLocalRef(kpClass);
            if (env->ExceptionCheck() || wrapMid == nullptr || unwrapMid == nullptr ||
                readEpochMid == nullptr || writeEpochMid == nullptr) {
                if (env->ExceptionCheck()) env->ExceptionClear();
                return 0L;
            }

            jobject globalRef = env->NewGlobalRef(keyPort);
            if (globalRef == nullptr || env->ExceptionCheck()) {
                if (env->ExceptionCheck()) env->ExceptionClear();
                return 0L;
            }

            ctx = std::make_unique<JniTotpKeyPortContext>();
            ctx->vm = vm;
            ctx->globalKeyPort = globalRef;
            ctx->wrapMid = wrapMid;
            ctx->unwrapMid = unwrapMid;
            ctx->readEpochMid = readEpochMid;
            ctx->writeEpochMid = writeEpochMid;

            callbacks.wrap_key = &jniTotpWrapKey;
            callbacks.unwrap_key = &jniTotpUnwrapKey;
            callbacks.read_epoch = &jniTotpReadEpoch;
            callbacks.write_epoch = &jniTotpWriteEpoch;
            callbacks.user_data = ctx.get();
            callbacks.destroy = &jniTotpDestroyKeyPort;
            callbacksPtr = &callbacks;
        }

        apchat_totp_vault* vault = nullptr;
        const int rc = apchat_totp_open_with_key_port(path.c_str(), iters, callbacksPtr, &vault);
        if (rc != AP_OK || vault == nullptr) {
            if (ctx) {
                ctx->releaseGlobalRef(env);
            }
            return 0L;
        }
        // Pri AP_OK prebira vlastnictvi user_data objekt apchat_totp_vault (zavola destroy v apchat_totp_free).
        (void)ctx.release();
        return static_cast<jlong>(reinterpret_cast<uintptr_t>(vault));
    } catch (...) {
        return 0L;
    }
}

JNIEXPORT jint JNICALL
Java_com_autumnpartials_apchat_bridge_TotpEnclaveService_nativeResetVault(
    JNIEnv*, jclass, jlong handle) {
    try {
        return static_cast<jint>(apchat_totp_reset_vault(toVaultHandle(handle)));
    } catch (...) {
        return static_cast<jint>(AP_INTERNAL);
    }
}

JNIEXPORT jint JNICALL
Java_com_autumnpartials_apchat_bridge_TotpEnclaveService_nativeCreatePin(
    JNIEnv* env, jclass, jlong handle, jbyteArray pinUtf8) {
    try {
        ScopedSecretBytes pin(env, pinUtf8);
        if (!pin.ok) {
            return static_cast<jint>(AP_INVALID_ARGUMENT);
        }
        return static_cast<jint>(apchat_totp_create_pin(toVaultHandle(handle), pin.ptr(), pin.size()));
    } catch (...) {
        return static_cast<jint>(AP_INTERNAL);
    }
}

JNIEXPORT jint JNICALL
Java_com_autumnpartials_apchat_bridge_TotpEnclaveService_nativeUnlockPinNow(
    JNIEnv* env, jclass, jlong handle, jbyteArray pinUtf8) {
    try {
        ScopedSecretBytes pin(env, pinUtf8);
        if (!pin.ok) {
            return static_cast<jint>(AP_INVALID_ARGUMENT);
        }
        return static_cast<jint>(apchat_totp_unlock_pin_now(toVaultHandle(handle), pin.ptr(), pin.size()));
    } catch (...) {
        return static_cast<jint>(AP_INTERNAL);
    }
}

JNIEXPORT jint JNICALL
Java_com_autumnpartials_apchat_bridge_TotpEnclaveService_nativeLock(
    JNIEnv*, jclass, jlong handle) {
    try {
        return static_cast<jint>(apchat_totp_lock(toVaultHandle(handle)));
    } catch (...) {
        return static_cast<jint>(AP_INTERNAL);
    }
}

JNIEXPORT jboolean JNICALL
Java_com_autumnpartials_apchat_bridge_TotpEnclaveService_nativeIsUnlocked(
    JNIEnv*, jclass, jlong handle) {
    try {
        int unlocked = 0;
        const int rc = apchat_totp_is_unlocked(toVaultHandle(handle), &unlocked);
        return (rc == AP_OK && unlocked != 0) ? JNI_TRUE : JNI_FALSE;
    } catch (...) {
        return JNI_FALSE;
    }
}

JNIEXPORT jbyteArray JNICALL
Java_com_autumnpartials_apchat_bridge_TotpEnclaveService_nativeAddUri(
    JNIEnv* env, jclass, jlong handle, jbyteArray otpauthUriUtf8) {
    try {
        ScopedSecretBytes uri(env, otpauthUriUtf8);
        if (!uri.ok) {
            return nullptr;
        }
        ScopedTotpBuffer out;
        const int rc = apchat_totp_add_uri(toVaultHandle(handle), uri.ptr(), uri.size(), &out.buf);
        if (rc != AP_OK) {
            return nullptr;
        }
        return out.toJavaByteArray(env);
    } catch (...) {
        return nullptr;
    }
}

JNIEXPORT jint JNICALL
Java_com_autumnpartials_apchat_bridge_TotpEnclaveService_nativeRemoveEntry(
    JNIEnv* env, jclass, jlong handle, jstring entryIdHex) {
    try {
        ScopedUtfChars entryId(env, entryIdHex);
        if (!entryId.ok) {
            return static_cast<jint>(AP_INVALID_ARGUMENT);
        }
        return static_cast<jint>(apchat_totp_remove_entry(toVaultHandle(handle), entryId.c_str()));
    } catch (...) {
        return static_cast<jint>(AP_INTERNAL);
    }
}

JNIEXPORT jbyteArray JNICALL
Java_com_autumnpartials_apchat_bridge_TotpEnclaveService_nativeListCodesNow(
    JNIEnv* env, jclass, jlong handle) {
    try {
        ScopedTotpBuffer out;
        const int rc = apchat_totp_list_codes_now(toVaultHandle(handle), &out.buf);
        if (rc != AP_OK) {
            return nullptr;
        }
        return out.toJavaByteArray(env);
    } catch (...) {
        return nullptr;
    }
}

JNIEXPORT jboolean JNICALL
Java_com_autumnpartials_apchat_bridge_TotpEnclaveService_nativeVerifyCurrentCode(
    JNIEnv* env, jclass, jlong handle, jstring entryIdHex, jstring code6) {
    try {
        ScopedUtfChars entryId(env, entryIdHex);
        ScopedUtfChars codeStr(env, code6);
        if (!entryId.ok || !codeStr.ok || codeStr.c_str() == nullptr) {
            return JNI_FALSE;
        }
        int matched = 0;
        const int rc = apchat_totp_verify_current_code(
            toVaultHandle(handle), entryId.c_str(), codeStr.c_str(), &matched);
        return (rc == AP_OK && matched != 0) ? JNI_TRUE : JNI_FALSE;
    } catch (...) {
        return JNI_FALSE;
    }
}

JNIEXPORT jbyteArray JNICALL
Java_com_autumnpartials_apchat_bridge_TotpEnclaveService_nativeExportAptotp(
    JNIEnv* env, jclass, jlong handle, jbyteArray passphraseUtf8) {
    try {
        ScopedSecretBytes pass(env, passphraseUtf8);
        if (!pass.ok) {
            return nullptr;
        }
        ScopedTotpBuffer out;
        const int rc = apchat_totp_export_aptotp(
            toVaultHandle(handle), pass.ptr(), pass.size(), &out.buf);
        if (rc != AP_OK) {
            return nullptr;
        }
        return out.toJavaByteArray(env);
    } catch (...) {
        return nullptr;
    }
}

JNIEXPORT jbyteArray JNICALL
Java_com_autumnpartials_apchat_bridge_TotpEnclaveService_nativeImportAptotp(
    JNIEnv* env, jclass, jlong handle, jbyteArray dataBytes, jbyteArray passphraseUtf8) {
    try {
        ScopedBinaryBytes data(env, dataBytes);
        ScopedSecretBytes pass(env, passphraseUtf8);
        if (!data.ok || !pass.ok) {
            return nullptr;
        }
        ScopedTotpBuffer out;
        const int rc = apchat_totp_import_aptotp(
            toVaultHandle(handle), data.ptr(), data.size(), pass.ptr(), pass.size(), &out.buf);
        if (rc != AP_OK) {
            return nullptr;
        }
        return out.toJavaByteArray(env);
    } catch (...) {
        return nullptr;
    }
}

JNIEXPORT jbyteArray JNICALL
Java_com_autumnpartials_apchat_bridge_TotpEnclaveService_nativeExportMultiQr(
    JNIEnv* env, jclass, jlong handle, jbyteArray pin6Utf8) {
    try {
        ScopedSecretBytes pin(env, pin6Utf8);
        if (!pin.ok) {
            return nullptr;
        }
        ScopedTotpBuffer out;
        const int rc = apchat_totp_export_multi_qr(
            toVaultHandle(handle), pin.ptr(), pin.size(), &out.buf);
        if (rc != AP_OK) {
            return nullptr;
        }
        return out.toJavaByteArray(env);
    } catch (...) {
        return nullptr;
    }
}

JNIEXPORT jbyteArray JNICALL
Java_com_autumnpartials_apchat_bridge_TotpEnclaveService_nativeImportMultiQr(
    JNIEnv* env, jclass, jlong handle, jobjectArray framesArray,
    jbyteArray qrKeyHexUtf8, jbyteArray pin6Utf8) {
    try {
        ScopedSecretCString qrKey(env, qrKeyHexUtf8);
        ScopedSecretBytes pin(env, pin6Utf8);
        if (!qrKey.ok || !pin.ok || framesArray == nullptr) {
            return nullptr;
        }
        const jsize count = env->GetArrayLength(framesArray);
        if (env->ExceptionCheck() || count <= 0) {
            if (env->ExceptionCheck()) env->ExceptionClear();
            return nullptr;
        }
        std::vector<std::string> ownedFrames;
        ownedFrames.reserve(static_cast<size_t>(count));
        for (jsize i = 0; i < count; ++i) {
            auto* elem = static_cast<jstring>(env->GetObjectArrayElement(framesArray, i));
            if (env->ExceptionCheck() || elem == nullptr) {
                if (env->ExceptionCheck()) env->ExceptionClear();
                return nullptr;
            }
            ScopedUtfChars chars(env, elem);
            if (!chars.ok || chars.c_str() == nullptr) {
                env->DeleteLocalRef(elem);
                return nullptr;
            }
            ownedFrames.emplace_back(chars.c_str());
            env->DeleteLocalRef(elem);
        }
        std::vector<const char*> cFrames;
        cFrames.reserve(ownedFrames.size());
        for (const auto& s : ownedFrames) {
            cFrames.push_back(s.c_str());
        }
        ScopedTotpBuffer out;
        const int rc = apchat_totp_import_multi_qr(
            toVaultHandle(handle),
            cFrames.data(),
            cFrames.size(),
            qrKey.c_str(),
            pin.ptr(),
            pin.size(),
            &out.buf);
        if (rc != AP_OK) {
            return nullptr;
        }
        return out.toJavaByteArray(env);
    } catch (...) {
        return nullptr;
    }
}

JNIEXPORT jlong JNICALL
Java_com_autumnpartials_apchat_bridge_TotpEnclaveService_nativeMultiQrCreate(JNIEnv*, jclass) {
    try {
        apchat_totp_multi_qr* assembler = nullptr;
        const int rc = apchat_totp_multi_qr_create(&assembler);
        if (rc != AP_OK || assembler == nullptr) {
            return 0L;
        }
        return static_cast<jlong>(reinterpret_cast<uintptr_t>(assembler));
    } catch (...) {
        return 0L;
    }
}

JNIEXPORT void JNICALL
Java_com_autumnpartials_apchat_bridge_TotpEnclaveService_nativeMultiQrDestroy(
    JNIEnv*, jclass, jlong assemblerHandle) {
    try {
        apchat_totp_multi_qr* assembler = toMultiQrHandle(assemblerHandle);
        if (assembler != nullptr) {
            apchat_totp_multi_qr_destroy(assembler);
        }
    } catch (...) {
    }
}

JNIEXPORT jbyteArray JNICALL
Java_com_autumnpartials_apchat_bridge_TotpEnclaveService_nativeMultiQrFeed(
    JNIEnv* env, jclass, jlong assemblerHandle, jstring frameStr) {
    try {
        ScopedUtfChars frame(env, frameStr);
        if (!frame.ok || frame.c_str() == nullptr) {
            return nullptr;
        }
        ScopedTotpBuffer out;
        const int rc = apchat_totp_multi_qr_feed(
            toMultiQrHandle(assemblerHandle),
            frame.c_str(),
            std::strlen(frame.c_str()),
            &out.buf);
        if (rc != AP_OK) {
            return nullptr;
        }
        return out.toJavaByteArray(env);
    } catch (...) {
        return nullptr;
    }
}

JNIEXPORT jbyteArray JNICALL
Java_com_autumnpartials_apchat_bridge_TotpEnclaveService_nativeMultiQrFinalizeImport(
    JNIEnv* env, jclass, jlong assemblerHandle, jlong vaultHandle,
    jbyteArray qrKeyHexUtf8, jbyteArray pin6Utf8) {
    try {
        ScopedSecretCString qrKey(env, qrKeyHexUtf8);
        ScopedSecretBytes pin(env, pin6Utf8);
        if (!qrKey.ok || !pin.ok) {
            return nullptr;
        }
        ScopedTotpBuffer out;
        const int rc = apchat_totp_multi_qr_finalize_import(
            toMultiQrHandle(assemblerHandle),
            toVaultHandle(vaultHandle),
            qrKey.c_str(),
            pin.ptr(),
            pin.size(),
            &out.buf);
        if (rc != AP_OK) {
            return nullptr;
        }
        return out.toJavaByteArray(env);
    } catch (...) {
        return nullptr;
    }
}

JNIEXPORT jbyteArray JNICALL
Java_com_autumnpartials_apchat_bridge_TotpEnclaveService_nativeGeneratePassphrase(
    JNIEnv* env, jclass) {
    try {
        ScopedTotpBuffer out;
        const int rc = apchat_totp_generate_passphrase(&out.buf);
        if (rc != AP_OK) {
            return nullptr;
        }
        return out.toJavaByteArray(env);
    } catch (...) {
        return nullptr;
    }
}

JNIEXPORT jbyteArray JNICALL
Java_com_autumnpartials_apchat_bridge_TotpEnclaveService_nativeExportEntryUri(
    JNIEnv* env, jclass, jlong handle, jstring entryIdHex) {
    try {
        ScopedUtfChars entryId(env, entryIdHex);
        if (!entryId.ok || entryId.c_str() == nullptr) {
            return nullptr;
        }
        ScopedTotpBuffer out;
        const int rc = apchat_totp_export_entry_uri(
            toVaultHandle(handle), entryId.c_str(), &out.buf);
        if (rc != AP_OK) {
            return nullptr;
        }
        return out.toJavaByteArray(env);
    } catch (...) {
        return nullptr;
    }
}

JNIEXPORT jbyteArray JNICALL
Java_com_autumnpartials_apchat_bridge_TotpEnclaveService_nativeBackoffStatus(
    JNIEnv* env, jclass, jlong handle) {
    try {
        ScopedTotpBuffer out;
        const int rc = apchat_totp_backoff_status(toVaultHandle(handle), &out.buf);
        if (rc != AP_OK) {
            return nullptr;
        }
        return out.toJavaByteArray(env);
    } catch (...) {
        return nullptr;
    }
}

JNIEXPORT void JNICALL
Java_com_autumnpartials_apchat_bridge_TotpEnclaveService_nativeFree(
    JNIEnv*, jclass, jlong handle) {
    try {
        apchat_totp_vault* vault = toVaultHandle(handle);
        if (vault != nullptr) {
            apchat_totp_free(vault);
        }
    } catch (...) {
    }
}

JNIEXPORT jbyteArray JNICALL
Java_com_autumnpartials_apchat_bridge_TotpEnclaveService_nativeLastError(JNIEnv* env, jclass) {
    try {
        ScopedTotpBuffer out;
        if (apchat_totp_last_error(&out.buf) != AP_OK) {
            return nullptr;
        }
        return out.toJavaByteArray(env);
    } catch (...) {
        return nullptr;
    }
}

}  // extern "C"
