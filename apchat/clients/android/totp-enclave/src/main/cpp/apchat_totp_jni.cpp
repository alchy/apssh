// @component apchat_totp_c
// @purpose   JNI bridge for physically isolated :totp process (:totp-enclave, libapchat_totp_jni.so) with HW KeyPort.
// @depends   ap_c
// @thread    any
//
// Links ONLY libapchat_totp.so — NEVER links libapchat_v2.so or any network sockets!
// L-34: Marshalls ALL UTF-8 text/JSON/paths via UTF-8 jbyteArray (ZERO GetStringUTFChars / NewStringUTF).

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

struct ScopedSecretBytes {
    std::vector<char> data;
    bool ok = true;

    ScopedSecretBytes(JNIEnv* env, jbyteArray array, bool wipeJava = true) {
        if (array == nullptr) {
            return;
        }
        const jsize len = env->GetArrayLength(array);
        if (env->ExceptionCheck() || len < 0) {
            if (env->ExceptionCheck()) env->ExceptionClear();
            ok = false;
            return;
        }
        if (len == 0) {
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
        if (wipeJava) {
            wipeJavaByteArray(env, array);
        }
    }

    ~ScopedSecretBytes() {
        if (!data.empty()) {
            secureZeroMem(data.data(), data.size());
        }
    }

    const char* ptr() const noexcept { return data.empty() ? nullptr : data.data(); }
    size_t size() const noexcept { return data.size(); }
};

// NUL-terminated true UTF-8 byte copy from jbyteArray (rejects embedded NULs for C-string APIs).
struct ScopedUtf8CString {
    std::vector<char> data;
    bool present = false;
    bool ok = true;

    ScopedUtf8CString(JNIEnv* env, jbyteArray array, bool wipeJava = false) {
        if (array == nullptr) {
            return;
        }
        present = true;
        const jsize len = env->GetArrayLength(array);
        if (env->ExceptionCheck() || len < 0) {
            if (env->ExceptionCheck()) env->ExceptionClear();
            ok = false;
            return;
        }
        data.resize(static_cast<size_t>(len) + 1);
        if (len > 0) {
            env->GetByteArrayRegion(array, 0, len, reinterpret_cast<jbyte*>(data.data()));
            if (env->ExceptionCheck()) {
                env->ExceptionClear();
                secureZeroMem(data.data(), data.size());
                data.clear();
                ok = false;
                return;
            }
            if (wipeJava) {
                wipeJavaByteArray(env, array);
            }
            for (jsize i = 0; i < len; ++i) {
                if (data[static_cast<size_t>(i)] == '\0') {
                    secureZeroMem(data.data(), data.size());
                    data.clear();
                    ok = false;
                    return;
                }
            }
        }
        data[static_cast<size_t>(len)] = '\0';
    }

    ~ScopedUtf8CString() {
        if (!data.empty()) {
            secureZeroMem(data.data(), data.size());
        }
    }

    const char* c_str() const noexcept {
        if (!present || data.empty()) return nullptr;
        return data.data();
    }

    size_t length() const noexcept {
        return data.empty() ? 0 : data.size() - 1;
    }
};

struct ScopedBinaryBytes {
    std::vector<uint8_t> data;
    bool ok = true;

    ScopedBinaryBytes(JNIEnv* env, jbyteArray array) {
        if (array == nullptr) {
            return;
        }
        const jsize len = env->GetArrayLength(array);
        if (env->ExceptionCheck() || len < 0) {
            if (env->ExceptionCheck()) env->ExceptionClear();
            ok = false;
            return;
        }
        if (len == 0) {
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

struct JniTotpKeyPortContext {
    JavaVM* vm = nullptr;
    jobject globalKeyPort = nullptr;
    jmethodID wrapMid = nullptr;
    jmethodID unwrapMid = nullptr;
    jmethodID readEpochMid = nullptr;
    jmethodID writeEpochMid = nullptr;
    jmethodID destroyHwKeyMid = nullptr;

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

int32_t jniTotpDestroyHardwareKey(void* userData) {
    auto* ctx = static_cast<JniTotpKeyPortContext*>(userData);
    if (ctx == nullptr || ctx->destroyHwKeyMid == nullptr) {
        return AP_OK;
    }
    JniThreadEnv attached(ctx->vm);
    JNIEnv* env = attached.env;
    if (env == nullptr) {
        return AP_DEVICE;
    }
    const jint rc = env->CallIntMethod(ctx->globalKeyPort, ctx->destroyHwKeyMid);
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        return AP_DEVICE;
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
    (void)prctl(PR_SET_DUMPABLE, 0);
#endif
    return JNI_VERSION_1_6;
}

JNIEXPORT jint JNICALL
Java_com_autumnpartials_apchat_totp_enclave_TotpEnclaveService_nativeApiVersion(JNIEnv*, jclass) {
    try {
        return static_cast<jint>(apchat_totp_api_version());
    } catch (...) {
        return 0;
    }
}

JNIEXPORT jlong JNICALL
Java_com_autumnpartials_apchat_totp_enclave_TotpEnclaveService_nativeOpenWithKeyPort(
    JNIEnv* env, jclass, jbyteArray vaultPathUtf8, jint kdfIterations, jobject keyPort) {
    try {
        ScopedUtf8CString path(env, vaultPathUtf8, /*wipeJava=*/false);
        if (!path.ok || path.c_str() == nullptr || path.length() == 0) {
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
            const jmethodID destroyHwKeyMid = env->GetMethodID(kpClass, "destroyHardwareKey", "()I");
            env->DeleteLocalRef(kpClass);
            if (env->ExceptionCheck() || wrapMid == nullptr || unwrapMid == nullptr ||
                readEpochMid == nullptr || writeEpochMid == nullptr || destroyHwKeyMid == nullptr) {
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
            ctx->destroyHwKeyMid = destroyHwKeyMid;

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
        if (ctx) {
            (void)apchat_totp_set_destroy_key_callback(vault, &jniTotpDestroyHardwareKey);
            (void)ctx.release();
        }
        return static_cast<jlong>(reinterpret_cast<uintptr_t>(vault));
    } catch (...) {
        return 0L;
    }
}

JNIEXPORT jint JNICALL
Java_com_autumnpartials_apchat_totp_enclave_TotpEnclaveService_nativeResetVault(
    JNIEnv*, jclass, jlong handle) {
    try {
        return static_cast<jint>(apchat_totp_reset_vault(toVaultHandle(handle)));
    } catch (...) {
        return static_cast<jint>(AP_INTERNAL);
    }
}

JNIEXPORT jint JNICALL
Java_com_autumnpartials_apchat_totp_enclave_TotpEnclaveService_nativeCreatePin(
    JNIEnv* env, jclass, jlong handle, jbyteArray pinUtf8) {
    try {
        ScopedSecretBytes pin(env, pinUtf8, /*wipeJava=*/true);
        if (!pin.ok) {
            return static_cast<jint>(AP_INVALID_ARGUMENT);
        }
        return static_cast<jint>(apchat_totp_create_pin(toVaultHandle(handle), pin.ptr(), pin.size()));
    } catch (...) {
        return static_cast<jint>(AP_INTERNAL);
    }
}

JNIEXPORT jint JNICALL
Java_com_autumnpartials_apchat_totp_enclave_TotpEnclaveService_nativeUnlockPinNow(
    JNIEnv* env, jclass, jlong handle, jbyteArray pinUtf8) {
    try {
        ScopedSecretBytes pin(env, pinUtf8, /*wipeJava=*/true);
        if (!pin.ok) {
            return static_cast<jint>(AP_INVALID_ARGUMENT);
        }
        return static_cast<jint>(apchat_totp_unlock_pin_now(toVaultHandle(handle), pin.ptr(), pin.size()));
    } catch (...) {
        return static_cast<jint>(AP_INTERNAL);
    }
}

JNIEXPORT jint JNICALL
Java_com_autumnpartials_apchat_totp_enclave_TotpEnclaveService_nativeLock(
    JNIEnv*, jclass, jlong handle) {
    try {
        return static_cast<jint>(apchat_totp_lock(toVaultHandle(handle)));
    } catch (...) {
        return static_cast<jint>(AP_INTERNAL);
    }
}

JNIEXPORT jboolean JNICALL
Java_com_autumnpartials_apchat_totp_enclave_TotpEnclaveService_nativeIsUnlocked(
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
Java_com_autumnpartials_apchat_totp_enclave_TotpEnclaveService_nativeAddUri(
    JNIEnv* env, jclass, jlong handle, jbyteArray otpauthUriUtf8) {
    try {
        ScopedSecretBytes uri(env, otpauthUriUtf8, /*wipeJava=*/true);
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
Java_com_autumnpartials_apchat_totp_enclave_TotpEnclaveService_nativeRemoveEntry(
    JNIEnv* env, jclass, jlong handle, jbyteArray entryIdHexUtf8) {
    try {
        ScopedUtf8CString entryId(env, entryIdHexUtf8, /*wipeJava=*/false);
        if (!entryId.ok || entryId.c_str() == nullptr) {
            return static_cast<jint>(AP_INVALID_ARGUMENT);
        }
        return static_cast<jint>(apchat_totp_remove_entry(toVaultHandle(handle), entryId.c_str()));
    } catch (...) {
        return static_cast<jint>(AP_INTERNAL);
    }
}

JNIEXPORT jbyteArray JNICALL
Java_com_autumnpartials_apchat_totp_enclave_TotpEnclaveService_nativeListCodesNow(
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
Java_com_autumnpartials_apchat_totp_enclave_TotpEnclaveService_nativeVerifyEntryCode(
    JNIEnv* env, jclass, jlong handle, jbyteArray entryIdHexUtf8, jbyteArray code6Utf8) {
    try {
        ScopedUtf8CString entryId(env, entryIdHexUtf8, /*wipeJava=*/false);
        ScopedUtf8CString codeStr(env, code6Utf8, /*wipeJava=*/true);
        // M-12: Require explicit 32-hex entryId (reject wildcard/empty entryId).
        if (!entryId.ok || entryId.c_str() == nullptr || entryId.length() != 32 ||
            !codeStr.ok || codeStr.c_str() == nullptr || codeStr.length() != 6) {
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
Java_com_autumnpartials_apchat_totp_enclave_TotpEnclaveService_nativeExportAptotp(
    JNIEnv* env, jclass, jlong handle, jbyteArray passphraseUtf8) {
    try {
        ScopedSecretBytes pass(env, passphraseUtf8, /*wipeJava=*/true);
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
Java_com_autumnpartials_apchat_totp_enclave_TotpEnclaveService_nativeImportAptotp(
    JNIEnv* env, jclass, jlong handle, jbyteArray dataBytes, jbyteArray passphraseUtf8) {
    try {
        ScopedBinaryBytes data(env, dataBytes);
        ScopedSecretBytes pass(env, passphraseUtf8, /*wipeJava=*/true);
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
Java_com_autumnpartials_apchat_totp_enclave_TotpEnclaveService_nativeExportMultiQr(
    JNIEnv* env, jclass, jlong handle, jbyteArray pin6Utf8) {
    try {
        ScopedSecretBytes pin(env, pin6Utf8, /*wipeJava=*/true);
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
Java_com_autumnpartials_apchat_totp_enclave_TotpEnclaveService_nativeImportMultiQr(
    JNIEnv* env, jclass, jlong handle, jobjectArray framesUtf8Array,
    jbyteArray qrKeyHexUtf8, jbyteArray pin6Utf8) {
    try {
        ScopedUtf8CString qrKey(env, qrKeyHexUtf8, /*wipeJava=*/true);
        ScopedSecretBytes pin(env, pin6Utf8, /*wipeJava=*/true);
        if (!qrKey.ok || qrKey.c_str() == nullptr || !pin.ok || framesUtf8Array == nullptr) {
            return nullptr;
        }
        const jsize count = env->GetArrayLength(framesUtf8Array);
        if (env->ExceptionCheck() || count <= 0) {
            if (env->ExceptionCheck()) env->ExceptionClear();
            return nullptr;
        }
        std::vector<std::string> ownedFrames;
        ownedFrames.reserve(static_cast<size_t>(count));
        for (jsize i = 0; i < count; ++i) {
            auto elem = static_cast<jbyteArray>(env->GetObjectArrayElement(framesUtf8Array, i));
            if (env->ExceptionCheck() || elem == nullptr) {
                if (env->ExceptionCheck()) env->ExceptionClear();
                return nullptr;
            }
            ScopedUtf8CString frameStr(env, elem, /*wipeJava=*/false);
            env->DeleteLocalRef(elem);
            if (!frameStr.ok || frameStr.c_str() == nullptr) {
                return nullptr;
            }
            ownedFrames.emplace_back(frameStr.c_str(), frameStr.length());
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
Java_com_autumnpartials_apchat_totp_enclave_TotpEnclaveService_nativeMultiQrCreate(JNIEnv*, jclass) {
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
Java_com_autumnpartials_apchat_totp_enclave_TotpEnclaveService_nativeMultiQrDestroy(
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
Java_com_autumnpartials_apchat_totp_enclave_TotpEnclaveService_nativeMultiQrFeed(
    JNIEnv* env, jclass, jlong assemblerHandle, jbyteArray frameUtf8) {
    try {
        ScopedUtf8CString frame(env, frameUtf8, /*wipeJava=*/false);
        if (!frame.ok || frame.c_str() == nullptr || frame.length() == 0) {
            return nullptr;
        }
        ScopedTotpBuffer out;
        const int rc = apchat_totp_multi_qr_feed(
            toMultiQrHandle(assemblerHandle),
            frame.c_str(),
            frame.length(),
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
Java_com_autumnpartials_apchat_totp_enclave_TotpEnclaveService_nativeMultiQrFinalizeImport(
    JNIEnv* env, jclass, jlong assemblerHandle, jlong vaultHandle,
    jbyteArray qrKeyHexUtf8, jbyteArray pin6Utf8) {
    try {
        ScopedUtf8CString qrKey(env, qrKeyHexUtf8, /*wipeJava=*/true);
        ScopedSecretBytes pin(env, pin6Utf8, /*wipeJava=*/true);
        if (!qrKey.ok || qrKey.c_str() == nullptr || !pin.ok) {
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
Java_com_autumnpartials_apchat_totp_enclave_TotpEnclaveService_nativeGeneratePassphrase(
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
Java_com_autumnpartials_apchat_totp_enclave_TotpEnclaveService_nativeExportEntryUri(
    JNIEnv* env, jclass, jlong handle, jbyteArray entryIdHexUtf8) {
    try {
        ScopedUtf8CString entryId(env, entryIdHexUtf8, /*wipeJava=*/false);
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
Java_com_autumnpartials_apchat_totp_enclave_TotpEnclaveService_nativeBackoffStatus(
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
Java_com_autumnpartials_apchat_totp_enclave_TotpEnclaveService_nativeFree(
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
Java_com_autumnpartials_apchat_totp_enclave_TotpEnclaveService_nativeLastError(JNIEnv* env, jclass) {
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
