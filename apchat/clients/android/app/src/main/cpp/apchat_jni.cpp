// @component apchat_c_v2
// @purpose   JNI bridge for main APChat Android process (:app, libapchat_v2_jni.so) with Android Keystore P-256 HW keys.
// @depends   ap_c
// @thread    any
//
// Links ONLY libapchat_v2.so — NEVER links any code from apchat_totp!
// L-34: Marshalls ALL UTF-8 JSON/text strings via UTF-8 jbyteArray (ZERO GetStringUTFChars / NewStringUTF).

#define __STDC_WANT_LIB_EXT1__ 1

#include <apchat/v2/apchat_c_v2.h>
#include <jni.h>

#ifdef __linux__
#  include <sys/prctl.h>
#endif

#include <algorithm>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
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

struct ScopedV2Buffer {
    ap_buffer buf{nullptr, 0};

    ScopedV2Buffer() = default;
    ~ScopedV2Buffer() { reset(); }

    ScopedV2Buffer(const ScopedV2Buffer&) = delete;
    ScopedV2Buffer& operator=(const ScopedV2Buffer&) = delete;

    void reset() noexcept {
        if (buf.data != nullptr || buf.size != 0) {
            apchat_v2_buffer_free(&buf);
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

struct ScopedSensitiveBytes {
    std::vector<char> data;
    bool present = false;
    bool ok = true;

    explicit ScopedSensitiveBytes(JNIEnv* env, jbyteArray array, bool wipeJavaCopy = false) {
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
        if (wipeJavaCopy) {
            wipeJavaByteArray(env, array);
        }
    }

    ~ScopedSensitiveBytes() {
        if (!data.empty()) {
            secureZeroMem(data.data(), data.size());
        }
    }

    const char* ptr() const noexcept {
        if (!present) return nullptr;
        static constexpr char kEmpty = '\0';
        return data.empty() ? &kEmpty : data.data();
    }

    size_t size() const noexcept { return data.size(); }
};

// NUL-terminated true UTF-8 copy from jbyteArray (rejects embedded NULs for C-string arguments).
struct ScopedUtf8CString {
    std::vector<char> data;
    bool present = false;
    bool ok = true;

    ScopedUtf8CString(JNIEnv* env, jbyteArray array, bool wipeJavaCopy = false) {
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
            if (wipeJavaCopy) {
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
};

// ---- Hardware keys Android Keystore P-256 (ap_device_keys_callbacks) ----

struct JniHwDeviceKeysContext {
    JavaVM* vm = nullptr;
    jobject globalAdapter = nullptr;
    jmethodID signingPubMid = nullptr;
    jmethodID agreementPubMid = nullptr;
    jmethodID signDerMid = nullptr;
    jmethodID agreeXMid = nullptr;
    jmethodID deleteKeysMid = nullptr;
    std::string storeName = "android_keystore";

    void releaseGlobalRef(JNIEnv* env) noexcept {
        if (globalAdapter != nullptr && env != nullptr) {
            env->DeleteGlobalRef(globalAdapter);
            globalAdapter = nullptr;
        }
    }
};

int32_t jniReadPublicKey65(JniHwDeviceKeysContext* ctx, jmethodID mid,
                           uint8_t* outKey, size_t outCapacity) {
    if (ctx == nullptr || mid == nullptr || outKey == nullptr || outCapacity < 65) {
        return AP_INVALID_ARGUMENT;
    }
    JniThreadEnv attached(ctx->vm);
    JNIEnv* env = attached.env;
    if (env == nullptr) {
        return AP_DEVICE;
    }
    auto jPub = static_cast<jbyteArray>(env->CallObjectMethod(ctx->globalAdapter, mid));
    if (env->ExceptionCheck() || jPub == nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        if (jPub != nullptr) env->DeleteLocalRef(jPub);
        return AP_DEVICE;
    }
    const jsize len = env->GetArrayLength(jPub);
    if (env->ExceptionCheck() || len != 65) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        wipeJavaByteArray(env, jPub);
        env->DeleteLocalRef(jPub);
        return AP_FORMAT;
    }
    env->GetByteArrayRegion(jPub, 0, 65, reinterpret_cast<jbyte*>(outKey));
    const bool failed = env->ExceptionCheck();
    if (failed) {
        env->ExceptionClear();
    }
    wipeJavaByteArray(env, jPub);
    env->DeleteLocalRef(jPub);
    if (failed || outKey[0] != 0x04) {
        secureZeroMem(outKey, 65);
        return AP_FORMAT;
    }
    return AP_OK;
}

int32_t jniHwSigningPublicKey(void* userData, uint8_t* outKey, size_t outCapacity) {
    auto* ctx = static_cast<JniHwDeviceKeysContext*>(userData);
    return jniReadPublicKey65(ctx, ctx != nullptr ? ctx->signingPubMid : nullptr, outKey, outCapacity);
}

int32_t jniHwAgreementPublicKey(void* userData, uint8_t* outKey, size_t outCapacity) {
    auto* ctx = static_cast<JniHwDeviceKeysContext*>(userData);
    return jniReadPublicKey65(ctx, ctx != nullptr ? ctx->agreementPubMid : nullptr, outKey, outCapacity);
}

int32_t jniHwSign(void* userData, const uint8_t* message, size_t messageSize,
                  uint8_t* outSig, size_t outCapacity) {
    auto* ctx = static_cast<JniHwDeviceKeysContext*>(userData);
    if (ctx == nullptr || outSig == nullptr || outCapacity < 64 ||
        (message == nullptr && messageSize > 0) ||
        messageSize > static_cast<size_t>(std::numeric_limits<jsize>::max())) {
        return AP_INVALID_ARGUMENT;
    }
    JniThreadEnv attached(ctx->vm);
    JNIEnv* env = attached.env;
    if (env == nullptr) {
        return AP_DEVICE;
    }

    const jsize jMsgLen = static_cast<jsize>(messageSize);
    jbyteArray jMsg = env->NewByteArray(jMsgLen);
    if (jMsg == nullptr || env->ExceptionCheck()) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return AP_INTERNAL;
    }
    if (jMsgLen > 0) {
        env->SetByteArrayRegion(jMsg, 0, jMsgLen, reinterpret_cast<const jbyte*>(message));
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
            wipeJavaByteArray(env, jMsg);
            env->DeleteLocalRef(jMsg);
            return AP_INTERNAL;
        }
    }

    auto jDer = static_cast<jbyteArray>(
        env->CallObjectMethod(ctx->globalAdapter, ctx->signDerMid, jMsg));
    wipeJavaByteArray(env, jMsg);
    env->DeleteLocalRef(jMsg);

    if (env->ExceptionCheck() || jDer == nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        if (jDer != nullptr) env->DeleteLocalRef(jDer);
        return AP_DEVICE;
    }

    const jsize derLen = env->GetArrayLength(jDer);
    if (env->ExceptionCheck() || derLen <= 0 || derLen > 128) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        wipeJavaByteArray(env, jDer);
        env->DeleteLocalRef(jDer);
        return AP_FORMAT;
    }

    std::vector<uint8_t> derBytes(static_cast<size_t>(derLen));
    env->GetByteArrayRegion(jDer, 0, derLen, reinterpret_cast<jbyte*>(derBytes.data()));
    const bool copyFailed = env->ExceptionCheck();
    if (copyFailed) {
        env->ExceptionClear();
    }
    wipeJavaByteArray(env, jDer);
    env->DeleteLocalRef(jDer);
    if (copyFailed) {
        secureZeroMem(derBytes.data(), derBytes.size());
        return AP_INTERNAL;
    }

    ScopedV2Buffer raw64;
    const int convRc = apchat_v2_p256_der_to_raw64(derBytes.data(), derBytes.size(), &raw64.buf);
    secureZeroMem(derBytes.data(), derBytes.size());
    if (convRc != AP_OK || raw64.buf.data == nullptr || raw64.buf.size != 64) {
        return convRc != AP_OK ? convRc : AP_FORMAT;
    }

    std::memcpy(outSig, raw64.buf.data, 64);
    return AP_OK;
}

int32_t jniHwAgree(void* userData, const uint8_t* peerPublicKey, size_t peerKeySize,
                   uint8_t* outSecret, size_t outCapacity) {
    auto* ctx = static_cast<JniHwDeviceKeysContext*>(userData);
    if (ctx == nullptr || peerPublicKey == nullptr || peerKeySize != 65 ||
        outSecret == nullptr || outCapacity < 32) {
        return AP_INVALID_ARGUMENT;
    }
    JniThreadEnv attached(ctx->vm);
    JNIEnv* env = attached.env;
    if (env == nullptr) {
        return AP_DEVICE;
    }

    jbyteArray jPeer = env->NewByteArray(65);
    if (jPeer == nullptr || env->ExceptionCheck()) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return AP_INTERNAL;
    }
    env->SetByteArrayRegion(jPeer, 0, 65, reinterpret_cast<const jbyte*>(peerPublicKey));
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        wipeJavaByteArray(env, jPeer);
        env->DeleteLocalRef(jPeer);
        return AP_INTERNAL;
    }

    auto jSecret = static_cast<jbyteArray>(
        env->CallObjectMethod(ctx->globalAdapter, ctx->agreeXMid, jPeer));
    wipeJavaByteArray(env, jPeer);
    env->DeleteLocalRef(jPeer);

    if (env->ExceptionCheck() || jSecret == nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        if (jSecret != nullptr) {
            wipeJavaByteArray(env, jSecret);
            env->DeleteLocalRef(jSecret);
        }
        return AP_DEVICE;
    }

    const jsize secretLen = env->GetArrayLength(jSecret);
    if (env->ExceptionCheck() || secretLen != 32) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        wipeJavaByteArray(env, jSecret);
        env->DeleteLocalRef(jSecret);
        return AP_FORMAT;
    }

    env->GetByteArrayRegion(jSecret, 0, 32, reinterpret_cast<jbyte*>(outSecret));
    const bool copyFailed = env->ExceptionCheck();
    if (copyFailed) {
        env->ExceptionClear();
    }
    wipeJavaByteArray(env, jSecret);
    env->DeleteLocalRef(jSecret);
    if (copyFailed) {
        secureZeroMem(outSecret, 32);
        return AP_INTERNAL;
    }
    return AP_OK;
}

const char* jniHwKeyStoreName(void* userData) {
    auto* ctx = static_cast<JniHwDeviceKeysContext*>(userData);
    return (ctx != nullptr && !ctx->storeName.empty()) ? ctx->storeName.c_str() : "android_keystore";
}

int32_t jniHwDeleteKeys(void* userData) {
    auto* ctx = static_cast<JniHwDeviceKeysContext*>(userData);
    if (ctx == nullptr || ctx->deleteKeysMid == nullptr) {
        return AP_UNSUPPORTED;
    }
    JniThreadEnv attached(ctx->vm);
    JNIEnv* env = attached.env;
    if (env == nullptr) {
        return AP_DEVICE;
    }
    const jint rc = env->CallIntMethod(ctx->globalAdapter, ctx->deleteKeysMid);
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        return AP_DEVICE;
    }
    return static_cast<int32_t>(rc);
}

void jniHwDestroyContext(void* userData) {
    auto* ctx = static_cast<JniHwDeviceKeysContext*>(userData);
    if (ctx == nullptr) {
        return;
    }
    {
        JniThreadEnv attached(ctx->vm);
        ctx->releaseGlobalRef(attached.env);
    }
    delete ctx;
}

std::unique_ptr<JniHwDeviceKeysContext> createHwKeysContext(
    JNIEnv* env, jobject keystoreAdapter, ap_device_keys_callbacks* outCallbacks) {
    if (env == nullptr || keystoreAdapter == nullptr || outCallbacks == nullptr) {
        return nullptr;
    }
    JavaVM* vm = nullptr;
    if (env->GetJavaVM(&vm) != JNI_OK || vm == nullptr) {
        return nullptr;
    }
    jclass ksClass = env->GetObjectClass(keystoreAdapter);
    if (ksClass == nullptr || env->ExceptionCheck()) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return nullptr;
    }

    const jmethodID signingPubMid = env->GetMethodID(ksClass, "signingPublicKeySec1", "()[B");
    const jmethodID agreementPubMid = env->GetMethodID(ksClass, "agreementPublicKeySec1", "()[B");
    const jmethodID signDerMid = env->GetMethodID(ksClass, "signDer", "([B)[B");
    const jmethodID agreeXMid = env->GetMethodID(ksClass, "agreeX", "([B)[B");
    const jmethodID deleteKeysMid = env->GetMethodID(ksClass, "deleteKeys", "()I");
    const jmethodID keyStoreNameMid = env->GetMethodID(ksClass, "keyStoreNameUtf8", "()[B");
    env->DeleteLocalRef(ksClass);

    if (env->ExceptionCheck() || signingPubMid == nullptr || agreementPubMid == nullptr ||
        signDerMid == nullptr || agreeXMid == nullptr || deleteKeysMid == nullptr ||
        keyStoreNameMid == nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return nullptr;
    }

    std::string resolvedStoreName = "android_keystore";
    auto jNameBytes = static_cast<jbyteArray>(env->CallObjectMethod(keystoreAdapter, keyStoreNameMid));
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        if (jNameBytes != nullptr) env->DeleteLocalRef(jNameBytes);
        return nullptr;
    }
    if (jNameBytes != nullptr) {
        ScopedUtf8CString nameChars(env, jNameBytes, /*wipeJavaCopy=*/false);
        env->DeleteLocalRef(jNameBytes);
        if (nameChars.ok && nameChars.c_str() != nullptr && nameChars.c_str()[0] != '\0') {
            resolvedStoreName = nameChars.c_str();
        }
    }

    jobject globalRef = env->NewGlobalRef(keystoreAdapter);
    if (globalRef == nullptr || env->ExceptionCheck()) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return nullptr;
    }

    auto ctx = std::make_unique<JniHwDeviceKeysContext>();
    ctx->vm = vm;
    ctx->globalAdapter = globalRef;
    ctx->signingPubMid = signingPubMid;
    ctx->agreementPubMid = agreementPubMid;
    ctx->signDerMid = signDerMid;
    ctx->agreeXMid = agreeXMid;
    ctx->deleteKeysMid = deleteKeysMid;
    ctx->storeName = std::move(resolvedStoreName);

    std::memset(outCallbacks, 0, sizeof(*outCallbacks));
    outCallbacks->signing_public_key = &jniHwSigningPublicKey;
    outCallbacks->agreement_public_key = &jniHwAgreementPublicKey;
    outCallbacks->sign = &jniHwSign;
    outCallbacks->agree = &jniHwAgree;
    outCallbacks->key_store_name = &jniHwKeyStoreName;
    outCallbacks->user_data = ctx.get();
    outCallbacks->destroy = &jniHwDestroyContext;
    outCallbacks->delete_keys = &jniHwDeleteKeys;
    return ctx;
}

// H-14: Thread-safe wake callback lifecycle (registered AFTER open, cleared BEFORE close/wipe/free).
struct WakeCallbackContext {
    JavaVM* vm = nullptr;
    jobject globalRunnable = nullptr;
    jmethodID runMethod = nullptr;
    bool active = true;
    int inFlight = 0;
    std::vector<std::thread::id> inFlightThreads;
    bool deferredRelease = false;
};

std::mutex g_wakeMutex;
std::condition_variable g_wakeCv;
std::unordered_map<apchat_v2_service*, std::shared_ptr<WakeCallbackContext>> g_wakeContexts;

void unregisterAndReleaseWakeContext(JNIEnv* env, apchat_v2_service* svc) {
    if (svc != nullptr) {
        apchat_v2_set_wake_callback(svc, nullptr, nullptr);
    }

    jobject refToDelete = nullptr;
    {
        std::unique_lock<std::mutex> lock(g_wakeMutex);
        auto it = g_wakeContexts.find(svc);
        if (it == g_wakeContexts.end()) {
            return;
        }
        std::shared_ptr<WakeCallbackContext> ctx = it->second;
        ctx->active = false;
        g_wakeContexts.erase(it);

        const std::thread::id selfId = std::this_thread::get_id();
        const int selfCount = static_cast<int>(
            std::count(ctx->inFlightThreads.begin(), ctx->inFlightThreads.end(), selfId));

        g_wakeCv.wait(lock, [&ctx, selfCount]() { return ctx->inFlight == selfCount; });

        if (selfCount > 0) {
            ctx->deferredRelease = true;
            return;
        }

        refToDelete = ctx->globalRunnable;
        ctx->globalRunnable = nullptr;
    }

    if (refToDelete != nullptr && env != nullptr) {
        env->DeleteGlobalRef(refToDelete);
    }
}

void nativeWakeTrampoline(void* ctxPtr) {
    auto* svc = static_cast<apchat_v2_service*>(ctxPtr);
    if (svc == nullptr) {
        return;
    }

    std::shared_ptr<WakeCallbackContext> ctx;
    const std::thread::id selfId = std::this_thread::get_id();
    {
        std::lock_guard<std::mutex> lock(g_wakeMutex);
        auto it = g_wakeContexts.find(svc);
        if (it == g_wakeContexts.end() || !it->second || !it->second->active) {
            return;
        }
        ctx = it->second;
        ctx->inFlight += 1;
        ctx->inFlightThreads.push_back(selfId);
    }

    JniThreadEnv attached(ctx->vm);

    struct InFlightGuard {
        std::shared_ptr<WakeCallbackContext> ctx;
        std::thread::id threadId;
        JNIEnv* env;

        ~InFlightGuard() {
            jobject deferredRef = nullptr;
            {
                std::lock_guard<std::mutex> lock(g_wakeMutex);
                auto it = std::find(ctx->inFlightThreads.begin(), ctx->inFlightThreads.end(), threadId);
                if (it != ctx->inFlightThreads.end()) {
                    ctx->inFlightThreads.erase(it);
                }
                ctx->inFlight -= 1;
                if (ctx->inFlight == 0 && ctx->deferredRelease && ctx->globalRunnable != nullptr) {
                    deferredRef = ctx->globalRunnable;
                    ctx->globalRunnable = nullptr;
                }
                g_wakeCv.notify_all();
            }
            if (deferredRef != nullptr && env != nullptr) {
                env->DeleteGlobalRef(deferredRef);
            }
        }
    } guard{ctx, selfId, attached.env};

    if (attached.env == nullptr || ctx->globalRunnable == nullptr || ctx->runMethod == nullptr) {
        return;
    }

    attached.env->CallVoidMethod(ctx->globalRunnable, ctx->runMethod);
    if (attached.env->ExceptionCheck()) {
        attached.env->ExceptionClear();
    }
}

apchat_v2_service* toServiceHandle(jlong handle) noexcept {
    return reinterpret_cast<apchat_v2_service*>(static_cast<uintptr_t>(handle));
}

apchat_v2_blob_reader* toBlobReaderHandle(jlong handle) noexcept {
    return reinterpret_cast<apchat_v2_blob_reader*>(static_cast<uintptr_t>(handle));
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
Java_com_autumnpartials_apchat_bridge_LiveAPChatCoreAdapter_nativeApiVersion(JNIEnv*, jclass) {
    try {
        return static_cast<jint>(apchat_v2_api_version());
    } catch (...) {
        return 0;
    }
}

JNIEXPORT jlong JNICALL
Java_com_autumnpartials_apchat_bridge_LiveAPChatCoreAdapter_nativeOpenWithKeys(
    JNIEnv* env, jclass, jbyteArray configJsonUtf8, jobject keystoreAdapter) {
    try {
        ScopedSensitiveBytes cfg(env, configJsonUtf8, /*wipeJavaCopy=*/true);
        if (!cfg.ok || !cfg.present) {
            return 0L;
        }

        std::unique_ptr<JniHwDeviceKeysContext> hwCtx;
        ap_device_keys_callbacks hwCallbacks{};
        const ap_device_keys_callbacks* callbacksPtr = nullptr;

        if (keystoreAdapter != nullptr) {
            hwCtx = createHwKeysContext(env, keystoreAdapter, &hwCallbacks);
            if (!hwCtx) {
                return 0L;
            }
            callbacksPtr = &hwCallbacks;
        }

        apchat_v2_service* svc = nullptr;
        const int rc = apchat_v2_open_with_keys(cfg.ptr(), cfg.size(), callbacksPtr, &svc);
        if (rc != AP_OK || svc == nullptr) {
            if (hwCtx) {
                hwCtx->releaseGlobalRef(env);
            }
            return 0L;
        }
        (void)hwCtx.release();
        return static_cast<jlong>(reinterpret_cast<uintptr_t>(svc));
    } catch (...) {
        return 0L;
    }
}

JNIEXPORT jint JNICALL
Java_com_autumnpartials_apchat_bridge_LiveAPChatCoreAdapter_nativeStart(
    JNIEnv*, jclass, jlong handle) {
    try {
        return static_cast<jint>(apchat_v2_start(toServiceHandle(handle)));
    } catch (...) {
        return static_cast<jint>(AP_INTERNAL);
    }
}

JNIEXPORT jint JNICALL
Java_com_autumnpartials_apchat_bridge_LiveAPChatCoreAdapter_nativeSetWakeCallback(
    JNIEnv* env, jclass, jlong handle, jobject runnable) {
    try {
        apchat_v2_service* svc = toServiceHandle(handle);
        if (svc == nullptr) {
            return static_cast<jint>(AP_INVALID_ARGUMENT);
        }

        if (runnable == nullptr) {
            unregisterAndReleaseWakeContext(env, svc);
            return static_cast<jint>(AP_OK);
        }

        JavaVM* vm = nullptr;
        if (env->GetJavaVM(&vm) != JNI_OK || vm == nullptr) {
            return static_cast<jint>(AP_INTERNAL);
        }
        jclass runnableClass = env->GetObjectClass(runnable);
        if (runnableClass == nullptr || env->ExceptionCheck()) {
            if (env->ExceptionCheck()) env->ExceptionClear();
            return static_cast<jint>(AP_INVALID_ARGUMENT);
        }
        jmethodID runMid = env->GetMethodID(runnableClass, "run", "()V");
        env->DeleteLocalRef(runnableClass);
        if (runMid == nullptr || env->ExceptionCheck()) {
            if (env->ExceptionCheck()) env->ExceptionClear();
            return static_cast<jint>(AP_INVALID_ARGUMENT);
        }

        jobject globalRef = env->NewGlobalRef(runnable);
        if (globalRef == nullptr || env->ExceptionCheck()) {
            if (env->ExceptionCheck()) env->ExceptionClear();
            return static_cast<jint>(AP_INTERNAL);
        }

        unregisterAndReleaseWakeContext(env, svc);

        auto ctx = std::make_shared<WakeCallbackContext>();
        ctx->vm = vm;
        ctx->globalRunnable = globalRef;
        ctx->runMethod = runMid;
        ctx->active = true;
        ctx->inFlight = 0;

        {
            std::lock_guard<std::mutex> lock(g_wakeMutex);
            g_wakeContexts[svc] = ctx;
        }

        const int rc = apchat_v2_set_wake_callback(svc, &nativeWakeTrampoline, svc);
        if (rc != AP_OK) {
            unregisterAndReleaseWakeContext(env, svc);
        }
        return static_cast<jint>(rc);
    } catch (...) {
        return static_cast<jint>(AP_INTERNAL);
    }
}

JNIEXPORT jbyteArray JNICALL
Java_com_autumnpartials_apchat_bridge_LiveAPChatCoreAdapter_nativeDrainEvents(
    JNIEnv* env, jclass, jlong handle) {
    try {
        ScopedV2Buffer out;
        const int rc = apchat_v2_drain_events(toServiceHandle(handle), &out.buf);
        if (rc != AP_OK) {
            return nullptr;
        }
        return out.toJavaByteArray(env);
    } catch (...) {
        return nullptr;
    }
}

JNIEXPORT jbyteArray JNICALL
Java_com_autumnpartials_apchat_bridge_LiveAPChatCoreAdapter_nativeSnapshot(
    JNIEnv* env, jclass, jlong handle, jbyteArray kindUtf8, jbyteArray paramsJsonUtf8) {
    try {
        ScopedUtf8CString kindStr(env, kindUtf8);
        ScopedSensitiveBytes params(env, paramsJsonUtf8, /*wipeJavaCopy=*/false);
        if (!kindStr.ok || kindStr.c_str() == nullptr || !params.ok) {
            return nullptr;
        }
        const char* pPtr = (params.present && params.size() > 0) ? params.ptr() : nullptr;
        const size_t pLen = (params.present && params.size() > 0) ? params.size() : 0;
        ScopedV2Buffer out;
        const int rc = apchat_v2_snapshot(
            toServiceHandle(handle), kindStr.c_str(), pPtr, pLen, &out.buf);
        if (rc != AP_OK) {
            return nullptr;
        }
        return out.toJavaByteArray(env);
    } catch (...) {
        return nullptr;
    }
}

JNIEXPORT jbyteArray JNICALL
Java_com_autumnpartials_apchat_bridge_LiveAPChatCoreAdapter_nativeDispatchIntent(
    JNIEnv* env, jclass, jlong handle, jbyteArray actionUtf8, jbyteArray paramsJsonUtf8) {
    try {
        ScopedUtf8CString actionStr(env, actionUtf8);
        ScopedSensitiveBytes params(env, paramsJsonUtf8, /*wipeJavaCopy=*/false);
        if (!actionStr.ok || actionStr.c_str() == nullptr || !params.ok) {
            return nullptr;
        }
        const char* pPtr = (params.present && params.size() > 0) ? params.ptr() : nullptr;
        const size_t pLen = (params.present && params.size() > 0) ? params.size() : 0;
        ScopedV2Buffer out;
        const int rc = apchat_v2_dispatch_intent(
            toServiceHandle(handle), actionStr.c_str(), pPtr, pLen, &out.buf);
        if (rc != AP_OK) {
            return nullptr;
        }
        return out.toJavaByteArray(env);
    } catch (...) {
        return nullptr;
    }
}

JNIEXPORT jint JNICALL
Java_com_autumnpartials_apchat_bridge_LiveAPChatCoreAdapter_nativeOnForeground(
    JNIEnv*, jclass, jlong handle) {
    try {
        return static_cast<jint>(apchat_v2_on_foreground(toServiceHandle(handle)));
    } catch (...) {
        return static_cast<jint>(AP_INTERNAL);
    }
}

JNIEXPORT jint JNICALL
Java_com_autumnpartials_apchat_bridge_LiveAPChatCoreAdapter_nativeOnBackground(
    JNIEnv*, jclass, jlong handle) {
    try {
        return static_cast<jint>(apchat_v2_on_background(toServiceHandle(handle)));
    } catch (...) {
        return static_cast<jint>(AP_INTERNAL);
    }
}

JNIEXPORT jint JNICALL
Java_com_autumnpartials_apchat_bridge_LiveAPChatCoreAdapter_nativeOnNetworkChanged(
    JNIEnv*, jclass, jlong handle) {
    try {
        return static_cast<jint>(apchat_v2_on_network_changed(toServiceHandle(handle)));
    } catch (...) {
        return static_cast<jint>(AP_INTERNAL);
    }
}

JNIEXPORT jint JNICALL
Java_com_autumnpartials_apchat_bridge_LiveAPChatCoreAdapter_nativeOnPushWake(
    JNIEnv*, jclass, jlong handle, jint budgetMs) {
    try {
        const uint32_t safeBudget = budgetMs > 0 ? static_cast<uint32_t>(budgetMs) : 0U;
        return static_cast<jint>(apchat_v2_on_push_wake(toServiceHandle(handle), safeBudget));
    } catch (...) {
        return static_cast<jint>(AP_INTERNAL);
    }
}

JNIEXPORT jbyteArray JNICALL
Java_com_autumnpartials_apchat_bridge_LiveAPChatCoreAdapter_nativeBlobImportFd(
    JNIEnv* env, jclass, jlong handle, jint fd, jbyteArray convIdHexUtf8,
    jbyteArray mimeHintUtf8, jbyteArray filenameUtf8, jbyteArray captionUtf8) {
    try {
        ScopedUtf8CString convStr(env, convIdHexUtf8);
        ScopedUtf8CString mimeStr(env, mimeHintUtf8);
        ScopedUtf8CString fileStr(env, filenameUtf8);
        ScopedUtf8CString captionStr(env, captionUtf8);
        if (!convStr.ok || !mimeStr.ok || !fileStr.ok || !captionStr.ok ||
            convStr.c_str() == nullptr || mimeStr.c_str() == nullptr ||
            fileStr.c_str() == nullptr || captionStr.c_str() == nullptr) {
            return nullptr;
        }
        ScopedV2Buffer out;
        const int rc = apchat_v2_blob_import_fd(
            toServiceHandle(handle),
            static_cast<int>(fd),
            convStr.c_str(),
            mimeStr.c_str(),
            fileStr.c_str(),
            captionStr.c_str(),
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
Java_com_autumnpartials_apchat_bridge_LiveAPChatCoreAdapter_nativeBlobReaderOpen(
    JNIEnv* env, jclass, jlong handle, jbyteArray blobIdHexUtf8) {
    try {
        ScopedUtf8CString blobIdStr(env, blobIdHexUtf8);
        if (!blobIdStr.ok || blobIdStr.c_str() == nullptr) {
            return 0L;
        }
        apchat_v2_blob_reader* reader = nullptr;
        const int rc = apchat_v2_blob_reader_open(
            toServiceHandle(handle), blobIdStr.c_str(), &reader);
        if (rc != AP_OK || reader == nullptr) {
            return 0L;
        }
        return static_cast<jlong>(reinterpret_cast<uintptr_t>(reader));
    } catch (...) {
        return 0L;
    }
}

JNIEXPORT jbyteArray JNICALL
Java_com_autumnpartials_apchat_bridge_LiveAPChatCoreAdapter_nativeBlobReaderReadAt(
    JNIEnv* env, jclass, jlong readerHandle, jlong offset, jint maxLen) {
    try {
        apchat_v2_blob_reader* reader = toBlobReaderHandle(readerHandle);
        if (reader == nullptr || offset < 0 || maxLen < 0) {
            return nullptr;
        }
        if (maxLen == 0) {
            jbyteArray empty = env->NewByteArray(0);
            if (env->ExceptionCheck()) {
                env->ExceptionClear();
                return nullptr;
            }
            return empty;
        }
        std::vector<uint8_t> buf(static_cast<size_t>(maxLen));
        size_t outRead = 0;
        const int rc = apchat_v2_blob_reader_read_at(
            reader, static_cast<uint64_t>(offset), buf.data(), buf.size(), &outRead);
        if (rc != AP_OK || outRead > buf.size() ||
            outRead > static_cast<size_t>(std::numeric_limits<jsize>::max())) {
            secureZeroMem(buf.data(), buf.size());
            return nullptr;
        }
        const jsize len = static_cast<jsize>(outRead);
        jbyteArray out = env->NewByteArray(len);
        if (out == nullptr || env->ExceptionCheck()) {
            if (env->ExceptionCheck()) env->ExceptionClear();
            secureZeroMem(buf.data(), buf.size());
            return nullptr;
        }
        if (len > 0) {
            env->SetByteArrayRegion(out, 0, len, reinterpret_cast<const jbyte*>(buf.data()));
            if (env->ExceptionCheck()) {
                env->ExceptionClear();
                env->DeleteLocalRef(out);
                secureZeroMem(buf.data(), buf.size());
                return nullptr;
            }
        }
        secureZeroMem(buf.data(), buf.size());
        return out;
    } catch (...) {
        return nullptr;
    }
}

JNIEXPORT void JNICALL
Java_com_autumnpartials_apchat_bridge_LiveAPChatCoreAdapter_nativeBlobReaderClose(
    JNIEnv*, jclass, jlong readerHandle) {
    try {
        apchat_v2_blob_reader* reader = toBlobReaderHandle(readerHandle);
        if (reader != nullptr) {
            apchat_v2_blob_reader_close(reader);
        }
    } catch (...) {
    }
}

// ---- Real Invite & Two-Phase Safety Code JNI bindings (C-03, M-41) ----

JNIEXPORT jbyteArray JNICALL
Java_com_autumnpartials_apchat_bridge_LiveAPChatCoreAdapter_nativeInviteParse(
    JNIEnv* env, jclass, jbyteArray uriOrCodeUtf8) {
    try {
        ScopedUtf8CString codeStr(env, uriOrCodeUtf8);
        if (!codeStr.ok || codeStr.c_str() == nullptr) {
            return nullptr;
        }
        ScopedV2Buffer out;
        if (apchat_v2_invite_parse(codeStr.c_str(), &out.buf) != AP_OK) {
            return nullptr;
        }
        return out.toJavaByteArray(env);
    } catch (...) {
        return nullptr;
    }
}

JNIEXPORT jbyteArray JNICALL
Java_com_autumnpartials_apchat_bridge_LiveAPChatCoreAdapter_nativeInviteCreate(
    JNIEnv* env, jclass, jlong handle, jbyteArray displayNameUtf8) {
    try {
        ScopedUtf8CString nameStr(env, displayNameUtf8);
        if (!nameStr.ok) {
            return nullptr;
        }
        ScopedV2Buffer out;
        if (apchat_v2_invite_create(
                toServiceHandle(handle),
                nameStr.c_str() != nullptr ? nameStr.c_str() : "",
                &out.buf) != AP_OK) {
            return nullptr;
        }
        return out.toJavaByteArray(env);
    } catch (...) {
        return nullptr;
    }
}

JNIEXPORT jbyteArray JNICALL
Java_com_autumnpartials_apchat_bridge_LiveAPChatCoreAdapter_nativeInviteAccept(
    JNIEnv* env, jclass, jlong handle, jbyteArray uriOrCodeUtf8,
    jbyteArray boxAHexUtf8, jbyteArray displayNameUtf8) {
    try {
        ScopedUtf8CString codeStr(env, uriOrCodeUtf8);
        ScopedUtf8CString boxStr(env, boxAHexUtf8);
        ScopedUtf8CString nameStr(env, displayNameUtf8);
        if (!codeStr.ok || codeStr.c_str() == nullptr || !boxStr.ok || !nameStr.ok) {
            return nullptr;
        }
        ScopedV2Buffer out;
        const int rc = apchat_v2_invite_accept(
            toServiceHandle(handle),
            codeStr.c_str(),
            boxStr.c_str() != nullptr ? boxStr.c_str() : "",
            nameStr.c_str() != nullptr ? nameStr.c_str() : "",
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
Java_com_autumnpartials_apchat_bridge_LiveAPChatCoreAdapter_nativeInviteComplete(
    JNIEnv* env, jclass, jlong handle, jbyteArray handleHexUtf8, jbyteArray boxBHexUtf8) {
    try {
        ScopedUtf8CString hStr(env, handleHexUtf8);
        ScopedUtf8CString boxBStr(env, boxBHexUtf8);
        if (!hStr.ok || hStr.c_str() == nullptr || !boxBStr.ok || boxBStr.c_str() == nullptr) {
            return nullptr;
        }
        ScopedV2Buffer out;
        if (apchat_v2_invite_complete(
                toServiceHandle(handle), hStr.c_str(), boxBStr.c_str(), &out.buf) != AP_OK) {
            return nullptr;
        }
        return out.toJavaByteArray(env);
    } catch (...) {
        return nullptr;
    }
}

JNIEXPORT jint JNICALL
Java_com_autumnpartials_apchat_bridge_LiveAPChatCoreAdapter_nativeVerifyContactSafetyCode(
    JNIEnv* env, jclass, jlong handle, jbyteArray userFpHexUtf8, jbyteArray safetyCodeUtf8) {
    try {
        ScopedUtf8CString fpStr(env, userFpHexUtf8);
        ScopedUtf8CString safetyStr(env, safetyCodeUtf8);
        if (!fpStr.ok || fpStr.c_str() == nullptr || !safetyStr.ok || safetyStr.c_str() == nullptr) {
            return static_cast<jint>(AP_INVALID_ARGUMENT);
        }
        return static_cast<jint>(apchat_v2_verify_contact_safety_code(
            toServiceHandle(handle), fpStr.c_str(), safetyStr.c_str()));
    } catch (...) {
        return static_cast<jint>(AP_INTERNAL);
    }
}

// ---- Gateway, Zero-TOFU DNS TXT, Account Registration & Device Management (C-09, H-16, H-21) ----

JNIEXPORT jbyteArray JNICALL
Java_com_autumnpartials_apchat_bridge_LiveAPChatCoreAdapter_nativeGatewayConfigure(
    JNIEnv* env, jclass, jlong handle, jbyteArray configJsonUtf8) {
    try {
        ScopedSensitiveBytes cfg(env, configJsonUtf8, /*wipeJavaCopy=*/false);
        if (!cfg.ok || !cfg.present || cfg.size() == 0) {
            return nullptr;
        }
        ScopedV2Buffer out;
        if (apchat_v2_gateway_configure(
                toServiceHandle(handle), cfg.ptr(), cfg.size(), &out.buf) != AP_OK) {
            return nullptr;
        }
        return out.toJavaByteArray(env);
    } catch (...) {
        return nullptr;
    }
}

JNIEXPORT jbyteArray JNICALL
Java_com_autumnpartials_apchat_bridge_LiveAPChatCoreAdapter_nativeRegisterAccount(
    JNIEnv* env, jclass, jlong handle, jbyteArray emailUtf8) {
    try {
        ScopedUtf8CString emailStr(env, emailUtf8);
        if (!emailStr.ok || emailStr.c_str() == nullptr) {
            return nullptr;
        }
        ScopedV2Buffer out;
        if (apchat_v2_register_account(toServiceHandle(handle), emailStr.c_str(), &out.buf) != AP_OK) {
            return nullptr;
        }
        return out.toJavaByteArray(env);
    } catch (...) {
        return nullptr;
    }
}

JNIEXPORT jbyteArray JNICALL
Java_com_autumnpartials_apchat_bridge_LiveAPChatCoreAdapter_nativeDeviceAdd(
    JNIEnv* env, jclass, jlong handle, jbyteArray emailUtf8) {
    try {
        ScopedUtf8CString emailStr(env, emailUtf8);
        if (!emailStr.ok || emailStr.c_str() == nullptr) {
            return nullptr;
        }
        ScopedV2Buffer out;
        if (apchat_v2_device_add(toServiceHandle(handle), emailStr.c_str(), &out.buf) != AP_OK) {
            return nullptr;
        }
        return out.toJavaByteArray(env);
    } catch (...) {
        return nullptr;
    }
}

JNIEXPORT jbyteArray JNICALL
Java_com_autumnpartials_apchat_bridge_LiveAPChatCoreAdapter_nativeSubmitTotpCode(
    JNIEnv* env, jclass, jlong handle, jbyteArray totpCodeUtf8) {
    try {
        ScopedUtf8CString codeStr(env, totpCodeUtf8, /*wipeJavaCopy=*/true);
        if (!codeStr.ok || codeStr.c_str() == nullptr) {
            return nullptr;
        }
        ScopedV2Buffer out;
        if (apchat_v2_submit_totp_code(toServiceHandle(handle), codeStr.c_str(), &out.buf) != AP_OK) {
            return nullptr;
        }
        return out.toJavaByteArray(env);
    } catch (...) {
        return nullptr;
    }
}

JNIEXPORT jbyteArray JNICALL
Java_com_autumnpartials_apchat_bridge_LiveAPChatCoreAdapter_nativeApproveDeviceAdd(
    JNIEnv* env, jclass, jlong handle, jbyteArray pairingIdHexUtf8, jboolean approve) {
    try {
        ScopedUtf8CString pidStr(env, pairingIdHexUtf8);
        if (!pidStr.ok || pidStr.c_str() == nullptr) {
            return nullptr;
        }
        ScopedV2Buffer out;
        if (apchat_v2_approve_device_add(
                toServiceHandle(handle), pidStr.c_str(), approve ? 1 : 0, &out.buf) != AP_OK) {
            return nullptr;
        }
        return out.toJavaByteArray(env);
    } catch (...) {
        return nullptr;
    }
}

JNIEXPORT jbyteArray JNICALL
Java_com_autumnpartials_apchat_bridge_LiveAPChatCoreAdapter_nativeRevokeDevice(
    JNIEnv* env, jclass, jlong handle, jbyteArray deviceIdHexUtf8) {
    try {
        ScopedUtf8CString devStr(env, deviceIdHexUtf8);
        if (!devStr.ok || devStr.c_str() == nullptr) {
            return nullptr;
        }
        ScopedV2Buffer out;
        if (apchat_v2_revoke_device(toServiceHandle(handle), devStr.c_str(), &out.buf) != AP_OK) {
            return nullptr;
        }
        return out.toJavaByteArray(env);
    } catch (...) {
        return nullptr;
    }
}

JNIEXPORT jbyteArray JNICALL
Java_com_autumnpartials_apchat_bridge_LiveAPChatCoreAdapter_nativeListAccountDevices(
    JNIEnv* env, jclass, jlong handle) {
    try {
        ScopedV2Buffer out;
        if (apchat_v2_list_account_devices(toServiceHandle(handle), &out.buf) != AP_OK) {
            return nullptr;
        }
        return out.toJavaByteArray(env);
    } catch (...) {
        return nullptr;
    }
}

JNIEXPORT jbyteArray JNICALL
Java_com_autumnpartials_apchat_bridge_LiveAPChatCoreAdapter_nativeStatusJson(
    JNIEnv* env, jclass, jlong handle) {
    try {
        ScopedV2Buffer out;
        if (apchat_v2_status_json(toServiceHandle(handle), &out.buf) != AP_OK) {
            return nullptr;
        }
        return out.toJavaByteArray(env);
    } catch (...) {
        return nullptr;
    }
}

JNIEXPORT jint JNICALL
Java_com_autumnpartials_apchat_bridge_LiveAPChatCoreAdapter_nativeClose(
    JNIEnv* env, jclass, jlong handle) {
    try {
        apchat_v2_service* svc = toServiceHandle(handle);
        if (svc == nullptr) {
            return static_cast<jint>(AP_INVALID_ARGUMENT);
        }
        // H-14: Always clear wake callback BEFORE apchat_v2_close!
        unregisterAndReleaseWakeContext(env, svc);
        return static_cast<jint>(apchat_v2_close(svc));
    } catch (...) {
        return static_cast<jint>(AP_INTERNAL);
    }
}

JNIEXPORT void JNICALL
Java_com_autumnpartials_apchat_bridge_LiveAPChatCoreAdapter_nativeFree(
    JNIEnv* env, jclass, jlong handle) {
    try {
        apchat_v2_service* svc = toServiceHandle(handle);
        if (svc == nullptr) {
            return;
        }
        unregisterAndReleaseWakeContext(env, svc);
        apchat_v2_free(svc);
    } catch (...) {
    }
}

JNIEXPORT jint JNICALL
Java_com_autumnpartials_apchat_bridge_LiveAPChatCoreAdapter_nativeWipeDevice(
    JNIEnv* env, jclass, jlong handle) {
    try {
        apchat_v2_service* svc = toServiceHandle(handle);
        if (svc == nullptr) {
            return static_cast<jint>(AP_INVALID_ARGUMENT);
        }
        unregisterAndReleaseWakeContext(env, svc);
        return static_cast<jint>(apchat_v2_wipe_device(svc));
    } catch (...) {
        return static_cast<jint>(AP_INTERNAL);
    }
}

JNIEXPORT jbyteArray JNICALL
Java_com_autumnpartials_apchat_bridge_LiveAPChatCoreAdapter_nativeLastError(JNIEnv* env, jclass) {
    try {
        ScopedV2Buffer out;
        if (apchat_v2_last_error(&out.buf) != AP_OK) {
            return nullptr;
        }
        return out.toJavaByteArray(env);
    } catch (...) {
        return nullptr;
    }
}

JNIEXPORT jbyteArray JNICALL
Java_com_autumnpartials_apchat_bridge_LiveAPChatCoreAdapter_nativeLastErrorJson(JNIEnv* env, jclass) {
    try {
        ScopedV2Buffer out;
        if (apchat_v2_last_error_json(&out.buf) != AP_OK) {
            return nullptr;
        }
        return out.toJavaByteArray(env);
    } catch (...) {
        return nullptr;
    }
}

}  // extern "C"
