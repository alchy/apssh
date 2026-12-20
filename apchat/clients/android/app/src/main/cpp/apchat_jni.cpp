// @component apchat_c_v2
// @purpose   JNI most pro hlavni proces Android klienta APChat (libapchat_jni.so) s HW klici Android Keystore P-256.
// @depends   ap_c
// @thread    any
//
// Linkuje VYHRADNE libapchat_v2.so — nikdy neobsahuje zadny kod z apchat_totp!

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

extern "C" {
APCHAT_V2_API int apchat_v2_open_with_keys(const char* config_json, size_t config_size,
                                           const ap_device_keys_callbacks* hw_keys,
                                           apchat_v2_service** out);
APCHAT_V2_API int apchat_v2_p256_der_to_raw64(const uint8_t* der_sig, size_t der_size,
                                              ap_buffer* out_raw64);
}

namespace {

// Explicitni bezpecne nulovani citlivych bufferu (memset_s pokud dostupne, jinak volatile bariera).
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

// RAII obal nad ap_buffer zajistujici 100% uvolneni pres apchat_v2_buffer_free na vsech vetvich.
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

// Bezpecna kopie jbyteArray do std::vector<char> s automatickym vynulovanim v destruktoru.
struct ScopedSensitiveBytes {
    std::vector<char> data;
    bool ok = true;

    explicit ScopedSensitiveBytes(JNIEnv* env, jbyteArray array, bool wipeJavaCopy = false) {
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
        if (wipeJavaCopy) {
            wipeJavaByteArray(env, array);
        }
    }

    ~ScopedSensitiveBytes() {
        if (!data.empty()) {
            secureZeroMem(data.data(), data.size());
        }
    }

    const char* ptr() const noexcept { return data.empty() ? nullptr : data.data(); }
    size_t size() const noexcept { return data.size(); }
};

// RAII obal nad jstring -> UTF-8 const char*.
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

// ---- Hardwarove klice Android Keystore P-256 (ap_device_keys_callbacks) ----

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

    // Prevod ASN.1 DER podpisu z Android Keystore na kanonicky 64B Low-S r || s pres C ABI v2.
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
    // Okamzite nulovani 32B ECDH sdileneho tajemstvi na JVM heapu!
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
    const jmethodID keyStoreNameMid = env->GetMethodID(ksClass, "keyStoreName", "()Ljava/lang/String;");
    env->DeleteLocalRef(ksClass);

    if (env->ExceptionCheck() || signingPubMid == nullptr || agreementPubMid == nullptr ||
        signDerMid == nullptr || agreeXMid == nullptr || deleteKeysMid == nullptr ||
        keyStoreNameMid == nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return nullptr;
    }

    std::string resolvedStoreName = "android_keystore";
    auto jName = static_cast<jstring>(env->CallObjectMethod(keystoreAdapter, keyStoreNameMid));
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        if (jName != nullptr) env->DeleteLocalRef(jName);
        return nullptr;
    }
    if (jName != nullptr) {
        ScopedUtfChars nameChars(env, jName);
        if (nameChars.ok && nameChars.c_str() != nullptr && nameChars.c_str()[0] != '\0') {
            resolvedStoreName = nameChars.c_str();
        }
        env->DeleteLocalRef(jName);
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

// C2: Bezpecny kontext wake callbacku chraneny shared_ptr + inFlight citacem + CV.
// DeleteGlobalRef se NIKDY nezavola, dokud bezi jakekoli in-flight nativeWakeTrampoline volani.
// Re-entrantni volani z tehoz vlakna odklada DeleteGlobalRef do destruktoru InFlightGuard (bez self-deadlocku).
struct WakeCallbackContext {
    JavaVM* vm = nullptr;
    jobject globalRunnable = nullptr;
    jmethodID runMethod = nullptr;
    bool active = true;
    int inFlight = 0;
    std::thread::id inFlightThreadId{};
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

    JniThreadEnv attachGuard(nullptr);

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
        ctx->inFlightThreadId = selfId;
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
                if (ctx->inFlight == 0) {
                    ctx->inFlightThreadId = std::thread::id{};
                    if (ctx->deferredRelease && ctx->globalRunnable != nullptr) {
                        deferredRef = ctx->globalRunnable;
                        ctx->globalRunnable = nullptr;
                    }
                    g_wakeCv.notify_all();
                } else {
                    ctx->inFlightThreadId =
                        ctx->inFlightThreads.empty() ? std::thread::id{} : ctx->inFlightThreads.back();
                    g_wakeCv.notify_all();
                }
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
        // Konfigurace obsahuje master_key_hex — po predani C ABI ji okamzite nulujeme na JVM i C++ strane.
        ScopedSensitiveBytes cfg(env, configJsonUtf8, /*wipeJavaCopy=*/true);
        if (!cfg.ok) {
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
        // Pri AP_OK prebira vlastnictvi hwCtx sluzba apchat_v2_service (uvolni v destroy callbacku).
        (void)hwCtx.release();
        return static_cast<jlong>(reinterpret_cast<uintptr_t>(svc));
    } catch (...) {
        return 0L;
    }
}

JNIEXPORT jlong JNICALL
Java_com_autumnpartials_apchat_bridge_LiveAPChatCoreAdapter_nativeOpen(
    JNIEnv* env, jclass cls, jbyteArray configJsonUtf8) {
    return Java_com_autumnpartials_apchat_bridge_LiveAPChatCoreAdapter_nativeOpenWithKeys(
        env, cls, configJsonUtf8, nullptr);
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
            if (env->ExceptionCheck()) {
                env->ExceptionClear();
            }
            return static_cast<jint>(AP_INVALID_ARGUMENT);
        }
        jmethodID runMid = env->GetMethodID(runnableClass, "run", "()V");
        env->DeleteLocalRef(runnableClass);
        if (runMid == nullptr || env->ExceptionCheck()) {
            if (env->ExceptionCheck()) {
                env->ExceptionClear();
            }
            return static_cast<jint>(AP_INVALID_ARGUMENT);
        }

        jobject globalRef = env->NewGlobalRef(runnable);
        if (globalRef == nullptr || env->ExceptionCheck()) {
            if (env->ExceptionCheck()) {
                env->ExceptionClear();
            }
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
    JNIEnv* env, jclass, jlong handle, jstring kind, jbyteArray paramsJsonUtf8) {
    try {
        ScopedUtfChars kindStr(env, kind);
        ScopedSensitiveBytes params(env, paramsJsonUtf8, /*wipeJavaCopy=*/false);
        if (!kindStr.ok || !params.ok) {
            return nullptr;
        }
        ScopedV2Buffer out;
        const int rc = apchat_v2_snapshot(
            toServiceHandle(handle), kindStr.c_str(), params.ptr(), params.size(), &out.buf);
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
    JNIEnv* env, jclass, jlong handle, jstring action, jbyteArray paramsJsonUtf8) {
    try {
        ScopedUtfChars actionStr(env, action);
        ScopedSensitiveBytes params(env, paramsJsonUtf8, /*wipeJavaCopy=*/false);
        if (!actionStr.ok || !params.ok) {
            return nullptr;
        }
        ScopedV2Buffer out;
        const int rc = apchat_v2_dispatch_intent(
            toServiceHandle(handle), actionStr.c_str(), params.ptr(), params.size(), &out.buf);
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
    JNIEnv* env, jclass, jlong handle, jint fd, jstring convIdHex,
    jstring mimeHint, jstring filename, jstring caption) {
    try {
        ScopedUtfChars convStr(env, convIdHex);
        ScopedUtfChars mimeStr(env, mimeHint);
        ScopedUtfChars fileStr(env, filename);
        ScopedUtfChars captionStr(env, caption);
        if (!convStr.ok || !mimeStr.ok || !fileStr.ok || !captionStr.ok) {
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
    JNIEnv* env, jclass, jlong handle, jstring blobIdHex) {
    try {
        ScopedUtfChars blobIdStr(env, blobIdHex);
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
            if (env->ExceptionCheck()) {
                env->ExceptionClear();
            }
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

JNIEXPORT jint JNICALL
Java_com_autumnpartials_apchat_bridge_LiveAPChatCoreAdapter_nativeClose(
    JNIEnv* env, jclass, jlong handle) {
    try {
        apchat_v2_service* svc = toServiceHandle(handle);
        if (svc == nullptr) {
            return static_cast<jint>(AP_INVALID_ARGUMENT);
        }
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
