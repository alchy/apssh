// @component apssh_c
// @purpose   JNI most pro Android klienta APSSH (libapssh_jni.so) nad apssh_shared s HW klici Android Keystore P-256.
// @depends   -
// @thread    any

#define __STDC_WANT_LIB_EXT1__ 1

#include <apssh/apssh_access_c.h>
#include <ithaca/ap/ap_c.h>
#include <jni.h>

#ifdef __linux__
#  include <sys/prctl.h>
#endif

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
#include <memory>
#include <string>
#include <vector>

namespace {

// Explicitni bezpecne nulovani citlivych bufferu (heslo SSH, TOTP kody, ECDH tajemstvi).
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

// RAII obal nad ap_buffer zajistujici 100% uvolneni pres ap_buffer_free.
struct ScopedApBuffer {
    ap_buffer buf{nullptr, 0};

    ScopedApBuffer() = default;
    ~ScopedApBuffer() { reset(); }

    ScopedApBuffer(const ScopedApBuffer&) = delete;
    ScopedApBuffer& operator=(const ScopedApBuffer&) = delete;

    void reset() noexcept {
        if (buf.data != nullptr || buf.size != 0) {
            ap_buffer_free(&buf);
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
            if (env->ExceptionCheck()) env->ExceptionClear();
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

// Bezpecna kopie jbyteArray s volitelnym okamzitym vynulovanim Java kopie a nulovanim C++ pameti v destruktoru.
struct ScopedBytes {
    std::vector<uint8_t> data;
    bool present = false;
    bool ok = true;

    ScopedBytes(JNIEnv* env, jbyteArray array, bool wipeJavaCopy = false) {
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
        if (len > 0) {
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
    }

    ~ScopedBytes() {
        if (!data.empty()) {
            secureZeroMem(data.data(), data.size());
        }
    }

    const uint8_t* ptr() const noexcept {
        if (!present) {
            return nullptr;
        }
        static constexpr uint8_t kEmptyByte = 0;
        return data.empty() ? &kEmptyByte : data.data();
    }

    size_t size() const noexcept { return data.size(); }
};

// NUL-terminovana kopie citliveho jbyteArray (napr. 6mistny TOTP kod) s okamzitym vynulovanim.
struct ScopedSecretCString {
    std::vector<char> data;
    bool ok = true;

    ScopedSecretCString(JNIEnv* env, jbyteArray array) {
        if (array == nullptr) {
            ok = false;
            return;
        }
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
            wipeJavaByteArray(env, array);
        }
        data[static_cast<size_t>(len)] = '\0';
    }

    ~ScopedSecretCString() {
        if (!data.empty()) {
            secureZeroMem(data.data(), data.size());
        }
    }

    const char* c_str() const noexcept { return data.empty() ? "" : data.data(); }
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
                if (e->ExceptionCheck()) env->ExceptionClear();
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

// ---- Hardwarove klice Android Keystore P-256 (ap_device_keys_callbacks + ap_p256_der_to_raw64) ----

struct JniApsshHwKeysContext {
    JavaVM* vm = nullptr;
    jobject globalKeys = nullptr;
    jmethodID signingPubMid = nullptr;
    jmethodID agreementPubMid = nullptr;
    jmethodID signDerMid = nullptr;
    jmethodID agreeXMid = nullptr;
    jmethodID deleteKeysMid = nullptr;
    std::string storeName = "android_keystore";

    void releaseGlobalRef(JNIEnv* env) noexcept {
        if (globalKeys != nullptr && env != nullptr) {
            env->DeleteGlobalRef(globalKeys);
            globalKeys = nullptr;
        }
    }
};

int32_t jniReadSec1Key65(JniApsshHwKeysContext* ctx, jmethodID mid,
                         uint8_t* outKey, size_t outCapacity) {
    if (ctx == nullptr || mid == nullptr || outKey == nullptr || outCapacity < 65) {
        return AP_INVALID_ARGUMENT;
    }
    JniThreadEnv attached(ctx->vm);
    JNIEnv* env = attached.env;
    if (env == nullptr) {
        return AP_DEVICE;
    }
    auto jPub = static_cast<jbyteArray>(env->CallObjectMethod(ctx->globalKeys, mid));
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
    const bool copyFailed = env->ExceptionCheck();
    if (copyFailed) {
        env->ExceptionClear();
    }
    wipeJavaByteArray(env, jPub);
    env->DeleteLocalRef(jPub);
    if (copyFailed || outKey[0] != 0x04) {
        secureZeroMem(outKey, 65);
        return AP_FORMAT;
    }
    return AP_OK;
}

int32_t jniApsshSigningPublicKey(void* userData, uint8_t* outKey, size_t outCapacity) {
    auto* ctx = static_cast<JniApsshHwKeysContext*>(userData);
    return jniReadSec1Key65(ctx, ctx != nullptr ? ctx->signingPubMid : nullptr, outKey, outCapacity);
}

int32_t jniApsshAgreementPublicKey(void* userData, uint8_t* outKey, size_t outCapacity) {
    auto* ctx = static_cast<JniApsshHwKeysContext*>(userData);
    return jniReadSec1Key65(ctx, ctx != nullptr ? ctx->agreementPubMid : nullptr, outKey, outCapacity);
}

int32_t jniApsshSign(void* userData, const uint8_t* message, size_t messageSize,
                     uint8_t* outSig, size_t outCapacity) {
    auto* ctx = static_cast<JniApsshHwKeysContext*>(userData);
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
        env->CallObjectMethod(ctx->globalKeys, ctx->signDerMid, jMsg));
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

    // Prevod ASN.1 DER podpisu z Android Keystore na kanonicky 64B Low-S r || s pres ap_p256_der_to_raw64.
    ScopedApBuffer raw64;
    const int32_t convRc = ap_p256_der_to_raw64(derBytes.data(), derBytes.size(), &raw64.buf);
    secureZeroMem(derBytes.data(), derBytes.size());
    if (convRc != AP_OK || raw64.buf.data == nullptr || raw64.buf.size != 64) {
        return convRc != AP_OK ? convRc : AP_FORMAT;
    }

    std::memcpy(outSig, raw64.buf.data, 64);
    return AP_OK;
}

int32_t jniApsshAgree(void* userData, const uint8_t* peerPublicKey, size_t peerKeySize,
                      uint8_t* outSecret, size_t outCapacity) {
    auto* ctx = static_cast<JniApsshHwKeysContext*>(userData);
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
        env->CallObjectMethod(ctx->globalKeys, ctx->agreeXMid, jPeer));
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

const char* jniApsshKeyStoreName(void* userData) {
    auto* ctx = static_cast<JniApsshHwKeysContext*>(userData);
    return (ctx != nullptr && !ctx->storeName.empty()) ? ctx->storeName.c_str() : "android_keystore";
}

int32_t jniApsshDeleteKeys(void* userData) {
    auto* ctx = static_cast<JniApsshHwKeysContext*>(userData);
    if (ctx == nullptr || ctx->deleteKeysMid == nullptr) {
        return AP_UNSUPPORTED;
    }
    JniThreadEnv attached(ctx->vm);
    JNIEnv* env = attached.env;
    if (env == nullptr) {
        return AP_DEVICE;
    }
    const jint rc = env->CallIntMethod(ctx->globalKeys, ctx->deleteKeysMid);
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        return AP_DEVICE;
    }
    return static_cast<int32_t>(rc);
}

void jniApsshDestroyContext(void* userData) {
    auto* ctx = static_cast<JniApsshHwKeysContext*>(userData);
    if (ctx == nullptr) {
        return;
    }
    {
        JniThreadEnv attached(ctx->vm);
        ctx->releaseGlobalRef(attached.env);
    }
    delete ctx;
}

std::unique_ptr<JniApsshHwKeysContext> createApsshHwKeysContext(
    JNIEnv* env, jobject hwKeysObj, ap_device_keys_callbacks* outCallbacks) {
    if (env == nullptr || hwKeysObj == nullptr || outCallbacks == nullptr) {
        return nullptr;
    }
    JavaVM* vm = nullptr;
    if (env->GetJavaVM(&vm) != JNI_OK || vm == nullptr) {
        return nullptr;
    }
    jclass cls = env->GetObjectClass(hwKeysObj);
    if (cls == nullptr || env->ExceptionCheck()) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return nullptr;
    }

    const jmethodID signingPubMid = env->GetMethodID(cls, "signingPublicKeySec1", "()[B");
    const jmethodID agreementPubMid = env->GetMethodID(cls, "agreementPublicKeySec1", "()[B");
    const jmethodID signDerMid = env->GetMethodID(cls, "signDer", "([B)[B");
    const jmethodID agreeXMid = env->GetMethodID(cls, "agreeX", "([B)[B");
    const jmethodID deleteKeysMid = env->GetMethodID(cls, "deleteKeys", "()I");
    const jmethodID keyStoreNameMid = env->GetMethodID(cls, "keyStoreName", "()Ljava/lang/String;");
    env->DeleteLocalRef(cls);

    if (env->ExceptionCheck() || signingPubMid == nullptr || agreementPubMid == nullptr ||
        signDerMid == nullptr || agreeXMid == nullptr || deleteKeysMid == nullptr ||
        keyStoreNameMid == nullptr) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return nullptr;
    }

    std::string storeName = "android_keystore";
    auto jName = static_cast<jstring>(env->CallObjectMethod(hwKeysObj, keyStoreNameMid));
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        if (jName != nullptr) env->DeleteLocalRef(jName);
        return nullptr;
    }
    if (jName != nullptr) {
        ScopedUtfChars nameChars(env, jName);
        if (nameChars.ok && nameChars.c_str() != nullptr && nameChars.c_str()[0] != '\0') {
            storeName = nameChars.c_str();
        }
        env->DeleteLocalRef(jName);
    }

    jobject globalRef = env->NewGlobalRef(hwKeysObj);
    if (globalRef == nullptr || env->ExceptionCheck()) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return nullptr;
    }

    auto ctx = std::make_unique<JniApsshHwKeysContext>();
    ctx->vm = vm;
    ctx->globalKeys = globalRef;
    ctx->signingPubMid = signingPubMid;
    ctx->agreementPubMid = agreementPubMid;
    ctx->signDerMid = signDerMid;
    ctx->agreeXMid = agreeXMid;
    ctx->deleteKeysMid = deleteKeysMid;
    ctx->storeName = std::move(storeName);

    std::memset(outCallbacks, 0, sizeof(*outCallbacks));
    outCallbacks->signing_public_key = &jniApsshSigningPublicKey;
    outCallbacks->agreement_public_key = &jniApsshAgreementPublicKey;
    outCallbacks->sign = &jniApsshSign;
    outCallbacks->agree = &jniApsshAgree;
    outCallbacks->key_store_name = &jniApsshKeyStoreName;
    outCallbacks->user_data = ctx.get();
    outCallbacks->destroy = &jniApsshDestroyContext;
    outCallbacks->delete_keys = &jniApsshDeleteKeys;
    return ctx;
}

ap_device* toDeviceHandle(jlong handle) noexcept {
    return reinterpret_cast<ap_device*>(static_cast<uintptr_t>(handle));
}

jbyteArray utf8ToJavaByteArray(JNIEnv* env, const char* str) {
    if (str == nullptr) {
        return env->NewByteArray(0);
    }
    const size_t len = std::strlen(str);
    if (len > static_cast<size_t>(std::numeric_limits<jsize>::max())) {
        return nullptr;
    }
    const jsize jLen = static_cast<jsize>(len);
    jbyteArray out = env->NewByteArray(jLen);
    if (out == nullptr || env->ExceptionCheck()) {
        if (env->ExceptionCheck()) env->ExceptionClear();
        return nullptr;
    }
    if (jLen > 0) {
        env->SetByteArrayRegion(out, 0, jLen, reinterpret_cast<const jbyte*>(str));
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
            env->DeleteLocalRef(out);
            return nullptr;
        }
    }
    return out;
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
Java_com_autumnpartials_apssh_ApsshJni_nativeApiVersion(JNIEnv*, jclass) {
    try {
        return static_cast<jint>(ap_api_version());
    } catch (...) {
        return 0;
    }
}

JNIEXPORT jboolean JNICALL
Java_com_autumnpartials_apssh_ApsshJni_nativeAccessAvailable(JNIEnv*, jclass) {
    try {
        return apssh_access_available() != 0 ? JNI_TRUE : JNI_FALSE;
    } catch (...) {
        return JNI_FALSE;
    }
}

JNIEXPORT jbyteArray JNICALL
Java_com_autumnpartials_apssh_ApsshJni_nativeLastError(JNIEnv* env, jclass) {
    try {
        ScopedApBuffer out;
        if (ap_last_error(&out.buf) != AP_OK) {
            return nullptr;
        }
        return out.toJavaByteArray(env);
    } catch (...) {
        return nullptr;
    }
}

JNIEXPORT jbyteArray JNICALL
Java_com_autumnpartials_apssh_ApsshJni_nativeLastErrorJson(JNIEnv* env, jclass) {
    try {
        ScopedApBuffer out;
        if (ap_last_error_json(&out.buf) != AP_OK) {
            return nullptr;
        }
        return out.toJavaByteArray(env);
    } catch (...) {
        return nullptr;
    }
}

JNIEXPORT jbyteArray JNICALL
Java_com_autumnpartials_apssh_ApsshJni_nativeDescribeHardwareKeys(
    JNIEnv* env, jclass, jobject hwKeysObj) {
    try {
        if (hwKeysObj == nullptr) {
            return nullptr;
        }
        ap_device_keys_callbacks callbacks{};
        auto ctx = createApsshHwKeysContext(env, hwKeysObj, &callbacks);
        if (!ctx) {
            return nullptr;
        }
        ap_device_keys* keys = nullptr;
        const int32_t rc = ap_device_keys_from_callbacks(&callbacks, &keys);
        if (rc != AP_OK || keys == nullptr) {
            ctx->releaseGlobalRef(env);
            return nullptr;
        }
        // ap_device_keys prebira vlastnictvi ctx a uvolni jej v ap_device_keys_free.
        (void)ctx.release();

        ScopedApBuffer out;
        const int32_t descRc = ap_device_keys_describe(keys, &out.buf);
        ap_device_keys_free(keys);
        if (descRc != AP_OK) {
            return nullptr;
        }
        return out.toJavaByteArray(env);
    } catch (...) {
        return nullptr;
    }
}

JNIEXPORT jlong JNICALL
Java_com_autumnpartials_apssh_ApsshJni_nativeDeviceOpen(
    JNIEnv* env, jclass, jbyteArray optionsJsonUtf8, jobject hwKeysObj) {
    try {
        ScopedBytes opts(env, optionsJsonUtf8, /*wipeJavaCopy=*/false);
        if (!opts.ok) {
            return 0L;
        }

        ap_device* device = nullptr;
        int32_t rc = AP_INTERNAL;

        if (hwKeysObj != nullptr) {
            ap_device_keys_callbacks callbacks{};
            auto ctx = createApsshHwKeysContext(env, hwKeysObj, &callbacks);
            if (!ctx) {
                return 0L;
            }
            rc = ap_device_open_with_keys(
                opts.present ? opts.ptr() : nullptr,
                opts.size(),
                &callbacks,
                &device);
            if (rc != AP_OK || device == nullptr) {
                ctx->releaseGlobalRef(env);
                return 0L;
            }
            (void)ctx.release();
        } else {
            rc = ap_device_open(
                opts.present ? opts.ptr() : nullptr,
                opts.size(),
                &device);
            if (rc != AP_OK || device == nullptr) {
                return 0L;
            }
        }

        // Mobilni Android klient ma vzdy tridu zarizeni "phone" a roli "client".
        (void)ap_device_set_setting(device, "device_class", "phone");
        (void)ap_device_set_setting(device, "role", "client");
        return static_cast<jlong>(reinterpret_cast<uintptr_t>(device));
    } catch (...) {
        return 0L;
    }
}

JNIEXPORT void JNICALL
Java_com_autumnpartials_apssh_ApsshJni_nativeDeviceFree(JNIEnv*, jclass, jlong handle) {
    try {
        ap_device* device = toDeviceHandle(handle);
        if (device != nullptr) {
            ap_device_free(device);
        }
    } catch (...) {
    }
}

JNIEXPORT jint JNICALL
Java_com_autumnpartials_apssh_ApsshJni_nativeDeviceDeleteHardwareKeys(
    JNIEnv*, jclass, jlong handle) {
    try {
        return static_cast<jint>(ap_device_delete_hardware_keys(toDeviceHandle(handle)));
    } catch (...) {
        return static_cast<jint>(AP_INTERNAL);
    }
}

JNIEXPORT jbyteArray JNICALL
Java_com_autumnpartials_apssh_ApsshJni_nativeDeviceStatus(JNIEnv* env, jclass, jlong handle) {
    try {
        ScopedApBuffer out;
        if (ap_device_status(toDeviceHandle(handle), &out.buf) != AP_OK) {
            return nullptr;
        }
        return out.toJavaByteArray(env);
    } catch (...) {
        return nullptr;
    }
}

JNIEXPORT jint JNICALL
Java_com_autumnpartials_apssh_ApsshJni_nativeDeviceSetSetting(
    JNIEnv* env, jclass, jlong handle, jstring key, jstring value) {
    try {
        ScopedUtfChars keyStr(env, key);
        ScopedUtfChars valStr(env, value);
        if (!keyStr.ok || !valStr.ok || keyStr.c_str() == nullptr || valStr.c_str() == nullptr) {
            return static_cast<jint>(AP_INVALID_ARGUMENT);
        }
        return static_cast<jint>(ap_device_set_setting(toDeviceHandle(handle), keyStr.c_str(), valStr.c_str()));
    } catch (...) {
        return static_cast<jint>(AP_INTERNAL);
    }
}

JNIEXPORT jint JNICALL
Java_com_autumnpartials_apssh_ApsshJni_nativeDeviceSetPrimaryPin(
    JNIEnv* env, jclass, jlong handle, jbyteArray serviceKey32) {
    try {
        ScopedBytes pin(env, serviceKey32, /*wipeJavaCopy=*/false);
        if (!pin.ok) {
            return static_cast<jint>(AP_INVALID_ARGUMENT);
        }
        const uint8_t* ptr = (pin.present && pin.size() > 0) ? pin.ptr() : nullptr;
        const size_t sz = (pin.present && pin.size() > 0) ? pin.size() : 0;
        return static_cast<jint>(ap_device_set_primary_pin(toDeviceHandle(handle), ptr, sz));
    } catch (...) {
        return static_cast<jint>(AP_INTERNAL);
    }
}

JNIEXPORT jint JNICALL
Java_com_autumnpartials_apssh_ApsshJni_nativeDeviceSetSecondaryRelay(
    JNIEnv* env, jclass, jlong handle, jstring relay, jbyteArray serviceKey32) {
    try {
        ScopedUtfChars relayStr(env, relay);
        ScopedBytes pin(env, serviceKey32, /*wipeJavaCopy=*/false);
        if (!relayStr.ok || !pin.ok) {
            return static_cast<jint>(AP_INVALID_ARGUMENT);
        }
        const char* hostPtr = (relayStr.c_str() != nullptr && relayStr.c_str()[0] != '\0')
            ? relayStr.c_str()
            : nullptr;
        const uint8_t* keyPtr = (hostPtr != nullptr && pin.present && pin.size() > 0) ? pin.ptr() : nullptr;
        const size_t keyLen = (hostPtr != nullptr && pin.present && pin.size() > 0) ? pin.size() : 0;
        return static_cast<jint>(
            ap_device_set_secondary_relay(toDeviceHandle(handle), hostPtr, keyPtr, keyLen));
    } catch (...) {
        return static_cast<jint>(AP_INTERNAL);
    }
}

JNIEXPORT jint JNICALL
Java_com_autumnpartials_apssh_ApsshJni_nativeDeviceConnect(JNIEnv*, jclass, jlong handle) {
    try {
        return static_cast<jint>(ap_device_connect(toDeviceHandle(handle)));
    } catch (...) {
        return static_cast<jint>(AP_INTERNAL);
    }
}

JNIEXPORT jint JNICALL
Java_com_autumnpartials_apssh_ApsshJni_nativeDeviceWaitConnected(
    JNIEnv*, jclass, jlong handle, jint timeoutMs) {
    try {
        return static_cast<jint>(ap_device_wait_connected(toDeviceHandle(handle), timeoutMs));
    } catch (...) {
        return static_cast<jint>(AP_INTERNAL);
    }
}

JNIEXPORT jint JNICALL
Java_com_autumnpartials_apssh_ApsshJni_nativeDeviceDisconnect(JNIEnv*, jclass, jlong handle) {
    try {
        return static_cast<jint>(ap_device_disconnect(toDeviceHandle(handle)));
    } catch (...) {
        return static_cast<jint>(AP_INTERNAL);
    }
}

JNIEXPORT jint JNICALL
Java_com_autumnpartials_apssh_ApsshJni_nativeDeviceReconnectNow(JNIEnv*, jclass, jlong handle) {
    try {
        return static_cast<jint>(ap_device_reconnect_now(toDeviceHandle(handle)));
    } catch (...) {
        return static_cast<jint>(AP_INTERNAL);
    }
}

JNIEXPORT jbyteArray JNICALL
Java_com_autumnpartials_apssh_ApsshJni_nativeDeviceWaitEvents(
    JNIEnv* env, jclass, jlong handle, jint timeoutMs) {
    try {
        ScopedApBuffer out;
        if (ap_device_wait_events(toDeviceHandle(handle), timeoutMs, &out.buf) != AP_OK) {
            return nullptr;
        }
        return out.toJavaByteArray(env);
    } catch (...) {
        return nullptr;
    }
}

// ---- R1 Registrace uctu ----

JNIEXPORT jint JNICALL
Java_com_autumnpartials_apssh_ApsshJni_nativeDeviceRegister(
    JNIEnv* env, jclass, jlong handle, jstring email) {
    try {
        ScopedUtfChars emailStr(env, email);
        if (!emailStr.ok || emailStr.c_str() == nullptr) {
            return static_cast<jint>(AP_INVALID_ARGUMENT);
        }
        return static_cast<jint>(ap_device_register_account(toDeviceHandle(handle), emailStr.c_str()));
    } catch (...) {
        return static_cast<jint>(AP_INTERNAL);
    }
}

JNIEXPORT jint JNICALL
Java_com_autumnpartials_apssh_ApsshJni_nativeDeviceCompleteRegistration(
    JNIEnv* env, jclass, jlong handle, jbyteArray totpCodeUtf8) {
    try {
        ScopedSecretCString code(env, totpCodeUtf8);
        if (!code.ok) {
            return static_cast<jint>(AP_INVALID_ARGUMENT);
        }
        return static_cast<jint>(ap_device_complete_registration(toDeviceHandle(handle), code.c_str()));
    } catch (...) {
        return static_cast<jint>(AP_INTERNAL);
    }
}

JNIEXPORT jint JNICALL
Java_com_autumnpartials_apssh_ApsshJni_nativeDeviceCancelRegistration(
    JNIEnv*, jclass, jlong handle) {
    try {
        return static_cast<jint>(ap_device_cancel_registration(toDeviceHandle(handle)));
    } catch (...) {
        return static_cast<jint>(AP_INTERNAL);
    }
}

// ---- R2 Parovani noveho zarizeni ----

JNIEXPORT jint JNICALL
Java_com_autumnpartials_apssh_ApsshJni_nativeDevicePairStart(
    JNIEnv* env, jclass, jlong handle, jstring email) {
    try {
        ScopedUtfChars emailStr(env, email);
        if (!emailStr.ok || emailStr.c_str() == nullptr) {
            return static_cast<jint>(AP_INVALID_ARGUMENT);
        }
        return static_cast<jint>(ap_device_request_device_add(toDeviceHandle(handle), emailStr.c_str()));
    } catch (...) {
        return static_cast<jint>(AP_INTERNAL);
    }
}

JNIEXPORT jint JNICALL
Java_com_autumnpartials_apssh_ApsshJni_nativeDevicePairConfirmTotp(
    JNIEnv* env, jclass, jlong handle, jbyteArray totpCodeUtf8) {
    try {
        ScopedSecretCString code(env, totpCodeUtf8);
        if (!code.ok) {
            return static_cast<jint>(AP_INVALID_ARGUMENT);
        }
        return static_cast<jint>(ap_device_confirm_device_add(toDeviceHandle(handle), code.c_str()));
    } catch (...) {
        return static_cast<jint>(AP_INTERNAL);
    }
}

JNIEXPORT jint JNICALL
Java_com_autumnpartials_apssh_ApsshJni_nativeDevicePairConfirmCode(
    JNIEnv*, jclass, jlong handle) {
    try {
        return static_cast<jint>(ap_device_confirm_pairing_code(toDeviceHandle(handle)));
    } catch (...) {
        return static_cast<jint>(AP_INTERNAL);
    }
}

JNIEXPORT jbyteArray JNICALL
Java_com_autumnpartials_apssh_ApsshJni_nativeDevicePairWait(
    JNIEnv* env, jclass, jlong handle, jint timeoutMs) {
    try {
        ScopedApBuffer out;
        if (ap_device_wait_events(toDeviceHandle(handle), timeoutMs, &out.buf) != AP_OK) {
            return nullptr;
        }
        return out.toJavaByteArray(env);
    } catch (...) {
        return nullptr;
    }
}

JNIEXPORT jint JNICALL
Java_com_autumnpartials_apssh_ApsshJni_nativeDevicePairDiscard(JNIEnv*, jclass, jlong handle) {
    try {
        return static_cast<jint>(ap_device_discard_device_add(toDeviceHandle(handle)));
    } catch (...) {
        return static_cast<jint>(AP_INTERNAL);
    }
}

// ---- R2 Schvalovani ciziho zarizeni ----

JNIEXPORT jbyteArray JNICALL
Java_com_autumnpartials_apssh_ApsshJni_nativeDevicePendingRequests(
    JNIEnv* env, jclass, jlong handle) {
    try {
        ScopedApBuffer out;
        if (ap_device_pending_requests(toDeviceHandle(handle), &out.buf) != AP_OK) {
            return nullptr;
        }
        return out.toJavaByteArray(env);
    } catch (...) {
        return nullptr;
    }
}

JNIEXPORT jint JNICALL
Java_com_autumnpartials_apssh_ApsshJni_nativeDeviceApprove(
    JNIEnv* env, jclass, jlong handle, jbyteArray pairingId16) {
    try {
        ScopedBytes pid(env, pairingId16, /*wipeJavaCopy=*/false);
        if (!pid.ok || !pid.present || pid.size() != 16) {
            return static_cast<jint>(AP_INVALID_ARGUMENT);
        }
        return static_cast<jint>(
            ap_device_approve_device_add(toDeviceHandle(handle), pid.ptr(), pid.size()));
    } catch (...) {
        return static_cast<jint>(AP_INTERNAL);
    }
}

JNIEXPORT jint JNICALL
Java_com_autumnpartials_apssh_ApsshJni_nativeDeviceReject(
    JNIEnv* env, jclass, jlong handle, jbyteArray pairingId16) {
    try {
        ScopedBytes pid(env, pairingId16, /*wipeJavaCopy=*/false);
        if (!pid.ok || !pid.present || pid.size() != 16) {
            return static_cast<jint>(AP_INVALID_ARGUMENT);
        }
        return static_cast<jint>(
            ap_device_reject_device_add(toDeviceHandle(handle), pid.ptr(), pid.size()));
    } catch (...) {
        return static_cast<jint>(AP_INTERNAL);
    }
}

// ---- Sprava a okamzite odvolani zarizeni ----

JNIEXPORT jbyteArray JNICALL
Java_com_autumnpartials_apssh_ApsshJni_nativeDeviceDevices(JNIEnv* env, jclass, jlong handle) {
    try {
        ScopedApBuffer out;
        if (ap_device_devices(toDeviceHandle(handle), &out.buf) != AP_OK) {
            return nullptr;
        }
        return out.toJavaByteArray(env);
    } catch (...) {
        return nullptr;
    }
}

JNIEXPORT jint JNICALL
Java_com_autumnpartials_apssh_ApsshJni_nativeDeviceRevoke(
    JNIEnv* env, jclass, jlong handle, jbyteArray deviceId32) {
    try {
        ScopedBytes devId(env, deviceId32, /*wipeJavaCopy=*/false);
        if (!devId.ok || !devId.present || devId.size() != 32) {
            return static_cast<jint>(AP_INVALID_ARGUMENT);
        }
        return static_cast<jint>(ap_device_revoke(toDeviceHandle(handle), devId.ptr(), devId.size()));
    } catch (...) {
        return static_cast<jint>(AP_INTERNAL);
    }
}

JNIEXPORT jint JNICALL
Java_com_autumnpartials_apssh_ApsshJni_nativeDeviceRename(
    JNIEnv* env, jclass, jlong handle, jbyteArray deviceId32, jstring newName) {
    try {
        ScopedBytes devId(env, deviceId32, /*wipeJavaCopy=*/false);
        ScopedUtfChars nameStr(env, newName);
        if (!devId.ok || !devId.present || devId.size() != 32 ||
            !nameStr.ok || nameStr.c_str() == nullptr) {
            return static_cast<jint>(AP_INVALID_ARGUMENT);
        }
        return static_cast<jint>(
            ap_device_rename(toDeviceHandle(handle), devId.ptr(), devId.size(), nameStr.c_str()));
    } catch (...) {
        return static_cast<jint>(AP_INTERNAL);
    }
}

JNIEXPORT jint JNICALL
Java_com_autumnpartials_apssh_ApsshJni_nativeDeviceResetAccount(JNIEnv*, jclass, jlong handle) {
    try {
        return static_cast<jint>(ap_device_reset_account(toDeviceHandle(handle)));
    } catch (...) {
        return static_cast<jint>(AP_INTERNAL);
    }
}

JNIEXPORT jint JNICALL
Java_com_autumnpartials_apssh_ApsshJni_nativeDeviceForgetServiceKey(JNIEnv*, jclass, jlong handle) {
    try {
        return static_cast<jint>(ap_device_forget_service_key(toDeviceHandle(handle)));
    } catch (...) {
        return static_cast<jint>(AP_INTERNAL);
    }
}

// ---- Vzdalene spusteni SSH prikazu pres E2EE relaci (apssh_device_exec, apssh_device_end_access) ----

JNIEXPORT jobjectArray JNICALL
Java_com_autumnpartials_apssh_ApsshJni_nativeDeviceExec(
    JNIEnv* env, jclass, jlong handle, jbyteArray deviceId32,
    jbyteArray requestJsonUtf8, jbyteArray inputBytes, jbyteArray passwordUtf8) {
    try {
        // Heslo je okamzite vynulovano na JVM heapu (wipeJavaCopy=true) i v destruktoru ScopedBytes!
        ScopedBytes pw(env, passwordUtf8, /*wipeJavaCopy=*/true);
        ScopedBytes devId(env, deviceId32, /*wipeJavaCopy=*/false);
        ScopedBytes req(env, requestJsonUtf8, /*wipeJavaCopy=*/false);
        ScopedBytes input(env, inputBytes, /*wipeJavaCopy=*/false);

        if (!pw.ok || !devId.ok || !devId.present || devId.size() != 32 ||
            !req.ok || !req.present || req.size() == 0 || !input.ok) {
            return nullptr;
        }

        const uint8_t* inputPtr = (input.present && input.size() > 0) ? input.ptr() : nullptr;
        const size_t inputLen = (input.present && input.size() > 0) ? input.size() : 0;
        const uint8_t* pwPtr = (pw.present && pw.size() > 0) ? pw.ptr() : nullptr;
        const size_t pwLen = (pw.present && pw.size() > 0) ? pw.size() : 0;

        ScopedApBuffer outResultJson;
        ScopedApBuffer outStdout;
        ScopedApBuffer outStderr;

        const int32_t rc = apssh_device_exec(
            toDeviceHandle(handle),
            devId.ptr(),
            devId.size(),
            req.ptr(),
            req.size(),
            inputPtr,
            inputLen,
            pwPtr,
            pwLen,
            &outResultJson.buf,
            &outStdout.buf,
            &outStderr.buf);

        // Ihned po dokonceni C ABI volani vynulujeme i nativni kopii hesla.
        if (!pw.data.empty()) {
            secureZeroMem(pw.data.data(), pw.data.size());
        }

        jclass byteArrayCls = env->FindClass("[B");
        if (byteArrayCls == nullptr || env->ExceptionCheck()) {
            if (env->ExceptionCheck()) env->ExceptionClear();
            return nullptr;
        }
        jobjectArray tuple = env->NewObjectArray(5, byteArrayCls, nullptr);
        env->DeleteLocalRef(byteArrayCls);
        if (tuple == nullptr || env->ExceptionCheck()) {
            if (env->ExceptionCheck()) env->ExceptionClear();
            return nullptr;
        }

        char rcBuf[32] = {};
        std::snprintf(rcBuf, sizeof(rcBuf), "%d", static_cast<int>(rc));
        jbyteArray jRc = utf8ToJavaByteArray(env, rcBuf);
        if (jRc != nullptr) {
            env->SetObjectArrayElement(tuple, 0, jRc);
            env->DeleteLocalRef(jRc);
        }

        if (rc == AP_OK) {
            jbyteArray jRes = outResultJson.toJavaByteArray(env);
            jbyteArray jOut = outStdout.toJavaByteArray(env);
            jbyteArray jErr = outStderr.toJavaByteArray(env);
            if (jRes != nullptr) {
                env->SetObjectArrayElement(tuple, 1, jRes);
                env->DeleteLocalRef(jRes);
            }
            if (jOut != nullptr) {
                env->SetObjectArrayElement(tuple, 2, jOut);
                env->DeleteLocalRef(jOut);
            }
            if (jErr != nullptr) {
                env->SetObjectArrayElement(tuple, 3, jErr);
                env->DeleteLocalRef(jErr);
            }
        } else {
            ScopedApBuffer errBuf;
            if (ap_last_error(&errBuf.buf) == AP_OK) {
                jbyteArray jErrText = errBuf.toJavaByteArray(env);
                if (jErrText != nullptr) {
                    env->SetObjectArrayElement(tuple, 4, jErrText);
                    env->DeleteLocalRef(jErrText);
                }
            }
        }
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
            return nullptr;
        }
        return tuple;
    } catch (...) {
        return nullptr;
    }
}

JNIEXPORT jint JNICALL
Java_com_autumnpartials_apssh_ApsshJni_nativeDeviceEndAccess(
    JNIEnv* env, jclass, jlong handle, jbyteArray deviceId32, jint timeoutMs) {
    try {
        ScopedBytes devId(env, deviceId32, /*wipeJavaCopy=*/false);
        if (!devId.ok || !devId.present || devId.size() != 32) {
            return static_cast<jint>(AP_INVALID_ARGUMENT);
        }
        return static_cast<jint>(
            apssh_device_end_access(toDeviceHandle(handle), devId.ptr(), devId.size(), timeoutMs));
    } catch (...) {
        return static_cast<jint>(AP_INTERNAL);
    }
}

}  // extern "C"
