// JNI bridge pro hlavni proces APChat (libapchat_jni.so).
// Linkuje VYHRADNE libapchat_v2.so — nikdy neobsahuje zadny kod z apchat_totp!

#define __STDC_WANT_LIB_EXT1__ 1

#include <apchat/v2/apchat_c_v2.h>
#include <jni.h>

#include <algorithm>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <vector>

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
            std::vector<jbyte> zeros(static_cast<size_t>(len), 0);
            env->SetByteArrayRegion(array, 0, len, zeros.data());
            if (env->ExceptionCheck()) {
                env->ExceptionClear();
            }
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

// Nejprve zrusi C callback, pak pocka na dobeh ostatnich vlaken a uvolni GlobalRef.
// Pokud je volano re-entrantne z in-flight callback vlakna, odlozi DeleteGlobalRef do ~InFlightGuard().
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

    struct ThreadAttachGuard {
        JavaVM* vm = nullptr;
        JNIEnv* env = nullptr;
        bool didAttach = false;

        bool attach(JavaVM* javaVm) noexcept {
            if (javaVm == nullptr) {
                return false;
            }
            vm = javaVm;
            const jint status = vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6);
            if (status == JNI_EDETACHED) {
#if defined(__ANDROID__)
                if (vm->AttachCurrentThread(&env, nullptr) != JNI_OK) {
                    env = nullptr;
                    return false;
                }
#else
                if (vm->AttachCurrentThread(reinterpret_cast<void**>(&env), nullptr) != JNI_OK) {
                    env = nullptr;
                    return false;
                }
#endif
                didAttach = true;
                return true;
            }
            return status == JNI_OK && env != nullptr;
        }

        ~ThreadAttachGuard() {
            if (didAttach && vm != nullptr) {
                vm->DetachCurrentThread();
            }
        }
    } attachGuard;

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

    struct InFlightGuard {
        std::shared_ptr<WakeCallbackContext> ctx;
        std::thread::id threadId;
        JNIEnv** envSlot;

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
            if (deferredRef != nullptr && envSlot != nullptr && *envSlot != nullptr) {
                (*envSlot)->DeleteGlobalRef(deferredRef);
            }
        }
    } guard{ctx, selfId, &attachGuard.env};

    if (ctx->vm == nullptr || ctx->globalRunnable == nullptr || ctx->runMethod == nullptr) {
        return;
    }

    if (!attachGuard.attach(ctx->vm)) {
        return;
    }

    attachGuard.env->CallVoidMethod(ctx->globalRunnable, ctx->runMethod);
    if (attachGuard.env->ExceptionCheck()) {
        attachGuard.env->ExceptionClear();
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

JNIEXPORT jint JNICALL
Java_com_autumnpartials_apchat_bridge_LiveAPChatCoreAdapter_nativeApiVersion(JNIEnv*, jclass) {
    try {
        return static_cast<jint>(apchat_v2_api_version());
    } catch (...) {
        return 0;
    }
}

JNIEXPORT jlong JNICALL
Java_com_autumnpartials_apchat_bridge_LiveAPChatCoreAdapter_nativeOpen(
    JNIEnv* env, jclass, jbyteArray configJsonUtf8) {
    try {
        // Konfigurace obsahuje master_key_hex — po predani C ABI ji okamzite nulujeme.
        ScopedSensitiveBytes cfg(env, configJsonUtf8, /*wipeJavaCopy=*/true);
        if (!cfg.ok) {
            return 0L;
        }
        apchat_v2_service* svc = nullptr;
        const int rc = apchat_v2_open(cfg.ptr(), cfg.size(), &svc);
        if (rc != AP_OK || svc == nullptr) {
            return 0L;
        }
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

        // Nejprve bezpecne zrusime pripadny stary callback a pockame na dobeh in-flight volani.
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

        // Predavame `svc` jako klic pro lookup v g_wakeContexts pod g_wakeMutex (nikdy raw ctx ptr!).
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
