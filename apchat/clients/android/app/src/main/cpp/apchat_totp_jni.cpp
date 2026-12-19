// JNI bridge pro fyzicky izolovany proces `:totp` (libapchat_totp_jni.so).
// Linkuje VYHRADNE libapchat_totp.so — nikdy nesmi linkovat libapchat_v2.so ani sitovou vrstvu!

#define __STDC_WANT_LIB_EXT1__ 1

#include <apchat/totp/totp_c.h>
#include <jni.h>

#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <vector>

namespace {

// Explicitni bezpecne nulovani citlivych bufferu (PIN, otpauth:// URI, docasne kopie).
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

    // Vraci UTF-8 bajty jako jbyteArray (bez NewStringUTF) s INT32_MAX guardem.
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

        // Vynulujeme i vstupni Java byte[] pole, aby PIN/seed nezustal na JVM heapu.
        std::vector<jbyte> zeros(static_cast<size_t>(len), 0);
        env->SetByteArrayRegion(array, 0, len, zeros.data());
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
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

apchat_totp_vault* toVaultHandle(jlong handle) noexcept {
    return reinterpret_cast<apchat_totp_vault*>(static_cast<uintptr_t>(handle));
}

apchat_totp_multi_qr* toMultiQrHandle(jlong handle) noexcept {
    return reinterpret_cast<apchat_totp_multi_qr*>(static_cast<uintptr_t>(handle));
}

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

        std::vector<jbyte> zeros(static_cast<size_t>(len), 0);
        env->SetByteArrayRegion(array, 0, len, zeros.data());
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
        }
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

}  // namespace

extern "C" {

JNIEXPORT jint JNICALL
Java_com_autumnpartials_apchat_bridge_TotpEnclaveService_nativeApiVersion(JNIEnv*, jclass) {
    try {
        return static_cast<jint>(apchat_totp_api_version());
    } catch (...) {
        return 0;
    }
}

JNIEXPORT jlong JNICALL
Java_com_autumnpartials_apchat_bridge_TotpEnclaveService_nativeOpen(
    JNIEnv* env, jclass, jstring vaultPath, jint kdfIterations) {
    try {
        ScopedUtfChars path(env, vaultPath);
        if (!path.ok) {
            return 0L;
        }
        const uint32_t iters = kdfIterations > 0 ? static_cast<uint32_t>(kdfIterations) : 0U;
        apchat_totp_vault* vault = nullptr;
        const int rc = apchat_totp_open(path.c_str(), iters, &vault);
        if (rc != AP_OK || vault == nullptr) {
            return 0L;
        }
        return static_cast<jlong>(reinterpret_cast<uintptr_t>(vault));
    } catch (...) {
        return 0L;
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
Java_com_autumnpartials_apchat_bridge_TotpEnclaveService_nativeUnlockPin(
    JNIEnv* env, jclass, jlong handle, jbyteArray pinUtf8, jlong nowMs) {
    try {
        ScopedSecretBytes pin(env, pinUtf8);
        if (!pin.ok) {
            return static_cast<jint>(AP_INVALID_ARGUMENT);
        }
        const uint64_t ts = nowMs >= 0 ? static_cast<uint64_t>(nowMs) : 0ULL;
        return static_cast<jint>(apchat_totp_unlock_pin(toVaultHandle(handle), pin.ptr(), pin.size(), ts));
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
Java_com_autumnpartials_apchat_bridge_TotpEnclaveService_nativeListCodes(
    JNIEnv* env, jclass, jlong handle, jlong nowSec) {
    try {
        ScopedTotpBuffer out;
        const uint64_t ts = nowSec >= 0 ? static_cast<uint64_t>(nowSec) : 0ULL;
        const int rc = apchat_totp_list_codes(toVaultHandle(handle), ts, &out.buf);
        if (rc != AP_OK) {
            return nullptr;
        }
        return out.toJavaByteArray(env);
    } catch (...) {
        return nullptr;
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
