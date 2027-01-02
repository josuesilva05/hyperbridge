// Fixture G4: harness JNI mínimo (stub JavaVM/JNIEnv) para carregar
// libmain.so/libunity.so/libil2cpp.so reais de um APK Unity IL2CPP (doador
// externo, fora do repo) via linker64/bionic. Registra chamadas JNI
// desconhecidas para inventário e chama NativeLoader.load("/system/lib64").
//
// Compilado com o NDK r21e (fora do repo):
//   <ndk>/toolchains/llvm/prebuilt/windows-x86_64/bin/aarch64-linux-android30-clang.cmd \
//       -O2 -fPIE -pie tests/fixtures/src/unity_jni_probe_aarch64.c \
//       tests/fixtures/src/jni_thunks_aarch64.S \
//       -o tests/fixtures/unity_jni_probe_aarch64.elf -ldl
// Saída de sucesso mínima (etapa de load): "unity load ok\n"; exit 79.

#include <dlfcn.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef int32_t jint;
typedef int32_t jsize;
typedef uint8_t jboolean;
typedef void* jobject;
typedef void* jclass;
typedef void* jstring;
typedef void* jmethodID;
typedef void* jfieldID;
typedef void* jthrowable;

typedef struct {
    char* name;
    char* signature;
    void* fnPtr;
} JNINativeMethod;

struct FakeJni {
    void** functions;
};
struct FakeVm {
    void** functions;
};

extern void* const hb_jni_thunk_table[240];

static struct FakeJni g_env;
static struct FakeVm g_vm;
static void* g_env_table[240];
static void* g_vm_table[8];
static jclass g_main_class;

typedef struct {
    char* name;
    char* signature;
    void* fn;
} SavedNative;
static SavedNative g_saved[32];
static int g_saved_count;

static int g_unknown_logs;
static int g_fatal;

static void raw_write(int fd, const char* data, long len) {
    if (len > 0) write(fd, data, (size_t)len);
}

static void log_msg(const char* fmt, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n > 0) raw_write(2, buf, n < (int)sizeof(buf) ? n : (int)sizeof(buf));
}

static const char* jstr(jstring str) {
    return (const char*)str;
}

// --- funções JNI conhecidas ---
static jint jni_GetVersion(void* env) {
    (void)env;
    return 0x00010006;
}

static jclass jni_FindClass(void* env, const char* name) {
    (void)env;
    log_msg("[jni] FindClass(%s)\n", name ? name : "(null)");
    if (!name) return NULL;
    // Devolve uma cópia estável (o chamador pode reutilizar o buffer de nome).
    size_t len = strlen(name);
    char* copy = (char*)malloc(len + 1);
    if (!copy) return NULL;
    memcpy(copy, name, len + 1);
    if (strcmp(name, "com/unity3d/player/NativeLoader") == 0) {
        g_main_class = (jclass)copy;
    }
    return (jclass)copy;
}

static jint jni_Throw(void* env, jthrowable obj) {
    (void)env;
    log_msg("[jni] Throw(%p)\n", obj);
    return 0;
}

static jint jni_ThrowNew(void* env, jclass clazz, const char* message) {
    (void)env;
    log_msg("[jni] ThrowNew(%s, %s)\n", clazz ? (char*)clazz : "(null)",
            message ? message : "(null)");
    return 0;
}

static jthrowable jni_ExceptionOccurred(void* env) {
    (void)env;
    return NULL;
}

static void jni_ExceptionDescribe(void* env) {
    (void)env;
    log_msg("[jni] ExceptionDescribe\n");
}

static void jni_ExceptionClear(void* env) {
    (void)env;
}

static jboolean jni_ExceptionCheck(void* env) {
    (void)env;
    return 0;
}

static void jni_FatalError(void* env, const char* message) {
    (void)env;
    log_msg("[jni] FatalError: %s\n", message ? message : "(null)");
    g_fatal = 1;
}

static jobject jni_NewGlobalRef(void* env, jobject obj) {
    (void)env;
    return obj;
}

static void jni_DeleteGlobalRef(void* env, jobject obj) {
    (void)env;
    (void)obj;
}

static void jni_DeleteLocalRef(void* env, jobject obj) {
    (void)env;
    (void)obj;
}

static jobject jni_NewLocalRef(void* env, jobject obj) {
    (void)env;
    return obj;
}

static jboolean jni_IsSameObject(void* env, jobject a, jobject b) {
    (void)env;
    return a == b;
}

static jint jni_PushLocalFrame(void* env, jint cap) {
    (void)env;
    (void)cap;
    return 0;
}

static jobject jni_PopLocalFrame(void* env, jobject result) {
    (void)env;
    return result;
}

static jclass jni_GetObjectClass(void* env, jobject obj) {
    (void)env;
    (void)obj;
    return (jclass)"java/lang/Object";
}

static uintptr_t g_next_id = 0x200000;

static jmethodID jni_GetMethodID(void* env, jclass clazz, const char* name,
                                 const char* sig) {
    (void)env;
    log_msg("[jni] GetMethodID(%s.%s %s)\n", clazz ? (char*)clazz : "?",
            name ? name : "?", sig ? sig : "?");
    g_next_id += 8;
    return (jmethodID)g_next_id;
}

static jmethodID jni_GetStaticMethodID(void* env, jclass clazz,
                                       const char* name, const char* sig) {
    (void)env;
    log_msg("[jni] GetStaticMethodID(%s.%s %s)\n",
            clazz ? (char*)clazz : "?", name ? name : "?", sig ? sig : "?");
    g_next_id += 8;
    return (jmethodID)g_next_id;
}

static jfieldID jni_GetFieldID(void* env, jclass clazz, const char* name,
                               const char* sig) {
    (void)env;
    log_msg("[jni] GetFieldID(%s.%s %s)\n", clazz ? (char*)clazz : "?",
            name ? name : "?", sig ? sig : "?");
    g_next_id += 8;
    return (jfieldID)g_next_id;
}

static jfieldID jni_GetStaticFieldID(void* env, jclass clazz, const char* name,
                                     const char* sig) {
    (void)env;
    log_msg("[jni] GetStaticFieldID(%s.%s %s)\n", clazz ? (char*)clazz : "?",
            name ? name : "?", sig ? sig : "?");
    g_next_id += 8;
    return (jfieldID)g_next_id;
}

static jstring jni_NewStringUTF(void* env, const char* utf) {
    (void)env;
    if (!utf) return NULL;
    size_t len = strlen(utf);
    char* copy = (char*)malloc(len + 1);
    if (!copy) return NULL;
    memcpy(copy, utf, len + 1);
    return (jstring)copy;
}

static jsize jni_GetStringUTFLength(void* env, jstring str) {
    (void)env;
    return str ? (jsize)strlen(jstr(str)) : 0;
}

static const char* jni_GetStringUTFChars(void* env, jstring str,
                                         jboolean* is_copy) {
    (void)env;
    if (is_copy) *is_copy = 0;
    return str ? jstr(str) : "";
}

static void jni_ReleaseStringUTFChars(void* env, jstring str, const char* chars) {
    (void)env;
    (void)str;
    (void)chars;
}

static jint jni_RegisterNatives(void* env, jclass clazz,
                                const JNINativeMethod* methods, jint n) {
    (void)env;
    log_msg("[jni] RegisterNatives(%s, n=%d)\n",
            clazz ? (char*)clazz : "?", n);
    for (int i = 0; i < n; i++) {
        log_msg("[jni]   method[%d] %s %s fn=%p\n", i,
                methods[i].name ? methods[i].name : "?",
                methods[i].signature ? methods[i].signature : "?",
                methods[i].fnPtr);
        if (g_saved_count < 32) {
            g_saved[g_saved_count].name = methods[i].name;
            g_saved[g_saved_count].signature = methods[i].signature;
            g_saved[g_saved_count].fn = methods[i].fnPtr;
            g_saved_count++;
        }
    }
    return 0;
}

static jint jni_UnregisterNatives(void* env, jclass clazz) {
    (void)env;
    (void)clazz;
    return 0;
}

static jint jni_GetJavaVM(void* env, void** vm) {
    (void)env;
    if (vm) *vm = (void*)&g_vm;
    return 0;
}

static jint jni_MonitorEnter(void* env, jobject obj) {
    (void)env;
    (void)obj;
    return 0;
}

static jint jni_MonitorExit(void* env, jobject obj) {
    (void)env;
    (void)obj;
    return 0;
}

// --- JavaVM (JNIInvokeInterface) ---
static jint vm_DestroyJavaVM(void* vm) {
    (void)vm;
    return 0;
}

static jint vm_AttachCurrentThread(void* vm, void** penv, void* args) {
    (void)vm;
    (void)args;
    log_msg("[vm] AttachCurrentThread -> env %p\n", (void*)&g_env);
    if (penv) *penv = (void*)&g_env;
    return 0;
}

static jint vm_DetachCurrentThread(void* vm) {
    (void)vm;
    return 0;
}

static jint vm_GetEnv(void* vm, void** penv, jint version) {
    (void)vm;
    (void)version;
    log_msg("[vm] GetEnv version=0x%x\n", version);
    if (penv) *penv = (void*)&g_env;
    return 0;
}

static jint vm_AttachCurrentThreadAsDaemon(void* vm, void** penv, void* args) {
    return vm_AttachCurrentThread(vm, penv, args);
}

// --- dispatcher dos thunks desconhecidos ---
static int idx_name(int idx, const char** out) {
    static const char* const names[240] = {
        [4] = "GetVersion", [5] = "DefineClass", [6] = "FindClass",
        [9] = "ToReflectedMethod", [10] = "GetSuperclass",
        [11] = "IsAssignableFrom", [13] = "Throw", [14] = "ThrowNew",
        [15] = "ExceptionOccurred", [16] = "ExceptionDescribe",
        [17] = "ExceptionClear", [18] = "FatalError",
        [19] = "PushLocalFrame", [20] = "PopLocalFrame",
        [21] = "NewGlobalRef", [22] = "DeleteGlobalRef",
        [23] = "DeleteLocalRef", [24] = "IsSameObject",
        [25] = "NewLocalRef", [27] = "AllocObject", [28] = "NewObject",
        [29] = "NewObjectV", [30] = "NewObjectA", [31] = "GetObjectClass",
        [32] = "IsInstanceOf", [33] = "GetMethodID",
        [34] = "CallObjectMethod", [35] = "CallObjectMethodV",
        [36] = "CallObjectMethodA", [37] = "CallBooleanMethod",
        [38] = "CallBooleanMethodV", [39] = "CallBooleanMethodA",
        [40] = "CallByteMethod", [41] = "CallByteMethodV",
        [42] = "CallByteMethodA", [43] = "CallCharMethod",
        [44] = "CallCharMethodV", [45] = "CallCharMethodA",
        [46] = "CallShortMethod", [47] = "CallShortMethodV",
        [48] = "CallShortMethodA", [49] = "CallIntMethod",
        [50] = "CallIntMethodV", [51] = "CallIntMethodA",
        [52] = "CallLongMethod", [53] = "CallLongMethodV",
        [54] = "CallLongMethodA", [55] = "CallFloatMethod",
        [56] = "CallFloatMethodV", [57] = "CallFloatMethodA",
        [58] = "CallDoubleMethod", [59] = "CallDoubleMethodV",
        [60] = "CallDoubleMethodA", [61] = "CallVoidMethod",
        [62] = "CallVoidMethodV", [63] = "CallVoidMethodA",
        [94] = "GetFieldID", [95] = "GetObjectField",
        [100] = "GetIntField", [104] = "SetObjectField",
        [113] = "GetStaticMethodID", [114] = "CallStaticObjectMethod",
        [117] = "CallStaticBooleanMethod", [129] = "CallStaticIntMethod",
        [141] = "CallStaticVoidMethod", [144] = "GetStaticFieldID",
        [145] = "GetStaticObjectField", [150] = "GetStaticIntField",
        [154] = "SetStaticObjectField", [163] = "NewString",
        [164] = "GetStringLength", [167] = "NewStringUTF",
        [168] = "GetStringUTFLength", [169] = "GetStringUTFChars",
        [170] = "ReleaseStringUTFChars", [171] = "GetArrayLength",
        [172] = "NewObjectArray", [173] = "GetObjectArrayElement",
        [174] = "SetObjectArrayElement", [175] = "NewBooleanArray",
        [176] = "NewByteArray", [177] = "NewCharArray",
        [178] = "NewShortArray", [179] = "NewIntArray",
        [180] = "NewLongArray", [181] = "NewFloatArray",
        [182] = "NewDoubleArray", [184] = "GetByteArrayElements",
        [187] = "GetIntArrayElements", [188] = "GetLongArrayElements",
        [189] = "GetFloatArrayElements", [192] = "ReleaseByteArrayElements",
        [195] = "ReleaseIntArrayElements",
        [200] = "GetByteArrayRegion", [203] = "GetIntArrayRegion",
        [208] = "SetByteArrayRegion", [211] = "SetIntArrayRegion",
        [215] = "RegisterNatives", [216] = "UnregisterNatives",
        [217] = "MonitorEnter", [218] = "MonitorExit",
        [219] = "GetJavaVM", [222] = "GetPrimitiveArrayCritical",
        [223] = "ReleasePrimitiveArrayCritical", [228] = "ExceptionCheck",
        [229] = "NewDirectByteBuffer", [230] = "GetDirectBufferAddress",
        [231] = "GetDirectBufferCapacity", [232] = "GetObjectRefType",
    };
    if (idx >= 0 && idx < 240 && names[idx]) {
        *out = names[idx];
        return 1;
    }
    return 0;
}

unsigned long hb_jni_common(unsigned long a0, unsigned long a1,
                            unsigned long a2, unsigned long a3,
                            unsigned long a4, unsigned long a5,
                            unsigned long a6, unsigned long a7) {
    unsigned long idx;
    __asm__ volatile("mov %0, x16" : "=r"(idx));
    (void)a5;
    (void)a6;
    (void)a7;
    switch (idx) {
        case 4: return (unsigned long)jni_GetVersion((void*)a0);
        case 6: return (unsigned long)jni_FindClass((void*)a0, (const char*)a1);
        case 13: return (unsigned long)jni_Throw((void*)a0, (jthrowable)a1);
        case 14: return (unsigned long)jni_ThrowNew((void*)a0, (jclass)a1,
                                             (const char*)a2);
        case 15: return (unsigned long)jni_ExceptionOccurred((void*)a0);
        case 16: jni_ExceptionDescribe((void*)a0); return 0;
        case 17: jni_ExceptionClear((void*)a0); return 0;
        case 18: jni_FatalError((void*)a0, (const char*)a1); return 0;
        case 19: return (unsigned long)jni_PushLocalFrame((void*)a0, (jint)a1);
        case 20: return (unsigned long)jni_PopLocalFrame((void*)a0, (jobject)a1);
        case 21: return (unsigned long)jni_NewGlobalRef((void*)a0, (jobject)a1);
        case 22: jni_DeleteGlobalRef((void*)a0, (jobject)a1); return 0;
        case 23: jni_DeleteLocalRef((void*)a0, (jobject)a1); return 0;
        case 24: return (unsigned long)jni_IsSameObject((void*)a0, (jobject)a1,
                                                 (jobject)a2);
        case 25: return (unsigned long)jni_NewLocalRef((void*)a0, (jobject)a1);
        case 31: return (unsigned long)jni_GetObjectClass((void*)a0, (jobject)a1);
        case 33: return (unsigned long)jni_GetMethodID(
                     (void*)a0, (jclass)a1, (const char*)a2, (const char*)a3);
        case 94: return (unsigned long)jni_GetFieldID(
                     (void*)a0, (jclass)a1, (const char*)a2, (const char*)a3);
        case 113: return (unsigned long)jni_GetStaticMethodID(
                      (void*)a0, (jclass)a1, (const char*)a2, (const char*)a3);
        case 144: return (unsigned long)jni_GetStaticFieldID(
                      (void*)a0, (jclass)a1, (const char*)a2, (const char*)a3);
        case 167: return (unsigned long)jni_NewStringUTF((void*)a0,
                                                  (const char*)a1);
        case 168: return (unsigned long)jni_GetStringUTFLength((void*)a0,
                                                        (jstring)a1);
        case 169: return (unsigned long)jni_GetStringUTFChars(
                      (void*)a0, (jstring)a1, (jboolean*)a2);
        case 170: jni_ReleaseStringUTFChars((void*)a0, (jstring)a1,
                                            (const char*)a2); return 0;
        case 215: return (unsigned long)jni_RegisterNatives(
                      (void*)a0, (jclass)a1, (const JNINativeMethod*)a2,
                      (jint)a3);
        case 216: return (unsigned long)jni_UnregisterNatives((void*)a0,
                                                        (jclass)a1);
        case 217: return (unsigned long)jni_MonitorEnter((void*)a0, (jobject)a1);
        case 218: return (unsigned long)jni_MonitorExit((void*)a0, (jobject)a1);
        case 219: return (unsigned long)jni_GetJavaVM((void*)a0, (void**)a1);
        case 228: return (unsigned long)jni_ExceptionCheck((void*)a0);
        default: {
            if (g_unknown_logs < 240) {
                g_unknown_logs++;
                const char* name = NULL;
                if (idx_name((int)idx, &name)) {
                    log_msg("[jni] unhandled %lu %s args={%lx,%lx,%lx,%lx}\n",
                            idx, name, a1, a2, a3, a4);
                } else {
                    log_msg("[jni] unhandled %lu args={%lx,%lx,%lx,%lx}\n", idx,
                            a1, a2, a3, a4);
                }
            }
            return 0;
        }
    }
}

static void init_jni(void) {
    for (int i = 0; i < 240; i++) g_env_table[i] = hb_jni_thunk_table[i];
    g_env.functions = g_env_table;
    g_vm_table[0] = NULL;
    g_vm_table[1] = NULL;
    g_vm_table[2] = NULL;
    g_vm_table[3] = (void*)vm_DestroyJavaVM;
    g_vm_table[4] = (void*)vm_AttachCurrentThread;
    g_vm_table[5] = (void*)vm_DetachCurrentThread;
    g_vm_table[6] = (void*)vm_GetEnv;
    g_vm_table[7] = (void*)vm_AttachCurrentThreadAsDaemon;
    g_vm.functions = g_vm_table;
}

int main(void) {
    init_jni();
    log_msg("[unity] dlopen libmain.so\n");
    void* main_handle = dlopen("libmain.so", RTLD_NOW | RTLD_GLOBAL);
    if (!main_handle) {
        log_msg("[unity] dlopen libmain falhou: %s\n", dlerror());
        return 101;
    }
    typedef jint (*JniOnLoadFn)(void*, void*);
    JniOnLoadFn on_load = (JniOnLoadFn)dlsym(main_handle, "JNI_OnLoad");
    if (!on_load) {
        log_msg("[unity] JNI_OnLoad ausente em libmain: %s\n", dlerror());
        return 102;
    }
    jint ver = on_load((void*)&g_vm, NULL);
    log_msg("[unity] libmain JNI_OnLoad -> 0x%x fatal=%d\n", ver, g_fatal);
    if (g_fatal) return 103;

    void* load_fn = NULL;
    for (int i = 0; i < g_saved_count; i++) {
        if (strcmp(g_saved[i].name, "load") == 0) {
            load_fn = g_saved[i].fn;
            break;
        }
    }
    if (!load_fn) {
        log_msg("[unity] NativeLoader.load nao registrado\n");
        return 104;
    }
    typedef jboolean (*LoadFn)(void*, void*, jstring);
    log_msg("[unity] chamando NativeLoader.load(/system/lib64)\n");
    jboolean loaded = ((LoadFn)load_fn)((void*)&g_env, (void*)g_main_class,
                                        (jstring)"/system/lib64");
    log_msg("[unity] NativeLoader.load -> %d fatal=%d unhandled=%d\n",
            (int)loaded, g_fatal, g_unknown_logs);
    if (g_fatal) return 105;
    if (!loaded) return 106;
    raw_write(1, "unity load ok\n", 14);
    return 79;
}
