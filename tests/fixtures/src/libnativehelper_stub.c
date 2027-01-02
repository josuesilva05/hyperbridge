// Stub mínimo de libnativehelper.so para permitir carregar libmediandk.so
// (dependência do libunity real) sem o APEX com.android.art. Exporta os dois
// símbolos exigidos por libmediandk no caminho de dlopen; não implementa JNI
// de produção (o harness G4 tem JNI próprio).
//
// Compilado/linkado com clang/lld:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 -fPIC \
//         -c libnativehelper_stub.c -o libnativehelper_stub.o
//   ld.lld -m aarch64elf -shared -soname libnativehelper.so \
//         --version-script=libnativehelper.map libnativehelper_stub.o \
//         -o tests/fixtures/libnativehelper_stub_aarch64.elf

int JNI_GetCreatedJavaVMs(void* vm_buf, int buf_len, int* n_vms) {
    (void)vm_buf;
    (void)buf_len;
    if (n_vms) *n_vms = 0;
    return 0; // JNI_OK
}

void* ibinder_for_java_object(void* env, void* obj)
    __asm__("_ZN7android20ibinderForJavaObjectEP7_JNIEnvP8_jobject");
void* ibinder_for_java_object(void* env, void* obj) {
    (void)env;
    (void)obj;
    return 0;
}
