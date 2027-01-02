// Stub mínimo de libandroid.so para carregar libunity.so real no G4 sem
// arrastar libandroid_runtime/hwui/binder/harfbuzz/ICU do sistema. Exporta o
// subconjunto usado pelo libunity (ALooper/ANativeWindow/ASensor/AChoreographer)
// com retornos neutros; o atendimento real (janela/EGL/input/sensores) entra
// pelo HLE/inputs do HyperBridge.
//
// Compilado/linkado com clang/lld:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 -fPIC \
//         -c libandroid_stub.c -o libandroid_stub.o
//   ld.lld -m aarch64elf -shared -soname libandroid.so libandroid_stub.o \
//         -o tests/fixtures/libandroid_stub_aarch64.elf

static int dummy_state;

void* AChoreographer_getInstance(void) { return &dummy_state; }
void AChoreographer_postFrameCallback(void* choreographer, void* callback,
                                      void* data) {
    (void)choreographer;
    (void)callback;
    (void)data;
}

void* ALooper_forThread(void) { return &dummy_state; }
void* ALooper_prepare(int opts) {
    (void)opts;
    return &dummy_state;
}
void ALooper_acquire(void* looper) { (void)looper; }
void ALooper_release(void* looper) { (void)looper; }
int ALooper_addFd(void* looper, int fd, int ident, int events, void* callback,
                  void* data) {
    (void)looper;
    (void)fd;
    (void)ident;
    (void)events;
    (void)callback;
    (void)data;
    return -1;
}
int ALooper_removeFd(void* looper, int fd) {
    (void)looper;
    (void)fd;
    return -1;
}
void ALooper_wake(void* looper) { (void)looper; }
int ALooper_pollOnce(int timeout_ms, int* out_fd, int* out_events,
                     void** out_data) {
    (void)timeout_ms;
    (void)out_fd;
    (void)out_events;
    (void)out_data;
    return -3; // ALOOPER_POLL_TIMEOUT
}

static int fake_window[4] = {1280, 720, 0, 0};

void* ANativeWindow_fromSurface(void* env, void* surface) {
    (void)env;
    (void)surface;
    return &fake_window;
}
void ANativeWindow_acquire(void* window) { (void)window; }
void ANativeWindow_release(void* window) { (void)window; }
int ANativeWindow_getWidth(void* window) {
    (void)window;
    return 1280;
}
int ANativeWindow_getHeight(void* window) {
    (void)window;
    return 720;
}
int ANativeWindow_setBuffersGeometry(void* window, int width, int height,
                                     int format) {
    (void)window;
    (void)width;
    (void)height;
    (void)format;
    return 0;
}

void* ASensorManager_getInstance(void) { return &dummy_state; }
void* ASensorManager_getDefaultSensor(void* manager, int type) {
    (void)manager;
    (void)type;
    return 0;
}
int ASensorManager_getSensorList(void* manager, void* list) {
    (void)manager;
    (void)list;
    return 0;
}
void* ASensorManager_createEventQueue(void* manager, void* looper, int ident,
                                      void* callback, void* data) {
    (void)manager;
    (void)looper;
    (void)ident;
    (void)callback;
    (void)data;
    return &dummy_state;
}
void ASensorManager_destroyEventQueue(void* manager, void* queue) {
    (void)manager;
    (void)queue;
}
int ASensorEventQueue_enableSensor(void* queue, void* sensor) {
    (void)queue;
    (void)sensor;
    return 0;
}
int ASensorEventQueue_disableSensor(void* queue, void* sensor) {
    (void)queue;
    (void)sensor;
    return 0;
}
int ASensorEventQueue_setEventRate(void* queue, void* sensor, int usec) {
    (void)queue;
    (void)sensor;
    (void)usec;
    return 0;
}
int ASensorEventQueue_hasEvents(void* queue) {
    (void)queue;
    return 0;
}
int ASensorEventQueue_getEvents(void* queue, void* events, int count) {
    (void)queue;
    (void)events;
    (void)count;
    return 0;
}
void* ASensor_getName(void* sensor) {
    (void)sensor;
    return 0;
}
void* ASensor_getVendor(void* sensor) {
    (void)sensor;
    return 0;
}
int ASensor_getType(void* sensor) {
    (void)sensor;
    return 0;
}
float ASensor_getResolution(void* sensor) {
    (void)sensor;
    return 0.0f;
}
int ASensor_getMinDelay(void* sensor) {
    (void)sensor;
    return 0;
}
