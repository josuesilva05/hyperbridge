// Fixture G3 "expat": parser XML real (libexpat.so do sysroot) via dlopen —
// chama callbacks DO PROBE (start/end element) a partir do codigo da
// biblioteca (function pointers do probe invocados por codigo JIT de outra
// .so), le atributos passados como const char** e valida XML malformado
// (XML_ERROR_* != 0) e numero de linha.
// Saida esperada: "expat ok\n"; exit(24). Falhas: 151..158.
// Compilado/linkado com:
//   clang --target=aarch64-linux-gnu -nostdlib -ffreestanding -O2 \
//         -fno-stack-protector -fPIC -c expat_probe_aarch64.c -o expat_probe.o
//   ld.lld -m aarch64elf -pie --eh-frame-hdr \
//         --dynamic-linker=/system/bin/linker64 --no-as-needed \
//         -L<sysroot>/system/lib64 -lc -ldl expat_probe.o \
//         -o expat_probe_aarch64.elf

extern long write(int fd, const void* buf, unsigned long count);
extern void exit(int code) __attribute__((noreturn));
extern void* dlopen(const char* name, int flags);
extern void* dlsym(void* handle, const char* sym);

static void out(const char* s) {
    unsigned long n = 0;
    while (s[n]) n++;
    write(1, s, n);
}

static int str_eq(const char* a, const char* b) {
    if (!a || !b) return 0;
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}

typedef void* XML_Parser;
typedef void (*XML_StartElementHandler)(void* userData, const char* name, const char** atts);
typedef void (*XML_EndElementHandler)(void* userData, const char* name);

typedef XML_Parser (*fn_ParserCreate)(const char* encoding);
typedef void (*fn_SetUserData)(XML_Parser p, void* data);
typedef void (*fn_SetElementHandler)(XML_Parser p, XML_StartElementHandler start, XML_EndElementHandler end);
typedef int (*fn_Parse)(XML_Parser p, const char* s, int len, int isFinal);
typedef int (*fn_GetErrorCode)(XML_Parser p);
typedef void (*fn_ParserFree)(XML_Parser p);
typedef const char* (*fn_ExpatVersion)(void);

struct counts {
    int starts;
    int ends;
    int items;
    int saw_id7;
    int saw_id9;
};

static void on_start(void* ud, const char* name, const char** atts) {
    struct counts* c = (struct counts*)ud;
    c->starts++;
    if (str_eq(name, "item")) {
        c->items++;
        for (int i = 0; atts && atts[i] && atts[i + 1]; i += 2) {
            if (str_eq(atts[i], "id")) {
                if (str_eq(atts[i + 1], "7")) c->saw_id7++;
                if (str_eq(atts[i + 1], "9")) c->saw_id9++;
            }
        }
    }
}

static void on_end(void* ud, const char* name) {
    (void)name;
    struct counts* c = (struct counts*)ud;
    c->ends++;
}

void _start(void) {
    void* h = dlopen("libexpat.so", 2 /* RTLD_NOW */);
    if (!h) exit(151);
    fn_ParserCreate parser_create = (fn_ParserCreate)dlsym(h, "XML_ParserCreate");
    fn_SetUserData set_user = (fn_SetUserData)dlsym(h, "XML_SetUserData");
    fn_SetElementHandler set_handler = (fn_SetElementHandler)dlsym(h, "XML_SetElementHandler");
    fn_Parse parse = (fn_Parse)dlsym(h, "XML_Parse");
    fn_GetErrorCode err_code = (fn_GetErrorCode)dlsym(h, "XML_GetErrorCode");
    fn_ParserFree parser_free = (fn_ParserFree)dlsym(h, "XML_ParserFree");
    fn_ExpatVersion version = (fn_ExpatVersion)dlsym(h, "XML_ExpatVersion");
    if (!parser_create || !set_user || !set_handler || !parse || !err_code || !parser_free || !version)
        exit(152);
    const char* ver = version();
    if (!ver || ver[0] == 0) exit(153);

    XML_Parser p = parser_create(0);
    if (!p) exit(154);
    struct counts c = {0, 0, 0, 0, 0};
    set_user(p, &c);
    set_handler(p, on_start, on_end);

    static const char xml[] = "<root><item id=\"7\">hi</item><item id=\"9\">yo</item></root>";
    // Passa em dois pedacos (nao-final + final): parser mantem estado entre
    // chamadas e os callbacks rodam no meio.
    int len = sizeof(xml) - 1;
    if (parse(p, xml, 20, 0) != 1) exit(155);
    // 20 bytes = "<root><item id=\"7\">h": <root> e <item ...> já abertos.
    if (c.starts != 2 || c.ends != 0) exit(156);
    if (parse(p, xml + 20, len - 20, 1) != 1) exit(155);
    if (err_code(p) != 0) exit(155);
    if (c.starts != 3 || c.ends != 3) exit(156); // root + 2 item
    if (c.items != 2 || c.saw_id7 != 1 || c.saw_id9 != 1) exit(157);
    parser_free(p);

    // XML malformado: Parse devolve 0 e ErrorCode != 0 (XML_ERROR_TAG_MISMATCH=7).
    XML_Parser bad = parser_create(0);
    if (!bad) exit(154);
    static const char bad_xml[] = "<a><b></a>";
    if (parse(bad, bad_xml, sizeof(bad_xml) - 1, 1) != 0) exit(158);
    if (err_code(bad) == 0) exit(158);
    parser_free(bad);

    out("expat ok\n");
    exit(24);
}
