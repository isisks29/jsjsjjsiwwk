// qxtprobe.m — diagnostic dylib for qxt.dylib (@rpath/uuu.dylib)
// Build: zig cc -target aarch64-ios ... (see build.txt)
// Purpose: observe the REAL authorization flow without changing behavior, and
//          publish a plain-text report to the system pasteboard periodically.
// Inject ONLY this dylib (do not inject qxtcrack/qxt_bypass together with it).

typedef unsigned int uint32_t;
typedef unsigned long uint64_t;
typedef signed char BOOL;
typedef void *qobj;
typedef void *qsel;
typedef unsigned long size_t;

extern qobj objc_getClass(const char *name);
extern qsel sel_registerName(const char *name);
extern void *class_getInstanceMethod(qobj cls, qsel sel);
extern void *method_setImplementation(void *method, void *imp);
extern qobj objc_msgSend(qobj self, qsel op, ...);
extern void _dyld_register_func_for_add_image(void (*func)(const void *, long));
extern uint32_t _dyld_image_count(void);
extern const char *_dyld_get_image_name(uint32_t idx);
extern int snprintf(char *buf, size_t n, const char *fmt, ...);
extern int vsnprintf(char *buf, size_t n, const char *fmt, __builtin_va_list ap);
extern int pthread_create(void **thread, const void *attr, void *(*start)(void *), void *arg);
extern int usleep(unsigned int usec);
extern size_t strlen(const char *s);

#define NULLP ((void *)0)

// ---------------------------------------------------------------- logging ----
static char g_log[18000];
static volatile int g_len = 0;

static void app(const char *fmt, ...)
{
    int cur = g_len;
    if (cur < 0 || cur > 17000) return;
    __builtin_va_list ap;
    __builtin_va_start(ap, fmt);
    int n = vsnprintf(g_log + cur, (size_t)(sizeof(g_log) - (size_t)cur), fmt, ap);
    __builtin_va_end(ap);
    if (n > 0) {
        int room = (int)sizeof(g_log) - 1 - cur;
        g_len = cur + (n < room ? n : room);
        g_log[g_len] = 0;
    }
}

static char *append_str(char *p, char *end, const char *s)
{
    while (s && *s && p < end) *p++ = *s++;
    if (p < end) *p = 0;
    return p;
}

static int has_sub(const char *s, const char *sub)
{
    if (!s || !sub) return 0;
    size_t n = strlen(sub);
    if (n == 0) return 1;
    for (; *s; s++) {
        size_t i = 0;
        while (i < n && s[i] && s[i] == sub[i]) i++;
        if (i == n) return 1;
    }
    return 0;
}

static const char *desc(qobj obj)
{
    if (!obj) return "(nil)";
    qsel ds = sel_registerName("description");
    qobj d = ((qobj (*)(qobj, qsel))(void *)&objc_msgSend)(obj, ds);
    if (!d) return "(no-desc)";
    qsel us = sel_registerName("UTF8String");
    const char *p = ((const char *(*)(qobj, qsel))(void *)&objc_msgSend)(d, us);
    return p ? p : "(non-utf8)";
}

// -------------------------------------------------------------- originals ----
static void (*orig_submit)(qobj, qsel, qobj) = NULLP;
static void (*orig_result)(qobj, qsel, qobj, qobj) = NULLP;
static void (*orig_tick)(qobj, qsel) = NULLP;

static volatile int g_submit_cnt = 0;
static volatile int g_result_cnt = 0;
static volatile int g_tick_cnt = 0;

static void wrap_submit(qobj self, qsel cmd, qobj key)
{
    int n = __sync_add_and_fetch(&g_submit_cnt, 1);
    if (n <= 6) app("[submit] #%d self=%p keylen=%lu key=%.64s\n", n, self,
                    key ? strlen((const char *)desc(key)) : 0UL, desc(key));
    if (orig_submit) orig_submit(self, cmd, key);
}

static void wrap_result(qobj self, qsel cmd, qobj a, qobj b)
{
    int n = __sync_add_and_fetch(&g_result_cnt, 1);
    if (n <= 6) app("[result] #%d a=%s | b=%s\n", n,
                    a ? desc(a) : "nil", b ? desc(b) : "nil");
    if (orig_result) orig_result(self, cmd, a, b);
}

static void wrap_tick(qobj self, qsel cmd)
{
    int n = __sync_add_and_fetch(&g_tick_cnt, 1);
    if (n <= 4) app("[tick] #%d self=%p\n", n, self);
    if (orig_tick) orig_tick(self, cmd);
}

// ------------------------------------------- _0xA7F3B2E9 property probes ----
// 11 setters (types from the class listing) + the 2 BOOL getters.
static void (*o_set_70b)(qobj, qsel, qobj);
static void (*o_set_e81)(qobj, qsel, BOOL);
static void (*o_set_7cf)(qobj, qsel, double);
static void (*o_set_be2)(qobj, qsel, qobj);
static void (*o_set_beb)(qobj, qsel, long long);
static void (*o_set_6c4)(qobj, qsel, double);
static void (*o_set_5d1)(qobj, qsel, double);
static void (*o_set_a84)(qobj, qsel, qobj);
static void (*o_set_df9)(qobj, qsel, BOOL);
static void (*o_set_7e0)(qobj, qsel, double);
static void (*o_set_142)(qobj, qsel, double);
static volatile int g_set_cnt[11];

#define SET_OBJ(IDX, NAME, FN, ORIG) \
    static void FN(qobj s, qsel c, qobj v) { \
        int n = __sync_add_and_fetch(&g_set_cnt[IDX], 1); \
        if (n <= 3) app("[set] " NAME "=%s\n", desc(v)); \
        if (ORIG) ORIG(s, c, v); \
    }
#define SET_BOOL(IDX, NAME, FN, ORIG) \
    static void FN(qobj s, qsel c, BOOL v) { \
        int n = __sync_add_and_fetch(&g_set_cnt[IDX], 1); \
        if (n <= 3) app("[set] " NAME "=%d\n", (int)(v != 0)); \
        if (ORIG) ORIG(s, c, v); \
    }
#define SET_DBL(IDX, NAME, FN, ORIG) \
    static void FN(qobj s, qsel c, double v) { \
        int n = __sync_add_and_fetch(&g_set_cnt[IDX], 1); \
        if (n <= 3) app("[set] " NAME "=%.6g\n", v); \
        if (ORIG) ORIG(s, c, v); \
    }
#define SET_LL(IDX, NAME, FN, ORIG) \
    static void FN(qobj s, qsel c, long long v) { \
        int n = __sync_add_and_fetch(&g_set_cnt[IDX], 1); \
        if (n <= 3) app("[set] " NAME "=%lld\n", v); \
        if (ORIG) ORIG(s, c, v); \
    }

SET_OBJ(0, "v70b459a80cae67", w_set_70b, o_set_70b)
SET_BOOL(1, "ve812ee3e3eb4d9", w_set_e81, o_set_e81)
SET_DBL(2, "v7cf20e8503bfc7", w_set_7cf, o_set_7cf)
SET_OBJ(3, "vbe224f470daac1", w_set_be2, o_set_be2)
SET_LL(4, "vbeb11960684636", w_set_beb, o_set_beb)
SET_DBL(5, "v6c41f643650233", w_set_6c4, o_set_6c4)
SET_DBL(6, "v5d1c41cfcc8651", w_set_5d1, o_set_5d1)
SET_OBJ(7, "va845342ea7503b", w_set_a84, o_set_a84)
SET_BOOL(8, "vdf90d62172d013", w_set_df9, o_set_df9)
SET_DBL(9, "v7e0181f9970366", w_set_7e0, o_set_7e0)
SET_DBL(10, "v142c34ab2e49b1", w_set_142, o_set_142)

static BOOL (*o_get_e81)(qobj, qsel);
static BOOL (*o_get_df9)(qobj, qsel);
static volatile int g_get_e81, g_get_df9;

static BOOL w_get_e81(qobj s, qsel c)
{
    int n = __sync_add_and_fetch(&g_get_e81, 1);
    BOOL r = o_get_e81 ? o_get_e81(s, c) : 0;
    if (n <= 3) app("[get] ve812ee3e3eb4d9 -> %d\n", (int)(r != 0));
    return r;
}
static BOOL w_get_df9(qobj s, qsel c)
{
    int n = __sync_add_and_fetch(&g_get_df9, 1);
    BOOL r = o_get_df9 ? o_get_df9(s, c) : 0;
    if (n <= 3) app("[get] vdf90d62172d013 -> %d\n", (int)(r != 0));
    return r;
}

// ---------------------------------------------------------------- install ----
static volatile int g_state = 0;
static volatile int g_reporter_started = 0;

static void *do_hook(const char *clsname, const char *selname, void *repl)
{
    qobj cls = objc_getClass(clsname);
    if (!cls) return NULLP;
    qsel sel = sel_registerName(selname);
    if (!sel) return NULLP;
    void *m = class_getInstanceMethod(cls, sel);
    if (!m) return NULLP;
    return method_setImplementation(m, repl);
}

static void install_all(void)
{
    if (g_state & 1) return;
    qobj cls = objc_getClass("_0x2F9C7E14");
    if (!cls) return;
    void *a = do_hook("_0x2F9C7E14", "v59341b48b7a63c:", (void *)&wrap_submit);
    void *b = do_hook("_0x2F9C7E14", "v470d683f8c0e8f:endTime:", (void *)&wrap_result);
    void *c = do_hook("_0x2F9C7E14", "va2429730c25654", (void *)&wrap_tick);
    if (!a && !b && !c) return;
    orig_submit = (void (*)(qobj, qsel, qobj))a;
    orig_result = (void (*)(qobj, qsel, qobj, qobj))b;
    orig_tick = (void (*)(qobj, qsel))c;
    g_state |= 1;
    app("[install] _0x2F9C7E14 submit=%p result=%p tick=%p\n", a, b, c);

    o_set_70b = (void (*)(qobj, qsel, qobj))do_hook("_0xA7F3B2E9", "setV70b459a80cae67:", (void *)&w_set_70b);
    o_set_e81 = (void (*)(qobj, qsel, BOOL))do_hook("_0xA7F3B2E9", "setVe812ee3e3eb4d9:", (void *)&w_set_e81);
    o_set_7cf = (void (*)(qobj, qsel, double))do_hook("_0xA7F3B2E9", "setV7cf20e8503bfc7:", (void *)&w_set_7cf);
    o_set_be2 = (void (*)(qobj, qsel, qobj))do_hook("_0xA7F3B2E9", "setVbe224f470daac1:", (void *)&w_set_be2);
    o_set_beb = (void (*)(qobj, qsel, long long))do_hook("_0xA7F3B2E9", "setVbeb11960684636:", (void *)&w_set_beb);
    o_set_6c4 = (void (*)(qobj, qsel, double))do_hook("_0xA7F3B2E9", "setV6c41f643650233:", (void *)&w_set_6c4);
    o_set_5d1 = (void (*)(qobj, qsel, double))do_hook("_0xA7F3B2E9", "setV5d1c41cfcc8651:", (void *)&w_set_5d1);
    o_set_a84 = (void (*)(qobj, qsel, qobj))do_hook("_0xA7F3B2E9", "setVa845342ea7503b:", (void *)&w_set_a84);
    o_set_df9 = (void (*)(qobj, qsel, BOOL))do_hook("_0xA7F3B2E9", "setVdf90d62172d013:", (void *)&w_set_df9);
    o_set_7e0 = (void (*)(qobj, qsel, double))do_hook("_0xA7F3B2E9", "setV7e0181f9970366:", (void *)&w_set_7e0);
    o_set_142 = (void (*)(qobj, qsel, double))do_hook("_0xA7F3B2E9", "setV142c34ab2e49b1:", (void *)&w_set_142);
    o_get_e81 = (BOOL (*)(qobj, qsel))do_hook("_0xA7F3B2E9", "ve812ee3e3eb4d9", (void *)&w_get_e81);
    o_get_df9 = (BOOL (*)(qobj, qsel))do_hook("_0xA7F3B2E9", "vdf90d62172d013", (void *)&w_get_df9);
    app("[install] _0xA7F3B2E9 setters hooked\n");
}

// ---------------------------------------------------------------- publish ----
static char g_out[26000];

#define ADD(...) do { \
    int rem_ = (int)(end - p); \
    if (rem_ > 0) { \
        int k_ = snprintf(p, (size_t)rem_, __VA_ARGS__); \
        if (k_ < 0) k_ = 0; \
        if (k_ >= rem_) k_ = rem_ - 1; \
        p += k_; \
        *p = 0; \
    } \
} while (0)

static void publish(void)
{
    char *p = g_out;
    char *end = g_out + sizeof(g_out) - 1;
    p = append_str(p, end, "=== QXT PROBE ===\n");

    // loaded image summary
    uint32_t n = _dyld_image_count();
    p = append_str(p, end, "[images] ");
    for (uint32_t i = 0; i < n; i++) {
        const char *nm = _dyld_get_image_name(i);
        if (nm && (has_sub(nm, "qxt") || has_sub(nm, "uuu") || has_sub(nm, "crack") || has_sub(nm, "probe") || has_sub(nm, "dylib"))) {
            p = append_str(p, end, nm);
            p = append_str(p, end, " ; ");
        }
    }
    p = append_str(p, end, "\n");

    // counters
    ADD("[state] install=%d submit=%d result=%d tick=%d getE81=%d getDF9=%d\n",
        g_state, g_submit_cnt, g_result_cnt, g_tick_cnt, g_get_e81, g_get_df9);
    ADD("[setters] 70b=%d e81=%d 7cf=%d be2=%d beb=%d 6c4=%d 5d1=%d a84=%d df9=%d 7e0=%d 142=%d\n",
        g_set_cnt[0], g_set_cnt[1], g_set_cnt[2], g_set_cnt[3], g_set_cnt[4], g_set_cnt[5],
        g_set_cnt[6], g_set_cnt[7], g_set_cnt[8], g_set_cnt[9], g_set_cnt[10]);

    // singleton memory snapshot
    qobj cls2 = objc_getClass("_0xA7F3B2E9");
    qobj inst = NULLP;
    if (cls2) inst = ((qobj (*)(qobj, qsel))(void *)&objc_msgSend)(cls2, sel_registerName("sharedInstance"));
    ADD("[singleton] cls=%p inst=%p\n[mem] ", cls2, inst);
    if (inst) {
        const unsigned char *m = (const unsigned char *)inst;
        for (int i = 0; i < 96 && p < end - 4; i++) ADD("%02x", (unsigned)m[i]);
    }
    ADD("\n");

    // NSUserDefaults summary
    qobj udcls = objc_getClass("NSUserDefaults");
    if (udcls) {
        qobj ud = ((qobj (*)(qobj, qsel))(void *)&objc_msgSend)(udcls, sel_registerName("standardUserDefaults"));
        qobj dict = ud ? ((qobj (*)(qobj, qsel))(void *)&objc_msgSend)(ud, sel_registerName("dictionaryRepresentation")) : NULLP;
        ADD("[defaults] %s\n", dict ? desc(dict) : "nil");
    }

    p = append_str(p, end, "[eventlog]\n");
    int len = g_len;
    if (len > (int)(end - p - 1)) len = (int)(end - p - 1);
    for (int i = 0; i < len; i++) *p++ = g_log[i];
    *p = 0;

    qobj ns = ((qobj (*)(qobj, qsel, const char *))(void *)&objc_msgSend)(
        objc_getClass("NSString"), sel_registerName("stringWithUTF8String:"), g_out);
    if (!ns) return;
    qobj pb = ((qobj (*)(qobj, qsel))(void *)&objc_msgSend)(
        objc_getClass("UIPasteboard"), sel_registerName("generalPasteboard"));
    if (pb) {
        ((void (*)(qobj, qsel, qobj))(void *)&objc_msgSend)(pb, sel_registerName("setString:"), ns);
    }
}

static void *reporter(void *arg)
{
    (void)arg;
    usleep(2500000);
    for (;;) {
        publish();
        usleep(1500000);
    }
    return NULLP;
}

// ---------------------------------------------------------------- lifecycle --
static void on_image(const void *h, long slide)
{
    (void)h;
    (void)slide;
    install_all();
    if ((g_state & 1) && !g_reporter_started) {
        if (__sync_bool_compare_and_swap(&g_reporter_started, 0, 1)) {
            void *th = NULLP;
            pthread_create(&th, NULLP, reporter, NULLP);
        }
    }
}

__attribute__((visibility("default")))
int qxtprobe_status(void)
{
    return g_state;
}

__attribute__((visibility("default")))
const char *qxtprobe_version(void)
{
    return "qxtprobe-1.0";
}

__attribute__((constructor))
static void qxtprobe_ctor(void)
{
    _dyld_register_func_for_add_image(on_image);
    install_all();
    if ((g_state & 1) && !g_reporter_started) {
        if (__sync_bool_compare_and_swap(&g_reporter_started, 0, 1)) {
            void *th = NULLP;
            pthread_create(&th, NULLP, reporter, NULLP);
        }
    }
}
