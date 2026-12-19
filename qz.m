// qxtprobe_v2.m — minimal-risk diagnostic dylib (ARC and non-ARC safe).
// Changes vs v1:
//   * NO background thread, NO periodic UIPasteboard writes from pthread.
//   * NO _0xA7F3B2E9 setter/getter hooks (those caused the crash at alert time).
//   * NO description/UTF8String/strlen calls on unknown arguments.
//   * Only 3 method hooks on _0x2F9C7E14; each forwards to the original IMP.
//   * Clipboard is written ONLY on the main thread from the hooked methods.
// Inject ONLY this dylib. It does not change app behaviour.

typedef unsigned int uint32_t;
typedef unsigned long uint64_t;
typedef unsigned long size_t;
typedef void *qobj;
typedef void *qsel;

extern qobj objc_getClass(const char *name);
extern qsel sel_registerName(const char *name);
extern void *class_getInstanceMethod(qobj cls, qsel sel);
extern void *method_setImplementation(void *method, void *imp);
extern qobj objc_msgSend(qobj self, qsel op, ...);
extern void _dyld_register_func_for_add_image(void (*func)(const void *, long));
extern int pthread_main_np(void);
extern int snprintf(char *buf, size_t n, const char *fmt, ...);

static volatile int g_state = 0;      // bit0 submit, bit1 result, bit2 tick
static volatile int g_submit_cnt = 0;
static volatile int g_result_cnt = 0;
static volatile int g_tick_cnt = 0;
static volatile unsigned long g_last_a = 0;
static volatile unsigned long g_last_b = 0;
static volatile int g_pub_cnt = 0;

static char g_text[2048];

static void publish(void)
{
    if (!pthread_main_np()) return;
    int n = snprintf(g_text, sizeof(g_text),
        "=== QXT PROBE v2 ===\n"
        "install=%d submit=%d result=%d tick=%d pub=%d\n"
        "last_result_a=%p last_result_b=%p\n",
        g_state, g_submit_cnt, g_result_cnt, g_tick_cnt, g_pub_cnt,
        (void *)g_last_a, (void *)g_last_b);
    if (n <= 0) return;
    qobj nscls = objc_getClass("NSString");
    qobj pbcls = objc_getClass("UIPasteboard");
    if (!nscls || !pbcls) return;
    qobj ns = objc_msgSend(nscls, sel_registerName("stringWithUTF8String:"), g_text);
    if (!ns) return;
    qobj pb = objc_msgSend(pbcls, sel_registerName("generalPasteboard"));
    if (!pb) return;
    objc_msgSend(pb, sel_registerName("setString:"), ns);
    g_pub_cnt = g_pub_cnt + 1;
}

static void (*orig_submit)(qobj, qsel, qobj) = 0;
static void (*orig_result)(qobj, qsel, qobj, qobj) = 0;
static void (*orig_tick)(qobj, qsel) = 0;

static void wrap_submit(qobj self, qsel cmd, qobj key)
{
    g_submit_cnt = g_submit_cnt + 1;
    publish();
    if (orig_submit) orig_submit(self, cmd, key);
}

static void wrap_result(qobj self, qsel cmd, qobj a, qobj b)
{
    g_result_cnt = g_result_cnt + 1;
    g_last_a = (unsigned long)a;
    g_last_b = (unsigned long)b;
    publish();
    if (orig_result) orig_result(self, cmd, a, b);
}

static void wrap_tick(qobj self, qsel cmd)
{
    g_tick_cnt = g_tick_cnt + 1;
    if (g_tick_cnt <= 3) publish();
    if (orig_tick) orig_tick(self, cmd);
}

static void install(void)
{
    qobj cls = objc_getClass("_0x2F9C7E14");
    if (!cls) return;
    if (!(g_state & 1)) {
        qsel s = sel_registerName("v59341b48b7a63c:");
        void *m = s ? class_getInstanceMethod(cls, s) : 0;
        if (m) {
            void *old = method_setImplementation(m, (void *)&wrap_submit);
            if (!orig_submit) orig_submit = (void (*)(qobj, qsel, qobj))old;
            g_state |= 1;
        }
    }
    if (!(g_state & 2)) {
        qsel s = sel_registerName("v470d683f8c0e8f:endTime:");
        void *m = s ? class_getInstanceMethod(cls, s) : 0;
        if (m) {
            void *old = method_setImplementation(m, (void *)&wrap_result);
            if (!orig_result) orig_result = (void (*)(qobj, qsel, qobj, qobj))old;
            g_state |= 2;
        }
    }
    if (!(g_state & 4)) {
        qsel s = sel_registerName("va2429730c25654");
        void *m = s ? class_getInstanceMethod(cls, s) : 0;
        if (m) {
            void *old = method_setImplementation(m, (void *)&wrap_tick);
            if (!orig_tick) orig_tick = (void (*)(qobj, qsel))old;
            g_state |= 4;
        }
    }
}

static void on_image(const void *h, long slide)
{
    (void)h;
    (void)slide;
    install();
}

__attribute__((visibility("default")))
int qxtprobe2_status(void)
{
    return g_state;
}

__attribute__((visibility("default")))
const char *qxtprobe2_version(void)
{
    return "qxtprobe-v2-minimal";
}

__attribute__((constructor))
static void ctor(void)
{
    _dyld_register_func_for_add_image(on_image);
    install();
}
