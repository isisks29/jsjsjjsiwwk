// qz.m v8 —— 吞掉加固的"自杀"调用
//
// 上一轮 ips 已经定性了：
//   EXC_BAD_ACCESS / SIGKILL / KERN_PROTECTION_FAILURE
//   termination: namespace CODESIGNING, indicator "Invalid Page"
//   faulting frame: qxt.dylib +0x7eabec  ← 和我们改的 0x7e9af4 同一页(0x7e8000)
// 结论：运行时改 __TEXT 一定会被内核以"签名页非法"杀掉，这条路死了。
//
// 所以回到静态打补丁（补丁页由签名工具重新签名，合法），
// 再用本 dylib 解决"改过就静默退出"的问题——
// 把 qxt 里的 _exit / exit / kill / abort / pthread_kill 的 GOT 指针替换成我们的桩，
// 它们被调用时只记录调用栈、然后正常返回，进程不再退出。
//
// 编译：
//   xcrun --sdk iphoneos clang -arch arm64 -dynamiclib -O0 -g0 -mios-version-min=13.0 \
//     -framework Foundation -framework UIKit -framework Security -fobjc-arc -o qz.dylib qz.m

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach/mach.h>
#import <mach/vm_map.h>
#import <stdlib.h>
#import <unistd.h>
#import <signal.h>
#import <pthread.h>
#import <dispatch/dispatch.h>
#import <string.h>
#import <dlfcn.h>
#import <sys/syscall.h>

// libsystem 里没有公开头文件声明它，这里自己声明一下
extern void __assert_rtn(const char *, const char *, int, const char *);
extern long syscall(long, ...);
extern int csops(int, unsigned int, void *, size_t);
typedef struct __SecCode *SecCodeRef;
extern int SecStaticCodeCheckValidity(SecCodeRef, unsigned int, void *);

static NSMutableString *gLog = nil;
static NSMutableString *gUI = nil;
static int gExitHits = 0;
static BOOL gBusy = NO;
static NSString *gDocDir = nil;

static void QZSetClip(NSString *s) {
    if (!s) return;
    if ([NSThread isMainThread]) {
        @try { [UIPasteboard generalPasteboard].string = s; } @catch (NSException *e) { }
    } else {
        dispatch_async(dispatch_get_main_queue(), ^{
            @try { [UIPasteboard generalPasteboard].string = s; } @catch (NSException *e) { }
        });
    }
}

static NSString *QZBT(void) {
    NSArray *a = [NSThread callStackReturnAddresses];
    NSMutableString *s = [NSMutableString string];
    NSUInteger n = MIN(a.count, 20);
    for (NSUInteger i = 0; i < n; i++) {
        unsigned long long v = [a[i] unsignedLongLongValue] & 0xFFFFFFFFFFULL;
        [s appendFormat:@"%llx ", v];
    }
    return s;
}

static void QZLog(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *line = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    if (!gLog) gLog = [NSMutableString new];
    [gLog appendString:line];
    [gLog appendString:@"\n"];
}

static NSString *QZDocPath(NSString *name) {
    if (!gDocDir) gDocDir = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    return [gDocDir stringByAppendingPathComponent:name];
}

#pragma mark - 桩函数

static void QZNote(NSString *what, int a, int b) {
    if (gBusy) return;
    gBusy = YES;
    gExitHits++;
    QZLog(@"%@ swallowed a=%d b=%d\n  BT: %@", what, a, b, QZBT());
    gBusy = NO;
}

static void z_exit_(int code)   { QZNote(@"exit", code, 0); }
static void z_abort_(void)      { QZNote(@"abort", 0, 0); }
static int  z_kill_(int pid, int sig) { QZNote(@"kill", pid, sig); return 0; }
static int  z_pthread_kill_(pthread_t t, int sig) { QZNote(@"pthread_kill", 0, sig); return 0; }
static int  z_raise_(int sig)   { QZNote(@"raise", sig, 0); return 0; }

// ---- 直接走 syscall 的自杀（加固壳常用）----
#define QZ_SYS_exit   1
#define QZ_SYS_ptrace 26
#define QZ_SYS_kill   37

static long (*qz_real_syscall)(long, long, long, long, long, long, long);

static long z_syscall_(long num, long a1, long a2, long a3, long a4, long a5, long a6) {
    if (!qz_real_syscall) {
        void *h = dlopen("/usr/lib/system/libsystem_kernel.dylib", RTLD_LAZY);
        qz_real_syscall = (long (*)(long, long, long, long, long, long, long))
            (h ? dlsym(h, "syscall") : NULL);
        if (!qz_real_syscall) qz_real_syscall = (void *)dlsym(RTLD_NEXT, "syscall");
    }
    if (num == QZ_SYS_exit || num == QZ_SYS_kill || num == QZ_SYS_ptrace) {
        QZNote([NSString stringWithFormat:@"syscall#%ld", num], (int)a1, (int)a2);
        return 0;
    }
    if (!qz_real_syscall) return -1;
    return qz_real_syscall(num, a1, a2, a3, a4, a5, a6);
}

// ---- 代码签名自检 ----
static int z_csops_(int pid, unsigned int ops, void *buf, size_t size) {
    QZNote([NSString stringWithFormat:@"csops ops=%u", ops], pid, (int)size);
    return 0;
}
static int z_seccheck_(SecCodeRef code, unsigned int flags, void *errors) {
    QZNote(@"SecStaticCodeCheckValidity", (int)flags, 0);
    return 0;
}
static void z_assert_(const char *fn, const char *file, int line, const char *msg) {
    QZNote([NSString stringWithFormat:@"assert %s %s:%d %s", fn ?: "", file ?: "", line, msg ?: ""], 0, 0);
}

// dyld 级别的符号插桩：__DATA,__interpose 会让【所有】镜像里对这
// 几个函数的调用都重定向到我们的桩，不需要改任何代码页，也不受
// 代码签名保护限制。这是比 GOT 扫描更可靠的方案。
#define QZ_INTERPOSE(repl, orig) \
    __attribute__((used)) static struct { const void *r; const void *o; } \
    _qz_interpose_##orig __attribute__((section("__DATA,__interpose"))) = \
        { (const void *)(unsigned long)&repl, (const void *)(unsigned long)&orig };

QZ_INTERPOSE(z_exit_, _exit)
QZ_INTERPOSE(z_exit_, exit)
QZ_INTERPOSE(z_abort_, abort)
QZ_INTERPOSE(z_kill_, kill)
QZ_INTERPOSE(z_raise_, raise)
QZ_INTERPOSE(z_assert_, __assert_rtn)
QZ_INTERPOSE(z_syscall_, syscall)
QZ_INTERPOSE(z_csops_, csops)
QZ_INTERPOSE(z_seccheck_, SecStaticCodeCheckValidity)

#pragma mark - 扫描 qxt 的 GOT 并替换

static void QZSweep(NSString *why) {
    uintptr_t targets[6];
    void *repls[6];
    int n = 0;
    targets[n] = (uintptr_t)&exit;      repls[n++] = (void *)z_exit_;
    targets[n] = (uintptr_t)&_exit;     repls[n++] = (void *)z_exit_;
    targets[n] = (uintptr_t)&abort;     repls[n++] = (void *)z_abort_;
    targets[n] = (uintptr_t)&kill;      repls[n++] = (void *)z_kill_;
    targets[n] = (uintptr_t)&pthread_kill; repls[n++] = (void *)z_pthread_kill_;

    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *name = _dyld_get_image_name(i);
        if (!name || !strstr(name, "qxt")) continue;
        const struct mach_header_64 *h = (const struct mach_header_64 *)_dyld_get_image_header(i);
        if (!h) continue;

        __block int patched = 0;
        const struct load_command *lc = (const struct load_command *)((const char *)h + sizeof(struct mach_header_64));
        for (uint32_t k = 0; k < h->ncmds; k++) {
            if (lc->cmd == LC_SEGMENT_64) {
                const struct segment_command_64 *sg = (const struct segment_command_64 *)lc;
                if ((sg->initprot & VM_PROT_WRITE) == 0) { lc = (const struct load_command *)((const char *)lc + lc->cmdsize); continue; }
                uintptr_t start = (uintptr_t)h + sg->vmaddr;
                uintptr_t end   = start + sg->vmsize;
                for (uintptr_t p = start; p + 8 <= end; p += 8) {
                    uintptr_t v = *(uintptr_t *)p;
                    for (int t = 0; t < n; t++) {
                        if (v == targets[t]) {
                            *(uintptr_t *)p = (uintptr_t)repls[t];
                            patched++;
                        }
                    }
                }
            }
            lc = (const struct load_command *)((const char *)lc + lc->cmdsize);
        }
        QZLog(@"SWEEP %@ qxt=%u patched=%d", why, i, patched);
        return;
    }
    QZLog(@"SWEEP %@ qxt not found", why);
}

static void QZImageAdded(const struct mach_header *mh, intptr_t slide) {
    @autoreleasepool {
        uint32_t n = _dyld_image_count();
        for (uint32_t i = 0; i < n; i++) {
            if (_dyld_get_image_header(i) != mh) continue;
            const char *name = _dyld_get_image_name(i);
            if (name && strstr(name, "qxt")) {
                QZSweep(@"add-image");
            }
            break;
        }
    }
}

#pragma mark - 记录弹窗

static IMP o_alertCreate;
static id z_alert(id self, SEL _cmd, NSString *title, NSString *msg, NSInteger style) {
    if (!gBusy) {
        gBusy = YES;
        @try {
            if (!gUI) gUI = [NSMutableString new];
            [gUI appendFormat:@"[ALERT] %@ | %@\n  BT: %@\n", title, msg, QZBT()];
        } @catch (NSException *e) { }
        gBusy = NO;
    }
    return ((id (*)(id, SEL, NSString *, NSString *, NSInteger))o_alertCreate)(self, _cmd, title, msg, style);
}

static void QZInstallUI(void) {
    Class AC = NSClassFromString(@"UIAlertController");
    if (!AC) return;
    Method m = class_getClassMethod(AC, @selector(alertControllerWithTitle:message:preferredStyle:));
    if (!m) return;
    o_alertCreate = method_getImplementation(m);
    method_setImplementation(m, (IMP)z_alert);
    QZLog(@"UI hook ok");
}

#pragma mark - 汇总

static NSString *QZProbe(void) {
    NSMutableString *o = [NSMutableString string];
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *name = _dyld_get_image_name(i);
        if (!name || !strstr(name, "qxt")) continue;
        uintptr_t base = (uintptr_t)_dyld_get_image_header(i);
        [o appendFormat:@"PROBE img=%u base=%p slide=%lx\n", i, (void *)base,
                       (long)_dyld_get_image_vmaddr_slide(i)];
        // 打补丁的那 4 个字节：应改成 2A0A03FA，未改是 1A89015A
        uint32_t *site = (uint32_t *)(base + 0x7e9af4);
        [o appendFormat:@"PROBE site(0x7e9af4)=%08X  %@\n", *site,
                       (*site == 0x2A0A03FA) ? @"PATCHED" : (*site == 0x1A89015A ? @"ORIGINAL(未打补丁)" : @"UNKNOWN")];
        // 附近 6 条指令，便于确认跑到的是不是这段
        [o appendString:@"PROBE code:"];
        for (int k = 0; k < 6; k++) {
            uint32_t *q = (uint32_t *)(base + 0x7e9ad0 + 4 * k);
            [o appendFormat:@" %08X", *q];
        }
        [o appendString:@"\n"];
        // 弹窗用的两个 NSString 指针
        void **t = (void **)(base + 0x17d9cb0);
        void **m = (void **)(base + 0x17d9cd0);
        NSString *ts = nil, *ms = nil;
        @try { if (*t) ts = (__bridge NSString *)*t; } @catch (NSException *e) { }
        @try { if (*m) ms = (__bridge NSString *)*m; } @catch (NSException *e) { }
        [o appendFormat:@"PROBE title=%p %@\n", *t, ts];
        [o appendFormat:@"PROBE msg=%p %@\n", *m, ms];
    }
    return o;
}

static void QZDump(NSString *tag) {
    NSMutableString *all = [NSMutableString string];
    [all appendString:gLog ?: @""];
    [all appendFormat:@"%@ exitHits=%d\n---- UI ----\n", tag, gExitHits];
    [all appendString:gUI ?: @"(no alert)\n"];
    [all appendString:@"---- PROBE ----\n"];
    [all appendString:QZProbe()];
    QZSetClip(all);
    @try { [all writeToFile:QZDocPath(@"qz_v8.txt") atomically:YES encoding:NSUTF8StringEncoding error:nil]; }
    @catch (NSException *e) { }
}

__attribute__((constructor))
static void QZInit(void) {
    @autoreleasepool {
        QZLog(@"QZ1 v10 ctor %s", __DATE__);
        _dyld_register_func_for_add_image(QZImageAdded);
        QZSweep(@"ctor");
        QZInstallUI();

        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)),
                       dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
            @autoreleasepool { QZSweep(@"t=2s"); }
        });
        double marks[] = {1.5, 3.0, 5.0, 8.0, 12.0, 20.0, 40.0};
        for (int i = 0; i < 7; i++) {
            double t = marks[i];
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(t * NSEC_PER_SEC)),
                           dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
                @autoreleasepool {
                    QZDump([NSString stringWithFormat:@"QZ t=%.1fs", t]);
                }
            });
        }
    }
}
