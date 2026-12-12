// qz.m v34 —— 一次跑完全部尝试（不用来回测）
//
// 一轮里依次做：
//   t=3s   拍快照（所有可写段，含 __bss/__common 零填充段）
//   t=12s  ① 把候选标志 qxt+0x1816f94 置 1
//          ② 调用 UI 创建函数 qxt+0x9c92a4
//          ③ 关掉卡密弹窗、把 _0x 视图强制显示（悬浮球涂红，方便你看见）
//          ④ 导出视图树
//   t=25s  再关一次弹窗、再强制显示、再导出树 + 差分（找标志位）
//
// 编译：
//   xcrun --sdk iphoneos clang -arch arm64 -dynamiclib -O0 -g0 -mios-version-min=13.0 \
//     -framework Foundation -framework UIKit -fobjc-arc -o qz.dylib qz.m

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach/mach.h>
#import <dispatch/dispatch.h>
#import <string.h>
#import <stdlib.h>

#define QZ_UI_CREATOR 0x9c92a4UL
#define QZ_AUTH_FLAG  0x1816f94UL

static NSMutableString *gLog = nil;
static BOOL gBusy = NO;
static NSString *gDocDir = nil;

static void QZClip(NSString *s) {
    if (!s) return;
    @try { [UIPasteboard generalPasteboard].string = s; } @catch (NSException *e) { }
}

static void QZAdd(NSString *fmt, ...) {
    if (gBusy) return;
    gBusy = YES;
    @try {
        va_list ap; va_start(ap, fmt);
        NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
        va_end(ap);
        if (!gLog) gLog = [NSMutableString new];
        if (gLog.length < 300000) { [gLog appendString:s]; [gLog appendString:@"\n"]; }
    } @catch (NSException *e) { }
    gBusy = NO;
}

static uintptr_t QZBase(void) {
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const char *nm = _dyld_get_image_name(i);
        if (nm && strstr(nm, "qxt")) return (uintptr_t)_dyld_get_image_header(i);
    }
    return 0;
}

#pragma mark - 快照（含零填充段）

typedef struct { uintptr_t addr; size_t size; unsigned char *snap; } QZSeg;
static QZSeg gSegs[12];
static int gSegN = 0;

static void QZSnap(void) {
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const char *nm = _dyld_get_image_name(i);
        if (!nm || !strstr(nm, "qxt")) continue;
        const struct mach_header_64 *h = (const struct mach_header_64 *)_dyld_get_image_header(i);
        uintptr_t base = (uintptr_t)h;
        const struct load_command *lc = (const struct load_command *)((const char *)h + sizeof(struct mach_header_64));
        for (uint32_t k = 0; k < h->ncmds && gSegN < 12; k++) {
            if (lc->cmd == LC_SEGMENT_64) {
                const struct segment_command_64 *sg = (const struct segment_command_64 *)lc;
                // 关键：不再要求 filesize>0，零填充段也要
                if ((sg->initprot & VM_PROT_WRITE) && sg->vmsize > 0 && sg->vmsize < (8u << 20)) {
                    uintptr_t addr = base + (uintptr_t)sg->vmaddr;
                    size_t sz = (size_t)sg->vmsize;
                    unsigned char *buf = (unsigned char *)malloc(sz);
                    if (buf) {
                        memcpy(buf, (void *)addr, sz);
                        gSegs[gSegN].addr = addr;
                        gSegs[gSegN].size = sz;
                        gSegs[gSegN].snap = buf;
                        gSegN++;
                        QZAdd(@"[SNAP] %s vm=0x%lx size=0x%zx", sg->segname,
                              (unsigned long)sg->vmaddr, sz);
                    }
                }
            }
            lc = (const struct load_command *)((const char *)lc + lc->cmdsize);
        }
        break;
    }
}

static void QZDiff(void) {
    uintptr_t base = QZBase();
    int shown = 0;
    for (int s = 0; s < gSegN && shown < 60; s++) {
        unsigned char *cur = (unsigned char *)gSegs[s].addr;
        unsigned char *old = gSegs[s].snap;
        size_t n = gSegs[s].size;
        for (size_t off = 0; off < n && shown < 60; off++) {
            if (cur[off] == old[off]) continue;
            if (old[off] == 0 && cur[off] == 1) {
                QZAdd(@"[DIFF] qxt+0x%lx  byte 0 -> 1", (unsigned long)(gSegs[s].addr + off - base));
                shown++;
            }
        }
    }
    if (!shown) QZAdd(@"[DIFF] 没有 0->1 的字节变化");
}

#pragma mark - 视图

static void QZWalk(UIView *v, int depth, NSMutableString *out, BOOL fix) {
    if (!v || depth > 8) return;
    const char *cn = class_getName([v class]);
    BOOL cheat = (cn && strncmp(cn, "_0x", 3) == 0);
    if (cheat || depth < 3) {
        CGRect f = v.frame;
        NSMutableString *pad = [NSMutableString string];
        for (int i = 0; i < depth; i++) [pad appendString:@"  "];
        [out appendFormat:@"%@%@ %.0fx%.0f@%.0f,%.0f hidden=%d alpha=%.2f\n",
         pad, [NSString stringWithUTF8String:cn], f.size.width, f.size.height,
         f.origin.x, f.origin.y, (int)v.hidden, v.alpha];
    }
    if (fix && cheat) {
        v.hidden = NO;
        v.alpha = 1.0;
        v.userInteractionEnabled = YES;
        // 涂成红色，确保你能看见、能点
        v.backgroundColor = [UIColor redColor];
        v.layer.borderWidth = 2;
        v.layer.borderColor = [UIColor yellowColor].CGColor;
    }
    for (UIView *c in v.subviews) QZWalk(c, depth + 1, out, fix);
}

static void QZDumpTreeFix(BOOL fix, NSString *tag) {
    @autoreleasepool {
        NSMutableString *out = [NSMutableString stringWithFormat:@"=== %@ ===\n", tag];
        UIApplication *app = [UIApplication sharedApplication];
        for (UIWindow *w in app.windows) {
            UIViewController *vc = w.rootViewController;
            if (vc.presentedViewController) {
                [out appendFormat:@"[dismiss] %@\n", NSStringFromClass([vc.presentedViewController class])];
                [vc dismissViewControllerAnimated:NO completion:nil];
            }
            [out appendFormat:@"[WIN %@ level=%.0f]\n", NSStringFromClass([w class]), w.windowLevel];
            QZWalk(w, 1, out, fix);
        }
        QZAdd(@"%@", out);
    }
}

#pragma mark - 主流程

static void QZPhase1(void) {
    @autoreleasepool {
        uintptr_t base = QZBase();
        QZAdd(@"--- phase1 ---");
        if (!base) { QZAdd(@"qxt 未找到"); return; }

        uint8_t *flag = (uint8_t *)(base + QZ_AUTH_FLAG);
        uint8_t old = *flag;
        *flag = 1;
        QZAdd(@"[FLAG] qxt+0x%lx  %d -> %d", (unsigned long)QZ_AUTH_FLAG, (int)old, (int)*flag);

        void (*fn)(void) = (void (*)(void))(base + QZ_UI_CREATOR);
        QZAdd(@"[CALL] qxt+0x%lx = %p", (unsigned long)QZ_UI_CREATOR, fn);
        ((void (*)(void))fn)();
        QZAdd(@"[CALL] 返回");

        QZDumpTreeFix(YES, @"phase1-after");
        QZClip(gLog);
    }
}

static void QZPhase2(void) {
    @autoreleasepool {
        QZAdd(@"--- phase2 ---");
        QZDumpTreeFix(YES, @"phase2");
        QZDiff();
        QZClip(gLog);
    }
}

__attribute__((constructor))
static void QZInit(void) {
    @autoreleasepool {
        QZAdd(@"QZ34 ctor qxt=0x%lx", (unsigned long)QZBase());
        QZSnap();

        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(12 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{ QZPhase1(); });
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(25 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{ QZPhase2(); });
    }
}
