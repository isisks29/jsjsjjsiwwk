


// qz.m v44 —— kuni：别再自己造面板了，它本来就有
//
// v43 的教训：我 malloc 出来的那个 NCGPanel 是多余的 ——
// 它自己早就在 TREE 里有一整个 WIN NCGPanel（2 个 UILabel + 2 个 UISlider + 8 个 UIButton），
// 另外还有 SSPanel / ZPPanel / RSPanel / SJPanel / SLPanel / PaoPanel / JHBasketWindow 一堆窗口。
// 也就是说：功能面板全是现成的，只是没显示 / 没被挂出来。
//
// v44 干三件事：
//   1. 把窗口里所有窗口的 类名/frame/hidden/alpha/level 全打出来（看清谁是干什么的）
//   2. 凡是外挂自己的窗口（名字不认识的那种）→ 全部 hidden=NO alpha=1
//   3. 找出悬浮球（TBFab）→ 强制显示 + 涂红 + 置顶
//
// 全部 ObjC，不动代码页。
//
// 编译：
//   xcrun -sdk iphoneos clang -arch arm64 -dynamiclib -O0 -g0 -mios-version-min=13.0 \
//     -framework Foundation -framework UIKit -fobjc-arc -o qz.dylib qz.m

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <dispatch/dispatch.h>

static NSMutableString *gLog = nil;
static void QZAdd(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    if (!gLog) gLog = [NSMutableString new];
    if (gLog.length < 60000) { [gLog appendString:s]; [gLog appendString:@"\n"]; }
    @try { [UIPasteboard generalPasteboard].string = gLog; } @catch (NSException *e) { }
}

static BOOL z_isFeatureEnabled(id self, SEL _cmd, NSString *key) {
    QZAdd(@"[FEATURE] %@ -> YES", key);
    return YES;
}

// 系统窗口白名单：这些不要动
static BOOL QZSysWindow(NSString *cn) {
    return [cn hasPrefix:@"UI"] || [cn hasPrefix:@"_UI"] || [cn hasPrefix:@"UIText"] ||
           [cn isEqualToString:@"UIWindow"];
}

static void QZWalk(UIView *v, int d, NSMutableString *out, BOOL fix) {
    if (!v || d > 6) return;
    NSMutableString *pad = [NSMutableString string];
    for (int i = 0; i < d; i++) [pad appendString:@"  "];
    CGRect f = v.frame;
    [out appendFormat:@"%@%@ %.0fx%.0f@%.0f,%.0f h=%d a=%.2f\n", pad,
     NSStringFromClass([v class]), f.size.width, f.size.height, f.origin.x, f.origin.y,
     (int)v.hidden, v.alpha];
    if (fix) {
        if (v.hidden) v.hidden = NO;
        if (v.alpha < 1.0) v.alpha = 1.0;
    }
    for (UIView *c in v.subviews) QZWalk(c, d + 1, out, fix);
}

// 找悬浮球
static NSMutableArray *gFabs;

static void QZFindFab(UIView *v, int d) {
    if (!v || d > 8) return;
    NSString *cn = NSStringFromClass([v class]);
    if ([cn hasPrefix:@"TBFab"] || [cn containsString:@"Fab"]) [gFabs addObject:v];
    for (UIView *c in v.subviews) QZFindFab(c, d + 1);
}

static void QZRun(void) {
    @autoreleasepool {
        NSMutableString *out = [NSMutableString stringWithString:@"=== WINDOWS ==="];
        UIApplication *app = [UIApplication sharedApplication];
        for (UIWindow *w in app.windows) {
            NSString *cn = NSStringFromClass([w class]);
            CGRect f = w.frame;
            [out appendFormat:@"\n[%@] %.0fx%.0f level=%.0f h=%d a=%.2f subviews=%lu",
             cn, f.size.width, f.size.height, w.windowLevel, (int)w.hidden, w.alpha,
             (unsigned long)w.subviews.count];
            if (!QZSysWindow(cn)) {
                w.hidden = NO;
                w.alpha = 1.0;
                w.windowLevel = UIWindowLevelAlert - 1;
                [out appendString:@"  → 已强制显示"];
            }
            QZWalk(w, 1, out, YES);
        }
        QZAdd(@"%@", out);

        gFabs = [NSMutableArray array];
        for (UIWindow *w in app.windows) QZFindFab(w, 1);
        QZAdd(@"=== FAB 找到 %lu 个 ===", (unsigned long)gFabs.count);
        for (UIView *v in gFabs) {
            v.hidden = NO;
            v.alpha = 1.0;
            v.backgroundColor = [UIColor redColor];
            v.layer.borderWidth = 3;
            v.layer.borderColor = [UIColor yellowColor].CGColor;
            v.userInteractionEnabled = YES;
            [v.superview bringSubviewToFront:v];
            CGRect f = v.frame;
            QZAdd(@"[FAB] %@ %.0fx%.0f@%.0f,%.0f 已点亮",
                  NSStringFromClass([v class]), f.size.width, f.size.height, f.origin.x, f.origin.y);
        }
    }
}

__attribute__((constructor))
static void QZInit(void) {
    @autoreleasepool {
        QZAdd(@"QZ44 ctor");
        Class ac = NSClassFromString(@"AuthCore");
        if (ac) {
            Method m = class_getClassMethod(ac, @selector(isFeatureEnabled:));
            if (m) { method_setImplementation(m, (IMP)z_isFeatureEnabled); QZAdd(@"AuthCore 已接管"); }
        }
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(10 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{ QZRun(); });
    }
}
