// qz.m v43 —— kuni：直接把面板造出来
//
// 已知：
//   · 类名真实：AuthCore / NCFCtrl / TBManager / NCGPanel / BEIconCell …
//   · +[AuthCore isFeatureEnabled:] 是所有功能开关的总闸（已接管为 YES，但面板没出现，
//     说明面板本身是被更前面的激活流程挡住的）
//   · 面板类 NCGPanel 有 initWithFrame: / applyUI / refreshViewLabels / onTap 等
//   · TBManager 有 bootstrap / createWindowForSpec: / setVisible:forKey:
//
// v43 思路：不等它的激活流程，我们自己把面板实例造出来挂到窗口上。
// 全程 ObjC 调用，不动代码页。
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

static void QZListClasses(void) {
    int n = objc_getClassList(NULL, 0);
    if (n <= 0) return;
    Class *buf = (Class *)malloc(sizeof(Class) * n);
    if (!buf) return;
    objc_getClassList(buf, n);
    NSMutableString *s = [NSMutableString stringWithString:@"[CLASSES]"];
    for (int i = 0; i < n; i++) {
        const char *nm = class_getName(buf[i]);
        if (!nm) continue;
        if (!strncmp(nm, "NCG", 3) || !strncmp(nm, "TB", 2) || !strncmp(nm, "BE", 2) ||
            !strncmp(nm, "IMGUI", 5) || !strncmp(nm, "JH", 2) || !strncmp(nm, "RL", 2))
            [s appendFormat:@" %s", nm];
    }
    QZAdd(@"%@", s);
    free(buf);
}

static UIWindow *QZKeyWindow(void) {
    UIApplication *app = [UIApplication sharedApplication];
    for (UIWindow *w in app.windows) if (w.isKeyWindow) return w;
    return app.windows.firstObject;
}

static void QZBuildPanel(void) {
    @autoreleasepool {
        NSArray *names = @[@"NCGPanel", @"TBManager"];
        for (NSString *nm in names) {
            Class c = NSClassFromString(nm);
            QZAdd(@"[TRY] %@ = %@", nm, c ? @"found" : @"nil");
            if (!c) continue;

            id obj = nil;
            @try {
                if ([c instancesRespondToSelector:@selector(initWithFrame:)]) {
                    UIWindow *w = QZKeyWindow();
                    obj = [[c alloc] initWithFrame:w ? w.bounds : CGRectMake(0, 0, 1080, 810)];
                } else {
                    obj = [[c alloc] init];
                }
            } @catch (NSException *e) { QZAdd(@"[TRY] %@ alloc 异常 %@", nm, e); }
            QZAdd(@"[TRY] %@ 实例 = %p", nm, obj);
            if (!obj) continue;

            @try {
                if ([obj respondsToSelector:@selector(bootstrap)]) {
                    QZAdd(@"[TRY] %@ bootstrap", nm);
                    [(id)obj performSelector:@selector(bootstrap)];
                }
                if ([obj respondsToSelector:@selector(applyUI)]) {
                    QZAdd(@"[TRY] %@ applyUI", nm);
                    [(id)obj performSelector:@selector(applyUI)];
                }
                if ([obj respondsToSelector:@selector(refreshViewLabels)]) {
                    [(id)obj performSelector:@selector(refreshViewLabels)];
                }
            } @catch (NSException *e) { QZAdd(@"[TRY] %@ 调用异常 %@", nm, e); }

            if ([obj isKindOfClass:[UIView class]]) {
                UIWindow *w = QZKeyWindow();
                if (w) {
                    UIView *v = (UIView *)obj;
                    v.frame = w.bounds;
                    v.backgroundColor = [UIColor colorWithWhite:0 alpha:0.55];
                    [w addSubview:v];
                    QZAdd(@"[TRY] 已把 %@ 挂到窗口", nm);
                }
            }
        }

        // 顺便看看窗口里现在有什么
        NSMutableString *t = [NSMutableString stringWithString:@"[TREE]"];
        for (UIWindow *w in [UIApplication sharedApplication].windows) {
            [t appendFormat:@"\n  WIN %@", NSStringFromClass([w class])];
            for (UIView *v in w.subviews) [t appendFormat:@"\n    %@", NSStringFromClass([v class])];
        }
        QZAdd(@"%@", t);
    }
}

static void QZClipLog(void);

__attribute__((constructor))
static void QZInit(void) {
    @autoreleasepool {
        QZAdd(@"QZ43 ctor");
        QZListClasses();

        Class ac = NSClassFromString(@"AuthCore");
        if (ac) {
            Method m = class_getClassMethod(ac, @selector(isFeatureEnabled:));
            if (m) { method_setImplementation(m, (IMP)z_isFeatureEnabled); QZAdd(@"AuthCore 已接管"); }
        }

        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(8 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{ QZBuildPanel(); });
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(14 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{ QZAdd(@"--- 14s ---"); QZClipLog(); });
    }
}

static void QZClipLog(void) {
    @try { [UIPasteboard generalPasteboard].string = gLog; } @catch (NSException *e) { }
    }
