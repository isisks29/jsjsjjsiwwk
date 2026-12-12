// qz.m v23 —— 不碰卡密，直接摸清楚"面板"在哪
//
// 目标变了：不求绕过校验，只求把功能面板弄出来。
// 那第一步就是——搞清楚面板对象在什么时候、被谁创建、挂到哪。
//
// v23 只做观察（全是 ObjC 方法交换 + 视图遍历，不动代码页、不碰网络）：
//   1. 记录每一次 addSubview:（谁加了谁、frame 多大）
//   2. 记录 makeKeyAndVisible / presentViewController
//   3. 15 秒、30 秒各把整个 keyWindow 的视图树打出来（含类名、frame、hidden）
//
// 有了这棵树，就能判断：
//   · 面板已经存在但被 hidden —— 那我们直接把 hidden 设 NO
//   · 面板根本没被创建 —— 那我们自己 alloc/init 一个挂上去
//   · 面板存在但内容为空 —— 说明功能位图来自服务端，另想办法
//
// 编译：
//   xcrun --sdk iphoneos clang -arch arm64 -dynamiclib -O0 -g0 -mios-version-min=13.0 \
//     -framework Foundation -framework UIKit -fobjc-arc -o qz.dylib qz.m

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <dispatch/dispatch.h>
#import <string.h>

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
        if (gLog.length < 150000) { [gLog appendString:s]; [gLog appendString:@"\n"]; }
    } @catch (NSException *e) { }
    gBusy = NO;
}

#pragma mark - 视图树

static void QZWalk(UIView *v, int depth, NSMutableString *out) {
    if (!v || depth > 8) return;
    NSMutableString *pad = [NSMutableString string];
    for (int i = 0; i < depth; i++) [pad appendString:@"  "];
    CGRect f = v.frame;
    [out appendFormat:@"%@%@ frame=%.0fx%.0f@%.0f,%.0f hidden=%d alpha=%.2f\n",
     pad, NSStringFromClass([v class]), f.size.width, f.size.height, f.origin.x, f.origin.y,
     (int)v.hidden, v.alpha];
    for (UIView *s in v.subviews) QZWalk(s, depth + 1, out);
}

static void QZDumpTree(NSString *tag) {
    @autoreleasepool {
        NSMutableString *out = [NSMutableString string];
        UIApplication *app = [UIApplication sharedApplication];
        NSArray *wins = app.windows;
        [out appendFormat:@"=== %@ windows=%lu ===\n", tag, (unsigned long)wins.count];
        for (UIWindow *w in wins) {
            [out appendFormat:@"[WINDOW %@ level=%.0f hidden=%d]\n",
             NSStringFromClass([w class]), w.windowLevel, (int)w.hidden];
            QZWalk(w, 1, out);
        }
        [out appendString:@"=== ROOT VC ===\n"];
        UIWindow *k = app.keyWindow;
        UIViewController *vc = k.rootViewController;
        if (vc) [out appendFormat:@"%@  presented=%@\n",
                 NSStringFromClass([vc class]),
                 vc.presentedViewController ? NSStringFromClass([vc.presentedViewController class]) : @"nil"];
        QZAdd(@"%@", out);
    }
}

#pragma mark - hooks

static IMP o_addSubview, o_makeKey, o_present;

static void z_addSubview(id self, SEL _cmd, UIView *v) {
    @try {
        CGRect f = v.frame;
        QZAdd(@"[ADD] %@ -> %@  %.0fx%.0f@%.0f,%.0f",
              NSStringFromClass([self class]), NSStringFromClass([v class]),
              f.size.width, f.size.height, f.origin.x, f.origin.y);
    } @catch (NSException *e) { }
    ((void (*)(id, SEL, UIView *))o_addSubview)(self, _cmd, v);
}

static void z_makeKey(id self, SEL _cmd) {
    QZAdd(@"[MAKEKEY] %@", NSStringFromClass([self class]));
    ((void (*)(id, SEL))o_makeKey)(self, _cmd);
}

static void z_present(id self, SEL _cmd, UIViewController *vc, BOOL anim, id comp) {
    QZAdd(@"[PRESENT] %@ -> %@", NSStringFromClass([self class]), NSStringFromClass([vc class]));
    ((void (*)(id, SEL, UIViewController *, BOOL, id))o_present)(self, _cmd, vc, anim, comp);
}

static void QZSwz(Class c, SEL sel, IMP imp, IMP *orig, BOOL cls) {
    if (!c) return;
    Method m = cls ? class_getClassMethod(c, sel) : class_getInstanceMethod(c, sel);
    if (!m) { QZAdd(@"[SWZ] miss %@ on %@", NSStringFromSelector(sel), NSStringFromClass(c)); return; }
    *orig = method_getImplementation(m);
    method_setImplementation(m, imp);
}

__attribute__((constructor))
static void QZInit(void) {
    @autoreleasepool {
        QZAdd(@"QZ23 ctor %s", __DATE__);
        QZSwz([UIView class], @selector(addSubview:), (IMP)z_addSubview, &o_addSubview, NO);
        QZSwz([UIWindow class], @selector(makeKeyAndVisible), (IMP)z_makeKey, &o_makeKey, NO);
        QZSwz([UIViewController class], @selector(presentViewController:animated:completion:),
              (IMP)z_present, &o_present, NO);

        double marks[] = {6.0, 12.0, 20.0, 35.0, 60.0};
        for (int i = 0; i < 5; i++) {
            double t = marks[i];
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(t * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{
                @autoreleasepool {
                    QZDumpTree([NSString stringWithFormat:@"t=%.0fs", t]);
                    QZClip(gLog);
                }
            });
        }
    }
}
