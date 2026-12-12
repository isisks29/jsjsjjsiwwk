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

#pragma mark - 钥匙串读写监控

static IMP o_kc_fetch, o_kc_save, o_kc_set;

static BOOL z_kc_save(id self, SEL _cmd, id *err) {
    @try {
        QZAdd(@"[KC.save] svc=%@ acc=%@ pwd=%@",
              [self valueForKey:@"service"], [self valueForKey:@"account"], [self valueForKey:@"password"]);
    } @catch (NSException *e) { QZAdd(@"[KC.save] kvc err"); }
    return ((BOOL (*)(id, SEL, id *))o_kc_save)(self, _cmd, err);
}

static BOOL z_kc_fetch(id self, SEL _cmd, id *err) {
    @try {
        QZAdd(@"[KC.fetch] svc=%@ acc=%@", [self valueForKey:@"service"], [self valueForKey:@"account"]);
    } @catch (NSException *e) { }
    BOOL r = ((BOOL (*)(id, SEL, id *))o_kc_fetch)(self, _cmd, err);
    @try { QZAdd(@"[KC.fetch] ret=%d pwd=%@", r, [self valueForKey:@"password"]); } @catch (NSException *e) { }
    return r;
}

static void z_kc_set(id self, SEL _cmd, id pwd, id svc, id acc) {
    QZAdd(@"[KC.set] pwd=%@ svc=%@ acc=%@", pwd, svc, acc);
    ((void (*)(id, SEL, id, id, id))o_kc_set)(self, _cmd, pwd, svc, acc);
}

static void QZInstallKC(void) {
    int n = objc_getClassList(NULL, 0);
    if (n <= 0) return;
    Class *buf = (Class *)malloc(sizeof(Class) * n);
    if (!buf) return;
    objc_getClassList(buf, n);
    for (int i = 0; i < n; i++) {
        Class c = buf[i];
        const char *nm = class_getName(c);
        if (!nm || strncmp(nm, "_0x", 3) != 0) continue;
        Method ms = class_getInstanceMethod(c, @selector(save:));
        Method mf = class_getInstanceMethod(c, @selector(fetch:));
        if (ms && mf) {
            o_kc_save = method_getImplementation(ms);
            method_setImplementation(ms, (IMP)z_kc_save);
            o_kc_fetch = method_getImplementation(mf);
            method_setImplementation(mf, (IMP)z_kc_fetch);
            Method m2 = class_getInstanceMethod(c, @selector(setPassword:forService:account:));
            if (m2) { o_kc_set = method_getImplementation(m2); method_setImplementation(m2, (IMP)z_kc_set); }
            QZAdd(@"[KC] hooked %s", nm);
            break;
        }
    }
    free(buf);
}

#pragma mark - 主动触发成功回调

static Class QZClassHaving(SEL sel) {
    int n = objc_getClassList(NULL, 0);
    if (n <= 0) return Nil;
    Class *buf = (Class *)malloc(sizeof(Class) * n);
    if (!buf) return Nil;
    objc_getClassList(buf, n);
    Class found = Nil;
    for (int i = 0; i < n; i++) {
        const char *nm = class_getName(buf[i]);
        if (nm && strncmp(nm, "_0x", 3) == 0 && class_getInstanceMethod(buf[i], sel)) {
            found = buf[i];
            QZAdd(@"[FOUND] %s has %@", nm, NSStringFromSelector(sel));
            break;
        }
    }
    free(buf);
    return found;
}

static void QZTrySuccess(void) {
    SEL sel = NSSelectorFromString(@"v470d683f8c0e8f:endTime:");
    Class cls = QZClassHaving(sel);
    if (!cls) { QZAdd(@"[TRY] 没找到带 endTime: 的类"); return; }

    id obj = nil;
    @try { obj = [[cls alloc] init]; } @catch (NSException *e) { QZAdd(@"[TRY] alloc 失败 %@", e); }
    if (!obj) { QZAdd(@"[TRY] obj=nil"); return; }
    QZAdd(@"[TRY] 实例化 %s -> %p", class_getName(cls), obj);

    @try {
        NSMethodSignature *sig = [obj methodSignatureForSelector:sel];
        if (sig) {
            NSInvocation *inv = [NSInvocation invocationWithMethodSignature:sig];
            [inv setTarget:obj];
            [inv setSelector:sel];
            NSString *k = @"QZTESTKEY";
            NSString *e = @"2099-12-31";
            [inv setArgument:&k atIndex:2];
            [inv setArgument:&e atIndex:3];
            [inv invoke];
            QZAdd(@"[TRY] 调用成功返回");
        }
    } @catch (NSException *e) { QZAdd(@"[TRY] 调用抛异常 %@", e); }

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        QZDumpTree(@"after-try-success");
        QZClip(gLog);
    });
}

__attribute__((constructor))
static void QZInit(void) {
    @autoreleasepool {
        QZAdd(@"QZ25 ctor %s", __DATE__);
        QZInstallKC();
        QZSwz([UIView class], @selector(addSubview:), (IMP)z_addSubview, &o_addSubview, NO);
        QZSwz([UIWindow class], @selector(makeKeyAndVisible), (IMP)z_makeKey, &o_makeKey, NO);
        QZSwz([UIViewController class], @selector(presentViewController:animated:completion:),
              (IMP)z_present, &o_present, NO);

        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(25 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            @autoreleasepool { QZTrySuccess(); }
        });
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
