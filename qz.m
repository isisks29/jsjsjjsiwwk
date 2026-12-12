// qz.m v42 —— kuni 全量观察版（一次把该看的都看了）
//
// 观察项：
//   1. 所有 HTTP 请求/响应（URL、方法、请求体、响应体前 1KB）  ← 激活协议大概率在这
//   2. NSJSONSerialization 解析结果（接口返回的 JSON 明文）
//   3. NSUserDefaults 的读写 + 启动 10/25 秒各转储一次全部键值
//   4. 每个 UIAlertController 的标题/正文 + kuni 偏移调用栈
//   5. 钥匙串读写（SAMKeychain 风格：setPassword:forService:account:）
//   6. 启动 12/25 秒各导出一次视图树（看登录窗、看有没有面板类）
//
// 全部是 ObjC 方法交换，不碰任何代码页。
//
// 编译：
//   xcrun -sdk iphoneos clang -arch arm64 -dynamiclib -O0 -g0 -mios-version-min=13.0 \
//     -framework Foundation -framework UIKit -fobjc-arc -o qz.dylib qz.m

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <mach-o/dyld.h>
#import <dispatch/dispatch.h>
#import <string.h>

static NSMutableString *gLog = nil;
static BOOL gBusy = NO;

static void QZAdd(NSString *fmt, ...) {
    if (gBusy) return;
    gBusy = YES;
    @try {
        va_list ap; va_start(ap, fmt);
        NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
        va_end(ap);
        if (!gLog) gLog = [NSMutableString new];
        if (gLog.length < 200000) { [gLog appendString:s]; [gLog appendString:@"\n"]; }
    } @catch (NSException *e) { }
    gBusy = NO;
}

static void QZClip(void) {
    if (!gLog) return;
    @try { [UIPasteboard generalPasteboard].string = gLog; } @catch (NSException *e) { }
}

static uintptr_t QZImg(const char *needle) {
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const char *nm = _dyld_get_image_name(i);
        if (nm && strcasestr(nm, needle)) return (uintptr_t)_dyld_get_image_header(i);
    }
    return 0;
}

static NSString *QZBT(void) {
    uintptr_t base = QZImg("kuni");
    NSArray *a = [NSThread callStackReturnAddresses];
    NSMutableString *s = [NSMutableString string];
    NSUInteger n = a.count < 14 ? a.count : 14;
    for (NSUInteger i = 0; i < n; i++) {
        unsigned long long v = [a[i] unsignedLongLongValue] & 0xFFFFFFFFFFULL;
        if (base && v > base && v < base + 0x800000) [s appendFormat:@"kuni+0x%llx ", v - base];
        else [s appendFormat:@"%llx ", v];
    }
    return s;
}

static NSString *QZBrief(NSData *d, NSUInteger cap) {
    if (!d.length) return @"(empty)";
    NSUInteger n = d.length < cap ? d.length : cap;
    NSData *sub = [d subdataWithRange:NSMakeRange(0, n)];
    NSString *s = [[NSString alloc] initWithData:sub encoding:NSUTF8StringEncoding];
    return s ?: @"(bin)";
}

#pragma mark - 1. HTTP

static IMP o_dtH, o_dtURL, o_dt;

static id z_dtH(id self, SEL _cmd, NSURLRequest *req, void (^handler)(NSData *, NSURLResponse *, NSError *)) {
    @try {
        NSString *body = req.HTTPBody ? QZBrief(req.HTTPBody, 400) : @"";
        QZAdd(@"[HTTP] %@ %@\n  body: %@", req.HTTPMethod, req.URL.absoluteString, body);
    } @catch (NSException *e) { }

    void (^wrap)(NSData *, NSURLResponse *, NSError *) = ^(NSData *d, NSURLResponse *r, NSError *e) {
        @try {
            if (d.length) QZAdd(@"[HTTP resp] %@\n  %@", r.URL.absoluteString, QZBrief(d, 1200));
            if (e) QZAdd(@"[HTTP err] %@", e.localizedDescription);
        } @catch (NSException *x) { }
        if (handler) handler(d, r, e);
    };
    return ((id (*)(id, SEL, NSURLRequest *, id))o_dtH)(self, _cmd, req, wrap);
}

static id z_dtURL(id self, SEL _cmd, NSURL *url, void (^handler)(NSData *, NSURLResponse *, NSError *)) {
    QZAdd(@"[HTTP] GET %@", url.absoluteString);
    return ((id (*)(id, SEL, NSURL *, id))o_dtURL)(self, _cmd, url, handler);
}

static id z_dt(id self, SEL _cmd, NSURLRequest *req) {
    QZAdd(@"[HTTP-T] %@ %@", req.HTTPMethod, req.URL.absoluteString);
    return ((id (*)(id, SEL, NSURLRequest *))o_dt)(self, _cmd, req);
}

#pragma mark - 2. JSON

static IMP o_json;
static id z_json(id self, SEL _cmd, NSData *d, NSUInteger opt, NSError **err) {
    id r = ((id (*)(id, SEL, NSData *, NSUInteger, NSError **))o_json)(self, _cmd, d, opt, err);
    @try {
        if (r) QZAdd(@"[JSON] %@", QZBrief(d, 1200));
    } @catch (NSException *e) { }
    return r;
}

#pragma mark - 3. UserDefaults

static BOOL QZSysKey(NSString *k) {
    if (!k) return YES;
    return [k hasPrefix:@"NS"] || [k hasPrefix:@"Apple"] || [k hasPrefix:@"AK"] ||
           [k hasPrefix:@"PK"] || [k hasPrefix:@"com.apple"];
}

static IMP o_obj, o_bool, o_setObj, o_setBool, o_str;

static id z_obj(id self, SEL _cmd, NSString *k) {
    id v = ((id (*)(id, SEL, NSString *))o_obj)(self, _cmd, k);
    if (!QZSysKey(k)) QZAdd(@"[UD get] %@ = %@", k, v);
    return v;
}
static BOOL z_bool(id self, SEL _cmd, NSString *k) {
    BOOL v = ((BOOL (*)(id, SEL, NSString *))o_bool)(self, _cmd, k);
    if (!QZSysKey(k)) QZAdd(@"[UD bool] %@ = %d", k, (int)v);
    return v;
}
static id z_str(id self, SEL _cmd, NSString *k) {
    id v = ((id (*)(id, SEL, NSString *))o_str)(self, _cmd, k);
    if (!QZSysKey(k)) QZAdd(@"[UD str] %@ = %@", k, v);
    return v;
}
static void z_setObj(id self, SEL _cmd, id v, NSString *k) {
    if (!QZSysKey(k)) QZAdd(@"[UD SET] %@ = %@", k, v);
    ((void (*)(id, SEL, id, NSString *))o_setObj)(self, _cmd, v, k);
}
static void z_setBool(id self, SEL _cmd, BOOL v, NSString *k) {
    if (!QZSysKey(k)) QZAdd(@"[UD SETbool] %@ = %d", k, (int)v);
    ((void (*)(id, SEL, BOOL, NSString *))o_setBool)(self, _cmd, v, k);
}

static void QZDumpDefaults(void) {
    @autoreleasepool {
        NSDictionary *dict = [[NSUserDefaults standardUserDefaults] dictionaryRepresentation];
        NSMutableString *s = [NSMutableString stringWithString:@"=== UserDefaults ==="];
        for (id k in dict) {
            if (QZSysKey(k)) continue;
            [s appendFormat:@"\n  %@ = %@", k, dict[k]];
        }
        QZAdd(@"%@", s);
    }
}

#pragma mark - 4. 弹窗

static IMP o_alert;
static id z_alert(id self, SEL _cmd, NSString *t, NSString *m, NSInteger st) {
    QZAdd(@"[ALERT] %@ | %@\n  BT: %@", t, m, QZBT());
    return ((id (*)(id, SEL, NSString *, NSString *, NSInteger))o_alert)(self, _cmd, t, m, st);
}

#pragma mark - 5. 钥匙串

static IMP o_kcSet, o_kcSetCls;

static BOOL z_kcSet(id self, SEL _cmd, id pwd, id svc, id acc, id *err) {
    QZAdd(@"[KC] set pwd=%@ svc=%@ acc=%@", pwd, svc, acc);
    return ((BOOL (*)(id, SEL, id, id, id, id *))o_kcSet)(self, _cmd, pwd, svc, acc, err);
}
static BOOL z_kcSetCls(id self, SEL _cmd, id pwd, id svc, id acc, id *err) {
    QZAdd(@"[KC+] set pwd=%@ svc=%@ acc=%@", pwd, svc, acc);
    return ((BOOL (*)(id, SEL, id, id, id, id *))o_kcSetCls)(self, _cmd, pwd, svc, acc, err);
}

#pragma mark - 6. 视图树

static void QZWalk(UIView *v, int depth, NSMutableString *out) {
    if (!v || depth > 8) return;
    NSMutableString *pad = [NSMutableString string];
    for (int i = 0; i < depth; i++) [pad appendString:@"  "];
    CGRect f = v.frame;
    [out appendFormat:@"%@%@ %.0fx%.0f@%.0f,%.0f h=%d a=%.2f\n", pad,
     NSStringFromClass([v class]), f.size.width, f.size.height, f.origin.x, f.origin.y,
     (int)v.hidden, v.alpha];
    for (UIView *c in v.subviews) QZWalk(c, depth + 1, out);
}

static void QZDumpTree(NSString *tag) {
    @autoreleasepool {
        NSMutableString *out = [NSMutableString stringWithFormat:@"=== %@ ===", tag];
        UIApplication *app = [UIApplication sharedApplication];
        for (UIWindow *w in app.windows) {
            [out appendFormat:@"\n[WIN %@]", NSStringFromClass([w class])];
            QZWalk(w, 1, out);
            UIViewController *vc = w.rootViewController;
            if (vc.presentedViewController)
                [out appendFormat:@"\n  [presented %@]", NSStringFromClass([vc.presentedViewController class])];
        }
        QZAdd(@"%@", out);
    }
}

#pragma mark - 装配

static BOOL z_isFeatureEnabled(id self, SEL _cmd, NSString *key) {
    QZAdd(@"[FEATURE] %@ -> YES", key);
    return YES;
}

static void QZSwz(Class c, SEL sel, IMP imp, IMP *orig, BOOL cls) {
    if (!c) return;
    Method m = cls ? class_getClassMethod(c, sel) : class_getInstanceMethod(c, sel);
    if (!m) return;
    if (orig) *orig = method_getImplementation(m);
    method_setImplementation(m, imp);
}

__attribute__((constructor))
static void QZInit(void) {
    @autoreleasepool {
        QZAdd(@"QZ42 ctor kuni=0x%lx", (unsigned long)QZImg("kuni"));

        Class S = NSClassFromString(@"NSURLSession");
        QZSwz(S, @selector(dataTaskWithRequest:completionHandler:), (IMP)z_dtH, &o_dtH, NO);
        QZSwz(S, @selector(dataTaskWithURL:completionHandler:), (IMP)z_dtURL, &o_dtURL, NO);
        QZSwz(S, @selector(dataTaskWithRequest:), (IMP)z_dt, &o_dt, NO);

        QZSwz(NSClassFromString(@"NSJSONSerialization"),
              @selector(JSONObjectWithData:options:error:), (IMP)z_json, &o_json, YES);

        Class UD = [NSUserDefaults class];
        QZSwz(UD, @selector(objectForKey:), (IMP)z_obj, &o_obj, NO);
        QZSwz(UD, @selector(boolForKey:), (IMP)z_bool, &o_bool, NO);
        QZSwz(UD, @selector(stringForKey:), (IMP)z_str, &o_str, NO);
        QZSwz(UD, @selector(setObject:forKey:), (IMP)z_setObj, &o_setObj, NO);
        QZSwz(UD, @selector(setBool:forKey:), (IMP)z_setBool, &o_setBool, NO);

        QZSwz(NSClassFromString(@"UIAlertController"),
              @selector(alertControllerWithTitle:message:preferredStyle:), (IMP)z_alert, &o_alert, YES);

        Class AC = NSClassFromString(@"AuthCore");
        if (AC) QZSwz(AC, @selector(isFeatureEnabled:), (IMP)z_isFeatureEnabled, NULL, YES);
        QZAdd(@"QZ42 AuthCore=%@", AC ? @"yes" : @"no");

        // 钥匙串：找 SAMKeychain 风格的类
        int n = objc_getClassList(NULL, 0);
        if (n > 0) {
            Class *buf = (Class *)malloc(sizeof(Class) * n);
            if (buf) {
                objc_getClassList(buf, n);
                for (int i = 0; i < n; i++) {
                    Class c = buf[i];
                    Method m = class_getClassMethod(c, @selector(setPassword:forService:account:error:));
                    if (m) { QZSwz(c, @selector(setPassword:forService:account:error:), (IMP)z_kcSetCls, &o_kcSetCls, YES);
                             QZAdd(@"[KC] hooked class %s", class_getName(c)); break; }
                }
                free(buf);
            }
        }

        double marks[] = {10.0, 25.0};
        for (int i = 0; i < 2; i++) {
            double t = marks[i];
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(t * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{
                @autoreleasepool {
                    QZDumpDefaults();
                    QZDumpTree(t < 20 ? @"tree t=10s" : @"tree t=25s");
                    QZClip();
                }
            });
        }
    }
}
