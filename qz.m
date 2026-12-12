// qz.m v5 —— 改用 hook（swizzle）抓字符串
//
// 结论来自 v4：qxt 镜像里根本没有明文（97343 条命中全是随机字节凑出来的单字汉字），
// 而且 vm_region 遍历在沙盒里返回 0 个区域，堆扫描整段没跑。
//
// 所以换思路：中文文案是运行时解密后用 NSString 造出来的，那就直接 hook NSString 的
// 构造入口，凡是 App 自己造出来的字符串全能拿到。
//
// 编译：
//   xcrun --sdk iphoneos clang -arch arm64 -dynamiclib -O0 -g0 -mios-version-min=13.0 \
//     -framework Foundation -framework UIKit -framework Security -fobjc-arc -o qz.dylib qz.m

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <Security/Security.h>
#import <objc/runtime.h>
#import <mach-o/dyld.h>
#import <dispatch/dispatch.h>
#import <string.h>

static NSMutableString *gLog = nil;
static NSMutableSet *gSeen = nil;
static NSMutableString *gOut = nil;
static NSUInteger gBytes = 0;
static const NSUInteger kCap = 200 * 1024;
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

#pragma mark - 过滤

static NSArray *gWords = nil;

static BOOL QZInteresting(NSString *s) {
    if (!s || s.length < 2 || s.length > 300) return NO;
    // 至少两个连续汉字
    NSUInteger run = 0;
    for (NSUInteger i = 0; i < s.length; i++) {
        unichar c = [s characterAtIndex:i];
        if ((c >= 0x3400 && c <= 0x9FFF) || (c >= 0xF900 && c <= 0xFAFF)) {
            if (++run >= 2) return YES;
        } else {
            run = 0;
        }
    }
    if (!gWords) {
        gWords = @[@"http", @"card", @"Card", @"key=", @"Key", @"vip", @"VIP", @"token",
                   @"Token", @"auth", @"Auth", @"expire", @"Expire", @"device", @"Device",
                   @"sign", @"Sign", @"license", @"License", @"api/", @"deveui", @"uuid"];
    }
    for (NSString *w in gWords) if ([s containsString:w]) return YES;
    return NO;
}

static void QZCapture(NSString *s) {
    if (gBusy || !s) return;
    if (gBytes >= kCap) return;
    gBusy = YES;
    @try {
        if (!gSeen) gSeen = [NSMutableSet new];
        if (![gSeen containsObject:s] && QZInteresting(s)) {
            [gSeen addObject:s];
            if (!gOut) gOut = [NSMutableString new];
            [gOut appendString:s];
            [gOut appendString:@"\n"];
            gBytes += s.length + 1;
        }
    } @catch (NSException *e) { }
    gBusy = NO;
}

#pragma mark - swizzle

static void QZSwizzle(Class cls, SEL sel, IMP newImp, IMP *orig, BOOL classMethod) {
    Method m = classMethod ? class_getClassMethod(cls, sel) : class_getInstanceMethod(cls, sel);
    if (!m) return;
    *orig = method_getImplementation(m);
    method_setImplementation(m, newImp);
}

static IMP o_initBytes, o_initBytesFree, o_initUTF8, o_swu, o_initData, o_initChars;

static id z_initBytes(id self, SEL _cmd, const void *b, NSUInteger n, NSStringEncoding e) {
    id r = ((id (*)(id, SEL, const void *, NSUInteger, NSStringEncoding))o_initBytes)(self, _cmd, b, n, e);
    QZCapture(r); return r;
}
static id z_initBytesFree(id self, SEL _cmd, void *b, NSUInteger n, NSStringEncoding e, BOOL f) {
    BOOL saved = gBusy; gBusy = YES;
    id r = ((id (*)(id, SEL, void *, NSUInteger, NSStringEncoding, BOOL))o_initBytesFree)(self, _cmd, b, n, e, f);
    gBusy = saved;
    QZCapture(r); return r;
}
static id z_initUTF8(id self, SEL _cmd, const char *s) {
    id r = ((id (*)(id, SEL, const char *))o_initUTF8)(self, _cmd, s);
    QZCapture(r); return r;
}
static id z_swu(id self, SEL _cmd, const char *s) {
    id r = ((id (*)(id, SEL, const char *))o_swu)(self, _cmd, s);
    QZCapture(r); return r;
}
static id z_initData(id self, SEL _cmd, NSData *d, NSStringEncoding e) {
    id r = ((id (*)(id, SEL, NSData *, NSStringEncoding))o_initData)(self, _cmd, d, e);
    QZCapture(r); return r;
}
static id z_initChars(id self, SEL _cmd, const unichar *c, NSUInteger n) {
    id r = ((id (*)(id, SEL, const unichar *, NSUInteger))o_initChars)(self, _cmd, c, n);
    QZCapture(r); return r;
}

static void QZInstallHooks(void) {
    Class S = [NSString class];
    QZSwizzle(S, @selector(initWithBytes:length:encoding:), (IMP)z_initBytes, &o_initBytes, NO);
    QZSwizzle(S, @selector(initWithBytesNoCopy:length:encoding:freeWhenDone:), (IMP)z_initBytesFree, &o_initBytesFree, NO);
    QZSwizzle(S, @selector(initWithUTF8String:), (IMP)z_initUTF8, &o_initUTF8, NO);
    QZSwizzle(S, @selector(stringWithUTF8String:), (IMP)z_swu, &o_swu, YES);
    QZSwizzle(S, @selector(initWithData:encoding:), (IMP)z_initData, &o_initData, NO);
    QZSwizzle(S, @selector(initWithCharacters:length:), (IMP)z_initChars, &o_initChars, NO);
    QZLog(@"hooks installed: bytes=%d free=%d utf8=%d swu=%d data=%d chars=%d",
          o_initBytes != NULL, o_initBytesFree != NULL, o_initUTF8 != NULL,
          o_swu != NULL, o_initData != NULL, o_initChars != NULL);
}

#pragma mark - 钥匙串

static NSString *QZWipeKeychain(void) {
    NSMutableString *r = [NSMutableString string];
    NSArray *classes = @[
        (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecClassInternetPassword,
        (__bridge id)kSecClassCertificate,
        (__bridge id)kSecClassKey,
    ];
    for (int i = 0; i < 4; i++) {
        NSMutableDictionary *q = [NSMutableDictionary dictionary];
        q[(__bridge id)kSecClass] = classes[i];
        OSStatus a = SecItemDelete((__bridge CFDictionaryRef)q);
        q[(__bridge id)kSecAttrSynchronizable] = (__bridge id)kSecAttrSynchronizableAny;
        OSStatus b = SecItemDelete((__bridge CFDictionaryRef)q);
        [r appendFormat:@"c%d=%d/%d ", i, (int)a, (int)b];
    }
    NSMutableDictionary *probe = [NSMutableDictionary dictionary];
    probe[(__bridge id)kSecClass] = (__bridge id)kSecClassGenericPassword;
    probe[(__bridge id)kSecReturnAttributes] = @YES;
    probe[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitAll;
    probe[(__bridge id)kSecAttrSynchronizable] = (__bridge id)kSecAttrSynchronizableAny;
    CFTypeRef out = NULL;
    OSStatus st = SecItemCopyMatching((__bridge CFDictionaryRef)probe, &out);
    if (out) CFRelease(out);
    [r appendFormat:@"probe=%d", (int)st];
    return r;
}

#pragma mark - 入口

static void QZDump(NSString *tag) {
    NSMutableString *all = [NSMutableString string];
    [all appendString:gLog ?: @""];
    [all appendFormat:@"%@ captured=%lu bytes=%lu\n---- STRINGS ----\n", tag,
                      (unsigned long)gSeen.count, (unsigned long)gBytes];
    [all appendString:gOut ?: @""];
    QZSetClip(all);
    @try { [all writeToFile:QZDocPath(@"qz_dump.txt") atomically:YES encoding:NSUTF8StringEncoding error:nil]; }
    @catch (NSException *e) { }
}

__attribute__((constructor))
static void QZInit(void) {
    @autoreleasepool {
        QZLog(@"QZ1 ctor pid=%d %s", (int)getpid(), __DATE__);
        QZLog(@"QZ2 keychain %@", QZWipeKeychain());
        QZInstallHooks();

        // 10 秒先给一版（弹窗文案这时候已经采集到）
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(10 * NSEC_PER_SEC)),
                       dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
            @autoreleasepool { QZDump(@"QZ3 t=10s"); }
        });
        // 25 秒再给一版（把后续接口/登录流程也捞进去）
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(25 * NSEC_PER_SEC)),
                       dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
            @autoreleasepool { QZDump(@"QZ4 t=25s"); }
        });
    }
}
