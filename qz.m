// qz.m v3 —— 注入用 dylib
//
// 改动：
//   1) 修 bug：找 qxt 的条件写成了 `!hit`（hit 初值 -1，永远不成立），所以明明 qxt 在第 7 个镜像却被判成 NOQXT
//   2) 扫描范围改成整个镜像（__TEXT + __DATA + __LINKEDIT 连续段），不再只扫 __TEXT
//   3) 结果一次性写好：15 秒后把「日志 + 全部字符串」合并成一段，一次粘贴就够
//   4) 字符串过滤加严：必须含 CJK 汉字，或含 http / card / vip / key / token / auth / expire / device / api
//
// 编译：
//   xcrun --sdk iphoneos clang -arch arm64 -dynamiclib -O0 -g0 -mios-version-min=13.0 \
//     -framework Foundation -framework UIKit -framework Security -fobjc-arc \
//     -o qz.dylib qz.m

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <Security/Security.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <dispatch/dispatch.h>
#import <string.h>
#import <stdlib.h>

static NSMutableString *gLog = nil;
static NSString *gDocDir = nil;

static void QZSetClip(NSString *s) {
    if (!s) return;
    if ([NSThread isMainThread]) {
        @try { [UIPasteboard generalPasteboard].string = s; } @catch (NSException *e) { }
    } else {
        @try {
            dispatch_async(dispatch_get_main_queue(), ^{
                @try { [UIPasteboard generalPasteboard].string = s; } @catch (NSException *e) { }
            });
        } @catch (NSException *e) { }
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

#pragma mark - 钥匙串

static NSString *QZWipeKeychain(void) {
    NSMutableString *r = [NSMutableString string];
    NSArray *classes = @[
        (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecClassInternetPassword,
        (__bridge id)kSecClassCertificate,
        (__bridge id)kSecClassKey,
    ];
    for (NSNumber *n in @[@0, @1, @2, @3]) {
        id cls = classes[n.intValue];
        NSMutableDictionary *q = [NSMutableDictionary dictionary];
        q[(__bridge id)kSecClass] = cls;
        OSStatus a = SecItemDelete((__bridge CFDictionaryRef)q);
        q[(__bridge id)kSecAttrSynchronizable] = (__bridge id)kSecAttrSynchronizableAny;
        OSStatus b = SecItemDelete((__bridge CFDictionaryRef)q);
        [r appendFormat:@"c%d=%d/%d ", n.intValue, (int)a, (int)b];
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

#pragma mark - 字符串过滤

static NSCharacterSet *gCJK = nil;
static NSArray *gWords = nil;

static BOOL QZInteresting(NSString *s) {
    if (!gCJK) {
        NSMutableCharacterSet *m = [NSMutableCharacterSet new];
        [m addCharactersInRange:NSMakeRange(0x3400, 0x4DBF - 0x3400 + 1)];
        [m addCharactersInRange:NSMakeRange(0x4E00, 0x9FFF - 0x4E00 + 1)];
        [m addCharactersInRange:NSMakeRange(0xF900, 0xFAFF - 0xF900 + 1)];
        gCJK = m;
    }
    if (!gWords) {
        gWords = @[@"http", @"card", @"Card", @"vip", @"VIP", @"key", @"Key", @"token",
                   @"Token", @"auth", @"Auth", @"expire", @"Expire", @"device", @"Device",
                   @"api/", @"/api", @"sign", @"Sign", @"license", @"License"];
    }
    if ([s rangeOfCharacterFromSet:gCJK].location != NSNotFound) return YES;
    for (NSString *w in gWords) {
        if ([s rangeOfString:w].location != NSNotFound) return YES;
    }
    return NO;
}

#pragma mark - 扫描

static void QZScanRange(const unsigned char *p, const unsigned char *end,
                        NSMutableString *out, NSUInteger cap) {
    NSUInteger appended = 0, cands = 0;
    while (p < end && appended < cap && cands < 300000) {
        unsigned char c = *p;
        if (c < 0x20 || c == 0x7f) { p++; continue; }
        const unsigned char *start = p;
        while (p < end && *p >= 0x20 && *p != 0x7f) p++;
        size_t len = (size_t)(p - start);
        if (len < 4 || len > 160) continue;
        cands++;
        NSString *s = [[NSString alloc] initWithBytes:start length:len encoding:NSUTF8StringEncoding];
        if (!s) continue;
        if (!QZInteresting(s)) continue;
        [out appendString:s];
        [out appendString:@"\n"];
        appended += len + 1;
    }
}

static NSString *QZFindAndDump(void) {
    uint32_t n = _dyld_image_count();
    NSMutableString *out = [NSMutableString string];
    int best = -1;
    size_t bestSize = 0;

    // 找镜像：名字含 qxt，或退而求其次找 App 包内的 dylib（取最大的那个）
    for (uint32_t i = 0; i < n; i++) {
        const char *name = _dyld_get_image_name(i);
        if (!name) continue;
        const struct mach_header_64 *h = (const struct mach_header_64 *)_dyld_get_image_header(i);
        if (!h) continue;
        size_t total = 0;
        const struct load_command *lc = (const struct load_command *)((const char *)h + sizeof(struct mach_header_64));
        for (uint32_t k = 0; k < h->ncmds; k++) {
            if (lc->cmd == LC_SEGMENT_64) {
                const struct segment_command_64 *sg = (const struct segment_command_64 *)lc;
                size_t e = (size_t)(sg->vmaddr + sg->vmsize);
                if (e > total) total = e;
            }
            lc = (const struct load_command *)((const char *)lc + lc->cmdsize);
        }
        BOOL isQxt = strstr(name, "qxt") != NULL;
        BOOL inApp = strstr(name, ".app/") != NULL && strstr(name, ".dylib") != NULL;
        if (isQxt) { best = (int)i; bestSize = total; break; }
        if (inApp && total > bestSize) { best = (int)i; bestSize = total; }
    }

    if (best < 0) {
        [out appendFormat:@"NOQXT images=%u\n", n];
        for (uint32_t i = 0; i < n && i < 60; i++)
            [out appendFormat:@"  %u %s\n", i, _dyld_get_image_name(i)];
        return out;
    }

    const struct mach_header_64 *hdr = (const struct mach_header_64 *)_dyld_get_image_header((uint32_t)best);
    [out appendFormat:@"IMG[%d] %s\nbase=%p size=%zu\n---- STRINGS ----\n",
                      best, _dyld_get_image_name((uint32_t)best), hdr, bestSize];
    QZScanRange((const unsigned char *)hdr, (const unsigned char *)hdr + bestSize, out, 400 * 1024);
    return out;
}

#pragma mark - 入口

__attribute__((constructor))
static void QZInit(void) {
    @autoreleasepool {
        QZLog(@"QZ1 ctor pid=%d %s", (int)getpid(), __DATE__);
        QZLog(@"QZ2 keychain %@", QZWipeKeychain());

        // 3 秒先给一份早期日志（万一后面出问题还有东西可看）
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)),
                       dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
            @autoreleasepool {
                QZSetClip([gLog copy]);
            }
        });

        // 15 秒做完整 dump，并把「日志 + 字符串」合并成一段一次性放进剪贴板
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(15 * NSEC_PER_SEC)),
                       dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
            @autoreleasepool {
                NSString *dump = QZFindAndDump();
                QZLog(@"QZ3 dump bytes=%lu", (unsigned long)dump.length);
                NSMutableString *all = [NSMutableString string];
                [all appendString:gLog ?: @""];
                [all appendString:dump];
                QZSetClip(all);
                @try {
                    [all writeToFile:QZDocPath(@"qz_dump.txt") atomically:YES
                            encoding:NSUTF8StringEncoding error:nil];
                } @catch (NSException *e) { }
            }
        });
    }
}
