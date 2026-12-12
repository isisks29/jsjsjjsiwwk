// qz.m —— 注入用 dylib 源码
// 行为：
//   1) 构造函数里立刻把阶段标记写进剪贴板（证明 dylib 真的被加载了）
//   2) 清空钥匙串，并把 SecItemDelete 的返回码写进剪贴板
//   3) 15 秒后在后台扫描 qxt.dylib 的运行时内存，抽出所有含非 ASCII 字节的可打印串
//      （中文文案 / UTF-8 字符串），拼成一段文本塞进剪贴板
//
// 编译（GitHub Actions 或任意 macOS）：
//   xcrun --sdk iphoneos clang -arch arm64 -miphoneos-version-min=12.0 \
//       -dynamiclib -fobjc-arc -O2 -framework Foundation -framework UIKit -framework Security \
//       -o qz.dylib qz.m

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <Security/Security.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <dispatch/dispatch.h>
#import <string.h>
#import <stdlib.h>

static NSMutableString *gLog = nil;
static NSString *gLogPath = nil;

// 剪贴板可能被系统限制在后台线程使用，这里直接同步设置，失败也不抛到外面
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
    va_list ap;
    va_start(ap, fmt);
    NSString *line = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    if (!gLog) gLog = [NSMutableString new];
    [gLog appendString:line];
    [gLog appendString:@"\n"];
    QZSetClip(gLog);
    // 顺手落盘一份（能看到文件的环境里方便对照）
    @try { [gLog writeToFile:gLogPath atomically:YES encoding:NSUTF8StringEncoding error:nil]; }
    @catch (NSException *e) { }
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
    for (id cls in classes) {
        NSMutableDictionary *q = [NSMutableDictionary dictionary];
        q[(__bridge id)kSecClass] = cls;
        OSStatus a = SecItemDelete((__bridge CFDictionaryRef)q);
        q[(__bridge id)kSecAttrSynchronizable] = (__bridge id)kSecAttrSynchronizableAny;
        OSStatus b = SecItemDelete((__bridge CFDictionaryRef)q);
        [r appendFormat:@"%@=%d/%d ", cls, (int)a, (int)b];
    }
    // 再探一次，看还有没有残留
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

#pragma mark - 内存扫描

// 把一段内存里"可打印 + 至少含一个 >=0x80 字节"的连续片段抽出来
static void QZScanImage(const void *base, size_t size, NSMutableString *out, NSUInteger cap) {
    const unsigned char *p = (const unsigned char *)base;
    const unsigned char *end = p + size;
    NSUInteger appended = 0, candidates = 0;

    while (p < end && appended < cap && candidates < 400000) {
        unsigned char c = *p;
        if (c < 0x20 || c == 0x7f) { p++; continue; }

        const unsigned char *start = p;
        BOOL hasHigh = NO;
        while (p < end) {
            unsigned char d = *p;
            if (d < 0x20 || d == 0x7f) break;
            if (d >= 0x80) hasHigh = YES;
            p++;
        }
        size_t len = (size_t)(p - start);
        if (!hasHigh) continue;
        if (len < 4 || len > 120) continue;

        candidates++;
        NSString *s = [[NSString alloc] initWithBytes:start
                                               length:len
                                             encoding:NSUTF8StringEncoding];
        if (!s) continue;
        [out appendString:s];
        [out appendString:@"\n"];
        appended += len + 1;
    }
}

static NSString *QZDumpQXT(void) {
    uint32_t n = _dyld_image_count();
    int hit = -1;
    NSMutableString *mods = [NSMutableString string];
    for (uint32_t i = 0; i < n; i++) {
        const char *name = _dyld_get_image_name(i);
        if (!name) continue;
        if (i < 40) [mods appendFormat:@"  %u %s\n", i, name];
        if (!hit && strstr(name, "qxt")) hit = (int)i;
    }
    if (hit < 0) {
        return [NSString stringWithFormat:@"QZ:NOQXT images=%u\n%@", n, mods];
    }
    const struct mach_header_64 *hdr = (const struct mach_header_64 *)_dyld_get_image_header((uint32_t)hit);
    if (!hdr) return @"QZ:NOHEADER";

    // 取 __TEXT 段的 vmsize 作为扫描范围（qxt 是 25MB 左右）
    size_t scanSize = 0x2000000;
    const struct load_command *lc = (const struct load_command *)((const char *)hdr + sizeof(struct mach_header_64));
    for (uint32_t i = 0; i < hdr->ncmds; i++) {
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *sg = (const struct segment_command_64 *)lc;
            if (strncmp(sg->segname, "__TEXT", 16) == 0 && sg->vmsize > scanSize)
                scanSize = (size_t)sg->vmsize;
        }
        lc = (const struct load_command *)((const char *)lc + lc->cmdsize);
    }

    NSMutableString *out = [NSMutableString stringWithFormat:
        @"QZ:IMG %d %s\nbase=%p size=%zu\n----\n", hit, _dyld_get_image_name((uint32_t)hit), hdr, scanSize];
    QZScanImage(hdr, scanSize, out, 700 * 1024);
    return out;
}

#pragma mark - 入口

__attribute__((constructor))
static void QZInit(void) {
    @autoreleasepool {
        gLogPath = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/qz_log.txt"];
        QZLog(@"QZ1:ctor entered pid=%d", (int)getpid());

        NSString *wipe = QZWipeKeychain();
        QZLog(@"QZ2:keychain %@", wipe);

        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(15 * NSEC_PER_SEC)),
                       dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
            @autoreleasepool {
                NSString *dump = QZDumpQXT();
                QZSetClip(dump);
                @try { [dump writeToFile:[NSHomeDirectory() stringByAppendingPathComponent:@"Documents/qz_dump.txt"]
                              atomically:YES encoding:NSUTF8StringEncoding error:nil]; } @catch (NSException *e) { }
            }
        });
    }
}
