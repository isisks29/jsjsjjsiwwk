// qz.m v4
//
// v3 的教训：只扫 qxt 镜像拿到的是乱码 —— 说明中文文案根本不在镜像里，
// 而是运行时解密到堆上的 NSString（以及 __cfstring 里的 UTF-16 常量）。
//
// v4：
//   1) 扫【整个进程】：qxt 镜像 + 所有可读可写内存段（堆）
//   2) 同时扫两种编码：
//      - UTF-8 里的 CJK（E4..E9 开头三字节）
//      - UTF-16LE 里的 CJK（高字节 0x4E..0x9F 成对出现，这是 CFString 常量的存法）
//   3) 去重，一次性塞剪贴板
//
// 编译：
//   xcrun --sdk iphoneos clang -arch arm64 -dynamiclib -O0 -g0 -mios-version-min=13.0 \
//     -framework Foundation -framework UIKit -framework Security -fobjc-arc -o qz.dylib qz.m

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <Security/Security.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach/mach.h>
#import <mach/vm_region.h>
#import <dispatch/dispatch.h>
#import <string.h>

static NSMutableString *gLog = nil;
static NSMutableSet *gSeen = nil;
static NSMutableString *gStrings = nil;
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

#pragma mark - 过滤 / 收集

static NSArray *gWords = nil;
static NSUInteger gAppended = 0;
static const NSUInteger kCap = 400 * 1024;

static BOOL QZGood(NSString *s) {
    if (s.length < 2 || s.length > 200) return NO;
    if (!gWords) {
        gWords = @[@"http", @"card", @"Card", @"key", @"Key", @"vip", @"VIP", @"token",
                   @"Token", @"auth", @"Auth", @"expire", @"Expire", @"device", @"Device",
                   @"api", @"sign", @"Sign", @"license", @"License", @"@", @"/", @":"];
    }
    // 有汉字就直接要
    for (NSUInteger i = 0; i < s.length; i++) {
        unichar c = [s characterAtIndex:i];
        if ((c >= 0x3400 && c <= 0x9FFF) || (c >= 0xF900 && c <= 0xFAFF)) return YES;
    }
    for (NSString *w in gWords) if ([s containsString:w]) return YES;
    return NO;
}

static void QZEmit(NSString *s) {
    if (!s) return;
    if (gAppended >= kCap) return;
    if (!gSeen) gSeen = [NSMutableSet new];
    if ([gSeen containsObject:s]) return;
    if (!QZGood(s)) return;
    [gSeen addObject:s];
    if (!gStrings) gStrings = [NSMutableString new];
    [gStrings appendString:s];
    [gStrings appendString:@"\n"];
    gAppended += s.length + 1;
}

#pragma mark - 两个扫描器

static BOOL QZHasCJK8(const unsigned char *p, size_t n) {
    for (size_t i = 0; i + 2 < n; i++) {
        unsigned char a = p[i];
        if (a >= 0xE4 && a <= 0xE9 && (p[i + 1] & 0xC0) == 0x80 && (p[i + 2] & 0xC0) == 0x80)
            return YES;
    }
    return NO;
}

// UTF-8 可打印串
static void QZScanUTF8(const unsigned char *base, size_t size) {
    const unsigned char *p = base, *end = base + size;
    while (p < end && gAppended < kCap) {
        unsigned char c = *p;
        if (c < 0x20 || c == 0x7f) { p++; continue; }
        const unsigned char *s = p;
        while (p < end && *p >= 0x20 && *p != 0x7f) p++;
        size_t len = (size_t)(p - s);
        if (len < 3 || len > 200) continue;
        if (!QZHasCJK8(s, len)) continue;
        NSString *str = [[NSString alloc] initWithBytes:s length:len encoding:NSUTF8StringEncoding];
        QZEmit(str);
    }
}

// UTF-16LE（CFString 常量的存法）
static void QZScanUTF16(const unsigned char *base, size_t size) {
    const uint16_t *p = (const uint16_t *)((uintptr_t)base & ~1ULL);
    size_t n = size / 2;
    size_t i = 0;
    while (i < n && gAppended < kCap) {
        uint16_t c = p[i];
        uint16_t hi = (c >> 8) & 0xFF;
        BOOL cjk = (hi >= 0x4E && hi <= 0x9F);
        if (!cjk) { i++; continue; }
        size_t start = i, cnt = 0;
        while (i < n) {
            uint16_t d = p[i];
            uint16_t h = (d >> 8) & 0xFF;
            BOOL okcjk = (h >= 0x4E && h <= 0x9F);
            BOOL okascii = (d >= 0x20 && d < 0x7F);
            if (!okcjk && !okascii) break;
            cnt++; i++;
            if (cnt > 200) break;
        }
        if (cnt >= 2) {
            NSString *str = [[NSString alloc] initWithCharacters:(const unichar *)(p + start) length:cnt];
            QZEmit(str);
        }
    }
}

static void QZScanBuffer(const unsigned char *base, size_t size) {
    if (!base || size == 0 || size > (512ULL << 20)) return;
    QZScanUTF8(base, size);
    QZScanUTF16(base, size);
}

#pragma mark - 找 qxt 镜像

static void QZScanQXT(void) {
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const char *name = _dyld_get_image_name(i);
        if (!name || !strstr(name, "qxt")) continue;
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
        QZLog(@"IMG[%u] %s base=%p size=%zu", i, name, h, total);
        QZScanBuffer((const unsigned char *)h, total);
        return;
    }
    QZLog(@"qxt not found");
}

#pragma mark - 扫堆

static void QZScanHeap(void) {
    mach_port_t task = mach_task_self();
    vm_address_t addr = 0;
    int regions = 0;
    unsigned long long scanned = 0;
    while (gAppended < kCap) {
        vm_size_t size = 0;
        vm_region_basic_info_data_64_t info;
        mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
        mach_port_t object = 0;
        kern_return_t kr = vm_region_64(task, &addr, &size, VM_REGION_BASIC_INFO_64,
                                        (vm_region_info_t)&info, &count, &object);
        if (kr != KERN_SUCCESS || size == 0) break;
        if ((info.protection & VM_PROT_READ) && (info.protection & VM_PROT_WRITE) &&
            size <= (128ULL << 20)) {
            QZScanBuffer((const unsigned char *)addr, (size_t)size);
            scanned += size;
            regions++;
        }
        addr += size;
        if (regions > 600 || scanned > (1500ULL << 20)) break;
    }
    QZLog(@"heap regions=%d scanned=%lluMB hits=%lu",
          regions, scanned >> 20, (unsigned long)gSeen.count);
}

#pragma mark - 入口

__attribute__((constructor))
static void QZInit(void) {
    @autoreleasepool {
        QZLog(@"QZ1 ctor pid=%d %s", (int)getpid(), __DATE__);
        QZLog(@"QZ2 keychain %@", QZWipeKeychain());

        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(4 * NSEC_PER_SEC)),
                       dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
            @autoreleasepool { QZSetClip([gLog copy]); }
        });

        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(12 * NSEC_PER_SEC)),
                       dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
            @autoreleasepool {
                NSDate *t0 = [NSDate date];
                QZScanQXT();
                QZScanHeap();
                QZLog(@"done %.1fs, %lu strings, %lu bytes",
                      -[t0 timeIntervalSinceNow], (unsigned long)gSeen.count,
                      (unsigned long)gAppended);
                NSMutableString *all = [NSMutableString string];
                [all appendString:gLog ?: @""];
                [all appendString:@"---- STRINGS ----\n"];
                [all appendString:gStrings ?: @""];
                QZSetClip(all);
                @try {
                    [all writeToFile:QZDocPath(@"qz_dump.txt") atomically:YES
                            encoding:NSUTF8StringEncoding error:nil];
                } @catch (NSException *e) { }
            }
        });
    }
}
