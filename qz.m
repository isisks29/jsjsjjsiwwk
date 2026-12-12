// qz_json.m v13 —— 不碰 socket，改 hook 解析层
//
// v12 结果 hooks=0：dlopen + dlsym 拿不到真实的 recv/send（iOS 18 共享缓存下
// 路径解析不靠谱，或者 dlsym 把地址解析回我自己的桩被安全检查拒了）。
//   → 与其继续和 dlsym 较劲，不如往上走一层。
//
// 卡密验证的响应一定是 JSON（qxt 明确 import 了 NSJSONSerialization），
// 那就 hook 解析入口：进来的 NSData 就是服务器原文，出去的 NSDictionary 就是解析结果。
// 这都是 ObjC 方法交换（只改方法表，不动任何代码页），没有递归风险。
//
// 编译：
//   xcrun --sdk iphoneos clang -arch arm64 -dynamiclib -O0 -g0 -mios-version-min=13.0 \
//     -framework Foundation -framework UIKit -fobjc-arc -o qz.dylib qz_json.m

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <dispatch/dispatch.h>
#import <string.h>

static NSMutableString *gLog = nil;
static NSString *gDocDir = nil;
static BOOL gBusy = NO;

static void QZAdd(NSString *fmt, ...) {
    if (gBusy) return;
    gBusy = YES;
    @try {
        va_list ap; va_start(ap, fmt);
        NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
        va_end(ap);
        if (!gLog) gLog = [NSMutableString new];
        [gLog appendString:s];
        [gLog appendString:@"\n"];
    } @catch (NSException *e) { }
    gBusy = NO;
}

static NSString *QZDumpData(NSData *d) {
    if (!d || d.length == 0) return @"(nil)";
    NSUInteger n = d.length > 4096 ? 4096 : d.length;
    NSString *s = [[NSString alloc] initWithData:[d subdataWithRange:NSMakeRange(0, n)]
                                        encoding:NSUTF8StringEncoding];
    if (!s) s = [[NSString alloc] initWithData:[d subdataWithRange:NSMakeRange(0, n)]
                                      encoding:NSISOLatin1StringEncoding];
    return s ?: @"(decode fail)";
}

#pragma mark - NSJSONSerialization

static IMP o_jsonData, o_jsonStream;

static id z_jsonData(id self, SEL _cmd, NSData *data, NSUInteger opt, NSError **err) {
    QZAdd(@"[JSON.in] len=%lu\n%@", (unsigned long)data.length, QZDumpData(data));
    id r = ((id (*)(id, SEL, NSData *, NSUInteger, NSError **))o_jsonData)(self, _cmd, data, opt, err);
    @try { if (r) QZAdd(@"[JSON.out] %@", [r description]); } @catch (NSException *e) { }
    return r;
}

static id z_jsonStream(id self, SEL _cmd, NSInputStream *st, NSUInteger opt, NSError **err) {
    QZAdd(@"[JSON.stream] %@", st);
    return ((id (*)(id, SEL, NSInputStream *, NSUInteger, NSError **))o_jsonStream)(self, _cmd, st, opt, err);
}

#pragma mark - NSURLSession（万一它走的是高层）

static IMP o_dataTask, o_dataTaskH;

static id z_dataTask(id self, SEL _cmd, NSURLRequest *req) {
    @try {
        QZAdd(@"[REQ] %@ %@\nheaders=%@\nbody=%@",
              req.HTTPMethod, req.URL.absoluteString,
              req.allHTTPHeaderFields, QZDumpData(req.HTTPBody));
    } @catch (NSException *e) { }
    return ((id (*)(id, SEL, NSURLRequest *))o_dataTask)(self, _cmd, req);
}

static id z_dataTaskH(id self, SEL _cmd, NSURLRequest *req, id handler) {
    @try {
        QZAdd(@"[REQ.h] %@ %@\nheaders=%@\nbody=%@",
              req.HTTPMethod, req.URL.absoluteString,
              req.allHTTPHeaderFields, QZDumpData(req.HTTPBody));
    } @catch (NSException *e) { }
    return ((id (*)(id, SEL, NSURLRequest *, id))o_dataTaskH)(self, _cmd, req, handler);
}

#pragma mark - 安装

static void QZSwz(Class c, SEL sel, IMP imp, IMP *orig, BOOL cls) {
    if (!c) return;
    Method m = cls ? class_getClassMethod(c, sel) : class_getInstanceMethod(c, sel);
    if (!m) { QZAdd(@"miss %@", NSStringFromSelector(sel)); return; }
    *orig = method_getImplementation(m);
    method_setImplementation(m, imp);
}

static void QZInstall(void) {
    Class J = NSClassFromString(@"NSJSONSerialization");
    QZSwz(J, @selector(JSONObjectWithData:options:error:), (IMP)z_jsonData, &o_jsonData, YES);
    QZSwz(J, @selector(JSONObjectWithStream:options:error:), (IMP)z_jsonStream, &o_jsonStream, YES);

    Class S = NSClassFromString(@"NSURLSession");
    QZSwz(S, @selector(dataTaskWithRequest:), (IMP)z_dataTask, &o_dataTask, NO);
    QZSwz(S, @selector(dataTaskWithRequest:completionHandler:), (IMP)z_dataTaskH, &o_dataTaskH, NO);

    QZAdd(@"QZ14 hooks jsonData=%d jsonStream=%d task=%d taskH=%d",
          o_jsonData != NULL, o_jsonStream != NULL, o_dataTask != NULL, o_dataTaskH != NULL);
}

#pragma mark - 输出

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

static void QZDump(NSString *tag) {
    gBusy = YES;
    NSMutableString *all = [NSMutableString string];
    [all appendFormat:@"QZ13 %@ len=%lu\n", tag, (unsigned long)(gLog ? gLog.length : 0)];
    [all appendString:gLog ?: @"(empty)\n"];
    gBusy = NO;
    QZSetClip(all);
    if (!gDocDir) gDocDir = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    @try { [all writeToFile:[gDocDir stringByAppendingPathComponent:@"qz_json.txt"]
                 atomically:YES encoding:NSUTF8StringEncoding error:nil]; } @catch (NSException *e) { }
}

__attribute__((constructor))
static void QZInit(void) {
    @autoreleasepool {
        QZInstall();
        double marks[] = {3.0, 6.0, 10.0, 20.0, 35.0, 50.0, 70.0, 100.0};
        for (int i = 0; i < 8; i++) {
            double t = marks[i];
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(t * NSEC_PER_SEC)),
                           dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
                @autoreleasepool { QZDump([NSString stringWithFormat:@"t=%.0fs", t]); }
            });
        }
    }
}
