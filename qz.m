// ===== qz.m  v82  (2026-12-18)  AUG.dylib 卡密验证 =====
// 静态分析结论：
//   · AUG.dylib 与 qxt 同一套保护：类名 _0x1E6B7A93 / _0xD4E9A3C7 / _0x6D1C8F45，
//     __text 里 361649 组 movz+movk 随机常量 —— 控制流平坦化（CFF）
//   · 卡密是 **ECDSA P-256 签名**：它导入 SecKeyCreateWithData / SecKeyVerifySignature
//     / kSecKeyAlgorithmECDSASignatureMessageX962SHA256（公钥在客户端，私钥在服务器）
//   · 全二进制只有 **一处** 调用 SecKeyVerifySignature：0xf4044
//         bl  SecKeyVerifySignature
//         strb w0, [x19, #0xcf]     ← 验签结果（0/1）存到这里
//     也就是说：把这次调用的返回值变成 1，授权就通过了。
//
// 做法：__DATA,__interpose 把 SecKeyVerifySignature 换掉，恒返回 true。
//       **只改符号绑定，不碰代码页**，不会触发代码签名/完整性校验。
//
// 编译（注意要加 -framework Security）：
//   xcrun -sdk iphoneos clang -arch arm64 -dynamiclib -O0 -g0 -mios-version-min=13.0 \
//     -framework Foundation -framework UIKit -framework Security -fobjc-arc -o qz.dylib qz.m
// 首行日志应为：QZ82 ctor
// ===================================

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <Security/Security.h>
#import <dispatch/dispatch.h>

static NSMutableString *gLog = nil;
static void QZClip(void);
static void QZAdd(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    if (!gLog) gLog = [NSMutableString new];
    [gLog appendString:s]; [gLog appendString:@"\n"];
    QZClip();
}
static void QZClip(void) { @try { [UIPasteboard generalPasteboard].string = gLog; } @catch (NSException *e) {} }

static int gCalls = 0;

// 恒返回 YES
static BOOL z_verifySignature(SecKeyRef key, SecKeyAlgorithm alg,
                              CFDataRef signedData, CFDataRef signature,
                              CFErrorRef *error) {
    gCalls++;
    QZAdd(@"[VERIFY] #%d alg=%@ data=%luB sig=%luB -> YES",
          gCalls,
          alg ? (__bridge NSString *)alg : @"(nil)",
          (unsigned long)(signedData ? CFDataGetLength(signedData) : 0),
          (unsigned long)(signature ? CFDataGetLength(signature) : 0));
    if (error) *error = NULL;
    return YES;
}

#define QZ_INTERPOSE(repl, orig) \
    __attribute__((used)) static struct { const void *r; const void *o; } \
    _qz_ip_##orig __attribute__((section("__DATA,__interpose"))) = \
        { (const void *)(unsigned long)&repl, (const void *)(unsigned long)&orig };

QZ_INTERPOSE(z_verifySignature, SecKeyVerifySignature)

__attribute__((constructor))
static void QZInit(void) {
    @autoreleasepool {
        QZAdd(@"QZ82 ctor  (SecKeyVerifySignature -> always YES)");
    }
}
