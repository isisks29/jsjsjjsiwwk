// StarBypass.m — v2 (ARC-safe, built by GitHub Actions xcrun clang -fobjc-arc)
//
// Companion dylib injected into com.juzi.balls (balls) alongside StarCore.dylib.
// Purpose: dynamically bypass the cloud "card key" (卡密) authorization and let the
// floating ball / panel come up, while writing a readable trace to the app's
// Documents/StarBypass.log (balls has UIFileSharingEnabled=YES) and to UIPasteboard.
//
// Static evidence (StarCore.dylib, UUID 34710563-9968-3e4c-a283-75bd96c2320d):
//   0xb60c  _BEVaultIsPremiumUnlocked: return gVaultUnlocked && gVaultTierPremium
//   0x400b0 _BEVaultVerifyTicket: strcmp(arg, "eyJ0aWVyIjoicHJlbWl1bSIsInZhdWx0IjoiY29yZSIsImFsbCI6dHJ1ZX0")==0
//   0x27b180 waits until gBEOnlineOK, gBEPanelUnlocked, gBEVipActive,
//            gBEForceUnlock, gBEAuthToken are all non-zero, then arms re-validation
//   0x27b28c auth state machine writes gBEAuthToken/gBEPanelUnlocked/gBEVipActive
//   0x284320->0x2aa3f4 entitlement logic reads gBEForceEntitle (never written in-binary)
//   gVaultUnlocked/gBEForceUnlock/gBEForceEntitle/gBESigVerified have no writer in StarCore
//   0x4804  overlay installer: calls 0x213c90, then [_0x75B672B4 shared] installIfNeeded
// ABI note: all gBE* live in __common (NOSBITS, zero-filled); __TEXT vmaddr==0, so the
// runtime address of a symbol is (image header address + vmaddr).

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/message.h>
#import <objc/runtime.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach/mach.h>
#import <libkern/OSCacheControl.h>
#import <dlfcn.h>
#include <string.h>
#include <stdint.h>
#include <stdio.h>

#pragma mark - Static facts

static const uint8_t kStarCoreUUID[16] = {
    0x34, 0x71, 0x05, 0x63, 0x99, 0x68, 0x3e, 0x4c,
    0xa2, 0x83, 0x75, 0xbd, 0x96, 0xc2, 0x32, 0x0d,
};

typedef struct { const char *name; uint32_t off; uint32_t val; } sb_word_t;
typedef struct { const char *name; uint32_t off; } sb_ptr_t;

// Scalars re-asserted every 250 ms. Keep values conservative: only what the
// static auth logic needs, plus the "everything unlocked" view for features.
static const sb_word_t kWords[] = {
    {"gVaultUnlocked",       0x38d87f8, 1},
    {"gVaultTierPremium",    0x38d87fc, 1},
    {"gTelemetryArmed",      0x38d8808, 0},
    {"gTelemetryVerbose",    0x38d880c, 0},
    {"gVMTraceEnable",       0x38d8820, 0},
    {"gBEOnlineOK",          0x38d8828, 1},
    {"gBEPanelUnlocked",     0x38d882c, 1},
    {"gBEVipActive",         0x38d8830, 1},
    {"gBETrialExpired",      0x38d8834, 0},
    {"gBEForceUnlock",       0x38d8838, 1},
    {"gBESigVerified",       0x38d884c, 1},
    {"gBEServerTrusted",     0x38d8850, 1},
    {"gBELicenseLevel",      0x38d8854, 3},
    {"gBEEntitlementMask",   0x38d8868, 0xFF},
    {"gBEProUnlocked",       0x38d886c, 1},
    {"gBEForceEntitle",      0x38d8870, 1},
    {"gBETierLevel",         0x38d8874, 3},
    {"gBEOffsetReady",       0x38d88a0, 1},
    {"gBEOffsetChanOK",      0x38d88a4, 1},
    {"gChannelV2Enabled",    0x38d88a8, 1},
    {"gUseLegacyResolver",   0x38d88ac, 0},
    {"gLockUseLocalSolver",  0x38d88b4, 1},
    {"gChaseUseLegacyLead",  0x38d88b8, 0},
    {"gKaDianLocalJudge",    0x38d88bc, 1},
    {"gGuardLocalHeader",    0x38d88c0, 1},
    {"gPredBoxUseLocal",     0x38d88c4, 1},
    {"gComboUseLocalAngles", 0x38d88c8, 1},
};

// Pointer slots (NSString* expected). Filled with real NSString objects so that
// both "non-zero" pointer tests and objc_msgSend on them are safe.
static const sb_ptr_t kTokens[] = {
    {"gBEAuthToken",     0x38d8840},
    {"gBEChallengeResp", 0x38d8858},
    {"gBEEntitleToken",  0x38d8878},
};

#define SB_OFF_IS_PREMIUM   0xb60c
#define SB_OFF_VERIFY_TICKET 0x400b0
#define SB_OFF_INSTALL_GATE 0x4804

static const char *kLocalTicket =
    "eyJ0aWVyIjoicHJlbWl1bSIsInZhdWx0IjoiY29yZSIsImFsbCI6dHJ1ZX0";

#pragma mark - State

static uint8_t *g_base;           // runtime address of StarCore's Mach-O header
static int g_image;
static id g_authToken;
static id g_entitleToken;
static dispatch_source_t g_timer;
static dispatch_queue_t g_logQueue;
static NSString *g_logPath;
static BOOL g_logReady;
static unsigned long g_ticks;
static unsigned long g_kicks;
static BOOL g_overlayLogged;

#pragma mark - Logging

static void sb_logv(NSString *msg)
{
    if (!msg) return;
    @synchronized ([NSFileManager class]) {
        if (!g_logReady) {
            NSArray *dirs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
            NSString *dir = dirs.count ? dirs[0] : NSTemporaryDirectory();
            g_logPath = [dir stringByAppendingPathComponent:@"StarBypass.log"];
            [[NSFileManager defaultManager] removeItemAtPath:g_logPath error:nil];
            [[NSFileManager defaultManager] createFileAtPath:g_logPath contents:nil attributes:nil];
            g_logReady = YES;
        }
        NSString *line = [NSString stringWithFormat:@"[%9.3f] %@\n",
                          [NSProcessInfo processInfo].systemUptime, msg];
        NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:g_logPath];
        if (!fh) return;
        @try {
            [fh seekToEndOfFile];
            [fh writeData:[line dataUsingEncoding:NSUTF8StringEncoding]];
        } @catch (NSException *e) {
            // ignore log write failure
        } @finally {
            [fh closeFile];
        }
    }
}

static void sb_publish(NSString *text)
{
    if (![NSThread isMainThread]) {
        dispatch_async(dispatch_get_main_queue(), ^{ sb_publish(text); });
        return;
    }
    if (text.length == 0) return;
    @try {
        [UIPasteboard generalPasteboard].string = text;
    } @catch (NSException *e) {
        // pasteboard may be unavailable in background; ignore
    }
}

#pragma mark - Image discovery

static int sb_uuid_matches(const struct mach_header_64 *hdr)
{
    const struct load_command *lc = (const struct load_command *)(hdr + 1);
    for (uint32_t i = 0; i < hdr->ncmds; i++) {
        if (lc->cmd == LC_UUID) {
            const struct uuid_command *uc = (const struct uuid_command *)lc;
            return memcmp(uc->uuid, kStarCoreUUID, 16) == 0;
        }
        lc = (const struct load_command *)((const uint8_t *)lc + lc->cmdsize);
    }
    return 0;
}

static void sb_resolve(void)
{
    if (g_image) return;
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const struct mach_header_64 *h = (const struct mach_header_64 *)_dyld_get_image_header(i);
        if (!h || h->magic != MH_MAGIC_64) continue;
        if (sb_uuid_matches(h)) {
            g_base = (uint8_t *)h;
            g_image = 1;
            sb_logv([NSString stringWithFormat:@"image found by UUID @ %p (%s), slide=0x%lx",
                     g_base, _dyld_get_image_name(i),
                     (unsigned long)_dyld_get_image_vmaddr_slide(i)]);
            return;
        }
    }
    void *p = dlsym(RTLD_DEFAULT, "gBEForceUnlock");
    if (p) {
        g_base = (uint8_t *)p - 0x38d8838;
        g_image = 1;
        sb_logv([NSString stringWithFormat:@"image found by dlsym fallback @ %p", g_base]);
        return;
    }
    sb_logv(@"StarCore image not present yet");
}

#pragma mark - Anti-detection neutralisation (static evidence in StarCore)

// 0x37b63c  anti-Frida/debug probe: P_TRACED, 127.0.0.1:27042/27043 connect,
//           thread names (gum-js-loop/gmain/gdbus/pool-frida/pool-spawner),
//           dlsym(gum_*/frida_agent_main). Non-zero return => detected.
// 0x37c758  isDetected(): returns flag byte 0x38a9170 or 0x38a9171.
// 0x37c898  delayed-kill scheduler: dispatch_after(rand%12+3 s, block) after a hit.
// 0xdb7e68  final block body: *(int*)0 = 0xdead; abort();  (safety net)
// bytes: mov w0,#0 ; ret   = 0x52800000, 0xd65f03c0 ;  ret = 0xd65f03c0
static int g_patched;

static void sb_write_code(uint32_t vmoff, const uint32_t *insns, size_t count)
{
    uintptr_t addr = (uintptr_t)(g_base + vmoff);
    vm_size_t psz = 0;
    host_page_size(mach_task_self(), &psz);
    if (psz == 0) psz = 0x4000;
    uintptr_t page = addr & ~(uintptr_t)(psz - 1);
    size_t bytes = count * sizeof(uint32_t);
    size_t span = ((addr - page) + bytes + psz - 1) & ~(size_t)(psz - 1);
    kern_return_t kr = vm_protect(mach_task_self(), (vm_address_t)page, span, false,
                                  VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    if (kr != KERN_SUCCESS) {
        sb_logv([NSString stringWithFormat:@"patch 0x%x: vm_protect RW failed kr=%d", vmoff, kr]);
        return;
    }
    memcpy((void *)addr, insns, bytes);
    sys_icache_invalidate((void *)addr, bytes);
    vm_protect(mach_task_self(), (vm_address_t)page, span, false, VM_PROT_READ | VM_PROT_EXECUTE);
    sb_logv([NSString stringWithFormat:@"patched 0x%x (%zu insn)", vmoff, count]);
}

static void sb_apply_patches(void)
{
    if (g_patched || !g_image || !g_base) return;
    g_patched = 1;
    static const uint32_t kZero[] = {0x52800000u, 0xd65f03c0u}; // mov w0,#0 ; ret
    static const uint32_t kRet[]  = {0xd65f03c0u};
    // Safety net first: even if the watchdog already fired before our constructor,
    // its scheduled block lands here and becomes a no-op instead of abort().
    sb_write_code(0xdb7e68, kRet, 1);
    sb_write_code(0x37c898, kRet, 1);
    sb_write_code(0x37b63c, kZero, 2);
    sb_write_code(0x37c758, kZero, 2);
}

#pragma mark - State forcing

static void sb_seed_tokens(void)
{
    if (!g_authToken) {
        g_authToken = [NSString stringWithFormat:@"premium.vip.all.%@", @"forever"];
    }
    if (!g_entitleToken) {
        g_entitleToken = [NSString stringWithFormat:
            @"esp.balls|aim.lock|cannon.chase|view.full|view.volume|split.16|skin.peel|map.touch"];
    }
}

static void sb_assert_state(void)
{
    if (!g_image || !g_base) return;
    for (size_t i = 0; i < sizeof(kWords) / sizeof(kWords[0]); i++) {
        *(volatile uint32_t *)(g_base + kWords[i].off) = kWords[i].val;
    }
    sb_seed_tokens();
    *(volatile void **)(g_base + kTokens[0].off) = (__bridge void *)g_authToken;
    *(volatile void **)(g_base + kTokens[1].off) = (__bridge void *)g_authToken;
    *(volatile void **)(g_base + kTokens[2].off) = (__bridge void *)g_entitleToken;
}

static uint32_t sb_read32(uint32_t off) { return *(volatile uint32_t *)(g_base + off); }

static NSString *sb_snapshot(void)
{
    if (!g_image) return @"img=0";
    uint32_t prem = ((uint32_t (*)(void))(g_base + SB_OFF_IS_PREMIUM))();
    return [NSString stringWithFormat:
            @"vaultUnlocked=%u tierPrem=%u premFn=%u forceUnlock=%u forceEntitle=%u "
            @"online=%u panel=%u vip=%u trialExp=%u sig=%u trusted=%u licLv=%u "
            @"mask=0x%x pro=%u tier=%u authTok=%p challenge=%p entitleTok=%p "
            @"chanOK=%u offReady=%u chV2=%u kicks=%lu ticks=%lu",
            sb_read32(0x38d87f8), sb_read32(0x38d87fc), prem,
            sb_read32(0x38d8838), sb_read32(0x38d8870),
            sb_read32(0x38d8828), sb_read32(0x38d882c), sb_read32(0x38d8830),
            sb_read32(0x38d8834), sb_read32(0x38d884c), sb_read32(0x38d8850),
            sb_read32(0x38d8854), sb_read32(0x38d8868), sb_read32(0x38d886c),
            sb_read32(0x38d8874),
            *(void **)(g_base + 0x38d8840), *(void **)(g_base + 0x38d8858),
            *(void **)(g_base + 0x38d8878),
            sb_read32(0x38d88a4), sb_read32(0x38d88a0), sb_read32(0x38d88a8),
            g_kicks, g_ticks];
}

#pragma mark - Overlay kick

static void sb_kick_main(void)
{
    if (!g_image) { sb_resolve(); }
    g_kicks++;
    sb_assert_state();

    // 1) direct call to StarCore's own overlay installer (0x4804). It checks the
    //    runtime gate byte and then calls [_0x75B672B4 shared] installIfNeeded.
    if (g_image) {
        @try {
            ((void (*)(void))(g_base + SB_OFF_INSTALL_GATE))();
            sb_logv(@"called StarCore installer 0x4804");
        } @catch (NSException *e) {
            sb_logv([NSString stringWithFormat:@"installer 0x4804 exception: %@", e]);
        } @catch (id ex) {
            sb_logv(@"installer 0x4804 unknown exception");
        }
    }

    // 2) explicit ObjC path, in case the installer gate byte is still 0.
    Class c = objc_getClass("_0x75B672B4");
    if (c) {
        id obj = nil;
        SEL sh = sel_registerName("shared");
        Class meta = object_getClass((id)c);
        if (meta && class_respondsToSelector(meta, sh)) {
            @try {
                obj = ((id (*)(id, SEL))objc_msgSend)((id)c, sh);
            } @catch (NSException *e) {
                sb_logv([NSString stringWithFormat:@"+shared exception: %@", e]);
            }
        }
        if (obj) {
            SEL ins = sel_registerName("installIfNeeded");
            if ([obj respondsToSelector:ins]) {
                @try {
                    ((void (*)(id, SEL))objc_msgSend)(obj, ins);
                    sb_logv([NSString stringWithFormat:@"sent installIfNeeded to %@", obj]);
                } @catch (NSException *e) {
                    sb_logv([NSString stringWithFormat:@"installIfNeeded exception: %@", e]);
                }
            } else {
                sb_logv(@"overlay object does not respond to installIfNeeded");
            }
        } else {
            sb_logv(@"overlay class found but +shared unavailable");
        }
    } else {
        sb_logv(@"overlay class _0x75B672B4 not found");
    }

    // 3) report whether a ball/panel window can be seen (best effort).
    if (!g_overlayLogged) {
        UIApplication *app = [UIApplication sharedApplication];
        NSMutableString *wins = [NSMutableString string];
        for (UIWindow *w in app.windows) {
            [wins appendFormat:@"%@ ", NSStringFromClass([w class])];
        }
        sb_logv([NSString stringWithFormat:@"app=%d state=%ld windows=[%@]",
                 app != nil, (long)app.applicationState, wins]);
        g_overlayLogged = YES;
    }
    sb_logv([NSString stringWithFormat:@"kick #%lu: %@", g_kicks, sb_snapshot()]);
}

static void sb_tick(void)
{
    g_ticks++;
    if (!g_image) sb_resolve();
    if (!g_patched) sb_apply_patches();
    sb_assert_state();
    if ((g_ticks % 4) == 1) {
        sb_logv([NSString stringWithFormat:@"tick %lu: %@", g_ticks, sb_snapshot()]);
    }
    if (g_ticks == 6 || g_ticks == 16 || g_ticks == 32 || g_ticks == 64) {
        dispatch_async(dispatch_get_main_queue(), ^{
            sb_kick_main();
            sb_publish([NSString stringWithFormat:@"StarBypass %@", sb_snapshot()]);
        });
    }
    if (g_ticks == 1 && g_image) {
        int (*verify)(const char *) = (int (*)(const char *))(g_base + SB_OFF_VERIFY_TICKET);
        @try {
            int ok = verify(kLocalTicket);
            sb_logv([NSString stringWithFormat:@"BEVaultVerifyTicket(localTicket) = %d", ok]);
        } @catch (NSException *e) {
            sb_logv([NSString stringWithFormat:@"verifyTicket exception: %@", e]);
        }
    }
}

#pragma mark - Constructor

__attribute__((constructor))
static void sb_init(void)
{
    @autoreleasepool {
        sb_resolve();
        sb_apply_patches();
        sb_assert_state();

        sb_logv(@"==== StarBypass v3 up (anti-detection patched) ====");
        if (g_image) sb_logv(sb_snapshot());

        dispatch_queue_t q = dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0);
        g_logQueue = q;
        g_timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, q);
        if (g_timer) {
            dispatch_source_set_timer(g_timer,
                                      dispatch_time(DISPATCH_TIME_NOW, 250ull * NSEC_PER_MSEC),
                                      250ull * NSEC_PER_MSEC, 50ull * NSEC_PER_MSEC);
            dispatch_source_set_event_handler(g_timer, ^{
                @autoreleasepool { sb_tick(); }
            });
            dispatch_resume(g_timer);
        }
    }
}
