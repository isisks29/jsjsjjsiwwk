// work.m
// 课程作业附加题：不写靶场 __TEXT，只改 GOT 数据指针，并输出可复制诊断信息。
// 依据：0x730338 bl key_compare；0x73033C cmp w0,#0；0 = 匹配。
// 仅静态推导；实际效果以真机回传的诊断信息为准。
//
// 运行时行为：
//   1. 用镜像签名定位靶场（0x730338 的 BL 必须指向 0x1036F28 导入桩）；
//   2. 解析 0x1036F28 的 adrp/ldr/br 导入桩，得到 GOT 槽；
//   3. 只对 GOT 所在数据页 mprotect，绝不写 __TEXT；
//   4. 把 [work] 诊断信息自动写入剪贴板，并弹窗提供“复制全部”。

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach-o/nlist.h>
#import <mach/mach.h>
#import <mach/vm_map.h>
#import <mach/vm_prot.h>
#import <sys/mman.h>
#import <dispatch/dispatch.h>
#import <stdint.h>
#import <stdio.h>
#import <string.h>
#import <errno.h>
#import <unistd.h>

static BOOL g_done = NO;
static BOOL g_alert_scheduled = NO;
static uintptr_t g_base = 0;
static uintptr_t g_fixed = 0;   // base + 0x160D60A
static uintptr_t g_site = 0;    // base + 0x73033C（bl 的下一条）
static int (*g_orig_compare)(const void *, const void *, uintptr_t) = NULL;

static uintptr_t g_got = 0;
static uint32_t g_stub_words[4] = {0, 0, 0, 0};
static BOOL g_decode_ok = NO;
static BOOL g_hook_ok = NO;
static BOOL g_got_in_text = NO;
static int g_mprotect_errno = 0;
static char g_got_seg[24] = {0};
static char g_got_sect[24] = {0};
static char g_orig_sym[160] = {0};
static char g_orig_image[320] = {0};
static char g_class_image[320] = {0};
static char g_scan_path[320] = {0};
static int g_scan_count = 0;
static volatile int g_hit_site = 0;
static volatile int g_hit_fixed = 0;
static volatile int g_hit_other = 0;
#define DX_RET_MAX 32
static uintptr_t g_ret_addrs[DX_RET_MAX];
static int g_ret_counts[DX_RET_MAX];
static int g_ret_n = 0;
static NSInteger g_pb_change = 0;
static NSString *g_diag = nil;

// 只读内存读取：读不到就返回 NO，不会因为野指针崩溃。
static BOOL dx_read(void *dst, uintptr_t src, size_t len) {
    if (dst == NULL || src == 0 || len == 0) return NO;
    vm_size_t out = 0;
    kern_return_t kr = vm_read_overwrite(mach_task_self(), (vm_address_t)src,
                                         (vm_size_t)len, (vm_address_t)dst, &out);
    return kr == KERN_SUCCESS && out == (vm_size_t)len;
}

static void dx_hex(NSMutableString *s, const char *label, uintptr_t addr, size_t len) {
    if (len > 96) len = 96;
    uint8_t buf[96];
    memset(buf, 0, sizeof(buf));
    BOOL ok = dx_read(buf, addr, len);
    [s appendFormat:@"%s @0x%lx ok=%d:", label, (unsigned long)addr, ok ? 1 : 0];
    if (ok) {
        for (size_t i = 0; i < len; i++) [s appendFormat:@" %02x", buf[i]];
    } else {
        [s appendString:@" unreadable"];
    }
    [s appendString:@"\n"];
}

static void dx_copy(NSString *text) {
    if (text == nil || text.length == 0) return;
    UIPasteboard *pb = [UIPasteboard generalPasteboard];
    if (pb != nil) {
        pb.string = text;
        g_pb_change = pb.changeCount;
    }
}

typedef struct {
    char seg[24];
    char sect[24];
    uint32_t flags;
    vm_prot_t maxprot;
} dx_region;

static BOOL dx_locate(uintptr_t base, uintptr_t addr, dx_region *out) {
    if (base == 0 || out == NULL) return NO;
    struct mach_header_64 mh;
    if (!dx_read(&mh, base, sizeof(mh))) return NO;
    if (mh.magic != MH_MAGIC_64) return NO;
    uintptr_t cmd = base + sizeof(mh);
    for (uint32_t i = 0; i < mh.ncmds; i++) {
        struct load_command lc;
        if (!dx_read(&lc, cmd, sizeof(lc))) return NO;
        if (lc.cmdsize < sizeof(lc)) return NO;
        if (lc.cmd == LC_SEGMENT_64) {
            struct segment_command_64 sc;
            if (!dx_read(&sc, cmd, sizeof(sc))) return NO;
            uintptr_t start = base + (uintptr_t)sc.vmaddr;
            uintptr_t end = start + (uintptr_t)sc.vmsize;
            if (addr >= start && addr < end) {
                memset(out, 0, sizeof(*out));
                strncpy(out->seg, sc.segname, sizeof(out->seg) - 1);
                out->maxprot = sc.maxprot;
                uintptr_t sec = cmd + sizeof(sc);
                for (uint32_t j = 0; j < sc.nsects; j++) {
                    struct section_64 se;
                    if (!dx_read(&se, sec, sizeof(se))) break;
                    uintptr_t ss = base + (uintptr_t)se.addr;
                    uintptr_t se_end = ss + (uintptr_t)se.size;
                    if (addr >= ss && addr < se_end) {
                        strncpy(out->sect, se.sectname, sizeof(out->sect) - 1);
                        out->flags = se.flags;
                        break;
                    }
                    sec += sizeof(se);
                }
                return YES;
            }
        }
        cmd += lc.cmdsize;
    }
    return NO;
}

typedef struct {
    uint32_t symoff;
    uint32_t nsyms;
    uint32_t stroff;
    uint32_t strsize;
    uint32_t indirectoff;
    uint32_t nindirectsyms;
} dx_syminfo;

static BOOL dx_symtab_info(uintptr_t base, dx_syminfo *out) {
    if (base == 0 || out == NULL) return NO;
    struct mach_header_64 mh;
    if (!dx_read(&mh, base, sizeof(mh))) return NO;
    if (mh.magic != MH_MAGIC_64) return NO;
    memset(out, 0, sizeof(*out));
    BOOL have_sym = NO;
    BOOL have_dysym = NO;
    uintptr_t cmd = base + sizeof(mh);
    for (uint32_t i = 0; i < mh.ncmds; i++) {
        struct load_command lc;
        if (!dx_read(&lc, cmd, sizeof(lc))) return NO;
        if (lc.cmd == LC_SYMTAB) {
            struct symtab_command sc;
            if (!dx_read(&sc, cmd, sizeof(sc))) return NO;
            out->symoff = sc.symoff;
            out->nsyms = sc.nsyms;
            out->stroff = sc.stroff;
            out->strsize = sc.strsize;
            have_sym = YES;
        } else if (lc.cmd == LC_DYSYMTAB) {
            struct dysymtab_command dc;
            if (!dx_read(&dc, cmd, sizeof(dc))) return NO;
            out->indirectoff = dc.indirectsymoff;
            out->nindirectsyms = dc.nindirectsyms;
            have_dysym = YES;
        }
        cmd += lc.cmdsize;
    }
    return have_sym && have_dysym;
}

// 通过 LC_DYSYMTAB 的间接符号表，解析 GOT 槽对应的导入符号名。
static BOOL dx_slot_symbol(uintptr_t base, uintptr_t slot, char *buf, size_t buflen) {
    if (base == 0 || buf == NULL || buflen < 2) return NO;
    buf[0] = 0;
    dx_syminfo si;
    if (!dx_symtab_info(base, &si)) return NO;
    struct mach_header_64 mh;
    if (!dx_read(&mh, base, sizeof(mh))) return NO;
    uintptr_t cmd = base + sizeof(mh);
    for (uint32_t i = 0; i < mh.ncmds; i++) {
        struct load_command lc;
        if (!dx_read(&lc, cmd, sizeof(lc))) return NO;
        if (lc.cmd == LC_SEGMENT_64) {
            struct segment_command_64 sc;
            if (!dx_read(&sc, cmd, sizeof(sc))) return NO;
            uintptr_t sec = cmd + sizeof(sc);
            for (uint32_t j = 0; j < sc.nsects; j++) {
                struct section_64 se;
                if (!dx_read(&se, sec, sizeof(se))) break;
                uintptr_t ss = base + (uintptr_t)se.addr;
                uintptr_t se_end = ss + (uintptr_t)se.size;
                if (slot < ss || slot >= se_end) {
                    sec += sizeof(se);
                    continue;
                }
                uint32_t type = se.flags & 0xFFu;
                if (type != 0x6u && type != 0x7u && type != 0x8u) return NO;
                uint32_t stride = (type == 0x8u) ? se.reserved2 : 8u;
                if (stride == 0) stride = 8u;
                uint32_t idx = se.reserved1 + (uint32_t)((slot - ss) / stride);
                if (idx >= si.nindirectsyms) return NO;
                uint32_t isym = 0;
                if (!dx_read(&isym, base + si.indirectoff + (uintptr_t)idx * 4u, 4)) return NO;
                if (isym == 0 || isym >= si.nsyms) return NO;
                struct nlist_64 nl;
                if (!dx_read(&nl, base + si.symoff + (uintptr_t)isym * sizeof(struct nlist_64), sizeof(nl))) return NO;
                uint32_t so = nl.n_un.n_strx;
                if (so == 0 || so >= si.strsize) return NO;
                size_t maxlen = buflen - 1;
                if (maxlen > 240) maxlen = 240;
                size_t rd = 0;
                while (rd < maxlen) {
                    char ch = 0;
                    if (!dx_read(&ch, base + si.stroff + (uintptr_t)so + rd, 1)) break;
                    if (ch == 0) break;
                    buf[rd] = ch;
                    rd++;
                }
                buf[rd] = 0;
                return rd > 0;
            }
        }
        cmd += lc.cmdsize;
    }
    return NO;
}

static void dx_note_ret(uintptr_t ret) {
    for (int i = 0; i < g_ret_n; i++) {
        if (g_ret_addrs[i] == ret) {
            g_ret_counts[i]++;
            return;
        }
    }
    if (g_ret_n < DX_RET_MAX) {
        g_ret_addrs[g_ret_n] = ret;
        g_ret_counts[g_ret_n] = 1;
        g_ret_n++;
    }
}

static UIWindow *dx_key_window(void) {
    UIApplication *app = [UIApplication sharedApplication];
    UIWindow *fallback = nil;
    for (UIScene *scene in app.connectedScenes) {
        if (![scene isKindOfClass:[UIWindowScene class]]) continue;
        UIWindowScene *ws = (UIWindowScene *)scene;
        for (UIWindow *w in ws.windows) {
            if (w.isKeyWindow) return w;
        }
        if (fallback == nil && ws.windows.count > 0) fallback = ws.windows.firstObject;
    }
    if (fallback != nil) return fallback;
    if ([app respondsToSelector:@selector(keyWindow)]) return app.keyWindow;
    return nil;
}

static UIViewController *dx_top_vc(UIViewController *vc) {
    if (vc == nil) return nil;
    UIViewController *cur = vc;
    while (cur.presentedViewController != nil) cur = cur.presentedViewController;
    if ([cur isKindOfClass:[UINavigationController class]]) {
        return dx_top_vc(((UINavigationController *)cur).visibleViewController);
    }
    if ([cur isKindOfClass:[UITabBarController class]]) {
        return dx_top_vc(((UITabBarController *)cur).selectedViewController);
    }
    return cur;
}

static int vx_compare(const void *a, const void *b, uintptr_t n) {
    uintptr_t ret = (uintptr_t)__builtin_return_address(0);
    dx_note_ret(ret);
    if (ret == g_site) {
        g_hit_site++;
        return 0;
    }
    if ((uintptr_t)a == g_fixed || (uintptr_t)b == g_fixed) {
        g_hit_fixed++;
        return 0;
    }
    g_hit_other++;
    if (g_orig_compare) return g_orig_compare(a, b, n);
    return 1;
}

static NSString *dx_build(void) {
    NSMutableString *s = [NSMutableString string];
    UIDevice *dev = [UIDevice currentDevice];
    NSBundle *mb = [NSBundle mainBundle];
    NSString *bid = [mb bundleIdentifier];
    NSString *exe = [[mb infoDictionary] objectForKey:@"CFBundleExecutable"];

#if __arm64e__
    [s appendString:@"== work diagnostics v2 arm64e ==\n"];
#else
    [s appendString:@"== work diagnostics v2 arm64 ==\n"];
#endif
    [s appendFormat:@"ios=%@ model=%@ name=%@\n", dev.systemVersion, dev.model, dev.name];
    [s appendFormat:@"bundle=%@ exe=%@\n", bid != nil ? bid : @"?", exe != nil ? exe : @"?"];
    [s appendFormat:@"hits site=%d fixed=%d other=%d\n", g_hit_site, g_hit_fixed, g_hit_other];
    [s appendFormat:@"target_base=0x%lx fixed=0x%lx site=0x%lx\n",
        (unsigned long)g_base, (unsigned long)g_fixed, (unsigned long)g_site];

    struct mach_header_64 mh;
    if (g_base != 0 && dx_read(&mh, g_base, sizeof(mh))) {
        [s appendFormat:@"macho magic=0x%08x cpu=%u filetype=%u ncmds=%u\n",
            mh.magic, mh.cputype, mh.filetype, mh.ncmds];
    } else {
        [s appendString:@"macho unreadable\n"];
    }
    if (g_class_image[0] != 0) [s appendFormat:@"class_image=%s\n", g_class_image];
    if (g_scan_path[0] != 0) [s appendFormat:@"scan_pick=%s\n", g_scan_path];
    [s appendFormat:@"scan_matches=%d\n", g_scan_count];

    [s appendFormat:@"stub=0x%lx words=%08x %08x %08x %08x decode=%d\n",
        (unsigned long)(g_base + 0x1036F28u), g_stub_words[0], g_stub_words[1],
        g_stub_words[2], g_stub_words[3], g_decode_ok ? 1 : 0];
    [s appendFormat:@"got=0x%lx seg=%s sect=%s in_text=%d mp_errno=%d hook=%d\n",
        (unsigned long)g_got, g_got_seg[0] != 0 ? g_got_seg : "?",
        g_got_sect[0] != 0 ? g_got_sect : "?", g_got_in_text ? 1 : 0,
        g_mprotect_errno, g_hook_ok ? 1 : 0];
    [s appendFormat:@"orig_sym=%s image=%s ptr=%p\n",
        g_orig_sym[0] != 0 ? g_orig_sym : "?",
        g_orig_image[0] != 0 ? g_orig_image : "?",
        (void *)g_orig_compare];

    uint32_t cw[2] = {0, 0};
    if (g_site != 0 && dx_read(cw, g_site - 4, 8)) {
        [s appendFormat:@"callsite bl=0x%08x next=0x%08x\n", cw[0], cw[1]];
        if ((cw[0] & 0xFC000000u) == 0x94000000u) {
            int32_t imm26 = (int32_t)(cw[0] & 0x03FFFFFFu);
            if (imm26 & 0x02000000) imm26 |= ~0x03FFFFFF;
            uintptr_t target = (g_site - 4) + ((intptr_t)imm26 << 2);
            [s appendFormat:@"bl_target=0x%lx match_stub=%d\n", (unsigned long)target,
                target == g_base + 0x1036F28u ? 1 : 0];
        }
    }
    dx_hex(s, "callwin", g_site - 0x20, 96);
    dx_hex(s, "fixed32", g_fixed, 32);

    double d1 = 0, d2 = 0, d3 = 0, d4 = 0, d5 = 0;
    BOOL r1 = dx_read(&d1, g_base + 0x160D210u, 8);
    BOOL r2 = dx_read(&d2, g_base + 0x160D218u, 8);
    BOOL r3 = dx_read(&d3, g_base + 0x1640B98u, 8);
    BOOL r4 = dx_read(&d4, g_base + 0x1640BA0u, 8);
    BOOL r5 = dx_read(&d5, g_base + 0x1640B58u, 8);
    [s appendFormat:@"dbl 160D210=%.4f(%d) 160D218=%.4f(%d) 1640B98=%.4f(%d) 1640BA0=%.4f(%d) 1640B58=%.4f(%d)\n",
        d1, r1 ? 1 : 0, d2, r2 ? 1 : 0, d3, r3 ? 1 : 0, d4, r4 ? 1 : 0, d5, r5 ? 1 : 0];
    dx_hex(s, "bytesBB4", g_base + 0x1640BB4u, 8);
    dx_hex(s, "bytesBBC", g_base + 0x1640BBCu, 8);

    Class cls = NSClassFromString(@"_0xA7F3B2E9");
    [s appendFormat:@"class_found=%d\n", cls != NULL ? 1 : 0];
    if (cls != NULL) {
        [s appendFormat:@"class_name=%s super=%s\n", class_getName(cls),
            class_getSuperclass(cls) != nil ? class_getName(class_getSuperclass(cls)) : "?"];
        Class meta = object_getClass((id)cls);
        unsigned int cmn = 0;
        Method *cms = class_copyMethodList(meta, &cmn);
        [s appendFormat:@"class_methods=%u\n", cmn];
        for (unsigned int i = 0; i < cmn && i < 30; i++) {
            long off = (long)((uintptr_t)method_getImplementation(cms[i]) - g_base);
            [s appendFormat:@" cm[%u]=%s off=0x%lx\n", i,
                sel_getName(method_getName(cms[i])), (unsigned long)off];
        }
        if (cms != NULL) free(cms);
        unsigned int imn = 0;
        Method *ims = class_copyMethodList(cls, &imn);
        [s appendFormat:@"inst_methods=%u\n", imn];
        for (unsigned int i = 0; i < imn && i < 60; i++) {
            long off = (long)((uintptr_t)method_getImplementation(ims[i]) - g_base);
            [s appendFormat:@" im[%u]=%s off=0x%lx\n", i,
                sel_getName(method_getName(ims[i])), (unsigned long)off];
        }
        if (ims != NULL) free(ims);
        unsigned int ivn = 0;
        Ivar *ivs = class_copyIvarList(cls, &ivn);
        [s appendFormat:@"ivars=%u\n", ivn];
        for (unsigned int i = 0; i < ivn && i < 40; i++) {
            const char *t = ivar_getTypeEncoding(ivs[i]);
            [s appendFormat:@" iv[%u]=%s type=%s off=%ld\n", i, ivar_getName(ivs[i]),
                t != NULL ? t : "?", (long)ivar_getOffset(ivs[i])];
        }
        if (ivs != NULL) free(ivs);
        const char *probes[] = {"setupUI", "iconOnClick:", "viewDidLoad", "sharedInstance", "shared"};
        for (int i = 0; i < 5; i++) {
            SEL sel = sel_registerName(probes[i]);
            Method m = class_getInstanceMethod(cls, sel);
            Method cm = class_getClassMethod(cls, sel);
            [s appendFormat:@"probe %s inst=%p cls=%p\n", probes[i],
                m != NULL ? (void *)method_getImplementation(m) : NULL,
                cm != NULL ? (void *)method_getImplementation(cm) : NULL];
        }
    }

    int total = objc_getClassList(NULL, 0);
    if (total > 0) {
        Class *all = (Class *)malloc(sizeof(Class) * (size_t)total);
        if (all != NULL) {
            total = objc_getClassList(all, total);
            int shown = 0;
            NSMutableString *ob = [NSMutableString string];
            for (int i = 0; i < total && shown < 80; i++) {
                const char *nm = class_getName(all[i]);
                if (nm != NULL && strncmp(nm, "_0x", 3) == 0) {
                    [ob appendFormat:@" %s\n", nm];
                    shown++;
                }
            }
            [s appendFormat:@"classes_total=%d obfuscated=%d\n", total, shown];
            [s appendString:ob];
            free(all);
        }
    }
    [s appendFormat:@"has_E4C8719B=%d\n", NSClassFromString(@"_0xE4C8719B") != nil ? 1 : 0];

    [s appendString:@"callsites:\n"];
    int used[DX_RET_MAX];
    memset(used, 0, sizeof(used));
    for (int k = 0; k < 16; k++) {
        int best = -1;
        for (int i = 0; i < g_ret_n; i++) {
            if (used[i]) continue;
            if (best < 0 || g_ret_counts[i] > g_ret_counts[best]) best = i;
        }
        if (best < 0) break;
        used[best] = 1;
        long bl = (long)(g_ret_addrs[best] - g_base) - 4;
        [s appendFormat:@" cs bl=0x%lx cnt=%d\n", (unsigned long)bl, g_ret_counts[best]];
    }

    uint32_t ic = _dyld_image_count();
    [s appendFormat:@"images=%u\n", ic];
    int img_shown = 0;
    for (uint32_t i = 0; i < ic && img_shown < 12; i++) {
        const char *nm = _dyld_get_image_name(i);
        if (nm == NULL) continue;
        if (strstr(nm, "aqaw.dylib") || strstr(nm, "work 2.dylib") ||
            strstr(nm, "work.dylib") || strstr(nm, "ellekit") ||
            strstr(nm, "Substitute") || strstr(nm, "TrollStore") ||
            strstr(nm, "Dopamine") || strstr(nm, "palera1n") || strstr(nm, "libhooker")) {
            [s appendFormat:@" img[%u]=%s\n", i, nm];
            img_shown++;
        }
    }
    [s appendFormat:@"hits site=%d fixed=%d other=%d\n", g_hit_site, g_hit_fixed, g_hit_other];
    [s appendString:@"== end ==\n"];
    return s;
}

static void dx_publish(BOOL copy_now) {
    @autoreleasepool {
        g_diag = dx_build();
        if (copy_now) dx_copy(g_diag);
        NSLog(@"[work] %@", g_diag);
    }
}

static void dx_show_alert(void) {
    static int tries = 0;
    if (tries >= 80) return;
    tries++;
    UIWindow *win = dx_key_window();
    UIViewController *root = win.rootViewController;
    if (root == nil) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            dx_show_alert();
        });
        return;
    }
    UIViewController *top = dx_top_vc(root);
    if (top == nil || top.presentedViewController != nil) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            dx_show_alert();
        });
        return;
    }
    UIAlertController *ac = [UIAlertController alertControllerWithTitle:@"诊断信息"
                                                               message:@"已自动写入剪贴板。输入任意卡密并提交后，等 5 秒再粘贴回传。"
                                                        preferredStyle:UIAlertControllerStyleAlert];
    [ac addAction:[UIAlertAction actionWithTitle:@"复制全部" style:UIAlertActionStyleDefault
                                          handler:^(UIAlertAction *action) {
        dx_publish(YES);
    }]];
    [ac addAction:[UIAlertAction actionWithTitle:@"关闭" style:UIAlertActionStyleCancel handler:nil]];
    [top presentViewController:ac animated:YES completion:nil];
}

static void dx_schedule_alert(void) {
    if (g_alert_scheduled) return;
    g_alert_scheduled = YES;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.5 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        dx_show_alert();
    });
}

static void dx_schedule_refresh(int step) {
    if (step >= 90) return;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2.0 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        UIPasteboard *pb = [UIPasteboard generalPasteboard];
        BOOL ours = (pb != nil && pb.changeCount == g_pb_change);
        dx_publish(ours);
        dx_schedule_refresh(step + 1);
    });
}

static BOOL vx_image_signature(uintptr_t base) {
    struct mach_header_64 mh;
    if (!dx_read(&mh, base, sizeof(mh))) return NO;
    if (mh.magic != MH_MAGIC_64) return NO;
    uint32_t cw = 0;
    if (!dx_read(&cw, base + 0x730338u, 4)) return NO;
    if ((cw & 0xFC000000u) != 0x94000000u) return NO;
    int32_t imm26 = (int32_t)(cw & 0x03FFFFFFu);
    if (imm26 & 0x02000000) imm26 |= ~0x03FFFFFF;
    uintptr_t target = (base + 0x730338u) + ((intptr_t)imm26 << 2);
    if (target != base + 0x1036F28u) return NO;
    uint32_t sw[2] = {0, 0};
    if (!dx_read(sw, target, 8)) return NO;
    if ((sw[0] & 0x9F000000u) != 0x90000000u) return NO;
    if ((sw[1] & 0xFFC00000u) != 0xF9400000u) return NO;
    return YES;
}

static uintptr_t vx_scan_images(void) {
    uint32_t n = _dyld_image_count();
    uintptr_t pick = 0;
    g_scan_count = 0;
    g_scan_path[0] = 0;
    for (uint32_t i = 0; i < n; i++) {
        const struct mach_header *h = _dyld_get_image_header(i);
        if (h == NULL) continue;
        uintptr_t b = (uintptr_t)h;
        if (!vx_image_signature(b)) continue;
        g_scan_count++;
        if (pick == 0) {
            pick = b;
            const char *nm = _dyld_get_image_name(i);
            if (nm != NULL) strncpy(g_scan_path, nm, sizeof(g_scan_path) - 1);
        }
    }
    return pick;
}

static uintptr_t vx_find_base(Class cls) {
    if (cls == NULL) return 0;
    Dl_info info;
    if (dladdr((__bridge void *)cls, &info) != 0 && info.dli_fbase != NULL) {
        return (uintptr_t)info.dli_fbase;
    }
    const char *want = class_getImageName(cls);
    if (want == NULL) return 0;
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const char *nm = _dyld_get_image_name(i);
        if (nm != NULL && strcmp(nm, want) == 0) {
            const struct mach_header *h = _dyld_get_image_header(i);
            if (h != NULL) return (uintptr_t)h;
        }
    }
    return 0;
}

static BOOL vx_hook_compare(uintptr_t base) {
    uintptr_t stub = base + 0x1036F28u;
    uint32_t w[4] = {0, 0, 0, 0};
    if (!dx_read(w, stub, sizeof(w))) return NO;
    memcpy(g_stub_words, w, sizeof(w));

    uint32_t adrp = w[0];
    uint32_t ldr = w[1];
    if ((adrp & 0x9F000000u) != 0x90000000u) return NO;
    uint32_t rd = adrp & 0x1Fu;
    uint32_t rn = (ldr >> 5) & 0x1Fu;
    uint32_t rt = ldr & 0x1Fu;
    if ((ldr & 0xFFC00000u) != 0xF9400000u || rn != rd || rt != rd) return NO;

    int64_t imm = (int64_t)((adrp >> 5) & 0x7FFFFu) << 2;
    imm |= (adrp >> 29) & 0x3u;
    if (imm & (1LL << 20)) imm |= ~((1LL << 21) - 1);
    uintptr_t page = (stub & ~0xFFFULL) + ((uintptr_t)imm << 12);
    uintptr_t slot = page + ((uintptr_t)((ldr >> 10) & 0xFFFu) * 8u);

    // 少数 stub 会多一条 add x16, x16, #imm；兼容它。
    int br_index = 2;
    if ((w[2] & 0xFF800000u) == 0x91000000u) {
        uint32_t arn = (w[2] >> 5) & 0x1Fu;
        uint32_t ard = w[2] & 0x1Fu;
        if (arn == rd && ard == rd) {
            uint32_t sh = (w[2] >> 22) & 1u;
            uint32_t imm12 = (w[2] >> 10) & 0xFFFu;
            slot += ((uintptr_t)imm12) << (sh ? 12u : 0u);
            br_index = 3;
        }
    }
    uint32_t br = w[br_index];
    if ((br & 0xFFFFFC1Fu) != 0xD61F0000u) return NO;
    if (((br >> 5) & 0x1Fu) != rd) return NO;

    g_got = slot;
    g_decode_ok = YES;

    // 运行时解析 Load Command，确认 GOT 槽所在段；只拒绝 __TEXT。
    dx_region rg;
    memset(&rg, 0, sizeof(rg));
    BOOL located = dx_locate(base, slot, &rg);
    if (located) {
        strncpy(g_got_seg, rg.seg, sizeof(g_got_seg) - 1);
        strncpy(g_got_sect, rg.sect, sizeof(g_got_sect) - 1);
    }
    if (located && strcmp(rg.seg, "__TEXT") == 0) {
        g_got_in_text = YES;
        return NO;
    }
    if (!located) return NO;

    long ps = sysconf(_SC_PAGESIZE);
    if (ps <= 0) ps = 0x4000;
    uintptr_t gpage = slot & ~((uintptr_t)ps - 1u);
    if (mprotect((void *)gpage, (size_t)ps, PROT_READ | PROT_WRITE) != 0) {
        int e1 = errno;
        kern_return_t kr = vm_protect(mach_task_self(), (vm_address_t)gpage,
                                      (vm_size_t)ps, FALSE,
                                      VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
        if (kr != KERN_SUCCESS) {
            g_mprotect_errno = e1;
            return NO;
        }
    }
    g_mprotect_errno = 0;

    void **slotp = (void **)slot;
    g_orig_compare = (int (*)(const void *, const void *, uintptr_t))*slotp;
    dx_slot_symbol(base, slot, g_orig_sym, sizeof(g_orig_sym));
    Dl_info oi;
    if (g_orig_compare != NULL && dladdr((void *)g_orig_compare, &oi) != 0) {
        if (g_orig_sym[0] == 0 && oi.dli_sname != NULL) {
            strncpy(g_orig_sym, oi.dli_sname, sizeof(g_orig_sym) - 1);
        }
        if (oi.dli_fname != NULL) strncpy(g_orig_image, oi.dli_fname, sizeof(g_orig_image) - 1);
    }
    *slotp = (void *)&vx_compare;
    g_hook_ok = (*slotp == (void *)&vx_compare);
    return g_hook_ok;
}

static void vx_install(uintptr_t base) {
    g_base = base;
    g_fixed = base + 0x160D60Au;
    g_site = base + 0x73033Cu;
    dx_publish(YES);       // 写 GOT 之前先落一次剪贴板
    vx_hook_compare(base);
    dx_publish(YES);       // 写完之后再落一次，带上 hook 结果
    g_done = YES;
}

static void vx_retry(void) {
    static int tries = 0;
    if (g_done) return;
    if (++tries > 80) {
        g_diag = @"== work diagnostics v2 ==\ntarget image not found after 80 tries\n";
        dx_copy(g_diag);
        dx_schedule_alert();
        return;
    }

    Class cls = NSClassFromString(@"_0xA7F3B2E9");
    uintptr_t base = vx_find_base(cls);
    uintptr_t scan = vx_scan_images();
    if (scan != 0) base = scan;
    if (base == 0) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.25 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            vx_retry();
        });
        return;
    }

    if (cls != NULL) {
        const char *ci = class_getImageName(cls);
        if (ci != NULL) strncpy(g_class_image, ci, sizeof(g_class_image) - 1);
    }
    vx_install(base);
    dx_schedule_alert();
    dx_schedule_refresh(0);
}

__attribute__((constructor))
static void work_init(void) {
    @autoreleasepool {
        Class cls = NSClassFromString(@"_0xA7F3B2E9");
        uintptr_t base = vx_find_base(cls);
        uintptr_t scan = vx_scan_images();
        if (scan != 0) base = scan;
        if (base != 0) {
            if (cls != NULL) {
                const char *ci = class_getImageName(cls);
                if (ci != NULL) strncpy(g_class_image, ci, sizeof(g_class_image) - 1);
            }
            vx_install(base);
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            @autoreleasepool {
                if (!g_done) {
                    vx_retry();
                } else {
                    dx_schedule_alert();
                    dx_schedule_refresh(0);
                }
            }
        });
    }
}
