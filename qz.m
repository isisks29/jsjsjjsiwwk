// ===== qz.m  v53  (2026-12-13)  ARC 修好的 ivar 转储 =====
// 作用：kuni —— 一次跑完：
//   1) 取 TBManager.specs
//   2) 造 TBPopup（5 页面板）放进 2100 层窗口
//   3) rebuildPage / applyTabSelection
//   4) 自动依次点 5 个标签页，每页都把控件抓下来
//   5) 尝试建立悬浮球（TBManager basket）
// 首行日志应为：QZ53 ctor
// ===================================

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <dispatch/dispatch.h>

static NSMutableString *gLog = nil;
static UIWindow *gPanelWin = nil;
static NSMutableArray *gButtons = nil;

static void QZAdd(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    if (!gLog) gLog = [NSMutableString new];
    if (gLog.length < 200000) { [gLog appendString:s]; [gLog appendString:@"\n"]; }
}

static void QZClip(void) {
    @try { [UIPasteboard generalPasteboard].string = gLog; } @catch (NSException *e) { }
}

static BOOL z_isFeatureEnabled(id self, SEL _cmd, NSString *key) {
    if (gLog.length < 40000) QZAdd(@"[FEATURE] %@ -> YES", key);
    return YES;
}

@interface NSObject (QZTBPopupInit)
- (instancetype)initWithFrame:(CGRect)frame specs:(id)specs;
@end

// 递归抓控件
static void QZDumpCtl(UIView *v, int d, NSMutableString *out) {
    if (!v || d > 8) return;
    NSMutableString *pad = [NSMutableString string];
    for (int i = 0; i < d; i++) [pad appendString:@" "];
    NSString *extra = @"";
    if ([v isKindOfClass:[UIButton class]]) {
        UIButton *b = (UIButton *)v;
        extra = [NSString stringWithFormat:@"  [btn] %@", [b titleForState:UIControlStateNormal] ?: @"?"];
        [gButtons addObject:b];
    } else if ([v isKindOfClass:[UISwitch class]]) {
        extra = [NSString stringWithFormat:@"  [sw] %d", (int)((UISwitch *)v).isOn];
    } else if ([v isKindOfClass:[UISlider class]]) {
        UISlider *s = (UISlider *)v;
        extra = [NSString stringWithFormat:@"  [slider] %.2f (%.1f~%.1f)", s.value, s.minimumValue, s.maximumValue];
    } else if ([v isKindOfClass:[UILabel class]]) {
        NSString *t = ((UILabel *)v).text;
        if (t.length) extra = [NSString stringWithFormat:@"  [txt] %@", t];
    } else if ([v isKindOfClass:[UITextField class]]) {
        extra = [NSString stringWithFormat:@"  [tf] %@", ((UITextField *)v).text ?: @""];
    }
    [out appendFormat:@"%@%@%@\n", pad, NSStringFromClass([v class]), extra];
    for (UIView *c in v.subviews) QZDumpCtl(c, d + 1, out);
}

// 把对象的 ivar 全打出来（名字/类型/值）
static void QZDumpIvars(id obj, const char *tag) {
    if (!obj) return;
    Class c = object_getClass(obj);
    unsigned int n = 0;
    Ivar *ivars = class_copyIvarList(c, &n);
    QZAdd(@"--- ivars of %@ (%u) ---", NSStringFromClass(c), n);
    for (unsigned int i = 0; i < n; i++) {
        const char *nm = ivar_getName(ivars[i]);
        const char *tp = ivar_getTypeEncoding(ivars[i]);
        ptrdiff_t off = ivar_getOffset(ivars[i]);
        NSString *val = @"";
        @try {
            if (tp && tp[0] == '@') {
                void *raw = *(void **)((char *)(__bridge void *)obj + off);
                id v = (__bridge id)raw;
                val = v ? [NSString stringWithFormat:@"= %@ (%@)", [v description], NSStringFromClass([v class])] : @"= nil";
            } else if (tp) {
                val = [NSString stringWithFormat:@"= raw(%s)", tp];
            }
        } @catch (NSException *e) { val = @"= ?"; }
        QZAdd(@"  %s : %s %@", nm ?: "?", tp ?: "?", val);
    }
    free(ivars);
}

static void QZHarvest(NSString *tag) {
    @autoreleasepool {
        gButtons = [NSMutableArray array];
        NSMutableString *out = [NSMutableString stringWithFormat:@"=== %@ ===", tag];
        for (UIView *v in gPanelWin.subviews) QZDumpCtl(v, 0, out);
        QZAdd(@"%@", out);
    }
}

static void QZRun(void) {
    @autoreleasepool {
        Class TBM = NSClassFromString(@"TBManager");
        Class TBP = NSClassFromString(@"TBPopup");
        QZAdd(@"=== TBManager=%@ TBPopup=%@ ===", TBM ? @"y" : @"n", TBP ? @"y" : @"n");
        if (!TBM || !TBP) { QZClip(); return; }

        id specs = nil;
        @try { specs = [TBM performSelector:@selector(specs)]; } @catch (NSException *e) { QZAdd(@"specs err %@", e); }
        QZAdd(@"specs=%@ count=%lu", specs ? NSStringFromClass([specs class]) : @"nil",
              (unsigned long)[(NSArray *)specs count]);
        if ([specs isKindOfClass:[NSArray class]]) {
            NSArray *a = (NSArray *)specs;
            for (NSUInteger i = 0; i < a.count; i++)
                QZAdd(@"  spec[%lu] %@ => %@", (unsigned long)i,
                      NSStringFromClass([a[i] class]), [a[i] description]);
        }

        @try { QZAdd(@"groupNames=%@", [TBP performSelector:@selector(groupNames)]); } @catch (NSException *e) {}
        @try { QZAdd(@"groupKeys=%@", [TBP performSelector:@selector(groupKeys)]); } @catch (NSException *e) {}

        UIWindow *w = [[UIWindow alloc] initWithFrame:CGRectMake(0, 0, 1080, 810)];
        w.windowLevel = 2100;
        w.backgroundColor = [UIColor clearColor];   // 透明，不再盖黑
        w.hidden = NO;
        gPanelWin = w;

        id popup = nil;
        @try { popup = [[TBP alloc] initWithFrame:CGRectMake(20, 20, 1040, 740) specs:specs]; }
        @catch (NSException *e) { QZAdd(@"init 异常 %@", e); }
        QZAdd(@"popup=%@", popup ? NSStringFromClass([popup class]) : @"nil");
        if (![popup isKindOfClass:[UIView class]]) { QZClip(); return; }
        [w addSubview:(UIView *)popup];
        QZDumpIvars(popup, "after init");

        @try {
            if ([popup respondsToSelector:@selector(rebuildPage)]) {
                QZAdd(@"→ rebuildPage");
                [(id)popup performSelector:@selector(rebuildPage)];
            }
            if ([popup respondsToSelector:@selector(applyTabSelection)]) {
                QZAdd(@"→ applyTabSelection");
                [(id)popup performSelector:@selector(applyTabSelection)];
            }
        } @catch (NSException *e) { QZAdd(@"rebuild 异常 %@", e); }

        [w layoutIfNeeded];
        [(UIView *)popup layoutIfNeeded];
        QZAdd(@"popup 子视图数=%lu", (unsigned long)((UIView *)popup).subviews.count);
        QZDumpIvars(popup, "after rebuild");
        QZHarvest(@"init 后立即");

        // 自动点每个标签页
        NSArray *names = nil;
        @try { names = [TBP performSelector:@selector(groupNames)]; } @catch (NSException *e) {}
        NSUInteger tabs = [names isKindOfClass:[NSArray class]] ? [names count] : 5;

        for (NSUInteger i = 1; i < tabs; i++) {
            NSMutableArray *cands = [NSMutableArray array];
            for (UIButton *b in gButtons) {
                NSString *t = [b titleForState:UIControlStateNormal];
                if (t.length && t.length < 12) [cands addObject:b];
            }
            if (i < cands.count) {
                UIButton *b = cands[i];
                QZAdd(@"→ 点标签 %lu: %@", (unsigned long)i, [b titleForState:UIControlStateNormal]);
                @try { [b sendActionsForControlEvents:UIControlEventTouchUpInside]; }
                @catch (NSException *e) { QZAdd(@"点按异常 %@", e); }
                QZHarvest([NSString stringWithFormat:@"page%lu", (unsigned long)i]);
            }
        }

        // 试图把悬浮球也建出来
        @try {
            id mgr = [[TBM alloc] init];
            QZAdd(@"TBManager 实例 %p", mgr);
            if ([mgr respondsToSelector:@selector(bootstrap)]) {
                QZAdd(@"→ TBManager bootstrap");
                [(id)mgr performSelector:@selector(bootstrap)];
            }
            SEL bsel = NSSelectorFromString(@"basket");
            if ([mgr respondsToSelector:bsel]) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Warc-performSelector-leaks"
                id basket = [(id)mgr performSelector:bsel];
#pragma clang diagnostic pop
                QZAdd(@"basket=%@", basket ? NSStringFromClass([basket class]) : @"nil");
                if ([basket isKindOfClass:[UIView class]]) {
                    UIView *bv = (UIView *)basket;
                    bv.hidden = NO;
                    bv.alpha = 1.0;
                    if (bv.superview == nil && gPanelWin) [gPanelWin addSubview:bv];
                }
            }
        } @catch (NSException *e) { QZAdd(@"TBManager 异常 %@", e); }

        QZHarvest(@"最后");
        QZClip();

        // 再等 1.5 秒，让 UIKit 完成布局/绘制后重新抓一次
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            @autoreleasepool {
                [(UIView *)popup layoutIfNeeded];
                QZAdd(@"延迟后 popup 子视图数=%lu",
                      (unsigned long)((UIView *)popup).subviews.count);
                QZHarvest(@"1.5s 后");
                QZClip();
            }
        });
    }
}

__attribute__((constructor))
static void QZInit(void) {
    @autoreleasepool {
        QZAdd(@"QZ53 ctor");
        Class ac = NSClassFromString(@"AuthCore");
        if (ac) {
            Method m = class_getClassMethod(ac, @selector(isFeatureEnabled:));
            if (m) { method_setImplementation(m, (IMP)z_isFeatureEnabled); QZAdd(@"AuthCore 已接管"); }
        }
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(10 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{ QZRun(); });
    }
}
