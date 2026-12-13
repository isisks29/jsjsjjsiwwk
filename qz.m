// ===== qz.m  v76  (2026-12-13) =====
// kuni：面板可用 + 可关闭 + 悬浮球入口；日志只留关键行
//   1) 面板按窗口显示（keyWindow 挂载），2600 层触摸窗口转发点击
//   2) 点「✕」= 隐藏面板；左上角出现一个小球「A」，点球 = 显示/隐藏面板
//   3) 日志只输出 [tap]/[tab]/[drag] 和外挂自己的设置键（JH./Beauty./TB./RF./NCG）
// 首行日志应为：QZ76 ctor
// ===================================

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <dispatch/dispatch.h>

static NSMutableString *gLog = nil;
static UIView *gRoot = nil;
static UIView *gOverlay = nil;
static UIWindow *gPanelWin = nil;
static UIWindow *gTouchWin = nil;
static UIWindow *gBallWin = nil;
static UISlider *gDragSlider = nil;
static id gPopup = nil;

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

static BOOL z_isFeatureEnabled(id self, SEL _cmd, uint32_t fid) { return YES; }

// 只记外挂自己的设置键，游戏那一堆全部丢掉
static BOOL QZWantKey(NSString *k) {
    if (!k) return NO;
    for (NSString *p in @[@"JH.", @"Beauty.", @"TB.", @"RF.", @"NCG", @"Kuni", @"kuni"])
        if ([k hasPrefix:p]) return YES;
    return NO;
}
static IMP o_setObj;
static void z_setObj(id self, SEL _cmd, id v, NSString *k) {
    if (QZWantKey(k)) QZAdd(@"[SET] %@ = %@", k, v);
    ((void (*)(id, SEL, id, NSString *))o_setObj)(self, _cmd, v, k);
}

@interface NSObject (QZTB)
- (instancetype)initWithFrame:(CGRect)frame specs:(id)specs;
@end

@interface QZHitView : UIView
@property (nonatomic) CGRect liveRect;
@end
@implementation QZHitView
- (BOOL)pointInside:(CGPoint)point withEvent:(UIEvent *)event {
    CGRect r = self.liveRect;
    return point.x >= r.origin.x && point.x <= r.origin.x + r.size.width &&
           point.y >= r.origin.y && point.y <= r.origin.y + r.size.height;
}
@end

// ---------- 显示/隐藏 ----------
static void QZSetVisible(BOOL on) {
    if (gPanelWin) {
        gPanelWin.hidden = !on;
        gPanelWin.frame = on ? CGRectMake(20, 50, 1040, 720)
                             : CGRectMake(-3000, 50, 1040, 720);   // 移出屏幕，彻底不吃触摸
    }
    if (gTouchWin) gTouchWin.hidden = !on;   // 触摸窗口整个关掉，游戏恢复可点
    if (gOverlay)  gOverlay.hidden = !on;
    QZAdd(@"[UI] 面板 %@", on ? @"显示" : @"隐藏");
}

static UIControl *QZControlAt(CGPoint pInRoot) {
    if (!gRoot) return nil;
    UIView *hit = [gRoot hitTest:pInRoot withEvent:nil];
    UIView *cur = hit;
    while (cur && cur != gRoot) {
        if ([cur isKindOfClass:[UIControl class]]) return (UIControl *)cur;
        cur = cur.superview;
    }
    return nil;
}

@interface QZBridge : NSObject
@end
@implementation QZBridge
- (void)onTap:(UITapGestureRecognizer *)g {
    CGPoint p = [g locationInView:gRoot];
    UIControl *c = QZControlAt(p);
    if (!c) {
        NSArray *rail = nil;
        @try { rail = [gPopup valueForKey:@"railBtns"]; } @catch (NSException *e) {}
        for (UIView *b in rail) {
            CGRect r = [b convertRect:b.bounds toView:gRoot];
            if (p.x >= r.origin.x && p.x <= r.origin.x + r.size.width &&
                p.y >= r.origin.y && p.y <= r.origin.y + r.size.height) {
                @try {
                    [(id)gPopup performSelector:@selector(onTabTap:) withObject:b];
                    [(id)gPopup performSelector:@selector(rebuildPage)];
                } @catch (NSException *e) {}
                QZAdd(@"[tab] %lu", (unsigned long)[rail indexOfObject:b]);
                return;
            }
        }
        return;
    }
    if ([c isKindOfClass:[UISwitch class]]) {
        UISwitch *sw = (UISwitch *)c;
        sw.on = !sw.isOn;
        [sw sendActionsForControlEvents:UIControlEventValueChanged];
        QZAdd(@"[tap] 开关 -> %d", (int)sw.isOn);
    } else if ([c isKindOfClass:[UIButton class]]) {
        NSString *t = [(UIButton *)c titleForState:UIControlStateNormal];
        if ([t isEqualToString:@"✕"]) { QZSetVisible(NO); return; }
        [(UIButton *)c sendActionsForControlEvents:UIControlEventTouchUpInside];
        QZAdd(@"[tap] %@", t ?: @"按钮");
    } else if ([c isKindOfClass:[UISlider class]]) {
        UISlider *sl = (UISlider *)c;
        sl.value = sl.minimumValue + (sl.maximumValue - sl.minimumValue) * 0.5;
        [sl sendActionsForControlEvents:UIControlEventValueChanged];
        QZAdd(@"[tap] 滑条 %.1f", sl.value);
    }
}
- (void)onPan:(UIPanGestureRecognizer *)g {
    CGPoint p = [g locationInView:gRoot];
    if (g.state == UIGestureRecognizerStateBegan) {
        UIControl *c = QZControlAt(p);
        gDragSlider = [c isKindOfClass:[UISlider class]] ? (UISlider *)c : nil;
        if (!gDragSlider) QZAdd(@"[drag] 未落在滑条上");
    }
    if (gDragSlider) {
        CGPoint q = [g locationInView:gDragSlider];
        CGFloat w = gDragSlider.bounds.size.width;
        if (w > 1) {
            CGFloat r = MAX(0, MIN(1, q.x / w));
            gDragSlider.value = gDragSlider.minimumValue +
                (gDragSlider.maximumValue - gDragSlider.minimumValue) * r;
            [gDragSlider sendActionsForControlEvents:UIControlEventValueChanged];
        }
    }
    if (g.state == UIGestureRecognizerStateEnded || g.state == UIGestureRecognizerStateCancelled)
        gDragSlider = nil;
}
@end

@interface QZBall : NSObject
@end
@implementation QZBall
- (void)ballTapped {
    BOOL show = (gPanelWin == nil) ? YES : gPanelWin.hidden;
    QZSetVisible(show);
}
- (void)onPan:(UIPanGestureRecognizer *)g {
    UIView *v = g.view;
    CGPoint t = [g translationInView:v.superview];
    v.center = CGPointMake(v.center.x + t.x, v.center.y + t.y);
    [g setTranslation:CGPointMake(0, 0) inView:v.superview];
}
@end

static QZBridge *gBridge = nil;
static QZBall *gBall = nil;

#define QZ_TAG 0x515A

static NSArray *QZFilterWindows(NSArray *arr) {
    if (![arr isKindOfClass:[NSArray class]]) return arr;
    NSMutableArray *out = [NSMutableArray arrayWithCapacity:arr.count];
    for (id w in arr) {
        if ([w isKindOfClass:[UIView class]] && ((UIView *)w).tag == QZ_TAG) continue;
        [out addObject:w];
    }
    return out;
}

static IMP o_appWindows, o_sceneWindows;
static NSArray *z_appWindows(id self, SEL _cmd) {
    NSArray *r = ((NSArray *(*)(id, SEL))o_appWindows)(self, _cmd);
    return QZFilterWindows(r);
}
static NSArray *z_sceneWindows(id self, SEL _cmd) {
    NSArray *r = ((NSArray *(*)(id, SEL))o_sceneWindows)(self, _cmd);
    return QZFilterWindows(r);
}

static UIWindow *QZKeyWin(void) {
    UIApplication *app = [UIApplication sharedApplication];
    for (UIWindow *w in app.windows) if (w.isKeyWindow) return w;
    return app.windows.firstObject;
}

// 左上角小球「A」
static void QZMakeBall(UIWindowScene *scene) {
    if (gBallWin) return;
    gBallWin = [[UIWindow alloc] initWithFrame:CGRectMake(8, 90, 60, 60)];
    gBallWin.tag = QZ_TAG;
    gBallWin.windowLevel = 2601;
    gBallWin.backgroundColor = [UIColor clearColor];
    if (@available(iOS 13.0, *)) { if (scene) gBallWin.windowScene = scene; }
    UIViewController *vc = [UIViewController new];
    UIButton *b = [UIButton buttonWithType:UIButtonTypeCustom];
    b.frame = CGRectMake(0, 0, 60, 60);
    b.backgroundColor = [UIColor colorWithRed:0.1 green:0.55 blue:0.95 alpha:0.95];
    b.layer.cornerRadius = 30;
    [b setTitle:@"A" forState:UIControlStateNormal];
    b.titleLabel.font = [UIFont boldSystemFontOfSize:28];
    gBall = [QZBall new];
    [b addTarget:gBall action:@selector(ballTapped) forControlEvents:UIControlEventTouchUpInside];
    [b addGestureRecognizer:[[UIPanGestureRecognizer alloc] initWithTarget:gBall action:@selector(onPan:)]];
    vc.view = b;
    gBallWin.rootViewController = vc;
    gBallWin.hidden = NO;
    QZAdd(@"[UI] 悬浮球已创建");
}

static void QZRun(void) {
    @autoreleasepool {
        Class TBM = NSClassFromString(@"TBManager");
        Class TBP = NSClassFromString(@"TBPopup");
        if (!TBM || !TBP) { QZAdd(@"类缺失"); return; }

        id specs = nil;
        @try { specs = [TBM performSelector:@selector(specs)]; } @catch (NSException *e) {}
        id popup = [[TBP alloc] initWithFrame:CGRectMake(20, 50, 1040, 720) specs:specs];
        if (![popup isKindOfClass:[UIView class]]) { QZAdd(@"popup nil"); return; }
        gPopup = popup;

        UIView *pv = (UIView *)popup;
        UIView *root = nil;
        @try { root = [popup valueForKey:@"contentRoot"]; } @catch (NSException *e) {}
        if (!root) { QZAdd(@"contentRoot nil"); return; }
        gRoot = root;
        root.frame = pv.bounds;
        [pv addSubview:root];

        @try { [popup setValue:@2 forKey:@"curPage"]; } @catch (NSException *e) {}
        @try { [(id)popup performSelector:@selector(rebuildPage)]; } @catch (NSException *e) {}
        @try { [(id)popup performSelector:@selector(applyTabSelection)]; } @catch (NSException *e) {}

        root.hidden = NO; root.alpha = 1.0;
        root.backgroundColor = [UIColor colorWithWhite:0.08 alpha:0.94];
        for (NSString *k in @[@"fxView", @"secureCanvas"]) {
            @try { UIView *d = [popup valueForKey:k]; if ([d isKindOfClass:[UIView class]]) d.userInteractionEnabled = NO; }
            @catch (NSException *e) {}
        }

        UIWindowScene *scene = nil;
        UIWindow *kw = QZKeyWin();
        if (@available(iOS 13.0, *)) { if (kw) scene = kw.windowScene; }

        if ([popup isKindOfClass:[UIWindow class]]) {
            UIWindow *pw = (UIWindow *)popup;
            pw.frame = CGRectMake(20, 50, 1040, 720);
            pw.tag = QZ_TAG;
            pw.windowLevel = 2100;
            if (@available(iOS 13.0, *)) { if (scene) pw.windowScene = scene; }
            pw.hidden = NO;
            pv.alpha = 1.0;
            gPanelWin = pw;
            if (kw && pw.superview == nil) [kw addSubview:pw];
        }

        // 触摸转发窗口（只覆盖面板区域）
        QZHitView *hv = [[QZHitView alloc] initWithFrame:CGRectMake(0, 0, 1080, 810)];
        hv.liveRect = CGRectMake(20, 50, 1040, 720);
        hv.backgroundColor = [UIColor clearColor];
        gOverlay = hv;

        gBridge = [QZBridge new];
        [hv addGestureRecognizer:[[UITapGestureRecognizer alloc] initWithTarget:gBridge action:@selector(onTap:)]];
        [hv addGestureRecognizer:[[UIPanGestureRecognizer alloc] initWithTarget:gBridge action:@selector(onPan:)]];

        if (!gTouchWin) {
            gTouchWin = [[UIWindow alloc] initWithFrame:CGRectMake(0, 0, 1080, 810)];
            gTouchWin.tag = QZ_TAG;
            gTouchWin.windowLevel = 2600;
            gTouchWin.backgroundColor = [UIColor clearColor];
            if (@available(iOS 13.0, *)) { if (scene) gTouchWin.windowScene = scene; }
            UIViewController *vc = [UIViewController new];
            vc.view = hv;
            gTouchWin.rootViewController = vc;
            gTouchWin.hidden = NO;
        }

        // ★ 过检测：外挂自己有一套 applyBypass，这里全部启用
        @try {
            id mgr = [NSClassFromString(@"TBManager") new];
            if ([mgr respondsToSelector:@selector(applyBypassAll)]) {
                [mgr performSelector:@selector(applyBypassAll)];
                QZAdd(@"[BYPASS] TBManager applyBypassAll 已调用");
            }
        } @catch (NSException *e) { QZAdd(@"[BYPASS] manager 异常 %@", e); }
        @try {
            if ([popup respondsToSelector:@selector(applyBypass:)]) {
                NSMethodSignature *sg = [popup methodSignatureForSelector:@selector(applyBypass:)];
                NSInvocation *iv = [NSInvocation invocationWithMethodSignature:sg];
                [iv setTarget:popup]; [iv setSelector:@selector(applyBypass:)];
                BOOL yes = YES;
                [iv setArgument:&yes atIndex:2];
                [iv invoke];
                QZAdd(@"[BYPASS] TBPopup applyBypass:YES 已调用");
            }
        } @catch (NSException *e) { QZAdd(@"[BYPASS] popup 异常 %@", e); }

        QZMakeBall(scene);
        QZAdd(@"QZ76 就绪");
    }
}

__attribute__((constructor))
static void QZInit(void) {
    @autoreleasepool {
        QZAdd(@"QZ76 ctor");

        // ★ 关键：kuni 里有两个字符串 —— MenuUnlockExpireTS / LicenseChange
        //    前者是"菜单解锁到期时间戳"。写一个很远的将来，让它的授权判定直接通过。
        NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
        double far = 4102444800.0;              // 2100-01-01
        [ud setObject:@(far) forKey:@"MenuUnlockExpireTS"];
        [ud setObject:@(far * 1000.0) forKey:@"MenuUnlockExpireTS_ms"];
        [ud setDouble:far forKey:@"MenuUnlockExpireTS"];
        [ud setBool:YES forKey:@"MenuUnlocked"];
        [ud synchronize];
        QZAdd(@"[LIC] MenuUnlockExpireTS -> %.0f", far);
        // 让游戏枚举窗口时看不到我们的窗口
        {
            Method m1 = class_getInstanceMethod([UIApplication class], @selector(windows));
            if (m1) { o_appWindows = method_getImplementation(m1);
                      method_setImplementation(m1, (IMP)z_appWindows); }
            Class WS = NSClassFromString(@"UIWindowScene");
            Method m2 = class_getInstanceMethod(WS, @selector(windows));
            if (m2) { o_sceneWindows = method_getImplementation(m2);
                      method_setImplementation(m2, (IMP)z_sceneWindows); }
        }
        Class UD = [NSUserDefaults class];
        Method mSet = class_getInstanceMethod(UD, @selector(setObject:forKey:));
        if (mSet) { o_setObj = method_getImplementation(mSet);
                    method_setImplementation(mSet, (IMP)z_setObj); }
        Class ac = NSClassFromString(@"AuthCore");
        if (ac) {
            Method m = class_getClassMethod(ac, @selector(isFeatureEnabled:));
            if (m) method_setImplementation(m, (IMP)z_isFeatureEnabled);
        }
        // 广播授权变化通知，让它自己重算状态
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            @try {
                [[NSNotificationCenter defaultCenter] postNotificationName:@"LicenseChange" object:nil];
                QZAdd(@"[LIC] 已广播 LicenseChange");
            } @catch (NSException *e) {}
        });

        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(10 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{ QZRun(); });
    }
}
