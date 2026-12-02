// BBUnlock.m — 不背单词 (cn.com.langeasy.LangEasyLexis) 会员解锁 + 检测对抗
// 纯 ObjC runtime 实现：不依赖 CydiaSubstrate / ElleKit，
// 因此可 dylib 注入 ipa，在无越狱设备（TrollStore / 自签名）里正常加载。
//
// 三块功能：
//   1. 权益归一：所有 BBPrivilege 归一为「已授予 2099-12-31」
//   2. VIP 判定：BBPrivilegesManager 的类方法恒真
//   3. 检测对抗：越狱/盗版/完整性判定恒否 + 请求参数与请求头清洗
//
// v1.2 新增第 3 块。检测源实测存在于：
//   BaseSecurityDetector(+detectJailBreakBy*Existed +checkDebugger -isPirated)
//   UMUtils(+isDeviceJailBreak +deviceJailBreakString +isAppPirate +appPirateString)
//   UMCrashUtils(+getDeviceJailBreakString)  MobClick(+isPirated)
// 上报通道：CoolHttpRequest(-baseParameters / -requestHeaderFieldValueDictionary)，
// 其子类覆盖全部业务请求，因此在这两个方法出口做字段清洗可覆盖所有上报点。

#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <string.h>
#import <stdlib.h>

// 2099-12-31 23:59:59 UTC
static const long long kHGExpireMs = 4099766399000LL;
static const long long kHGExpireSec = 4099766399LL;
static const long long kHGQuota = 999999;

#pragma mark - 基础表

static Class HGClass(const char *name) {
    static NSMutableDictionary *cache;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ cache = [NSMutableDictionary dictionary]; });
    NSString *k = [NSString stringWithUTF8String:name];
    Class c = cache[k];
    if (!c) {
        c = objc_getClass(name);
        if (c) cache[k] = c;
    }
    return c;
}

static void HGHookInstance(Class cls, const char *selName, IMP imp) {
    if (!cls) return;
    Method m = class_getInstanceMethod(cls, sel_registerName(selName));
    if (m) method_setImplementation(m, imp);
}

static IMP HGHookInstanceSaveOrig(Class cls, const char *selName, IMP imp) {
    if (!cls) return NULL;
    Method m = class_getInstanceMethod(cls, sel_registerName(selName));
    if (!m) return NULL;
    IMP o = method_getImplementation(m);
    method_setImplementation(m, imp);
    return o;
}

static void HGHookClass(Class cls, const char *selName, IMP imp) {
    if (!cls) return;
    Method m = class_getClassMethod(cls, sel_registerName(selName));
    if (m) method_setImplementation(m, imp);
}

#pragma mark - 权益对象归一

static id HGEnsurePrivilege(id p) {
    Class c = HGClass("BBPrivilege");
    if (!c) return p;
    if (!p || ![p isKindOfClass:c]) {
        p = [[c alloc] init];
    }
    if (!p) return nil;
    @try {
        [p setValue:@YES forKey:@"granted"];
        long long cur = [[p valueForKey:@"expire_date"] longLongValue];
        [p setValue:@(cur > 100000000000LL ? kHGExpireMs : kHGExpireSec) forKey:@"expire_date"];
        [p setValue:@(kHGQuota) forKey:@"quota"];
        [p setValue:@0 forKey:@"trial"];
        [p setValue:@1 forKey:@"user_type"];
    } @catch (__unused NSException *e) {
    }
    return p;
}

#pragma mark - 通用替换实现

static BOOL hg_yes(id self, SEL _cmd) { return YES; }
static BOOL hg_no(id self, SEL _cmd) { return NO; }
static long long hg_one(id self, SEL _cmd) { return 1; }
static long long hg_zero(id self, SEL _cmd) { return 0; }
static long long hg_quota(id self, SEL _cmd) { return kHGQuota; }
static NSString *hg_date(id self, SEL _cmd) { return @"2099-12-31"; }
static NSString *hg_empty(id self, SEL _cmd) { return @""; }
static void hg_void_2args(id self, SEL _cmd, id a, id b) { (void)a; (void)b; }

static IMP gOrigExpireDate;
static long long hg_expire_date(id self, SEL _cmd) {
    long long v = 0;
    if (gOrigExpireDate) v = ((long long (*)(id, SEL))gOrigExpireDate)(self, _cmd);
    return (v > 100000000000LL) ? kHGExpireMs : kHGExpireSec;
}

static BOOL hg_yes_key(id self, SEL _cmd, id key) { (void)key; return YES; }
static BOOL hg_yes_pages(id self, SEL _cmd, unsigned long long pages) { (void)pages; return YES; }

#pragma mark - BBUserPrivileges 的 11 个子权益

#define HG_PRIV_GETTER(NAME)                                                  \
    static IMP gOrig_##NAME;                                                  \
    static id hg_get_##NAME(id self, SEL _cmd) {                              \
        id v = gOrig_##NAME ? ((id (*)(id, SEL))gOrig_##NAME)(self, _cmd) : nil; \
        return HGEnsurePrivilege(v);                                          \
    }

HG_PRIV_GETTER(collins)
HG_PRIV_GETTER(wordroot)
HG_PRIV_GETTER(wordderive)
HG_PRIV_GETTER(wordsyn)
HG_PRIV_GETTER(bbnote)
HG_PRIV_GETTER(yanzhibao)
HG_PRIV_GETTER(wordlist)
HG_PRIV_GETTER(pdf)
HG_PRIV_GETTER(sushua)
HG_PRIV_GETTER(bbvip)
HG_PRIV_GETTER(qtvip)

#pragma mark - 检测字段清洗

static BOOL HGKeySuspicious(NSString *key) {
    static NSArray<NSString *> *patterns;
    static NSArray<NSString *> *whitelist;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        patterns = @[@"jail", @"pirat", @"integrity", @"tamper", @"crack",
                     @"cheat", @"hooked", @"frida", @"cydia", @"substrate",
                     @"debugger", @"isdebug", @"rooted", @"sinfo", @"risklevel"];
        whitelist = @[@"riskcountry", @"riskarea", @"risk_type_location"];
    });
    NSString *low = [key lowercaseString];
    if ([whitelist containsObject:low]) return NO;
    for (NSString *p in patterns) {
        if ([low containsString:p]) return YES;
    }
    return NO;
}

static NSDictionary *HGScrubDict(NSDictionary *d);

static id HGScrubValue(id v) {
    if ([v isKindOfClass:[NSNumber class]]) return @0;
    if ([v isKindOfClass:[NSString class]]) return @"0";
    if ([v isKindOfClass:[NSArray class]]) return @[];
    if ([v isKindOfClass:[NSDictionary class]]) {
        return HGScrubDict(v);
    }
    return v;
}

static NSDictionary *HGScrubDict(NSDictionary *d) {
    if (![d isKindOfClass:[NSDictionary class]]) return d;
    NSMutableDictionary *out = [d mutableCopy];
    for (id k in d.allKeys) {
        if (![k isKindOfClass:[NSString class]]) continue;
        if (HGKeySuspicious(k)) out[k] = HGScrubValue(d[k]);
    }
    return out;
}

#pragma mark - 请求参数 / 请求头出口

static IMP gOrigBaseParameters;
static id hg_baseParameters(id self, SEL _cmd) {
    id v = gOrigBaseParameters ? ((id (*)(id, SEL))gOrigBaseParameters)(self, _cmd) : nil;
    return HGScrubDict(v);
}

static IMP gOrigHeaderDict;
static id hg_headerDict(id self, SEL _cmd) {
    id v = gOrigHeaderDict ? ((id (*)(id, SEL))gOrigHeaderDict)(self, _cmd) : nil;
    return HGScrubDict(v);
}

static IMP gOrigRequestArgument;
static id hg_requestArgument(id self, SEL _cmd) {
    id v = gOrigRequestArgument ? ((id (*)(id, SEL))gOrigRequestArgument)(self, _cmd) : nil;
    return HGScrubDict(v);
}

#pragma mark - 检测器扫描

static void HGSweepDetection(void) {
    static const char *boolSels[] = {
        "isJailbroken", "isJailBroken", "isDeviceJailBreak", "currentDeviceIsJailbroken",
        "isAppPirate", "isPirated", "checkDebugger", "isDebugger", "isTampered",
        "isCracked", "isHooked", "isInjected", "detectJailBreakByJailBreakFileExisted",
        "detectJailBreakByCydiaPathExisted", "detectJailBreakByAppPathExisted",
        "detectJailBreakByEnvironmentExisted", "isiOSAppOnMac", NULL
    };
    static const char *strSels[] = {
        "deviceJailBreakString", "appPirateString", "getDeviceJailBreakString",
        "jailbreakString", "jailBreakString", NULL
    };

    int count = objc_getClassList(NULL, 0);
    if (count <= 0) return;
    Class *classes = (Class *)malloc(sizeof(Class) * (size_t)count);
    if (!classes) return;
    count = objc_getClassList(classes, count);

    int touched = 0;
    for (int i = 0; i < count; i++) {
        Class c = classes[i];
        const char *img = class_getImageName(c);
        if (!img || !strstr(img, "LangEasyLexis")) continue;

        for (int j = 0; boolSels[j]; j++) {
            SEL s = sel_registerName(boolSels[j]);
            Method im = class_getInstanceMethod(c, s);
            if (im) { method_setImplementation(im, (IMP)hg_no); touched++; }
            Method cm = class_getClassMethod(c, s);
            if (cm) { method_setImplementation(cm, (IMP)hg_no); touched++; }
        }
        for (int j = 0; strSels[j]; j++) {
            SEL s = sel_registerName(strSels[j]);
            Method im = class_getInstanceMethod(c, s);
            if (im) { method_setImplementation(im, (IMP)hg_empty); touched++; }
            Method cm = class_getClassMethod(c, s);
            if (cm) { method_setImplementation(cm, (IMP)hg_empty); touched++; }
        }
    }
    free(classes);
    NSLog(@"[BBUnlock] detection sweep touched %d methods", touched);

    Class det = HGClass("BaseSecurityDetector");
    HGHookClass(det, "securityCheckWithCodesign:jailbrokenBlock:", (IMP)hg_void_2args);
}

#pragma mark - 安装

static void HGInstall(void) {
    Class priv = HGClass("BBPrivilege");
    HGHookInstance(priv, "granted", (IMP)hg_yes);
    HGHookInstance(priv, "checkGranted", (IMP)hg_yes);
    HGHookInstance(priv, "state", (IMP)hg_one);
    HGHookInstance(priv, "quota", (IMP)hg_quota);
    HGHookInstance(priv, "trial", (IMP)hg_zero);
    HGHookInstance(priv, "user_type", (IMP)hg_one);
    HGHookInstance(priv, "collins_user_type", (IMP)hg_one);
    HGHookInstance(priv, "dateStr", (IMP)hg_date);
    HGHookInstance(priv, "shortDateStr", (IMP)hg_date);
    HGHookInstance(priv, "expireText", (IMP)hg_date);
    gOrigExpireDate = HGHookInstanceSaveOrig(priv, "expire_date", (IMP)hg_expire_date);

    Class mgr = HGClass("BBPrivilegesManager");
    HGHookClass(mgr, "isVIP", (IMP)hg_yes);
    HGHookClass(mgr, "wordlistGranted", (IMP)hg_yes);
    HGHookClass(mgr, "grantedWithKey:", (IMP)hg_yes_key);
    HGHookClass(mgr, "PDFGrantedWithPages:", (IMP)hg_yes_pages);

    Class ups = HGClass("BBUserPrivileges");
    gOrig_collins = HGHookInstanceSaveOrig(ups, "collins", (IMP)hg_get_collins);
    gOrig_wordroot = HGHookInstanceSaveOrig(ups, "wordroot", (IMP)hg_get_wordroot);
    gOrig_wordderive = HGHookInstanceSaveOrig(ups, "wordderive", (IMP)hg_get_wordderive);
    gOrig_wordsyn = HGHookInstanceSaveOrig(ups, "wordsyn", (IMP)hg_get_wordsyn);
    gOrig_bbnote = HGHookInstanceSaveOrig(ups, "bbnote", (IMP)hg_get_bbnote);
    gOrig_yanzhibao = HGHookInstanceSaveOrig(ups, "yanzhibao", (IMP)hg_get_yanzhibao);
    gOrig_wordlist = HGHookInstanceSaveOrig(ups, "wordlist", (IMP)hg_get_wordlist);
    gOrig_pdf = HGHookInstanceSaveOrig(ups, "pdf", (IMP)hg_get_pdf);
    gOrig_sushua = HGHookInstanceSaveOrig(ups, "sushua", (IMP)hg_get_sushua);
    gOrig_bbvip = HGHookInstanceSaveOrig(ups, "bbvip", (IMP)hg_get_bbvip);
    gOrig_qtvip = HGHookInstanceSaveOrig(ups, "qtvip", (IMP)hg_get_qtvip);

    Class req = HGClass("CoolHttpRequest");
    gOrigBaseParameters = HGHookInstanceSaveOrig(req, "baseParameters", (IMP)hg_baseParameters);
    gOrigHeaderDict = HGHookInstanceSaveOrig(req, "requestHeaderFieldValueDictionary", (IMP)hg_headerDict);
    gOrigRequestArgument = HGHookInstanceSaveOrig(req, "requestArgument", (IMP)hg_requestArgument);

    HGSweepDetection();

    NSLog(@"[BBUnlock] v1.2 installed priv=%p mgr=%p ups=%p req=%p", priv, mgr, ups, req);
}

__attribute__((constructor)) static void hg_ctor(void) {
    @autoreleasepool {
        HGInstall();
    }
}
