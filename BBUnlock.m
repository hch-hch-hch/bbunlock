// BBUnlock.m — 不背单词 (cn.com.langeasy.LangEasyLexis) 会员解锁
// 纯 ObjC runtime 实现：不依赖 CydiaSubstrate / ElleKit，
// 因此可以 dylib 注入进 ipa，在无越狱设备（TrollStore / 自签名）里正常加载。
//
// 逻辑：所有权益对象都归一到「已授予 2099-12-31」，并让 VIP 判定类方法恒真。

#import <Foundation/Foundation.h>
#import <objc/runtime.h>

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

static IMP gOrigExpireDate;
static long long hg_expire_date(id self, SEL _cmd) {
    long long v = 0;
    if (gOrigExpireDate) v = ((long long (*)(id, SEL))gOrigExpireDate)(self, _cmd);
    return (v > 100000000000LL) ? kHGExpireMs : kHGExpireSec;
}

static BOOL hg_yes_key(id self, SEL _cmd, id key) { return YES; }
static BOOL hg_yes_pages(id self, SEL _cmd, unsigned long long pages) { return YES; }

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

    NSLog(@"[BBUnlock] installed priv=%p mgr=%p ups=%p", priv, mgr, ups);
}

__attribute__((constructor)) static void hg_ctor(void) {
    @autoreleasepool {
        HGInstall();
    }
}
