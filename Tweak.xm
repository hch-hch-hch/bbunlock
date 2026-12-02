// BBUnlock — 不背单词 (cn.com.langeasy.LangEasyLexis) 会员权益 hook
// 目标：让 BBPrivilegesManager / BBPrivilege 的「是否已开通」判定恒真
//
// 依据（对 5.11.10 未加密二进制的 class-dump 结果）：
//   BBUserPrivileges : JSONModel  —— 11 个子权益对象
//        collins / wordroot / wordderive / wordsyn / bbnote /
//        yanzhibao / wordlist / pdf / sushua / bbvip / qtvip
//    每个都是 BBPrivilege：ivar _granted(B) _expire_date(q) _begin_time(q)
//        _quota(q) _trial(q) _user_type(q) _collins_user_type(q)
//   BBPrivilegesManager（纯类方法）：
//        +isVIP  +grantedWithKey:  +privilegesWithKey:  +wordlistGranted
//        +PDFGrantedWithPages:  +updateExpireDate:WithKey:  +updateQuota:WithKey:
//   BBPrivilege（实例方法）：-granted -checkGranted -state -expire_date
//        -expiredDate -dateStr -shortDateStr -expireText -quota -trial

#import <Foundation/Foundation.h>
#import <objc/runtime.h>

static const long long kHGExpireSec = 4102444800LL;      // 2099-12-31 UTC
static const long long kHGExpireMs = 4102444800000LL;    // 同上，毫秒制
static const long long kHGQuota = 999999;

static id HGNewPrivilege(void) {
    Class c = objc_getClass("BBPrivilege");
    return c ? [[c alloc] init] : nil;
}

// 直接把一个 BBPrivilege 的字段全部拉满（KVC，避免依赖头文件）
static id HGPatchPrivilege(id p) {
    if (!p) return nil;
    @try {
        [p setValue:@YES forKey:@"granted"];
        [p setValue:@(kHGExpireMs) forKey:@"expire_date"];
        [p setValue:@(kHGQuota) forKey:@"quota"];
        [p setValue:@(0) forKey:@"trial"];
    } @catch (NSException *e) {
        NSLog(@"[BBUnlock] patch privilege failed: %@", e);
    }
    return p;
}

static id HGEnsurePrivilege(id p) {
    if (!p) p = HGNewPrivilege();
    return HGPatchPrivilege(p);
}

// ---------------------------------------------------------------------------
%hook BBPrivilege

- (BOOL)granted {
    return YES;
}

- (BOOL)checkGranted {
    return YES;
}

- (long long)state {
    return 1;                       // 视为「生效中」
}

- (long long)quota {
    return kHGQuota;
}

- (long long)trial {
    return 0;
}

- (long long)user_type {
    return 1;
}

- (long long)expire_date {
    long long v = %orig;
    // 原值像是毫秒就按毫秒给，像是秒就按秒给，避免日期显示成 1970
    return (v > 100000000000LL) ? kHGExpireMs : kHGExpireSec;
}

- (NSDate *)expiredDate {
    return [NSDate dateWithTimeIntervalSince1970:(NSTimeInterval)kHGExpireSec];
}

- (NSString *)dateStr {
    return @"2099-12-31";
}

- (NSString *)shortDateStr {
    return @"2099-12-31";
}

- (NSString *)expireText {
    return @"2099-12-31 到期";
}

%end

// ---------------------------------------------------------------------------
%hook BBPrivilegesManager

+ (BOOL)isVIP {
    return YES;
}

+ (BOOL)wordlistGranted {
    return YES;
}

+ (BOOL)grantedWithKey:(id)key {
    return YES;
}

+ (BOOL)PDFGrantedWithPages:(int)pages {
    return YES;
}

+ (id)privilegesWithKey:(id)key {
    return HGEnsurePrivilege(%orig);
}

+ (void)updateUerPrivileges:(id)obj {
    %orig;
    HGPatchPrivilege(obj);
}

+ (void)updateExpireDate:(long long)ts WithKey:(id)key {
    %orig(kHGExpireMs, key);
}

+ (void)updateQuota:(long long)q WithKey:(id)key {
    %orig(kHGQuota, key);
}

+ (void)setPrivileges:(id)p withKey:(id)key {
    %orig(HGEnsurePrivilege(p), key);
}

+ (void)updateVIPInfoDict:(id)dict {
    %orig;
}

+ (void)saveVIPConfig:(id)cfg {
    %orig;
}

%end

// ---------------------------------------------------------------------------
// 11 个子权益 getter：返回对象一律补成「已开通」。
// 注意：%orig 只能在 %hook 方法体内出现，所以这里逐个展开，不能用宏包。
%hook BBUserPrivileges

- (id)collins    { return HGEnsurePrivilege(%orig); }
- (id)wordroot   { return HGEnsurePrivilege(%orig); }
- (id)wordderive { return HGEnsurePrivilege(%orig); }
- (id)wordsyn    { return HGEnsurePrivilege(%orig); }
- (id)bbnote     { return HGEnsurePrivilege(%orig); }
- (id)yanzhibao  { return HGEnsurePrivilege(%orig); }
- (id)wordlist   { return HGEnsurePrivilege(%orig); }
- (id)pdf        { return HGEnsurePrivilege(%orig); }
- (id)sushua     { return HGEnsurePrivilege(%orig); }
- (id)bbvip      { return HGEnsurePrivilege(%orig); }
- (id)qtvip      { return HGEnsurePrivilege(%orig); }

%end

// ---------------------------------------------------------------------------
%ctor {
    NSLog(@"[BBUnlock] loaded into %@ | BBPrivilege=%@ BBPrivilegesManager=%@",
          [[NSBundle mainBundle] bundleIdentifier],
          objc_getClass("BBPrivilege") ? @"ok" : @"missing",
          objc_getClass("BBPrivilegesManager") ? @"ok" : @"missing");
}
