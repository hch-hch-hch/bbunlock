# BBUnlock — 不背单词 5.11.10 会员 hook

目标 Bundle：`cn.com.langeasy.LangEasyLexis`　目标进程：`LangEasyLexis`

## 一、分析结论（都是从这个 IPA 里读出来的）

二进制**未加密**（`cryptid = 0`，arm64，25.3 MB），可以直接静态分析。自研 class-dump 解出 2983 个类、53059 个选择器。

会员体系是「一个容器 + N 个子权益」：

```
BBUserPrivileges : JSONModel
    ├─ collins      : BBPrivilege
    ├─ wordroot     : BBPrivilege
    ├─ wordderive   : BBPrivilege
    ├─ wordsyn      : BBPrivilege
    ├─ bbnote       : BBPrivilege      ← 笔记
    ├─ yanzhibao    : BBPrivilege
    ├─ wordlist     : BBPrivilege      ← 词单
    ├─ pdf          : BBPrivilege      ← 词书 PDF
    ├─ sushua       : BBPrivilege
    ├─ bbvip        : BBPrivilege      ← 主会员
    └─ qtvip        : BBPrivilege      ← 全题库会员
```

`BBPrivilege` 的字段（ivar 名直接从 `class_ro_t` 读出来的）：

| ivar | 类型 | 含义 |
|---|---|---|
| `_granted` | BOOL | 是否已开通 ← **核心开关** |
| `_expire_date` | long long | 到期时间戳 |
| `_begin_time` | long long | 开始时间 |
| `_quota` | long long | 额度（下载/查词次数一类） |
| `_trial` | long long | 试用 |
| `_user_type` / `_collins_user_type` | long long | 权益类型 |

实例方法：`-granted` `-checkGranted` `-state` `-expire_date` `-expiredDate` `-dateStr` `-shortDateStr` `-expireText` `-quota` `-trial`。

真正的判定入口在 `BBPrivilegesManager`（**全是类方法**）：

```
+isVIP                     +grantedWithKey:
+wordlistGranted           +PDFGrantedWithPages:
+privilegesWithKey:        +setPrivileges:withKey:
+updateUerPrivileges:      +updateExpireDate:WithKey:
+updateQuota:WithKey:      +updateVIPInfoDict:
+VIPConfig                 +saveVIPConfig:
```

UI 侧调用链：`BBMyCenterInfoView -refreshVIPElementsWithShowVip:`、`BBMyCenterVipEnterView -refreshVIPPrivilege`、`BBUserIconView -checkVIPPrivilege`、`BBMyEquipCardCell -refreshPDFPrivilege` —— 它们的最终判断都落到上面那两个类。

## 二、hook 策略

三层同向改，任一层生效即解锁：

1. **字段层** `%hook BBPrivilege`：`-granted` / `-checkGranted` 恒 `YES`，`-state` 恒 `1`，`-quota` 拉满，`-expire_date` 给到 2099（原值是毫秒就还毫秒，避免界面显示成 1970），三个日期字符串方法直接返回 `2099-12-31`。
2. **管理层** `%hook BBPrivilegesManager`：`+isVIP` / `+grantedWithKey:` / `+wordlistGranted` / `+PDFGrantedWithPages:` 恒 `YES`；`+privilegesWithKey:` 返回的对象先 KVC 改一遍；`+updateUerPrivileges:` 等服务端下发后**再改一遍**，防止登录/刷新时被重置回未开通。
3. **容器层** `%hook BBUserPrivileges`：11 个 getter 用宏 `HG_PRIV_ACCESSOR` 统一包一层，为 nil 时新建 `BBPrivilege` 并拉满字段。

没有发任何网络请求，也没有改 receipt / 清 keychain，风控面最小。

## 三、编译

### 方式 A：GitHub Actions（Windows 上最省事）

1. 新建一个仓库，把本目录（`bbunlock/`，含 `.github/`）推上去。
2. Actions 自动跑 `build.yml`，产物在 Artifacts：`BBUnlock-rootful.deb` 与 `BBUnlock-rootless.deb`。
3. 下载 → 传到手机 → Sileo/Zebra 里安装。

### 方式 B：macOS / WSL2 本地

```bash
# 一次装好 Theos
export THEOS=~/theos
bash -c "$(curl -fsSL https://raw.githubusercontent.com/theos/theos/master/bin/install-theos)"

cd bbunlock
make package FINALPACKAGE=1                      # 有根越狱
make package FINALPACKAGE=1 THEOS_PACKAGE_SCHEME=rootless   # 无根（Dopamine/palera1n）
```

改一下 `Makefile` 里的 `TARGET` 和你设备的 iOS 版本对齐即可。

### 安装后

App 会被自动 `killall`，重开即可。看日志确认加载：

```bash
idevicesyslog | grep BBUnlock
# [BBUnlock] loaded into cn.com.langeasy.LangEasyLexis | BBPrivilege=ok BBPrivilegesManager=ok
```

## 四、预期效果与边界

**会变**：会员中心显示已开通、到期 2099、词单/PDF/Collins/笔记等原本要求会员的入口能点进去、额度不再提示用完。

**不会变**：账号在服务端的真实等级。任何**由服务端返回内容**的地方（例如需要服务端下发完整词书数据、云端同步、跨设备生效）仍旧按真实账号权限走。这类功能靠本地 hook 拿不到数据。

**不建议**同时去 hook `BLPaymentManager` / `BLPaymentVerifyManager` 伪造购买凭证 —— 那条路要向服务端上传 receipt 验证，失败会被标记异常，收益为零、风险更高。

## 五、自检脚本

```bash
cd tweak/
python check_tweak.py bin/LangEasyLexis bbunlock/Tweak.xm
# 匹配 33 项，缺失 0 项
```

`check_tweak.py` 会重新解析二进制，逐个核对 `%hook` 的类名和每个选择器是否真实存在——避免拼错选择器导致「编译过、运行无效果」。

配套工具：

| 脚本 | 用途 |
|---|---|
| `objc_dump.py` | 抽 `__objc_classname` / `__objc_methname` / `__cstring`，正则筛 VIP 关键词 |
| `objc_classdump.py` | 最小 class-dump：按类导出 ivar / property / 实例方法 / 类方法（支持相对方法列表） |
| `scan_vip.py` | 全量类里找带 vip/grant/quota/expire 成员的类 |
| `scan2.py` | 反查「选择器 → 所属类」，找判定入口 |
| `inspect_ipa.py` | 读 IPA：Bundle ID、版本、cryptid、依赖 dylib、框架特征 |
