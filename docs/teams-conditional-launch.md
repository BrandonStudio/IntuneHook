# Teams 条件启动绕过（Frida 版）

目标：让 Teams 在已 root 的设备上正常启动，不出现「获取访问权限」与「设备不合规（正在使用取得 root 权限的设备）」两个页面。

适用版本：Teams `1416/1.0.0.2026173602`，公司门户 `5.0.7068.0`。

脚本：`tools/frida/teams-bypass.js`

---

## 1. 关键前提：MAM 的实现在 Teams 进程里跑

Teams 自己不带 MAM 实现类。运行期它通过 `com.microsoft.intune.mam.MAMClassLoader` 把公司门户 APK 里的类加载进自己的进程。用 `MAMStartupUIBehaviorImpl` 的 class loader 实测：

```
dalvik.system.PathClassLoader[DexPathList[[zip file
  "/data/app/.../com.microsoft.windowsintune.companyportal-.../base.apk"]]]
```

因此 `PolicyChecker`、`ConditionalLaunchDialogFragment`、`ConditionalLaunchGetAccessFragment`、`InternalUserLocalSettings`、以及 RASP 协调器 `o.ConstantsScionAnalyticsMessageType` 全部在 **Teams 进程**中执行。

由此得到两条实践结论：

1. 把这些钩子挂在公司门户进程里，钩子装得上但**永远不触发**——那段代码不在那个进程跑。这是此前"逆向指对了、脚本就是不命中"的原因。
2. 这些类不在 Teams 的默认 ClassLoader 上，`Java.use("...")` 会抛 `ClassNotFoundException`；必须用 `Java.enumerateClassLoaders()` 遍历，再 `Java.ClassFactory.get(loader).use(name)`。

---

## 2. 完整判定链（每步都读过 smali）

```
MAMStartupActivity.onCreate(Bundle)                        [Teams dex]
  mStartupUIBehavior.onBeforeActivityCreate(activity, b)   初始化 identity / policy / result intent
  super.onCreate(b)
  mStartupUIBehavior.onAfterActivityCreate(activity, b)
    -> MAMStartupUIBehaviorImpl.checkPolicy()              [公司门户 apk，Teams 进程内执行]

checkPolicy()  private void：
  1..7  前置分支：SYSTEM_WIPE / IMPLICIT_WIPE / MAMSERVICE_WRONG_USER /
        LAUNCH_BLOCKED_POLICY_REQUIRED / ACTION_BLOCKED /
        WAIT_FOR_IDENTITY_SWITCH / HANDLE_WIPE_IN_PROGRESS
        命中任一 -> showConditionalLaunchDialogFragment(action) -> return
  8     主路径：
        Queue q = mPolicyChecker.getInterfaceDescriptor(identity, policy, EnumSet.of(initKeyStream));
        ConditionalLaunchAction a = (ConditionalLaunchAction) q.peek();
        switch (a.getConditionalLaunchActionFragment()) {
          0x1 SHOW_GET_ACCESS_SCREEN   -> new ConditionalLaunchGetAccessFragment() + replace(R.id.top)
          0x2 UNSUPPORTED_* / DEVICE_NON_COMPLIANCE / SYSTEM_WIPE / ACTION_BLOCKED / MTD_* ...
                                       -> showConditionalLaunchDialogFragment(a)
          0x3 PIN / 认证               -> showConditionalLaunchFragment(a, cb)
          0x4 CLOCK_STATUS             -> 时钟状态界面
          0x5 WPJ_REQUIRED             -> 工作区加入
          0x6 NONE                     -> finishForResult(-1, null)   放行
        }
```

`finishForResult(int, Bundle)` 做三件事：`restartOriginalIfWanted(b)`、`setResult(code, mResultData)`、`finish()`。所以 0x6 才是"把控制权交回原 Activity"的完整路径。

队列由 `PolicyChecker.MediaBrowserCompatItemCallback(...)` 构建，两个入口分别来自：

- `SHOW_GET_ACCESS_SCREEN`（第 610 行）：`if (showManagedDialog) q.add(...)`，其中
  `showManagedDialog = !InternalUserLocalSettings.getManagedDialogDismissed(identity) && !isSharedDevice()`。
  **与 `mustCheckPolicies` 掩码无关。**
- `DEVICE_NON_COMPLIANCE`（第 642-645 行）：
  ```java
  if (asBinder(policy, mask, EnumSet)) {
      a = submitDcfTokenResultSilent();
      if (a == DEVICE_NON_COMPLIANCE) q.add(a);
  }
  ```
  ```java
  private ConditionalLaunchAction submitDcfTokenResultSilent() {
      Future f = SipHash128.onPostResume(true);   // SipHash128 是字段名，类型是接口 o.ConstantsScionAnalytics
      if (!f.isDone()) return ORIGIN_CHECK_PENDING;
      return ((Boolean) f.get()).booleanValue() ? NONE : DEVICE_NON_COMPLIANCE;
  }
  ```
  队列最后无条件 `q.add(NONE)`。

`o.ConstantsScionAnalyticsMessageType.onPostResume(boolean)Future` 是该协调器的入口：有缓存（字段 `processPartial` + 时间戳 `calculateTag`），缓存未命中则把检查任务提交到 `ScheduledThreadPoolExecutor`，任务末端调用 `AppPolicyEndpoint.isDeviceCompliant(pkg)`。

`onPostResume(Z)` 的调用方共三个：

| 调用方 | 作用 |
|---|---|
| `PolicyChecker.submitDcfTokenResultSilent()` | 队列里 `DEVICE_NON_COMPLIANCE` 的来源 |
| `MAMComplianceVerdictManagerImpl.getComplianceResultAsync()` | SDK 对外的合规查询 |
| `ConditionalLaunchDialogFragment.lambda$waitForOriginCheck$33()` | 阻断页之前的 origin 等待 |

---

## 3. 两个开关（都在 Teams 进程）

| # | Hook | 改为 | 效果 |
|---|---|---|---|
| 1 | `o.ConstantsScionAnalyticsMessageType.onPostResume(Z)` | 返回 `new ReadyFuture(Boolean.TRUE)` | 判定恒为"合规"，队列里不再出现 `DEVICE_NON_COMPLIANCE`，`checkPolicy` 走 0x6 放行 |
| 2 | `InternalUserLocalSettings.getManagedDialogDismissed(MAMIdentity)` | `true` | 去掉「获取访问权限」页 |

只改这两个方法，不碰线程池、不改队列、不伪造 `checkPolicy` 的分支。两者互不依赖：只开 1 会直接弹阻断页；只开 2 会进入阻断页之前的 origin 等待并由它判定。

---

## 4. 运行

```bash
# 冷启动并挂载
frida -U -f com.microsoft.teams -l tools/frida/teams-bypass.js

# 挂已运行的实例
frida -U -n com.microsoft.teams -l tools/frida/teams-bypass.js
```

脚本会轮询等待 MAM 类加载器就绪（最多约 60 秒），就绪后打印 `ready after N attempt(s)`。

`CFG` 里可单独关闭任一开关做 A/B：

```js
var CFG = { forceCompliant: true, dismissManagedDialog: true, logLimit: 20, verbose: false };
```

---

## 5. 验证证据

一次成功运行的关键日志：

```
[teams-bypass] process = com.microsoft.teams
[teams-bypass] hooked onPostResume
[teams-bypass] hooked getManagedDialogDismissed
[teams-bypass] ready after 2 attempt(s)
[teams-bypass] getManagedDialogDismissed = false -> true
[teams-bypass] onPostResume(true) -> ReadyFuture(true)
```

界面侧（adb 截图 + `dumpsys activity`）两次复现一致：

- 未挂脚本：`MAMStartupActivity` 显示「获取访问权限」，四项里「设备运行正常」为红，点继续进入「设备不合规」。
- 挂脚本后：两个页面都不出现，直接进入组织登录流程，栈顶变为
  `com.azure.authenticator/...BrokerAuthorizationActivity`；登录完成后停在
  `com.microsoft.teams/.mobile.views.activities.MainActivity`。

对照实验说明这两个开关确实各自负责一页：

| 配置 | 结果 |
|---|---|
| 只改 `onPostResume` | 阻断页消失，取访问页仍在 |
| 只改 `getManagedDialogDismissed` | 取访问页消失，直接弹阻断页 |
| `getExtras`（`mustCheckPolicies` 掩码）改成 0 | **无变化**，两页照旧 |

---

## 6. 局限与风险

- 这是**把结论写死**，不是让检查通过。检查任务根本不会被提交，因此 `AppPolicyEndpoint.isDeviceCompliant()` 在该进程不再被调用，RASP 相关 telemetry 与状态刷新也不会发生。
- `MAMComplianceVerdictManagerImpl.getComplianceResultAsync()` 也恒返回合规。任何依赖真实合规状态的 SDK 侧逻辑都会看到"合规"。
- 服务端持有的设备状态不受影响。若组织策略在服务端判定为不合规并下达擦除，本地 hook 拦不住。
- 混淆名（`o.ConstantsScionAnalyticsMessageType`）随版本变化；类名变了脚本会打印 `gave up`，需要按"实现了 `o.ConstantsScionAnalytics` 接口的类"重新定位。
- 仅在上述两个版本上验证过。

---

## 7. 下一步：落到 Xposed 模块

frida 只用于验证。模块化时同一对钩子可以直接平移，但要注意两点：

1. 模块注入后 `de.robv.android.xposed.XposedBridge` 在公司门户的类加载器里变得可见，
   `MDMAppPolicyEndpoint.isXposeDetected()` 会从 `false` 翻成 `true`，成为新的拦截来源。
   需要同时把它压成 `false`（该方法名未混淆，类名 `com.microsoft.omadm.apppolicy.MDMAppPolicyEndpoint` 稳定）。
2. frida 的 `Java.enumerateClassLoaders()` 在模块里要用 `XposedHelpers.findClass(name, classLoader)`
   配合遍历 `loadedApk.getClassLoader()` 来替代——因为 MAM 类来自公司门户 apk。

---

## 8. 隐私

本文档与脚本不含账号、租户、组织标识等任何个人信息；日志默认只打印方法名与布尔值，不打印 identity 内容。
