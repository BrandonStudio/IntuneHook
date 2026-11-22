# IntuneHook 模块（Xposed）

用 Xposed 形态实现 Teams 条件启动绕过。源码在 `module/`，构建产物 `module/build/IntuneHook.apk`。

## 判定、origin 源状态与编排

Teams 不打包 MAM 实现，运行时从公司门户的 `base.apk` 加载这些类（`MAMClassLoader`）。所以：

- **判定本身**在 `com.microsoft.windowsintune.companyportal` 的进程里（`AbstractAppPolicyEndpoint.isDeviceCompliant`）；
- **编排**（`PolicyChecker`、`o.ConstantsScionAnalyticsMessageType`、`InternalUserLocalSettings`）在 **Teams 进程**里执行，但类来自公司门户 apk。

实测过一个只有判定侧的版本：公司门户主进程里 `isDeviceCompliant` **零调用**，页面照旧。原因是协调器 `onPostResume` 在缓存字段 `processPartial != true` 时直接返回 false、不提交检查任务，所以判定侧根本不会被问到。因此模块两组都要有。

## 钩子清单

| 包 | 类 / 方法 | 改为 | 作用 |
|---|---|---|---|
| companyportal | `com.microsoft.intune.mam.client.ipc.AbstractAppPolicyEndpoint#isDeviceCompliant(String)` | `true` | Intune 侧的判定结论（`final`，内部组合下面两个） |
| companyportal | `com.microsoft.omadm.apppolicy.MDMAppPolicyEndpoint#isXposeDetected()` | `false` | 判定输入之一（Xposed 类查找） |
| companyportal | `com.microsoft.omadm.apppolicy.MDMAppPolicyEndpoint#assessComplianceState(String)` | `true` | 判定输入之二（origin 状态） |
| 任意含 MAM 的进程 | RASP 协调器：字段类型里声明了 `(boolean) → Future` 的方法（**按签名定位，不看名字**） | 返回已完成的 `Future(true)` | 让判定收敛，否则应用能启动但内容不加载 |
| 任意含 MAM 的进程 | `com.microsoft.intune.mam.client.app.InternalUserLocalSettings#getManagedDialogDismissed(identity)` | `true` | 去掉「获取访问权限」页（与判定无关的本地设置） |
| 任意含 origin 的进程 | 经稳定类 `RootDetectionModule` 的绑定参数定位 `MamOriginState` 仓库；缓存读取和异步计算方法 | `false` | 在源头返回未检测到 origin/root，阻止产生 `RASP_ROOT_CHECK_FAILED` |

### 协调查器为什么按形状找

这条链路上**所有名字都会变**，实测对照：

| | 5.0.7068.0 | 5.0.7137.0 |
|---|---|---|
| 队列构建入口 | `PolicyChecker.getInterfaceDescriptor` | `PolicyChecker.INotificationSideChannel` |
| 协调器字段 | `SipHash128:o.ConstantsScionAnalytics` | `JcaSelectorConverter:o.discoverLazy` |
| 协调器方法 | `onPostResume(boolean)` | `onSupportNavigateUp(boolean)` |
| 协调器实现类 | `o.ConstantsScionAnalyticsMessageType` | `o.r8lambdaGc4uboerSWhT4Qj_o2kYkHFf50` |

所以两处都按签名匹配，不看名字：入口 = 参数 `(MAMIdentity, InternalAppPolicy, EnumSet)` 且返回 `Queue`；协调器 = 字段类型声明了 `(boolean) → Future` 的方法，方法名运行时取。

1. 从 `PolicyChecker` 的字段里挑出「类型声明了 `(boolean) → Future` 方法」的那个字段；
2. 在 `PolicyChecker.getInterfaceDescriptor(...)` 里取出该字段的实例，拿实例的真实类名；
3. 在实例类上钩那个方法（名字从反射结果里拿）。

同时 `ClassLoader.loadClass` 回调里也按同一形状扫描（沿父类与接口查找），命中就立刻挂钩。发现的类名写入 `intunehook-coordinator.txt`，之后每次启动直接用它。

### 一个必须注意的语义坑

「装上观察器」不等于「钩上了」。早期版本把二者混为一谈，日志打印 `watching getInterfaceDescriptor` 就置了成功标志，结果对外报 `all hooks installed` 而协调器从未被拦截，页面照拦。现在只有真正 `findAndHookMethod` 成功才置位。

## 5.0.7137.0 卡死的根因

旧实现只改 `isDeviceCompliant` 等判定结果，没有覆盖独立的 `MamOriginState` 生产线。新版 origin 检测结果会触发 `RASP_ROOT_CHECK_FAILED`；协调器的 `onReceive` 收到该通知后调用 `PolicyChecker` 的强制条件启动方法，后者执行 `Activity.recreate()`。重建再次触发检查，于是界面持续销毁和重建，表现为不弹不合规页但点击无法正常使用。

修复不是丢弃通知，而是在通知上游让 `MamOriginState.result=false`。稳定锚点是 `com.microsoft.intune.origin.dependencyinjection.modules.RootDetectionModule`：其绑定方法的参数类型就是混淆后的仓库实现。运行时从该参数取类，再按已核验的形状 hook 缓存读取与异步计算，源码不包含该实现类的混淆名。`com.microsoft.intune.origin.*` 也加入了类加载即时安装条件，避免首次计算先于 hook 完成。

协调器的 `(boolean) -> Future` 方法改为 `beforeHookedMethod` 返回已完成的 `Future(true)`，不再让原始检查先运行、再仅覆盖返回值。5.0.7137.0 上冷启动验证为无强制重建、无 ANR，点击底部「团队」后 `selected=true`，页面正常切换。

## 类加载器问题

`o.ConstantsScionAnalyticsMessageType` / `InternalUserLocalSettings` 这类来自公司门户 apk 的类，**不在 Teams 的默认 ClassLoader 上**。模块里 hook 了 `java.lang.ClassLoader#loadClass(String)`，把成功加载 `com.microsoft.intune.mam.*`、`com.microsoft.intune.origin.*` 或协调器的 loader 记录下来，再从这些 loader 里 `findClass`。这也是 frida 阶段必须 `enumerateClassLoaders()` 的同一个原因。

## 构建

不需要 Gradle。`module/build.sh` 直接用 Android SDK 的 `aapt / d8 / zipalign / apksigner`：

```bash
cd module && ./build.sh
# -> module/build/IntuneHook.apk
```

> **Xposed API 桩不能进 dex。** 第一次构建把 `xposed-stubs/` 编译进了 APK，框架直接拒绝加载：
> `E VectorLegacyBridge: Cannot load module: com.intunehook / The Xposed API classes are compiled into the module's APK.`
> 现在脚本分两步：桩先编译到一个独立目录，只作为 `-classpath`，并在 d8 之前断言 `build/classes/de` 不存在。

依赖与可覆盖的环境变量：

| 变量 | 默认值 | 说明 |
|---|---|---|
| `ANDROID_SDK` | - | Android SDK 根目录 |
| `API_LEVEL` | `34` | 用哪个 `platforms/android-N/android.jar` |
| `BUILD_TOOLS` | `35.0.0` | build-tools 版本 |
| `JAVA_BIG` | `java` | d8 与 apksigner 需要 Java 11+（`javac` 用 8 即可） |

脚本第一次运行会生成 `module/intunehook.jks`（debug 用途，口令 `intunehook`）。正式分发请换自己的签名。

Xposed API 用 `module/xposed-stubs/` 里的最小桩编译，**不打包进 APK**，运行时由框架提供。

## 安装与启用

```bash
adb install -r module/build/IntuneHook.apk
```

然后在 LSPosed 里：

1. 模块列表启用 **IntuneHook**；
2. 作用域勾选两个包：`com.microsoft.windowsintune.companyportal` 与 `com.microsoft.teams`；
3. 强制停止这两个应用，再重新打开 Teams。

## 验证

设备上的框架不会把模块日志转发到 logcat，它自己的日志只能在管理器界面里看。所以模块同时把诊断写到宿主应用的外部目录，adb 可直接读：

```bash
adb shell cat /sdcard/Android/data/com.microsoft.teams/files/diag.log
```

正常加载时的内容：

```
loaded in com.microsoft.teams / com.microsoft.teams
loaded in com.microsoft.windowsintune.companyportal / com.microsoft.teams
hooked com.microsoft.intune.mam.client.ipc.AbstractAppPolicyEndpoint.isDeviceCompliant -> true
hooked com.microsoft.omadm.apppolicy.MDMAppPolicyEndpoint.isXposeDetected -> false
hooked com.microsoft.omadm.apppolicy.MDMAppPolicyEndpoint.assessComplianceState -> true
hooked getManagedDialogDismissed -> true
coordinator instance: o.ConstantsScionAnalyticsMessageType
hooked o.ConstantsScionAnalyticsMessageType.onPostResume (cached non-compliant flag reset)
all hooks installed (com.microsoft.teams) in com.microsoft.teams
```

最后几行是判断成败的关键：`coordinator instance` / `hooked ... onPostResume` 说明协调器被拦截，
`cleared cached non-compliant flag (processPartial)` 说明缓存的那一步被放行，检查真的执行了。
如果只有 `watching getInterfaceDescriptor` 而没有前面两行，说明协调器没被真正拦到。

结果：合规拦截页不再出现，流程推进到 MAM 的生物识别步骤（`CompanyPortal/...BiometricActivity`，指纹验证），这是正常的 MAM 行为，不属于本模块的绕过范围。

## 已知限制

- 协调器与 origin 仓库的混淆类名都随版本变化，当前通过运行时形状和稳定绑定类定位，不在源码写死；如果后续版本改变方法形状或绑定方式，仍需重新用 APK 校验。
- 这是把本地结论写死，原始 origin 检查不会真的执行；服务端持有的设备状态不受影响。
- 旧版验证环境为 Teams `1416/1.0.0.2026173602` + 公司门户 `5.0.7068.0`；本次回归环境为 Teams `1416/1.0.0.2026193004` + 公司门户 `5.0.7137.0`。

## 关于 processPartial

字段声明 `private volatile processPartial:Z`，构造函数里初始化为 **true**，含义是"上一次检查的结论是否合规"，另有 `calculateTag` 记时间戳。

所以冷启动时它本来是 true，第一次会真去检查。实测读到 false，是因为**第一次检查在模块钩子就绪之前就跑完**，把"不合规"缓存了进去，之后一直被短路。复位是为了把这一步重新放行；协调器聚合的不止 `isDeviceCompliant` 一项，检查完成可能再次写回 false，所以复位设了每进程 40 次的上限，避免反复触发检查。

## 关于内存

早期实现有三个分配热点，实测引发过 `OutOfMemoryError`（栈落在 `GenericSignatureParser.scanIdentifier` 与 `StringBuilder`）：

1. `ClassLoader.loadClass` 回调里对**每个**加载的类做反射，现改为跳过 `java./android./androidx./kotlin/com.google.` 前缀，并且整进程最多检查 400 个类；
2. 每次命中都新起线程，现改为同一时刻只允许一个安装线程；
3. 每写一行日志就整文件重写，现改为非关键日志 750ms 节流一次。
