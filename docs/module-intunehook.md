# IntuneHook 模块（Xposed）

用 Xposed 形态实现 Teams 条件启动绕过。源码在 `module/`，构建产物 `module/build/IntuneHook.apk`。

## 为什么是两组钩子

Teams 不打包 MAM 实现，运行时从公司门户的 `base.apk` 加载这些类（`MAMClassLoader`）。所以：

- **判定本身**在 `com.microsoft.windowsintune.companyportal` 的进程里（`AbstractAppPolicyEndpoint.isDeviceCompliant`）；
- **编排**（`PolicyChecker`、`o.ConstantsScionAnalyticsMessageType`、`InternalUserLocalSettings`）在 **Teams 进程**里执行，但类来自公司门户 apk。

实测过一个只有判定侧的版本：公司门户主进程里 `isDeviceCompliant` **零调用**，页面照旧。原因是协调器 `onPostResume` 在缓存字段 `processPartial != true` 时直接返回 false、不提交检查任务，所以判定侧根本不会被问到。因此模块两组都要有。

## 钩子清单

| 包 | 类 / 方法 | 改为 | 作用 |
|---|---|---|---|
| companyportal | `com.microsoft.intune.mam.client.ipc.AbstractAppPolicyEndpoint#isDeviceCompliant(String)` | `true` | Intune 侧的判定结论 |
| companyportal | `com.microsoft.omadm.apppolicy.MDMAppPolicyEndpoint#isXposeDetected()` | `false` | 判定的一项输入（Xposed 类查找） |
| companyportal | `com.microsoft.omadm.apppolicy.MDMAppPolicyEndpoint#assessComplianceState(String)` | `true` | 判定的另一项输入（origin 状态） |
| teams | `o.ConstantsScionAnalyticsMessageType#onPostResume(boolean)` | 返回已完成的 `Future(true)` | 让队列里不再出现 `DEVICE_NON_COMPLIANCE` |
| teams | `com.microsoft.intune.mam.client.app.InternalUserLocalSettings#getManagedDialogDismissed(identity)` | `true` | 去掉「获取访问权限」页（与判定无关的本地设置） |

三个 `companyportal` 钩子对应 RASP 判定本身；两个 `teams` 钩子对应"要不要过闸门"。

## 类加载器问题

`o.ConstantsScionAnalyticsMessageType` / `InternalUserLocalSettings` 这类来自公司门户 apk 的类，**不在 Teams 的默认 ClassLoader 上**。模块里 hook 了 `java.lang.ClassLoader#loadClass(String)`，把成功加载 `com.microsoft.intune.mam.*` 或协调器的 loader 记录下来，再从这些 loader 里 `findClass`。这也是 frida 阶段必须 `enumerateClassLoaders()` 的同一个原因。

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
| `ANDROID_SDK` | - | SDK 根目录 |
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

```bash
adb logcat | grep IntuneHook
```

注意：框架把 `XposedBridge.log` 的输出转到了自己的 tag 下（实测是 `VectorLegacyBridge`），
所以按 `-s IntuneHook` 过滤可能什么都看不到；要么不过滤直接 grep 内容，要么看框架管理器里的「日志」页。

实测通过时的日志（管理器日志页）：

```
I VectorLegacyBridge  IntuneHook: loaded in com.microsoft.windowsintune.companyportal / com.microsoft.windowsintune.companyportal
I VectorLegacyBridge  IntuneHook: hooked com.microsoft.intune.mam.client.ipc.AbstractAppPolicyEndpoint.isDeviceCompliant -> true
I VectorLegacyBridge  IntuneHook: hooked com.microsoft.omadm.apppolicy.MDMAppPolicyEndpoint.isXposeDetected -> false
I VectorLegacyBridge  IntuneHook: hooked com.microsoft.omadm.apppolicy.MDMAppPolicyEndpoint.assessComplianceState -> true
I VectorLegacyBridge  IntuneHook: all hooks installed for com.microsoft.windowsintune.companyportal
```

结果：force-stop 两个应用后重开 Teams，直接进入
`com.microsoft.teams/.mobile.views.activities.MainActivity`，两页都不出现，已登录账号可直接用。

## 已知限制

- 混淆类名 `o.ConstantsScionAnalyticsMessageType` 随版本变化，变了会打印 `gave up waiting for targets`；`isDeviceCompliant` / `isXposeDetected` / `assessComplianceState` / `getManagedDialogDismissed` 的方法名未混淆，但类名仍可能变。
- 这是把结论写死，检查任务不会真的执行；服务端持有的设备状态不受影响。
- 只在 Teams `1416/1.0.0.2026173602` + 公司门户 `5.0.7068.0` 上验证。
