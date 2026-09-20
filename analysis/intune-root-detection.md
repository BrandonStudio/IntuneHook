# Root detection in Intune Company Portal

Analysis of `com.microsoft.windowsintune.companyportal` 5.0.7068.0 (versionCode 8326594), minSdk 26 / targetSdk 36, 6 dex files, 55,763 classes, signed V1+V2 (SHA-256 `e4151e382b51078caa2e3e0c719a95df1772e4caf19496264833ab661d861265`).

The app bundles root detection as a small plugin framework Microsoft calls *Origin detection*. A `ContentProvider` acts as the entry point, eight checks run behind it, and each check contributes a bit to an integer bitmask that the caller reads back through a `Cursor`.

---

## 1. Architecture

```
DeviceOriginContentProvider                      (ContentProvider)
  authority  com.microsoft.omadm.originstate
  exported   false
  process    com.microsoft.windowsintune.companyportal.omadm_client_process
     |
     +-- onCreate()   builds 8 checks -> Set<o.TopicsSyncTask>
     |                -> hands them to the aggregator
     |
     +-- query()      runs the aggregator -> MatrixCursor, column "value", one int row
```

| Role | Class |
|---|---|
| Entry point | `com.microsoft.intune.origin.abstraction.DeviceOriginContentProvider` |
| Check interface | `o.TopicsSyncTask` |
| Aggregator | `o.TopicsSubscriberExternalSyntheticLambda0` (constructor takes `Set`) |
| DI wiring | `com.microsoft.intune.origin.dependencyinjection.modules.RootDetectionModule` (abstract, binds obfuscated types) |

The interface has a single method, `JITContinueCommandParametersJITContinueCommandParametersBuilderImpl()I`. The aggregator loops over the set, ORs each result into an accumulator, and swallows failures:

```java
int result = 0;
for (TopicsSyncTask task : tasks) {
    try {
        result |= task.JITContinueCommandParametersJITContinueCommandParametersBuilderImpl();
    } catch (Throwable t) {
        logger.log(Level.WARNING,
            "Origin detection test threw an unexpected exception: " + t.getMessage());
    }
}
return result;
```

A throwing check is downgraded to a warning instead of failing the scan, so an exception thrown inside a check contributes zero rather than blocking the rest.

`query()` wraps the result in a `MatrixCursor` with a single column named `value` and one row holding the integer. Telemetry events `RootCheckDurationEvent` and `RootDetectionRootDetectedEvent` fire alongside, and a scheduled task named `DetectOriginState` (enum value `0x1e`) drives the scan periodically.

---

## 2. The eight checks

Listed in the order `onCreate()` constructs them.

### 1. Directory permission bits — `o.hasPermission`

Static path list: `data`, `system`, `system/bin`, `sbin`, `system/sbin`, `system/xbin`, `system/etc`, `vendor/bin`.

For each path the check calls `android.system.Os.stat(path)`, takes `StructStat.st_mode`, converts it with `Integer.toBinaryString`, and passes both to `getCallbacks(path, bits)`:

- `bits.charAt(13) == '1'` → return `16`
- otherwise, if `path != "data"` and `bits.charAt(10) == '1'` → return `16`

`ErrnoException` is logged as `caught an exception in FolderPermissionModifiedChecker, <path> not found`, which leaks the original class name. The intent is to catch directories whose permission bits were widened during rooting.

### 2. Installed package blocklist — `o.TopicsSyncTaskConnectivityChangeReceiver`

First it tests `new File("/system/app/Superuser.apk").exists()`; a hit returns `2` immediately. Otherwise it enumerates installed packages (`PackageInfoFlags` on SDK 33+, `getInstalledPackages(0)` below that) and matches each `packageName` against three static sets.

**Superuser and root packages (12)**

```
eu.chainfire.supersu           com.noshufou.android.su        com.koushikdutta.superuser
com.noshufou.android.su.elite  com.thirdparty.superuser       com.yellowes.su
com.topjohnwu.magisk           com.kingroot.kinguser          com.kingo.root
com.smedialink.oneclickroot    com.zhiqupk.root.global        com.alephzain.framaroot
```

**Hiding and hooking frameworks (9)**

```
com.devadvance.rootcloak            com.devadvance.rootcloakplus
de.robv.android.xposed.installer    com.saurik.substrate
com.zachspong.temprootremovejb
com.amphoras.hidemyroot             com.amphoras.hidemyrootadfree
com.formyhm.hiderootPremium         com.formyhm.hideroot
```

**Cracking and repackaging tools (27)**

```
com.koushikdutta.rommanager              com.koushikdutta.rommanager.license
com.dimonvideo.luckypatcher              com.chelpus.lackypatcher
com.chelpus.luckypatcher                 com.ramdroid.appquarantine
com.ramdroid.appquarantinepro            com.android.vending.billing.InAppBillingService.COIN
com.android.vending.billing.InAppBillingService.LUCK
com.allinone.free                        com.repodroid.app
org.creeplays.hack                       com.baseappfull.fwd
com.zmapp                                com.dv.marketmod.installer
org.mobilism.android                     com.android.wp.net.log
com.android.camera.update                cc.madkite.freedom
com.solohsu.android.edxp.manager         org.meowcat.edxposed.manager
com.xmodgame                             com.cih.game_cih
com.charles.lpoqasert                    catch_.me_.if_.you_.can_
cn.wq.myandroidtools                     com.kunkunsoft.rootservicedisabler
```

Anything not in those sets is tested against the regex `ru.(.*).installer` through `Pattern.matcher().matches()`. A hit returns `2`.

Two entries matter for anyone running a hooked environment: `de.robv.android.xposed.installer` sits in the blocklist, so the presence of an LSPosed manager alone trips this check.

### 3. `su` binary — `o.r8lambdat7ts_4_AauwgtOGOXEuv2hjyze8`

Delegates the string `"su"` to `o.WithinAppServiceConnectionBindRequest.FitWindowsLinearLayout(String)` and returns the boolean as a flag.

### 4. Magisk artifacts — `o.r8lambdaSPUnmvKIM1U5EXlg0L3EuoHoay4`

Static list `magisk`, `magiskhide`, `magiskinit`, `magiskpolicy`, each tested for presence through a URI helper (`isUriSSLProtected`).

### 5. Hooking runtime — `o.WithinAppServiceBinderExternalSyntheticLambda0`

Attempts to load `de.robv.android.xposed.XposedBridge` and `de.robv.android.xposed.XC_MethodReplacement` by name, and matches package names against the prefixes `devadvance` and a dynamically concatenated `*cloak`. `getBaselineAlignedChildIndex(String)` captures a stack trace into a `StringWriter` while doing so.

An active LSPosed runtime satisfies the `Class.forName` lookup directly, so this check reports a hit whenever the module is loaded.

### 6. Build properties — `o.sendWakefulServiceIntent`

Compares build fingerprint material against the literals `dev-keys`, `userdebug` and a `google` allowlist.

### 7. `test-keys` — `o.createScheduledThreadPoolExecutor`

`getBaseline(String)` returns `8` or `13` when the argument contains `test-keys`, and `0` otherwise. The two values are alternate encodings produced by the opaque-predicate branches, not two distinct conditions.

### 8. Native check — `o.createPermissionMissingLog` + `liborigin.so`

```java
System.loadLibrary("origin");
new com.microsoft.intune.origin.InstrumentationCheck()
    .JITIntrospectCommandParametersJITIntrospectCommandParametersBuilderImpl();
```

`com.microsoft.intune.origin.InstrumentationCheck` exposes `public final native int runChecksImpl(int)`, wrapped by `protected int submitAcquireTokenSilentSync()`. The library ships for four ABIs:

```
lib/arm64-v8a/liborigin.so     260,472 B
lib/armeabi-v7a/liborigin.so   150,832 B
lib/x86/liborigin.so           217,508 B
lib/x86_64/liborigin.so        256,168 B
```

---

## 3. Obfuscation

Business logic lives under the single-letter package `o`, and method names are R8 concatenations such as `JITContinueCommandParametersJITContinueCommandParametersBuilderImpl`. Every class carrying a check declares four `private static int` fields — `SM2Engine`, `nextK`, `ApiVersionException`, `getResourceProvider` — that form a rolling state machine. Method bodies interleave `xor`/`and`/`shl`/`add` sequences whose results are stored with `rem-int/lit16 v, 0x80`, then branch on a `rem-int v, 2` test.

Only the branch where `rem-int v, 2` yields zero is real. The alternate branch ends in `throw v0` with `v0` set to null, or in `div-int v0, v0`. Those blocks can be discarded while reading.

String constants survived obfuscation in the clear, which makes `dex_strings` the fastest way to locate checks in a new build: search for `magisk`, `system/xbin`, `test-keys`, `XposedBridge`.

---

## 4. Verified signatures

Every row below was read out of the dex with a class outline, not inferred.

| Class | Signature | Visibility | Value on hit |
|---|---|---|---|
| `o.TopicsSubscriberExternalSyntheticLambda0` | `JITIntrospectCommandParametersJITIntrospectCommandParametersBuilder()I` | public final | OR of all checks |
| `o.TopicsSyncTask` | `JITContinueCommandParametersJITContinueCommandParametersBuilderImpl()I` | public abstract (interface) | — |
| `o.hasPermission` | `JITContinueCommandParametersJITContinueCommandParametersBuilderImpl()I` | public | `16` |
| `o.hasPermission` | `getCallbacks(String,String)I` | public final | `16` |
| `o.TopicsSyncTaskConnectivityChangeReceiver` | `JITContinueCommandParametersJITContinueCommandParametersBuilderImpl()I` | public | `2` |
| `o.TopicsSyncTaskConnectivityChangeReceiver` | `IMediaControllerCallbackStubProxy(List)I` | public | `2` |
| `o.TopicsSyncTaskConnectivityChangeReceiver` | `setSelector(String)Z` | public | — |
| `o.TopicsSyncTaskConnectivityChangeReceiver` | `setSelectorEnabled(String)Z` | public | — |
| `o.TopicsSyncTaskConnectivityChangeReceiver` | `<init>(Context)V` | public constructor | — |
| `o.r8lambdat7ts_4_AauwgtOGOXEuv2hjyze8` | `JITContinueCommandParametersJITContinueCommandParametersBuilderImpl()I` | public | — |
| `o.r8lambdaSPUnmvKIM1U5EXlg0L3EuoHoay4` | `JITContinueCommandParametersJITContinueCommandParametersBuilderImpl()I` | public | — |
| `o.WithinAppServiceBinderExternalSyntheticLambda0` | `JITContinueCommandParametersJITContinueCommandParametersBuilderImpl()I` | public | — |
| `o.sendWakefulServiceIntent` | `JITContinueCommandParametersJITContinueCommandParametersBuilderImpl()I` | public | — |
| `o.createScheduledThreadPoolExecutor` | `JITContinueCommandParametersJITContinueCommandParametersBuilderImpl()I` | public | `8` / `13` |
| `o.createScheduledThreadPoolExecutor` | `getBaseline(String)I` | public final | `8` / `13` |
| `o.createPermissionMissingLog` | `JITContinueCommandParametersJITContinueCommandParametersBuilderImpl()I` | public | — |
| `com.microsoft.intune.origin.InstrumentationCheck` | `runChecksImpl(I)I` | public final native | — |
| `com.microsoft.intune.origin.InstrumentationCheck` | `submitAcquireTokenSilentSync()I` | protected | — |
| `com.microsoft.intune.origin.abstraction.DeviceOriginContentProvider` | `query(Uri,String[],String,String[],String)Cursor` | public | — |
| `com.microsoft.intune.origin.abstraction.DeviceOriginContentProvider` | `onCreate()Z` | public | — |

---

## 5. Notes for the module

Three places to intercept, depending on how much reach you want:

1. `o.TopicsSubscriberExternalSyntheticLambda0.JITIntrospectCommandParametersJITIntrospectCommandParametersBuilder()I` returning `0` clears all eight results at once.
2. `DeviceOriginContentProvider.query(...)` returning a hand-built `MatrixCursor` with `value = 0`. Its name is unobfuscated, so it survives version bumps that reshuffle the `o.*` classes.
3. Individual checks, if you want to keep some signals while clearing others.

The native entry cannot be reached from Java beyond `InstrumentationCheck.submitAcquireTokenSilentSync()I`; `runChecksImpl` lives in `liborigin.so`.

Constraints that affect deployment:

- The scan runs in `omadm_client_process`, not the main process. A module that filters by process name has to let that one through.
- Class names under `o.*` are specific to 5.0.7068.0. Resolving targets at runtime — find the classes that implement `o.TopicsSyncTask`, or read the constructors invoked in `DeviceOriginContentProvider.onCreate()` — keeps the module working across updates.
- `com.microsoft.intune.omadm.safetynet.*`, `MAMSafetyNetTask` and `SafetyNetComplianceUIFragmentImpl` belong to a separate Play Integrity / SafetyNet path that is evaluated server side. Local hooks do not reach it.

Each hook should sit in its own `try`/`catch` and log its own target name, so a missed signature shows up as one failed line rather than a silent abort.

---

## 6. Reproducing the analysis

```
mt_apk_open(path="com.microsoft.windowsintune.companyportal.apk", temporary=false)
mt_apk_search(target="dex_strings", query="magisk")
mt_apk_search(target="dex_strings", query="system/xbin")
mt_apk_search(target="dex_names",   query="TopicsSyncTask")
mt_apk_dex_outline_class(locator="dex_class:Lo/TopicsSubscriberExternalSyntheticLambda0;")
mt_apk_dex_xref(locator="dex_method:Lo/TopicsSyncTask;->JITContinueCommandParametersJITContinueCommandParametersBuilderImpl()I",
                methodResolution="dispatch")
```

The interface cross-reference is what yields the aggregator, and the aggregator cross-reference is what yields the `ContentProvider`.
