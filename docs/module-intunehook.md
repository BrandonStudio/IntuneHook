# IntuneHook Module (Xposed)

Implements the Teams conditional launch bypass in Xposed form. Source is under `module/`, and the build output is `module/build/IntuneHook.apk`.

## Verdict, origin source state, and orchestration

Teams does not bundle the MAM implementation; at runtime it loads those classes from Company Portal's `base.apk` (`MAMClassLoader`). Therefore:

- **The verdict itself** runs in the `com.microsoft.windowsintune.companyportal` process (`AbstractAppPolicyEndpoint.isDeviceCompliant`);
- **Orchestration** (`PolicyChecker`, `o.ConstantsScionAnalyticsMessageType`, `InternalUserLocalSettings`) executes in the **Teams process**, but the classes come from the Company Portal apk.

A version with only the verdict side was tested: in the Company Portal main process, `isDeviceCompliant` had **zero calls**, and the pages were unchanged. The reason is that the coordinator's `onPostResume` returns false immediately when the cached field `processPartial != true`, without submitting the check task, so the verdict side is never asked. The module therefore needs both groups.

## Hook list

| Package | Class / method | Changed to | Purpose |
|---|---|---|---|
| companyportal | `com.microsoft.intune.mam.client.ipc.AbstractAppPolicyEndpoint#isDeviceCompliant(String)` | `true` | Intune-side verdict (`final`; internally combines the next two) |
| companyportal | `com.microsoft.omadm.apppolicy.MDMAppPolicyEndpoint#isXposeDetected()` | `false` | One verdict input (Xposed class lookup) |
| companyportal | `com.microsoft.omadm.apppolicy.MDMAppPolicyEndpoint#assessComplianceState(String)` | `true` | Second verdict input (origin state) |
| Any process containing MAM | RASP coordinator: the method whose field type declares `(boolean) → Future` (**located by signature, not by name**) | Return a completed `Future(true)` | Make the verdict converge; otherwise the app starts but content does not load |
| Any process containing MAM | `com.microsoft.intune.mam.client.app.InternalUserLocalSettings#getManagedDialogDismissed(identity)` | `true` | Removes the "Get access" page (a local setting unrelated to the verdict) |
| Any process containing origin | Locate the `MamOriginState` repository through the binding parameter of the stable class `RootDetectionModule`; hook cache reads and async computation | `false` | Report no origin/root detected at the source, preventing `RASP_ROOT_CHECK_FAILED` |

### Why the coordinator is found by shape

**Every name on this chain changes**, as measured:

| | 5.0.7068.0 | 5.0.7137.0 |
|---|---|---|
| Queue builder entry | `PolicyChecker.getInterfaceDescriptor` | `PolicyChecker.INotificationSideChannel` |
| Coordinator field | `SipHash128:o.ConstantsScionAnalytics` | `JcaSelectorConverter:o.discoverLazy` |
| Coordinator method | `onPostResume(boolean)` | `onSupportNavigateUp(boolean)` |
| Coordinator implementation class | `o.ConstantsScionAnalyticsMessageType` | `o.r8lambdaGc4uboerSWhT4Qj_o2kYkHFf50` |

So both are matched by signature, not by name: the entry has parameters `(MAMIdentity, InternalAppPolicy, EnumSet)` and returns `Queue`; the coordinator is the method whose field type declares `(boolean) → Future`, with the method name read at runtime.

1. Pick the field of `PolicyChecker` whose type declares a `(boolean) → Future` method;
2. Retrieve that field's instance inside `PolicyChecker.getInterfaceDescriptor(...)` and take the instance's real class name;
3. Hook that method on the instance class (its name comes from the reflection result).

The `ClassLoader.loadClass` callback also scans by the same shape (walking superclasses and interfaces) and hooks immediately on a hit. The discovered class name is written to `intunehook-coordinator.txt` and used directly on subsequent starts.

### A semantic pitfall to watch for

"Installed an observer" is not the same as "hooked". Early versions conflated the two: the log printed `watching getInterfaceDescriptor` and set the success flag, so the module reported `all hooks installed` while the coordinator was never intercepted and the pages were still blocked. Now the flag is set only when `findAndHookMethod` actually succeeds.

## Root cause of the 5.0.7137.0 hang

The old implementation only changed verdict results such as `isDeviceCompliant` and did not cover the independent `MamOriginState` production line. In the new version the origin detection result triggers `RASP_ROOT_CHECK_FAILED`; when the coordinator's `onReceive` receives that notification it calls `PolicyChecker`'s forced conditional launch method, which executes `Activity.recreate()`. The rebuild triggers the check again, so the UI is continuously destroyed and recreated: the non-compliance page does not appear, but tapping no longer works normally.

The fix is not to drop the notification but to make `MamOriginState.result=false` upstream of it. The stable anchor is `com.microsoft.intune.origin.dependencyinjection.modules.RootDetectionModule`: the parameter type of its binding method is the obfuscated repository implementation. At runtime the class is taken from that parameter, and the verified shapes are used to hook the cache read and async computation; the source does not contain the obfuscated name of that implementation class. `com.microsoft.intune.origin.*` was also added to the immediate-install-on-class-load condition, so the first computation cannot finish before the hook is in place.

The coordinator's `(boolean) -> Future` method now returns a completed `Future(true)` from `beforeHookedMethod`, instead of letting the original check run first and only overriding the return value. Cold start on 5.0.7137.0 was verified to have no forced recreation and no ANR; after tapping "Teams" at the bottom, `selected=true` and the page switches normally.

## Class loader problem

Classes such as `o.ConstantsScionAnalyticsMessageType` / `InternalUserLocalSettings` come from the Company Portal apk and are **not on Teams' default ClassLoader**. The module hooks `java.lang.ClassLoader#loadClass(String)`, records the loaders that successfully load `com.microsoft.intune.mam.*`, `com.microsoft.intune.origin.*`, or the coordinator, and then calls `findClass` through those loaders. This is the same reason the Frida stage must use `enumerateClassLoaders()`.

## Building

Source is under `src/`, built with Gradle (requires JDK 17+, SDK 34; `local.properties` points to the Android SDK):

```bash
./gradlew assembleDebug
# -> build/outputs/apk/debug/app-debug.apk
```

The Xposed API is pulled in as `compileOnly de.robv.android.xposed:api:82` from `https://api.xposed.info/`; it is **not packaged into the APK** and is provided by the framework at runtime.

## Installing and enabling

```bash
adb install -r build/outputs/apk/debug/app-debug.apk
```

Then in LSPosed:

1. Enable **IntuneHook** in the module list;
2. Check two packages in scope: `com.microsoft.windowsintune.companyportal` and `com.microsoft.teams`;
3. Force-stop both apps, then reopen Teams.

## Verification

The framework on the device does not forward module logs to logcat; its own logs can only be viewed in the manager UI. The module therefore also writes diagnostics to the host app's external directory, which adb can read directly:

```bash
adb shell cat /sdcard/Android/data/com.microsoft.teams/files/diag.log
```

Contents during a normal load:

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

The last few lines are the key to judging success: `coordinator instance` / `hooked ... onPostResume` means the coordinator was intercepted,
and `cleared cached non-compliant flag (processPartial)` means the cached step was let through and the check really ran.
If only `watching getInterfaceDescriptor` appears without the two preceding lines, the coordinator was not actually intercepted.

Result: the compliance block page no longer appears and the flow advances to MAM's biometric step (`CompanyPortal/...BiometricActivity`, fingerprint verification). This is normal MAM behavior and outside the scope of this module's bypass.

## Known limitations

- The obfuscated class names of the coordinator and the origin repository change between versions; they are currently located through runtime shape and stable binding classes and are not hard-coded in the source. If a later version changes the method shape or binding approach, it must still be re-verified against the APK.
- This hard-codes a local conclusion; the original origin check does not actually run, and device state held by the server is unaffected.
- The older verification environment was Teams `1416/1.0.0.2026173602` + Company Portal `5.0.7068.0`; the current regression environment is Teams `1416/1.0.0.2026193004` + Company Portal `5.0.7137.0`.

## About processPartial

The field is declared `private volatile processPartial:Z` and initialized to **true** in the constructor; it means "whether the last check's conclusion was compliant", and `calculateTag` separately records a timestamp.

So on a cold start it is true and the first check really runs. The observed false value occurs because **the first check finished before the module hooks were ready**, caching "non-compliant", after which it was always short-circuited. The reset lets that step through again; the coordinator aggregates more than just `isDeviceCompliant`, and a completed check may write false again, so the reset is capped at 40 times per process to avoid repeatedly triggering checks.

## About memory

The early implementation had three allocation hotspots that were observed to cause `OutOfMemoryError` (stack in `GenericSignatureParser.scanIdentifier` and `StringBuilder`):

1. The `ClassLoader.loadClass` callback reflected on **every** loaded class; it now skips the `java./android./androidx./kotlin/com.google.` prefixes and inspects at most 400 classes per process;
2. Every hit started a new thread; it now allows only one install thread at a time;
3. Every log line rewrote the whole file; non-critical logs are now throttled to once per 750 ms.
