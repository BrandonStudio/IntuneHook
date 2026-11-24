# IntuneHook — specification

## 1. Goal

An LSPosed module that neutralizes the local root detection in Microsoft Intune Company Portal, so a rooted device with LSPosed active is not flagged by the app.

The detection is a subsystem Microsoft calls *Origin detection*: a `ContentProvider` fronting eight checks, whose results are OR-ed into an integer bitmask. Full reverse-engineering notes are in [`analysis/intune-root-detection.md`](../analysis/intune-root-detection.md).

### Non-goals

- Play Integrity / SafetyNet attestation. `com.microsoft.intune.omadm.safetynet.*` and `MAMSafetyNetTask` are evaluated server side; a local hook does not reach them.
- MAM policy enforcement in other managed apps.
- Hiding root from anything other than the Company Portal package.
- Spoofing the compliance verdict itself. This module only stops the device-origin signal at its source.

## 2. Target

| | |
|---|---|
| Package | `com.microsoft.windowsintune.companyportal` |
| Version analysed | 5.0.7068.0 (versionCode 8326594) |
| minSdk / targetSdk | 26 / 36 |
| Relevant process | `com.microsoft.windowsintune.companyportal.omadm_client_process` |
| Signature | V1+V2, SHA-256 `e4151e382b51078caa2e3e0c719a95df1772e4caf19496264833ab661d861265` |

The module must hook every process of that package. Xposed does so by default; any process filter added later has to let `omadm_client_process` through.

## 3. How the detection works

```
DeviceOriginContentProvider            authority com.microsoft.omadm.originstate
  └─ query() → aggregator → 8 checks, results OR-ed → MatrixCursor["value"] = int
```

The checks: `su` directory permission bits, a 48-name installed-package blocklist, a `su` binary probe, Magisk artifact probes, Xposed class loading, build properties (`dev-keys` / `userdebug`), `test-keys`, and a native check in `liborigin.so`.

The periodic trigger is `com.microsoft.omadm.client.ScheduleReceiver` (unobfuscated). Its `onReceive` reads a pending-intent type and, for the origin branch, logs `Schedule receiver triggered. Attempting to start service for checking origin state.` then starts the omadm service with task `DetectOriginState` (enum value `0x1e`).

Three properties shape the design:

1. `o.TopicsSyncTask` (the check interface) has exactly **one** caller, the aggregator. There are no side paths into the individual checks, so neutralizing the aggregator or the provider covers all eight. Per-check hooks are redundant.
2. The aggregator class `o.TopicsSubscriberExternalSyntheticLambda0` has exactly **one** `new-instance` site — `DeviceOriginContentProvider.onCreate()` — and its run method has exactly **one** caller, `query()`. Every statically visible path into the detection goes through that one provider method, including presumably the `DetectOriginState` task.
3. The check class names (`o.*`) are R8 output and change per build. `DeviceOriginContentProvider` is not obfuscated, because the manifest references it. The same applies to `ScheduleReceiver` and `com.microsoft.omadm.Services`.

## 4. Design

### 4.1 Hook points

| Priority | Target | Behaviour | Stability |
|---|---|---|---|
| Primary | `DeviceOriginContentProvider.query(Uri, String[], String, String[], String)` | Replace, return a `MatrixCursor` with column `value` holding `0` | Stable, unobfuscated name |
| Secondary | The aggregator's `JITIntrospectCommandParametersJITIntrospectCommandParametersBuilder()I` | Replace, return `0` | Resolved at runtime, not hard-coded |
| Fallback | Hard-coded aggregator name for 5.0.7068.0 | Replace, return `0` | Breaks on update; used only if resolution fails |

Both primary and secondary are installed. Either one firing is sufficient; having both means a manifest rename or an aggregator rename does not silently disable the module.

### 4.2 Runtime resolution of the aggregator

Hard-coding `o.TopicsSubscriberExternalSyntheticLambda0` would tie the module to one build. Instead:

1. Hook `DeviceOriginContentProvider.onCreate()` — the name is stable.
2. In `afterHookedMethod`, read the instance field holding the aggregator (in 5.0.7068.0 it is `SSLSocketFactoryCreator`). Do not rely on that field name either: scan the provider's declared fields for a non-framework, non-null object value, or walk the `Set` of checks handed to the aggregator constructor.
3. From the resolved instance, take its class and enumerate declared methods. Select the one that is `public final`, takes no arguments, and returns `int`.
4. Hook it with `XposedBridge.hookMethod` and replace the result with `0`.
5. If any step throws, fall back to the hard-coded class and method name for 5.0.7068.0, and log which path was taken.

Selecting by shape (no-arg, returns int) rather than by name keeps this working when only the name changes.

### 4.3 Failure isolation

Every hook gets its own `try`/`catch`. A failed lookup logs its target and continues, so one missing signature never prevents the others from installing. Log tags are prefixed `IntuneHook:` and record: which hook, which resolution path (runtime or fallback), and the resolved class name.

### 4.4 Scope of countermeasures

For v1 the module only zeroes the result. Hiding the LSPosed manager and the module itself from `getInstalledPackages` is deferred to a later version — the blocklist check reports through the same aggregator, so hiding is belt-and-braces against version drift and reduces telemetry noise, but is not needed once the result is zeroed.

Per-check hooks are explicitly out of scope, for the reason given in section 3.

## 5. Project structure

Layout is a conventional single-module Android project with the application in `app/`, which is what any Android tooling expects. The CI workflow is a placeholder registered to GitHub Actions and will be rewritten to match, so the APK output path changes from `./build/outputs/apk/` to `./app/build/outputs/apk/`.

```
settings.gradle                        include(":app"), rootProject.name = "IntuneHook"
build.gradle                           plugin declarations only
gradle.properties
gradle/wrapper/...                     wrapper jar must be committed (.gitignore already allows it)
app/build.gradle                       com.android.application + kotlin-android
app/src/main/AndroidManifest.xml       xposedmodule / xposeddescription / xposedminversion / xposedscope
app/src/main/assets/xposed_init        entry class
app/src/main/kotlin/.../HookEntry.kt   IXposedHookLoadPackage
app/src/main/kotlin/.../OriginHook.kt  provider + aggregator hooks
app/src/main/kotlin/.../Targets.kt     version constants and fallback names
app/src/main/res/values/strings.xml    app label
```

Dependencies: `de.robv.android.xposed:api:82`, `compileOnly`. Language: Kotlin. JDK 17, as the workflow expects.

Manifest scope must list `com.microsoft.windowsintune.companyportal`, otherwise LSPosed will not load the module into that app.

## 6. Version compatibility

- Anchor on unobfuscated names first (`DeviceOriginContentProvider`, manifest authorities).
- Resolve obfuscated names at runtime and by method shape where possible.
- Keep a hard-coded fallback table keyed by `versionCode`, so a known version still works even if resolution breaks.
- Record `versionName` / `versionCode` with every entry in that table.
- Re-run the verification in section 7 whenever the target updates.

## 7. Verification

### Phase 0 — runtime tracing

The producing side is fully mapped and has no alternative path (section 3), so identifying who reads the provider is not required. Any local root verdict inside this app derives from the value the aggregator returns, and the module zeroes it at both the provider and the aggregator. The authority `com.microsoft.omadm.originstate` appears only in the manifest, with no `content://...originstate` literal in the dex or the resource table; that gap is recorded but blocks nothing.

Runtime tracing is verification, not discovery:

1. Which of the eight checks actually fire on the test device. The Xposed class-loading check is expected to fire whenever a hooking framework is active, which is the normal case here.
2. Whether `query()` is reached, so the provider hook is exercised rather than silently dead.
3. Whether returning `0` is safe — set `overrideResult` in the tracer and compare app behaviour against an unmodified run, watching for an error path that is worse than being flagged.

Tooling for this phase lives in `tools/frida/`: `trace-origin.js` hooks the provider, the resolved aggregator, the eight checks, `ScheduleReceiver`, and `ContentResolver` / `SharedPreferences` writes; `trace.py` spawns the app with child gating so the separate `omadm_client_process` is covered too. The script also prints the aggregator class resolved at runtime, which validates the resolution strategy in section 4.2 before the module implements it.

### Phase 1 — module checks

1. Build passes locally and in CI for both configurations.
2. Module appears in LSPosed with the correct scope.
3. logcat shows each hook installing, and states which resolution path was used.
4. Trigger the detection (open the app, wait for the periodic task) and confirm the observed result is `0`.
5. Confirm the app no longer reports the device as rooted; check that `RootDetectionRootDetectedEvent` telemetry stops firing.

## 8. Risks

| Risk | Mitigation |
|---|---|
| The provider is not the consumed path | Phase 0 tracing; secondary hook on the aggregator covers the alternative |
| Obfuscated names drift on update | Runtime resolution by shape, plus versioned fallback table |
| Server-side attestation independently fails the device | Out of scope; document in README |
| Target app changes the detector set | Aggregator hook is set-agnostic; per-count assumptions are avoided |
| `liborigin.so` gains a Java-side caller outside the aggregator | Re-run the interface xref on each new version |

## 9. Milestones

| | Deliverable |
|---|---|
| M1 | Gradle scaffold builds green in CI, module installs and is recognised by LSPosed |
| M2 | Provider hook verified: observed mask is `0` |
| M3 | Runtime resolution of the aggregator verified on 5.0.7068.0 |
| M4 | Phase 0 tracing completed; hook set adjusted to whatever actually drives the verdict |
| M5 | README with scope, supported versions and limitations; tagged release |
