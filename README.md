# IntuneHook

An LSPosed/Xposed module that neutralizes Microsoft Intune's local device checks so Microsoft Teams can start on a rooted device. It targets two independent gates:

- **Origin / root detection** in Company Portal, which produces `RASP_ROOT_CHECK_FAILED`.
- **MAM conditional launch**, which renders the "Get access" and "Device not compliant" screens.

The module does not spoof a server-side verdict. It stops the local checks at their source and returns already-completed results to the callers that gate startup.

> Use this only on devices you own or are explicitly authorized to test.

## How it works

Teams does not bundle the MAM implementation. At runtime it loads the relevant classes from Company Portal's `base.apk` via `MAMClassLoader`, so those classes execute inside the Teams process — not the Company Portal process. Hooking Company Portal installs the hook but never fires it.

Because the obfuscated names change between Company Portal releases, the module locates most targets by shape and by stable anchor classes rather than by hard-coded names:

- The RASP coordinator is found through a field whose type declares a `(boolean) → Future` method.
- The `MamOriginState` repository is reached through the binding parameter of the stable class `RootDetectionModule`.
- Classes loaded from Company Portal's apk are resolved by recording the `ClassLoader` that successfully loads `com.microsoft.intune.mam.*` and `com.microsoft.intune.origin.*`.

### Hook summary

| Area | Target | Result |
|---|---|---|
| Company Portal verdict | `AbstractAppPolicyEndpoint.isDeviceCompliant(String)` | `true` |
| Xposed detection input | `MDMAppPolicyEndpoint.isXposeDetected()` | `false` |
| Origin compliance input | `MDMAppPolicyEndpoint.assessComplianceState(String)` | `true` |
| RASP coordinator | Method shaped `(boolean) → Future` | Completed `Future(true)` |
| MAM UI | `InternalUserLocalSettings.getManagedDialogDismissed(identity)` | `true` |
| Origin state | `MamOriginState` cache and async computation | `false` |

See [`docs/module-intunehook.md`](docs/module-intunehook.md) for the full hook table, the class-loader strategy, and the root cause of the 5.0.7137.0 startup hang.

## Build

Requires JDK 17+ and Android SDK 34. Point `local.properties` at your SDK, then:

```bash
./gradlew assembleDebug
# -> build/outputs/apk/debug/app-debug.apk
```

The Xposed API is `compileOnly` and is not packaged into the APK; the framework provides it at runtime.

## Install

```bash
adb install -r build/outputs/apk/debug/app-debug.apk
```

Then in LSPosed:

1. Enable **IntuneHook** in the module list.
2. Add both packages to its scope: `com.microsoft.windowsintune.companyportal` and `com.microsoft.teams`.
3. Force-stop both apps, then reopen Teams.

> [!TIP]
> 
> The module is theoretically applicable to any MAM-enabled app, you can manually specify the scope in your Xposed manager.

**Verified Apps**:
- Microsoft Teams: 1416/1.0.0.2026193004
- Microsoft Outlook: 5.2645.1
- Microsoft Word: 16.0.12345.67890

## Verify

LSPosed does not forward module logs to logcat, so the module writes diagnostics to the host app's external directory:

```bash
adb shell cat /sdcard/Android/data/com.microsoft.teams/files/diag.log
```

A healthy load ends with:

```
coordinator instance: o.ConstantsScionAnalyticsMessageType
hooked o.ConstantsScionAnalyticsMessageType.onPostResume (cached non-compliant flag reset)
all hooks installed (com.microsoft.teams) in com.microsoft.teams
```

If only `watching getInterfaceDescriptor` appears, the coordinator was observed but not actually intercepted.

## Documentation

- [`docs/spec.md`](docs/spec.md) — design and detection subsystem analysis.
- [`docs/module-intunehook.md`](docs/module-intunehook.md) — module internals, hooks, build and verification.
- [`docs/teams-conditional-launch.md`](docs/teams-conditional-launch.md) — Frida-based reverse-engineering notes for the Teams conditional launch chain.

## Limitations

- Local hooks cannot affect checks or device state held server-side. A server-issued wipe is out of scope.
- Obfuscated class and method names change between releases. The module resolves them at runtime, but a future change in method shape or binding may require re-analysis against the APK.
- Verified against Teams `1416/1.0.0.2026173602` + Company Portal `5.0.7068.0`, and Teams `1416/1.0.0.2026193004` + Company Portal `5.0.7137.0`.

## See Also
You may also be interested in:
- [AuthenticatorHook](https://github.com/BrandonStudio/AuthenticatorHook) — Xposed module to bypass Microsoft Authenticator's root detection and device checks.
