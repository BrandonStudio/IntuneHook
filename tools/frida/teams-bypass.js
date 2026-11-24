/*
 * Teams conditional launch bypass — makes Teams start without the
 * "获取访问权限" / "设备不合规（设备已 root）" screens.
 *
 * Target: com.microsoft.teams (Teams 1416/1.0.0.2026173602, Company Portal 5.0.7068.0)
 *
 * Why the hooks are in Teams and not in Company Portal:
 *   Teams does not bundle the MAM implementation. At runtime it loads those classes
 *   from Company Portal's own base.apk through com.microsoft.intune.mam.MAMClassLoader.
 *   Verified with the class loader of MAMStartupUIBehaviorImpl:
 *
 *     dalvik.system.PathClassLoader[DexPathList[[zip file
 *       "/data/app/.../com.microsoft.windowsintune.companyportal-.../base.apk"]]]
 *
 *   So PolicyChecker, InternalUserLocalSettings and the RASP coordinator all execute
 *   inside the Teams process. Hooking them in Company Portal installs the hook but
 *   never fires, because that code path does not run there.
 *
 *   A second consequence: those classes are not on Teams' default class loader, so
 *   Java.use("...") throws ClassNotFoundException. Resolution has to walk every
 *   class loader with Java.enumerateClassLoaders() + Java.ClassFactory.get(loader).
 *
 * Two switches, both inside Teams:
 *
 *   1) o.ConstantsScionAnalyticsMessageType.onPostResume(Z)Future
 *      The compliance verdict. PolicyChecker.submitDcfTokenResultSilent() reads it:
 *        Future f = onPostResume(true);
 *        return f.get() ? NONE : DEVICE_NON_COMPLIANCE;
 *      Returning an already-completed Future(true) makes the queue contain NONE, so
 *      checkPolicy() takes its "finishForResult(-1, null)" branch and the app
 *      continues. Side effect: the RASP check task is never submitted, so
 *      AppPolicyEndpoint.isDeviceCompliant() is never called from this process.
 *
 *   2) com.microsoft.intune.mam.client.app.InternalUserLocalSettings
 *        .getManagedDialogDismissed(MAMIdentity)Z
 *      Controls SHOW_GET_ACCESS_SCREEN independently of any check result
 *      (PolicyChecker queue builder: `if (showManagedDialog) add(SHOW_GET_ACCESS_SCREEN)`
 *      where showManagedDialog = !getManagedDialogDismissed(identity) && !isSharedDevice()).
 *      Returning true removes the get-access screen.
 *
 * Usage
 *   frida -U -f com.microsoft.teams -l teams-bypass.js
 *   frida -U -n com.microsoft.teams -l teams-bypass.js      # already running
 *
 * CFG below can turn either switch off to A/B the behaviour.
 */

'use strict';

var CFG = {
  // Force the compliance verdict to true (kills the "device non-compliant" screen).
  forceCompliant: true,
  // Pretend the managed dialog was already dismissed (kills the "get access" screen).
  dismissManagedDialog: true,
  // Log the first N hook invocations, then stay quiet.
  logLimit: 20,
  verbose: false,
};

var counters = { verdict: 0, dialog: 0, errors: 0 };

function log(m) {
  console.log('[teams-bypass] ' + m);
}

function warn(m) {
  counters.errors++;
  console.log('[teams-bypass] !! ' + m);
}

function whenJavaReady(fn, attempt) {
  var n = attempt || 0;
  if (typeof Java !== 'undefined' && Java.available) {
    Java.perform(fn);
    return;
  }
  if (n > 4000) {
    log('Java never became available');
    return;
  }
  setTimeout(function () { whenJavaReady(fn, n + 1); }, 50);
}

// The MAM classes live in Company Portal's apk, loaded by a non-default class
// loader inside the Teams process. Try the default one first, then walk them all.
function useInAnyLoader(className) {
  try {
    return Java.use(className);
  } catch (e) {
    if (CFG.verbose) log('default loader cannot see ' + className);
  }
  var found = null;
  try {
    Java.enumerateClassLoaders({
      onMatch: function (loader) {
        if (found !== null) return;
        try {
          found = Java.ClassFactory.get(loader).use(className);
        } catch (e) { /* not this loader */ }
      },
      onComplete: function () { },
    });
  } catch (e) {
    warn('enumerateClassLoaders failed: ' + e.message);
  }
  return found;
}

var done = { verdict: false, dialog: false };

function installVerdict() {
  var Coordinator = useInAnyLoader('o.ConstantsScionAnalyticsMessageType');
  if (Coordinator === null) return false;
  var ReadyFuture = useInAnyLoader('com.microsoft.intune.mam.client.util.ReadyFuture');
  if (ReadyFuture === null) return false;

  var TRUE = Java.use('java.lang.Boolean').TRUE.value;

  Coordinator.onPostResume.overloads.forEach(function (ov) {
    ov.implementation = function (foreground) {
      var result = CFG.forceCompliant ? ReadyFuture.$new(TRUE) : ov.call(this, foreground);
      counters.verdict++;
      if (counters.verdict <= CFG.logLimit) {
        log('onPostResume(' + foreground + ') -> ' +
            (CFG.forceCompliant ? 'ReadyFuture(true)' : 'original'));
      }
      return result;
    };
  });
  log('hooked onPostResume');
  return true;
}

function installDialogSetting() {
  var Settings = useInAnyLoader('com.microsoft.intune.mam.client.app.InternalUserLocalSettings');
  if (Settings === null) return false;

  Settings.getManagedDialogDismissed.overloads.forEach(function (ov) {
    ov.implementation = function (identity) {
      var original = ov.call(this, identity);
      counters.dialog++;
      if (counters.dialog <= CFG.logLimit) {
        log('getManagedDialogDismissed = ' + original + ' -> ' +
            (CFG.dismissManagedDialog ? 'true' : 'original'));
      }
      return CFG.dismissManagedDialog ? true : original;
    };
  });
  log('hooked getManagedDialogDismissed');
  return true;
}

whenJavaReady(function () {
  var proc = Java.use('android.app.ActivityThread').currentProcessName();
  log('process = ' + proc);

  if (proc !== 'com.microsoft.teams') {
    warn('this script targets the Teams process; current process is ' + proc);
  }

  var attempts = 0;
  function attempt() {
    attempts++;
    if (!done.verdict) {
      try { done.verdict = installVerdict(); } catch (e) { warn('verdict: ' + e.message); }
    }
    if (!done.dialog) {
      try { done.dialog = installDialogSetting(); } catch (e) { warn('dialog: ' + e.message); }
    }
    if (done.verdict && done.dialog) {
      log('ready after ' + attempts + ' attempt(s)');
      return;
    }
    if (attempts > 200) {
      warn('gave up: verdict=' + done.verdict + ' dialog=' + done.dialog);
      return;
    }
    // The classes appear only after the MAM class loader has been built.
    setTimeout(attempt, 300);
  }
  attempt();
});
