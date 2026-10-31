/*
 * Minimal fix. Two hooks, nothing else.
 *
 * Chain, verified against Company Portal 5.0.7068.0:
 *
 *   com.microsoft.intune.mam.client.ipc.AbstractAppPolicyEndpoint
 *     public final isDeviceCompliant(String pkg)
 *         ok = !isXposeDetected() && assessComplianceState(pkg)
 *         if (!ok) -> expire compliance timers + destroySecrets(pkg, DEVICE_NON_COMPLIANT)
 *
 *   com.microsoft.omadm.apppolicy.MDMAppPolicyEndpoint
 *     isXposeDetected()Z            -> Class.forName("de.robv.android.xposed.*")   [measured false]
 *     assessComplianceState(pkg)Z   -> return !deviceOriginUseCase.getCurrentContentInsetLeft(pkg)
 *                                      [measured false: the origin state says this device is not clean]
 *
 *   false here becomes ConditionalLaunchAction.DEVICE_NON_COMPLIANCE, which
 *   ConditionalLaunchDialogFragment renders as:
 *     R.string.wg_non_compliant_title   /  R.string.wg_non_compliant_message
 *     "This app can't be used because you are using a rooted device..."
 *
 * Hook 1 stops the origin verdict from reaching the caller.
 * Hook 2 keeps the Xposed term false even on builds where LSPosed is in scope.
 * Both return a boolean of the declared type, so no null ever reaches JNI.
 *
 * The RASP coordinator (o.ConstantsScionAnalyticsMessageType) caches the verdict in
 * processPartial; a cached false is returned without re-running the checks, so the
 * field is also forced to true on any instance that already exists.
 *
 *   uvx --from frida-tools python trace.py --script fix-assess.js --gating --no-spawn
 */

'use strict';

const IMPL = 'com.microsoft.omadm.apppolicy.MDMAppPolicyEndpoint';
const RASP = 'o.ConstantsScionAnalyticsMessageType';

function log(m) {
  console.log('[fix] ' + m);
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

whenJavaReady(function () {
  var proc = Java.use('android.app.ActivityThread').currentProcessName();
  log('attached to ' + proc);

  try {
    var C = Java.use(IMPL);
    C.assessComplianceState.overloads.forEach(function (ov) {
      ov.implementation = function (pkg) {
        log(proc + ' assessComplianceState(' + pkg + ') -> true (was false)');
        return true;
      };
    });
    log('hooked assessComplianceState');
  } catch (e) {
    log('assessComplianceState: ' + e.message);
  }

  try {
    var X = Java.use(IMPL);
    X.isXposeDetected.overloads.forEach(function (ov) {
      ov.implementation = function () {
        log(proc + ' isXposeDetected -> false');
        return false;
      };
    });
    log('hooked isXposeDetected');
  } catch (e) {
    log('isXposeDetected: ' + e.message);
  }

  // Drop any verdict the coordinator cached before the hooks were in place.
  function clearCache() {
    var n = 0;
    try {
      Java.choose(RASP, {
        onMatch: function (inst) {
          try {
            if (inst.processPartial.value === false) {
              inst.processPartial.value = true;
              n++;
            }
          } catch (e) { /* field not present on this build */ }
        },
        onComplete: function () {
          log('cached processPartial cleared on ' + n + ' coordinator instance(s)');
        }
      });
    } catch (e) {
      log('cache clear skipped: ' + e.message);
    }
  }
  setTimeout(clearCache, 3000);

  log('ready');
});
