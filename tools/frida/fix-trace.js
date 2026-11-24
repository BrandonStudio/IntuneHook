/*
 * One run, both jobs: force the verdict and log the path that produced the screen.
 *
 * Verified against Company Portal 5.0.7068.0:
 *   AbstractAppPolicyEndpoint.isDeviceCompliant(String)Z   (public final)
 *       ok = !isXposeDetected() && assessComplianceState(pkg)
 *   MDMAppPolicyEndpoint.assessComplianceState(String)Z
 *       return !deviceOriginUseCase.getCurrentContentInsetLeft(pkg)
 *   MDMAppPolicyEndpoint.isXposeDetected()Z
 *       Class.forName("de.robv.android.xposed.XposedBridge" / XC_MethodReplacement)
 *   PolicyChecker.getInterfaceDescriptor(...)Queue        the action queue
 *   ConditionalLaunchDialogFragment.onDeviceNonCompliance(...)V   the block page
 *
 * Hooking isDeviceCompliant is the strongest single point: it is the aggregate
 * the rest of the SDK reads, and both terms feed into it. If the block page still
 * appears with this returning true, then the page is not driven by this method
 * and the log lines tell us which path actually built it.
 *
 * Every hook returns a value of its declared type. Nothing returns undefined, so
 * no null can reach native code.
 *
 *   uvx --from frida-tools python attach.py --script fix-trace.js
 */

'use strict';

const IMPL = 'com.microsoft.omadm.apppolicy.MDMAppPolicyEndpoint';
const ABSTRACT = 'com.microsoft.intune.mam.client.ipc.AbstractAppPolicyEndpoint';
const CHECKER = 'com.microsoft.intune.mam.policy.PolicyChecker';
const DIALOG = 'com.microsoft.intune.mam.client.app.startup.ConditionalLaunchDialogFragment';

var IN_COMPLIANT = false;

function log(m) {
  console.log('[ft] ' + m);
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

function guard(name, fn) {
  try {
    fn();
  } catch (e) {
    log('skip ' + name + ': ' + e.message);
  }
}

whenJavaReady(function () {
  var proc = Java.use('android.app.ActivityThread').currentProcessName();
  log('attached to ' + proc);

  // Strongest point: the aggregate the SDK reads.
  guard('isDeviceCompliant', function () {
    var C = Java.use(ABSTRACT);
    C.isDeviceCompliant.overloads.forEach(function (ov) {
      ov.implementation = function (pkg) {
        var original;
        try {
          IN_COMPLIANT = true;
          original = ov.call(this, pkg);
        } catch (e) {
          original = 'threw ' + e;
        } finally {
          IN_COMPLIANT = false;
        }
        log(proc + ' isDeviceCompliant(' + pkg + ') original=' + original + ' -> true');
        return true;
      };
    });
    log('hooked ' + ABSTRACT + '.isDeviceCompliant');
  });

  // The two terms, in case something else reads them directly.
  guard('assessComplianceState', function () {
    var C = Java.use(IMPL);
    C.assessComplianceState.overloads.forEach(function (ov) {
      ov.implementation = function (pkg) {
        if (!IN_COMPLIANT) log(proc + ' assessComplianceState(' + pkg + ') -> true');
        return true;
      };
    });
    log('hooked ' + IMPL + '.assessComplianceState');
  });

  guard('isXposeDetected', function () {
    var C = Java.use(IMPL);
    C.isXposeDetected.overloads.forEach(function (ov) {
      ov.implementation = function () {
        if (!IN_COMPLIANT) log(proc + ' isXposeDetected() -> false');
        return false;
      };
    });
    log('hooked ' + IMPL + '.isXposeDetected');
  });

  // Observation only: what built the screen.
  guard('getInterfaceDescriptor', function () {
    var C = Java.use(CHECKER);
    C.getInterfaceDescriptor.overloads.forEach(function (ov) {
      ov.implementation = function () {
        var args = Array.prototype.slice.call(arguments);
        var r = ov.call.apply(ov, [this].concat(args));
        var s = '(unreadable)';
        try {
          var it = r.iterator();
          var out = [];
          while (it.hasNext()) out.push(String(it.next()));
          s = out.length ? out.join(' -> ') : 'empty';
        } catch (e) { /* keep default */ }
        log(proc + ' actionQueue: ' + s);
        return r;
      };
    });
    log('hooked ' + CHECKER + '.getInterfaceDescriptor');
  });

  guard('onDeviceNonCompliance', function () {
    var C = Java.use(DIALOG);
    C.onDeviceNonCompliance.overloads.forEach(function (ov) {
      ov.implementation = function (action) {
        log(proc + ' onDeviceNonCompliance(' + action + ') <= block page');
        return ov.call(this, action);
      };
    });
    log('hooked ' + DIALOG + '.onDeviceNonCompliance');
  });

  guard('newActivity', function () {
    var I = Java.use('android.app.Instrumentation');
    I.newActivity.overloads.forEach(function (ov) {
      ov.implementation = function (cl, className, intent) {
        log(proc + ' newActivity ' + className);
        return ov.call(this, cl, className, intent);
      };
    });
    log('hooked Instrumentation.newActivity');
  });

  log('ready');
});
