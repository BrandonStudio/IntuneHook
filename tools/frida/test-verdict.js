/*
 * Upstream of the queue: make the compliance verdict true at its source.
 *
 * Chain, each step verified in smali:
 *
 *   PolicyChecker.MediaBrowserCompatItemCallback(...)
 *     if (asBinder(policy, mask, EnumSet))
 *         a = submitDcfTokenResultSilent()
 *         if (a == DEVICE_NON_COMPLIANCE) q.add(a)
 *
 *   submitDcfTokenResultSilent()
 *     Future f = SipHash128.onPostResume(true)     // SipHash128 is a FIELD,
 *                                                  // its type is o.ConstantsScionAnalytics
 *     if (!f.isDone()) return ORIGIN_CHECK_PENDING
 *     return (Boolean) f.get() ? NONE : DEVICE_NON_COMPLIANCE
 *
 *   o.ConstantsScionAnalyticsMessageType.onPostResume(boolean)Future
 *     cached result in field processPartial, timestamp in calculateTag
 *     otherwise submits o.waitForAndApplyImageDownload to a ScheduledThreadPoolExecutor
 *     that runs the RASP checks and ends in
 *       AppPolicyEndpoint.isDeviceCompliant(pkg)
 *
 * This hooks onPostResume and returns an already-completed Future(true), so the
 * queue builder receives "compliant" from its own upstream and appends NONE
 * instead of DEVICE_NON_COMPLIANCE. The get-access page is removed separately
 * through getManagedDialogDismissed, because it is controlled by that local
 * setting and not by the verdict.
 *
 *   frida -U -f com.microsoft.teams -l test-verdict.js -o verdict.log
 */

'use strict';

var CFG = { forceCompliant: true, dismissManagedDialog: true, logLimit: 20 };

var logged = 0;

function log(m) {
  console.log('[verdict] ' + m);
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

function useInAnyLoader(className) {
  try {
    return Java.use(className);
  } catch (e) { /* fall through */ }
  var found = null;
  try {
    Java.enumerateClassLoaders({
      onMatch: function (l) {
        if (found !== null) return;
        try { found = Java.ClassFactory.get(l).use(className); } catch (e2) { }
      },
      onComplete: function () { },
    });
  } catch (e) { /* ignore */ }
  return found;
}

var done = { verdict: false, dialog: false, queue: false };

function installVerdict() {
  var C = useInAnyLoader('o.ConstantsScionAnalyticsMessageType');
  var R = useInAnyLoader('com.microsoft.intune.mam.client.util.ReadyFuture');
  if (C === null || R === null) return false;
  var TRUE = Java.use('java.lang.Boolean').TRUE.value;

  C.onPostResume.overloads.forEach(function (ov) {
    ov.implementation = function (foreground) {
      if (CFG.forceCompliant) {
        if (logged < CFG.logLimit) {
          log('onPostResume(' + foreground + ') -> ReadyFuture(true)');
          logged++;
        }
        return R.$new(TRUE);
      }
      return ov.call(this, foreground);
    };
  });
  log('hooked onPostResume');
  return true;
}

function installDialogSetting() {
  var C = useInAnyLoader('com.microsoft.intune.mam.client.app.InternalUserLocalSettings');
  if (C === null) return false;
  C.getManagedDialogDismissed.overloads.forEach(function (ov) {
    ov.implementation = function (identity) {
      var real = ov.call(this, identity);
      if (logged < CFG.logLimit) {
        log('getManagedDialogDismissed = ' + real + ' -> true');
        logged++;
      }
      return CFG.dismissManagedDialog ? true : real;
    };
  });
  log('hooked getManagedDialogDismissed');
  return true;
}

function installQueueProbe() {
  var C = useInAnyLoader('com.microsoft.intune.mam.policy.PolicyChecker');
  if (C === null) return false;
  C.getInterfaceDescriptor.overloads.forEach(function (ov) {
    ov.implementation = function () {
      var args = Array.prototype.slice.call(arguments);
      var q = ov.call.apply(ov, [this].concat(args));
      try {
        log('queue head = ' + String(q.peek()) + '  (size ' + q.size() + ')');
      } catch (e) {
        log('peek failed: ' + e.message);
      }
      return q;
    };
  });
  log('hooked getInterfaceDescriptor');
  return true;
}

whenJavaReady(function () {
  log('process = ' + Java.use('android.app.ActivityThread').currentProcessName());
  var attempts = 0;

  function attempt() {
    attempts++;
    if (!done.verdict) { try { done.verdict = installVerdict(); } catch (e) { log('verdict: ' + e.message); } }
    if (!done.dialog) { try { done.dialog = installDialogSetting(); } catch (e) { log('dialog: ' + e.message); } }
    if (!done.queue) { try { done.queue = installQueueProbe(); } catch (e) { log('queue: ' + e.message); } }

    if (done.verdict && done.dialog && done.queue) {
      log('ready after ' + attempts + ' attempt(s)');
      return;
    }
    if (attempts > 200) {
      log('gave up: verdict=' + done.verdict + ' dialog=' + done.dialog + ' queue=' + done.queue);
      return;
    }
    setTimeout(attempt, 300);
  }
  attempt();
});
