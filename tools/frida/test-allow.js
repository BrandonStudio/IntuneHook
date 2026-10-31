/*
 * Remove the two independent sources that put a screen in the queue.
 *
 * Verified in PolicyChecker.MediaBrowserCompatItemCallback (the queue builder):
 *
 *   line 610  if (showManagedDialog) q.add(SHOW_GET_ACCESS_SCREEN)
 *             where showManagedDialog comes from
 *               InternalUserLocalSettings.getManagedDialogDismissed(identity)
 *               && !SdmInfoRepository.isSharedDevice()
 *             -> NOT derived from the mustCheckPolicies mask
 *
 *   line 642  if (asBinder(policy, mask, EnumSet))
 *   line 643    a = submitDcfTokenResultSilent()
 *   line 645    if (a == DEVICE_NON_COMPLIANCE) q.add(DEVICE_NON_COMPLIANCE)
 *             -> scheduled by the mask's COMPLIANCE bit, verdict from the DCF result
 *
 *   line 796  q.add(NONE)   unconditionally, at the end
 *
 * So with no actions added, the head is NONE, and checkPolicy takes the
 * "finishForResult(-1, null)" branch: restart original activity, setResult, finish.
 *
 * This hooks the two inputs and reports the head. Nothing else is touched.
 *
 *   frida -U -f com.microsoft.teams -l test-allow.js -o allow.log
 */

'use strict';

var CFG = {
  dismissManagedDialog: true,   // kills SHOW_GET_ACCESS_SCREEN
  zeroMask: true,               // kills every bit-driven action, incl. DEVICE_NON_COMPLIANCE
  logLimit: 20,
};

var logged = 0;

function log(m) {
  console.log('[allow] ' + m);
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

var done = { mask: false, dialog: false, queue: false };

function installMask() {
  var C = useInAnyLoader('com.microsoft.intune.mam.policy.PolicyChecker');
  if (C === null) return false;
  C.getExtras.overloads.forEach(function (ov) {
    ov.implementation = function (identity) {
      var real = ov.call(this, identity);
      if (logged < CFG.logLimit) {
        log('getExtras = 0x' + real.toString(16) + ' -> 0x0');
        logged++;
      }
      return CFG.zeroMask ? 0 : real;
    };
  });
  log('hooked getExtras');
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
        var head = q.peek();
        log('queue head = ' + (head === null ? 'null' : String(head)) +
            '  (size ' + q.size() + ')');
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
    if (!done.mask) { try { done.mask = installMask(); } catch (e) { log('mask: ' + e.message); } }
    if (!done.dialog) {
      try { done.dialog = installDialogSetting(); } catch (e) { log('dialog: ' + e.message); }
    }
    if (!done.queue) { try { done.queue = installQueueProbe(); } catch (e) { log('queue: ' + e.message); } }

    if (done.mask && done.dialog && done.queue) {
      log('ready after ' + attempts + ' attempt(s)');
      return;
    }
    if (attempts > 200) {
      log('gave up: mask=' + done.mask + ' dialog=' + done.dialog + ' queue=' + done.queue);
      return;
    }
    setTimeout(attempt, 300);
  }
  attempt();
});
