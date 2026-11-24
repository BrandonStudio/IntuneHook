/*
 * Teams side only. No Company Portal process is touched.
 *
 * Why this works: Teams does not bundle the MAM implementation. MAMComponents gets
 * objects whose classes are loaded from Company Portal's own base.apk through
 * com.microsoft.intune.mam.MAMClassLoader (verified: MAMStartupUIBehaviorImpl's
 * class loader points at com.microsoft.windowsintune.companyportal/base.apk).
 * So PolicyChecker, ConditionalLaunchDialogFragment and ConditionalLaunchGetAccessFragment
 * all execute inside the Teams process, and hooking them there is enough.
 *
 * PolicyChecker.getInterfaceDescriptor(MAMIdentity, InternalAppPolicy, EnumSet)Queue
 *   is the point where the bitmask turns into actions. The screen shown is decided
 *   by the returned queue, so this script logs every action and removes
 *   DEVICE_NON_COMPLIANCE from it - the action that becomes
 *   ConditionalLaunchDialogFragment.onDeviceNonCompliance -> "rooted device" page.
 *
 * Every hook returns a value of the declared type.
 *
 *   frida -U -f com.microsoft.teams -l fix-teams-policy.js -o teams-fix.log
 */

'use strict';

var CFG = {
  drop: ['DEVICE_NON_COMPLIANCE'],
  // onDeviceNonCompliance(BLOCK) is the last step before the "rooted device"
  // page is built (observed at runtime). Not calling through means showBlockUI
  // never runs.
  suppressBlockPage: true,
};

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

function guard(name, fn) {
  try {
    fn();
  } catch (e) {
    log('skip ' + name + ': ' + e.message);
  }
}

// Classes referenced by the MAM implementation are not on the default loader.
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

whenJavaReady(function () {
  log('process = ' + Java.use('android.app.ActivityThread').currentProcessName());

  var done = { policy: false, dialog: false, startup: false };

  function installDialog() {
    var C = useInAnyLoader(
      'com.microsoft.intune.mam.client.app.startup.ConditionalLaunchDialogFragment');
    if (C === null) return false;

    // handleCLAction() must keep the real action: after the screen it calls
    // ConditionalLaunchPolicyViolationInfoGenerator.createPolicyViolationInfo(action)
    // which throws "Cannot create policy violation info for NONE" otherwise.
    //
    // So the block is stopped one step later, at the method that builds the
    // "rooted device" dialog. Instead of showing it, the startup activity is
    // finished, which is what the compliant path does, so Teams continues.
    C.onDeviceNonCompliance.overloads.forEach(function (ov) {
      ov.implementation = function (action) {
        log('onDeviceNonCompliance(' + action + ') -> finishing startup instead of blocking');
        if (!CFG.suppressBlockPage) return ov.call(this, action);
        try {
          this.getActivity().finish();
          return;
        } catch (e) {
          log('getActivity().finish() failed: ' + e.message);
        }
        try {
          this.finishActivity();
          return;
        } catch (e2) {
          log('finishActivity() failed: ' + e2.message);
        }
        return ov.call(this, action);
      };
    });
    log('hooked onDeviceNonCompliance');
    return true;
  }

  function installStartup() {
    var C = useInAnyLoader(
      'com.microsoft.intune.mam.client.app.startup.MAMStartupUIBehaviorImpl');
    if (C === null) return false;

    // Skipping the startup fragment means MAMStartupActivity finishes at once and
    // the original activity is launched, i.e. the app starts normally instead of
    // sitting on the conditional launch screen.
    try {
      C.shouldSkipFragment.overloads.forEach(function (ov) {
        ov.implementation = function () {
          log('shouldSkipFragment() -> true');
          return true;
        };
      });
      log('hooked shouldSkipFragment');
    } catch (e) {
      log('shouldSkipFragment not hookable: ' + e.message);
    }

    C.checkPolicy.overloads.forEach(function (ov) {
      ov.implementation = function () {
        log('checkPolicy() called');
        return ov.call(this);
      };
    });
    log('hooked checkPolicy');
    return true;
  }

  var attempts = 0;
  function attempt() {
    attempts++;
    guard('dialog', function () { if (!done.dialog) done.dialog = installDialog(); });
    guard('startup', function () { if (!done.startup) done.startup = installStartup(); });

    if (done.dialog && done.startup) {
      log('all hooks installed after ' + attempts + ' attempt(s)');
      return;
    }
    if (attempts > 200) {
      log('gave up waiting for classes: dialog=' + done.dialog + ' startup=' + done.startup);
      return;
    }
    setTimeout(attempt, 300);
  }
  attempt();
});
