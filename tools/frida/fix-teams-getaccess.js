/*
 * Teams only. Replaces the "获取访问权限" branch with the branch that lets the app run.
 *
 * MAMStartupUIBehaviorImpl.checkPolicy() ends in a switch on
 * action.getConditionalLaunchActionFragment():
 *
 *   0x1  shouldSkipFragment()? return : new ConditionalLaunchGetAccessFragment()
 *        -> setupConditionalLaunchFragment(f) -> replace(R.id.top, f, "get_access_ui")
 *   0x2  showConditionalLaunchDialogFragment(action)      // block dialog, e.g. rooted
 *   0x3..0x5 showConditionalLaunchFragment(action, cb)
 *   0x6  finishForResult(-1, null)                        // proceed
 *
 * Forcing shouldSkipFragment() alone left a blank activity, because branch 0x1
 * only returns. Branch 0x6 is the one that actually finishes the startup activity
 * and lets the original activity launch, so this hooks setupConditionalLaunchFragment
 * and, when handed the get-access fragment, performs the 0x6 outcome instead.
 *
 * One hook, no queue rewriting, no per-call logging in hot paths.
 *
 *   frida -U -f com.microsoft.teams -l fix-teams-getaccess.js -o getaccess.log
 */

'use strict';

var CFG = {
  // Also stop the "rooted device" dialog if the flow ever reaches it.
  suppressBlockDialog: true,
};

function log(m) {
  console.log('[ga] ' + m);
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

var doneStartup = false;
var doneDialog = false;

function installStartup() {
  var C = useInAnyLoader(
    'com.microsoft.intune.mam.client.app.startup.MAMStartupUIBehaviorImpl');
  if (C === null) return false;

  C.setupConditionalLaunchFragment.overloads.forEach(function (ov) {
    ov.implementation = function (fragment) {
      var name = '';
      try { name = fragment.getClass().getName(); } catch (e) { /* ignore */ }
      if (name.indexOf('ConditionalLaunchGetAccessFragment') >= 0) {
        log('get-access branch -> finishForResult(-1, null)');
        try {
          this.finishForResult(-1, null);
          return;
        } catch (e) {
          log('finishForResult failed: ' + e.message);
        }
        try {
          this.mActivity.value.finish();
          log('fell back to mActivity.finish()');
          return;
        } catch (e2) {
          log('mActivity.finish() failed: ' + e2.message);
        }
      }
      return ov.call(this, fragment);
    };
  });
  log('hooked setupConditionalLaunchFragment');
  return true;
}

function installDialog() {
  var C = useInAnyLoader(
    'com.microsoft.intune.mam.client.app.startup.ConditionalLaunchDialogFragment');
  if (C === null) return false;
  C.onDeviceNonCompliance.overloads.forEach(function (ov) {
    ov.implementation = function (action) {
      log('onDeviceNonCompliance(' + action + ')');
      if (!CFG.suppressBlockDialog) return ov.call(this, action);
      try {
        this.getActivity().finish();
        log('finished startup activity instead of showing the block page');
        return;
      } catch (e) {
        log('finish failed: ' + e.message);
      }
      return ov.call(this, action);
    };
  });
  log('hooked onDeviceNonCompliance');
  return true;
}

whenJavaReady(function () {
  log('process = ' + Java.use('android.app.ActivityThread').currentProcessName());

  var attempts = 0;
  function attempt() {
    attempts++;
    if (!doneStartup) {
      try { doneStartup = installStartup(); } catch (e) { log('startup: ' + e.message); }
    }
    if (!doneDialog) {
      try { doneDialog = installDialog(); } catch (e) { log('dialog: ' + e.message); }
    }
    if (doneStartup && doneDialog) {
      log('all hooks installed after ' + attempts + ' attempt(s)');
      return;
    }
    if (attempts > 200) {
      log('gave up: startup=' + doneStartup + ' dialog=' + doneDialog);
      return;
    }
    setTimeout(attempt, 300);
  }
  attempt();
});
