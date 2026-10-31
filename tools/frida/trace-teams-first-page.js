/*
 * Who decides the FIRST page ("获取访问权限"), before any tap?
 *
 * Known from the block-page trace:
 *   checkPolicy() -> handleCLAction() -> waitForOriginCheck -> onDeviceNonCompliance(BLOCK)
 *
 * This script looks one step earlier. In MAMStartupUIBehaviorImpl (loaded in the
 * Teams process from Company Portal's base.apk) the candidates are:
 *
 *   findStartupUIFragment(Activity)            : Fragment   which fragment to show
 *   setupConditionalLaunchFragment(base)       : void       wires it up
 *   shouldSkipFragment()                       : boolean    skip the gate entirely
 *   onAfterActivityCreate(Activity, Bundle)    : void       entry point
 *
 * and in PolicyChecker, the per-method producers of a ConditionalLaunchAction:
 *   getExtras(MAMIdentity) : int                       the mustCheckPolicies mask
 *   notify(InternalAppPolicy, MAMIdentity, int, RestrictionState) : ConditionalLaunchAction
 *   IconCompatParcelizer(InternalAppPolicy, MAMIdentity, RestrictionState, boolean)
 *   RemoteActionCompatParcelizer(MAMIdentity, InternalAppPolicy) : boolean
 *
 * Observation only: every hook calls through and logs. Nothing is rewritten, so
 * this cannot change what the app does or stall the main thread.
 *
 *   frida -U -f com.microsoft.teams -l trace-teams-first-page.js -o first.log
 */

'use strict';

var HOOKED = Object.create(null);

function log(m) {
  console.log('[first] ' + m);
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

function brief(v) {
  try {
    if (v === null) return 'null';
    var s = String(v);
    return s.length > 160 ? s.substring(0, 160) + '...' : s;
  } catch (e) {
    return '?';
  }
}

function hookMethods(className, label, methods) {
  var key = className + '|' + methods.join(',');
  if (HOOKED[key]) return false;
  var C = useInAnyLoader(className);
  if (C === null) return false;
  HOOKED[key] = true;

  methods.forEach(function (m) {
    if (C[m] === undefined) {
      log(label + '.' + m + ' not present');
      return;
    }
    C[m].overloads.forEach(function (ov) {
      ov.implementation = function () {
        var args = Array.prototype.slice.call(arguments);
        var out = ov.call.apply(ov, [this].concat(args));
        var shown = args.map(brief).join(', ');
        log(label + '.' + m + '(' + shown + ') = ' + brief(out));
        return out;
      };
    });
  });
  log('hooked ' + label + ' [' + methods.join(', ') + ']');
  return true;
}

var TARGETS = [
  ['com.microsoft.intune.mam.client.app.startup.MAMStartupUIBehaviorImpl', 'UI',
    ['onBeforeActivityCreate', 'onAfterActivityCreate', 'shouldSkipFragment',
     'findStartupUIFragment', 'setupConditionalLaunchFragment',
     'showConditionalLaunchFragment', 'showConditionalLaunchDialogFragment']],
  ['com.microsoft.intune.mam.policy.PolicyChecker', 'PolicyChecker',
    ['getExtras', 'notify', 'IconCompatParcelizer', 'RemoteActionCompatParcelizer']],
  ['com.microsoft.intune.mam.client.app.startup.ConditionalLaunchGetAccessFragment', 'GetAccess',
    ['onCreate', 'onCreateView', 'onResume']],
];

whenJavaReady(function () {
  log('process = ' + Java.use('android.app.ActivityThread').currentProcessName());

  var pending = TARGETS.length;
  var attempts = 0;

  function attempt() {
    attempts++;
    var left = 0;
    TARGETS.forEach(function (t) {
      if (!hookMethods(t[0], t[1], t[2])) left++;
    });
    if (left === 0) {
      log('all targets hooked after ' + attempts + ' attempt(s)');
      return;
    }
    if (attempts > 200) {
      log('gave up, ' + left + ' target(s) not reachable');
      return;
    }
    setTimeout(attempt, 300);
  }
  attempt();
});
