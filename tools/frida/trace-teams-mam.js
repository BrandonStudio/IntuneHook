/*
 * The block page lives in Teams, not in Company Portal.
 *
 * Evidence for that, measured:
 *   - Company Portal's main process never runs isDeviceCompliant /
 *     onDeviceNonCompliance while the page is on screen.
 *   - :e:o.zzapb is android:isolatedProcess="true"; it cannot show UI.
 *   - Teams contains com.microsoft.intune.mam.client.app.startup.MAMStartupActivity,
 *     MAMComplianceBlockActivity and MAMComplianceUIBehavior, and Teams really does
 *     create MAMStartupActivity at launch (observed).
 *
 * MAMComplianceBlockActivity.onCreate only calls
 *     MAMComplianceUIBehavior.onAfterActivityCreate(activity, extras)
 * so the behaviour object is where the page and the decision meet.
 *
 * This script: logs every MAM behaviour call in Teams, logs which behaviours
 * MAMComponents hands out, and (optionally) finishes the block activity before it
 * can be shown, so the effect of suppressing it can be observed directly.
 *
 *   frida -U -f com.microsoft.teams -l trace-teams-mam.js -o teams-mam.log
 */

'use strict';

var CFG = {
  suppressBlockActivity: true,
};

function log(m) {
  console.log('[mam] ' + m);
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

function hookMethod(className, method, label, onEnter) {
  guard(label, function () {
    var C = Java.use(className);
    var f = C[method];
    if (f === undefined) {
      log('no such method: ' + label);
      return;
    }
    f.overloads.forEach(function (ov) {
      ov.implementation = function () {
        var args = Array.prototype.slice.call(arguments);
        var shown = args.map(function (a) {
          try { return a === null ? 'null' : String(a); } catch (e) { return '?'; }
        }).join(', ');
        if (onEnter) {
          var r = onEnter(this, args);
          if (r !== undefined) {
            log(label + '(' + shown + ') -> ' + r);
            return r;
          }
        }
        var out = ov.call.apply(ov, [this].concat(args));
        log(label + '(' + shown + ') = ' + out);
        return out;
      };
    });
    log('hooked ' + label);
  });
}

whenJavaReady(function () {
  var proc = Java.use('android.app.ActivityThread').currentProcessName();
  log('process = ' + proc);

  // Which behaviours does MAMComponents hand out, and are they proxies?
  guard('MAMComponents.get', function () {
    var M = Java.use('com.microsoft.intune.mam.client.app.MAMComponents');
    M.get.overloads.forEach(function (ov) {
      ov.implementation = function (cls) {
        var out = ov.call(this, cls);
        var name = '?';
        try { name = cls.getName(); } catch (e) { /* ignore */ }
        log('MAMComponents.get(' + name + ') = ' + out);
        return out;
      };
    });
    log('hooked MAMComponents.get');
  });

  // The block screen.
  hookMethod('com.microsoft.intune.mam.client.app.startup.MAMComplianceBlockActivity',
    'onCreate', 'BlockActivity.onCreate', function (self, args) {
      if (!CFG.suppressBlockActivity) return undefined;
      log('BlockActivity suppressed (finish before UI)');
      self.finish();
      return undefined; // still call through, but the activity is already finishing
    });

  // The behaviour that owns the page logic.
  [
    'onBeforeActivityCreate',
    'onAfterActivityCreate',
    'onBackPressed',
    'onStart',
    'onResume',
  ].forEach(function (m) {
    hookMethod('com.microsoft.intune.mam.client.app.startup.MAMComplianceUIBehavior', m,
      'ComplianceBehavior.' + m);
  });

  // The get-access screen.
  hookMethod('com.microsoft.intune.mam.client.app.startup.MAMStartupActivity',
    'onCreate', 'StartupActivity.onCreate');
  hookMethod('com.microsoft.intune.mam.client.app.startup.MAMStartupUIBehavior',
    'onBeforeActivityCreate', 'StartupBehavior.onBeforeActivityCreate');
  hookMethod('com.microsoft.intune.mam.client.app.startup.MAMStartupUIBehavior',
    'onAfterActivityCreate', 'StartupBehavior.onAfterActivityCreate');

  log('ready');
});
