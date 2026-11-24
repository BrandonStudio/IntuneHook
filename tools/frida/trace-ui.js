/*
 * Which screen is actually on top, and which process builds it.
 *
 * The previous run proved the compliance hook fired
 * (assessComplianceState("com.microsoft.teams") -> true) and the page still came up,
 * so the screen is produced elsewhere. This logs, per process:
 *
 *   - every Activity instantiated (Instrumentation.newActivity)
 *   - ConditionalLaunchDialogFragment entry points (block page)
 *   - ConditionalLaunchGetAccessFragment entry points (get access page)
 *   - PolicyChecker.getInterfaceDescriptor -> the action queue
 *   - isDeviceCompliant -> the verdict, per process
 *
 * Read only.
 *
 *   uvx --from frida-tools python trace.py --script trace-ui.js --gating --no-spawn
 */

'use strict';

const DIALOG = 'com.microsoft.intune.mam.client.app.startup.ConditionalLaunchDialogFragment';
const GETACCESS = 'com.microsoft.intune.mam.client.app.startup.ConditionalLaunchGetAccessFragment';
const CHECKER = 'com.microsoft.intune.mam.policy.PolicyChecker';
const ABSTRACT = 'com.microsoft.intune.mam.client.ipc.AbstractAppPolicyEndpoint';

function log(m) {
  console.log('[ui] ' + m);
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

function hookAll(className, label, filter) {
  guard(label, function () {
    var C = Java.use(className);
    var names = Object.keys(C);
    var n = 0;
    names.forEach(function (m) {
      if (filter && !filter(m)) return;
      var fn = C[m];
      if (typeof fn !== 'function' || !fn.overloads) return;
      fn.overloads.forEach(function (ov) {
        var impl = function () {
          var args = Array.prototype.slice.call(arguments);
          var shown = args.map(function (a) {
            try { return a === null ? 'null' : String(a); } catch (e) { return '?'; }
          }).join(', ');
          log(label + '.' + m + '(' + shown + ')');
          return ov.call.apply(ov, [this].concat(args));
        };
        try {
          ov.implementation = impl;
          n++;
        } catch (e) { /* overload not hookable */ }
      });
    });
    log('hooked ' + n + ' overload(s) on ' + label);
  });
}

whenJavaReady(function () {
  var proc = Java.use('android.app.ActivityThread').currentProcessName();
  log('attached to ' + proc);

  // Activity construction tells us which screen, and in which process.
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

  // The two conditional launch screens.
  hookAll(GETACCESS, 'GetAccess', function (m) {
    return /^(onCreate|onCreateView|onResume|onStart|onViewCreated)$/.test(m);
  });
  hookAll(DIALOG, 'Block', function (m) {
    return /^(onCreate|onCreateView|onResume|onStart|onViewCreated|onDeviceNonCompliance|showBlockUI)$/.test(m);
  });

  // The decision, per process.
  guard('getInterfaceDescriptor', function () {
    var C = Java.use(CHECKER);
    C.getInterfaceDescriptor.overloads.forEach(function (ov) {
      ov.implementation = function () {
        var args = Array.prototype.slice.call(arguments);
        var r = ov.call.apply(ov, [this].concat(args));
        var s = 'null';
        try {
          var it = r.iterator();
          var out = [];
          while (it.hasNext()) out.push(String(it.next()));
          s = out.join(' -> ');
        } catch (e) { s = '(unreadable)'; }
        log(proc + ' actionQueue: ' + s);
        return r;
      };
    });
    log('hooked getInterfaceDescriptor');
  });

  guard('isDeviceCompliant', function () {
    var C = Java.use(ABSTRACT);
    C.isDeviceCompliant.overloads.forEach(function (ov) {
      ov.implementation = function (pkg) {
        var v = ov.call(this, pkg);
        log(proc + ' isDeviceCompliant(' + pkg + ') = ' + v);
        return v;
      };
    });
    log('hooked isDeviceCompliant');
  });

  log('ready');
});
