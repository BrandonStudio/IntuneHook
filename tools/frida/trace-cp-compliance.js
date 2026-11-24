/*
 * Company Portal — one pass, read only. No forcing, no return-value changes.
 *
 * The whole chain, in the order it executes (all verified against 5.0.7068.0):
 *
 *   o.ConstantsScionAnalyticsMessageType.onPostResume(Z)Future
 *        conditional launch asks the RASP coordinator on every resume;
 *        if processPartial is false it returns the cached verdict and logs
 *        "cached non compliant result" (TrackedOccurrence ORIGIN_CHECK_NON_COMPLIANT)
 *
 *   o.ConstantsScionAnalyticsMessageType.onSupportActionModeStarted(Z)Z
 *        runs the checks, logging "In-house checks", "MAM RASP checks",
 *        "OMADM RASP checks"
 *
 *   com.microsoft.intune.mam.client.ipc.AbstractAppPolicyEndpoint.isDeviceCompliant(String)Z
 *        boolean ok = !isXposeDetected() && assessComplianceState(pkg)
 *        if (!ok) expire compliance timers + destroySecrets(DEVICE_NON_COMPLIANT)
 *
 *   com.microsoft.omadm.apppolicy.MDMAppPolicyEndpoint.isXposeDetected()Z
 *        Class.forName("de.robv.android.xposed.XposedBridge" /
 *                      "de.robv.android.xposed.XC_MethodReplacement")
 *
 *   com.microsoft.omadm.apppolicy.MDMAppPolicyEndpoint.assessComplianceState(String)Z
 *        the second term, obfuscated body
 *
 *   com.microsoft.intune.mam.policy.PolicyChecker.getInterfaceDescriptor(...)Queue
 *        the action queue that decides the screen
 *
 *   com.microsoft.intune.mam.client.app.startup.ConditionalLaunchDialogFragment
 *        .onDeviceNonCompliance(DeviceComplianceFailureAction)V
 *        the "This app can't be used because you are using a rooted device" page
 *        (R.string.wg_non_compliant_title / wg_non_compliant_message)
 *
 * Run:
 *   uvx --from frida-tools python trace.py --script trace-cp-compliance.js --gating
 */

'use strict';

const IMPL = 'com.microsoft.omadm.apppolicy.MDMAppPolicyEndpoint';
const ABSTRACT = 'com.microsoft.intune.mam.client.ipc.AbstractAppPolicyEndpoint';
const ENDPOINTS = [
  ABSTRACT,
  'com.microsoft.intune.mam.client.ipc.AppPolicyEndpointProxy',
  'com.microsoft.intune.mam.client.ipc.AppPolicyEndpointWrapper',
];
const CHECKER = 'com.microsoft.intune.mam.policy.PolicyChecker';
const DIALOG = 'com.microsoft.intune.mam.client.app.startup.ConditionalLaunchDialogFragment';
const RASP = 'o.ConstantsScionAnalyticsMessageType';

const FLAG_NAMES = {
  0x1: 'PIN',
  0x2: 'AUTH',
  0x4: 'COMPLIANCE',
  0x8: 'VER',
  0x10: 'CHECKIN_TIMEOUT',
  0x20: 'OFFLINE_GRACE',
  0x80: 'DEVICE_ELSE_WIPE',
  0x100: 'DEVICE_ELSE_BLOCK',
  0x200: 'DISABLE_BIOMETRIC_AUTH',
  0x400: 'VERIFY_APPS',
  0x800: 'DEVICE_ATTESTATION',
  0x1000: 'GOOGLE_PLAY_SERVICES',
  0x4000000: 'WPJ_REQUIRED',
};

var COUNTS = {};

function log(m) {
  console.log('[trace] ' + m);
}

function counted(key, detail) {
  COUNTS[key] = (COUNTS[key] || 0) + 1;
  log(key + ' #' + COUNTS[key] + (detail === undefined ? '' : ' ' + detail));
}

function guard(name, fn) {
  try {
    fn();
  } catch (e) {
    log('skip ' + name + ': ' + e.message);
  }
}

function whenJavaReady(fn, attempt) {
  var n = attempt || 0;
  if (typeof Java !== 'undefined' && Java.available) {
    Java.perform(fn);
    return;
  }
  if (n === 0) log('waiting for the ART runtime');
  if (n > 4000) {
    log('Java never became available');
    return;
  }
  setTimeout(function () { whenJavaReady(fn, n + 1); }, 50);
}

function describe(mask) {
  var names = [];
  Object.keys(FLAG_NAMES).forEach(function (k) {
    var bit = Number(k);
    if ((mask & bit) === bit) names.push(FLAG_NAMES[k]);
  });
  return names.length === 0 ? 'none' : names.join('|');
}

function queueContents(queue) {
  try {
    if (queue == null) return 'null';
    var it = queue.iterator();
    var out = [];
    while (it.hasNext()) out.push(String(it.next()));
    return out.length === 0 ? 'empty' : out.join(' -> ');
  } catch (e) {
    return '(unreadable)';
  }
}

function futureValue(f) {
  try {
    if (f == null) return 'null';
    if (!f.isDone()) return 'pending';
    return String(f.get());
  } catch (e) {
    return '(unreadable)';
  }
}

whenJavaReady(function () {
  var proc = Java.use('android.app.ActivityThread').currentProcessName();
  log('attached to ' + proc);

  // Term 1 of isDeviceCompliant.
  guard('isXposeDetected', function () {
    var C = Java.use(IMPL);
    C.isXposeDetected.overloads.forEach(function (ov) {
      ov.implementation = function () {
        var v = ov.call(this);
        counted('isXposeDetected', '= ' + v);
        return v;
      };
    });
    log('hooked ' + IMPL + '.isXposeDetected');
  });

  // Term 2 of isDeviceCompliant.
  guard('assessComplianceState', function () {
    var C = Java.use(IMPL);
    C.assessComplianceState.overloads.forEach(function (ov) {
      ov.implementation = function (pkg) {
        var v = ov.call(this, pkg);
        counted('assessComplianceState', '(' + pkg + ') = ' + v);
        return v;
      };
    });
    log('hooked ' + IMPL + '.assessComplianceState');
  });

  // The AND of the two.
  guard('isDeviceCompliant', function () {
    var C = Java.use(ABSTRACT);
    C.isDeviceCompliant.overloads.forEach(function (ov) {
      ov.implementation = function (pkg) {
        var v = ov.call(this, pkg);
        counted('isDeviceCompliant', '(' + pkg + ') = ' + v + '  <= ' + (v ? 'compliant' : 'NOT compliant'));
        return v;
      };
    });
    log('hooked ' + ABSTRACT + '.isDeviceCompliant');
  });

  // Cached verdict + the check runner.
  guard('rasp', function () {
    var C = Java.use(RASP);
    C.onPostResume.overloads.forEach(function (ov) {
      ov.implementation = function (fg) {
        var f = ov.call(this, fg);
        var cache = '?';
        try { cache = this.processPartial.value; } catch (e) { /* ignore */ }
        counted('onPostResume', '(foreground=' + fg + ') cachedProcessPartial=' + cache +
                ' -> ' + futureValue(f));
        return f;
      };
    });
    C.onSupportActionModeStarted.overloads.forEach(function (ov) {
      ov.implementation = function (fg) {
        counted('raspChecks', 'START (foreground=' + fg + ')');
        var v = ov.call(this, fg);
        counted('raspChecks', 'END = ' + v);
        return v;
      };
    });
    log('hooked ' + RASP + '.onPostResume / onSupportActionModeStarted');
  });

  // Input mask.
  ENDPOINTS.forEach(function (className) {
    guard(className + '.mustCheckPolicies', function () {
      var C = Java.use(className);
      C.mustCheckPolicies.overloads.forEach(function (ov) {
        ov.implementation = function () {
          var args = Array.prototype.slice.call(arguments);
          var r = ov.call.apply(ov, [this].concat(args));
          counted('mustCheckPolicies', '0x' + r.toString(16) + ' (' + describe(r) + ')');
          return r;
        };
      });
      log('hooked ' + className + '.mustCheckPolicies');
    });
  });

  // Output queue.
  guard('getInterfaceDescriptor', function () {
    var C = Java.use(CHECKER);
    C.getInterfaceDescriptor.overloads.forEach(function (ov) {
      ov.implementation = function () {
        var args = Array.prototype.slice.call(arguments);
        var r = ov.call.apply(ov, [this].concat(args));
        counted('actionQueue', queueContents(r));
        return r;
      };
    });
    log('hooked ' + CHECKER + '.getInterfaceDescriptor');
  });

  // The page.
  guard('onDeviceNonCompliance', function () {
    var C = Java.use(DIALOG);
    C.onDeviceNonCompliance.overloads.forEach(function (ov) {
      ov.implementation = function (action) {
        counted('onDeviceNonCompliance', '(' + action + ') <= the block page is showing');
        return ov.call(this, action);
      };
    });
    log('hooked ' + DIALOG + '.onDeviceNonCompliance');
  });

  log('ready');
});
