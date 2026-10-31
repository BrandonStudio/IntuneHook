/*
 * Company Portal — force the two terms of isDeviceCompliant() off, and log the
 * decision points around them.
 *
 * Verified against Company Portal 5.0.7068.0:
 *
 *   com.microsoft.intune.mam.client.ipc.AbstractAppPolicyEndpoint
 *     public final isDeviceCompliant(String)Z
 *       boolean ok = !isXposeDetected() && assessComplianceState(pkg);
 *       if (!ok) { expire compliance timers; destroySecrets(pkg, DEVICE_NON_COMPLIANT); }
 *       return ok;
 *
 *     protected abstract isXposeDetected()Z           -> MDMAppPolicyEndpoint
 *     protected abstract assessComplianceState(String)Z -> MDMAppPolicyEndpoint
 *
 *   com.microsoft.omadm.apppolicy.MDMAppPolicyEndpoint
 *     public isXposeDetected()Z
 *       -> o.appStart: Class.forName("de.robv.android.xposed.XposedBridge" /
 *                                    "de.robv.android.xposed.XC_MethodReplacement")
 *
 *   com.microsoft.intune.mam.policy.PolicyChecker
 *     public getInterfaceDescriptor(MAMIdentity, InternalAppPolicy, EnumSet)Queue
 *     private mustCheckPolicies(...) -> int bitmask, via AppPolicyEndpoint
 *
 *   com.microsoft.intune.mam.client.app.startup.ConditionalLaunchDialogFragment
 *     private onDeviceNonCompliance(DeviceComplianceFailureAction)V
 *       -> showBlockUI(R.string.wg_non_compliant_title, R.string.wg_non_compliant_message)
 *
 * What this script does:
 *   - isXposeDetected()  -> logs the call, returns false            (no call-through)
 *   - isDeviceCompliant() -> logs pkg, returns true                 (no call-through)
 *   - mustCheckPolicies   -> logs the mask, unchanged
 *   - getInterfaceDescriptor -> logs the action queue, unchanged
 *   - onDeviceNonCompliance  -> logs, unchanged (if this fires, the page is up)
 *
 * Run:
 *   uvx --from frida-tools python trace.py --script hook-cp-gate.js --gating
 *   frida -U -f com.microsoft.windowsintune.companyportal -l hook-cp-gate.js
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

const CFG = {
  forceXposeClear: true,
  forceCompliant: true,
};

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

function log(m) {
  console.log('[gate] ' + m);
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

whenJavaReady(function () {
  var proc = Java.use('android.app.ActivityThread').currentProcessName();
  log('attached to ' + proc);

  // The gate: Xposed class lookup inside Company Portal's own class loader.
  guard('isXposeDetected', function () {
    var C = Java.use(IMPL);
    C.isXposeDetected.overloads.forEach(function (ov) {
      ov.implementation = function () {
        log(proc + ' isXposeDetected() called -> forced false');
        return CFG.forceXposeClear ? false : ov.call(this);
      };
    });
    log('hooked ' + IMPL + '.isXposeDetected');
  });

  // The aggregate decision.
  guard('isDeviceCompliant', function () {
    var C = Java.use(ABSTRACT);
    C.isDeviceCompliant.overloads.forEach(function (ov) {
      ov.implementation = function (pkg) {
        log(proc + ' isDeviceCompliant(' + pkg + ') called -> ' +
            (CFG.forceCompliant ? 'forced true' : 'passthrough'));
        return CFG.forceCompliant ? true : ov.call(this, pkg);
      };
    });
    log('hooked ' + ABSTRACT + '.isDeviceCompliant');
  });

  // Input to the conditional launch: which checks are scheduled.
  ENDPOINTS.forEach(function (className) {
    guard(className + '.mustCheckPolicies', function () {
      var C = Java.use(className);
      C.mustCheckPolicies.overloads.forEach(function (ov) {
        ov.implementation = function () {
          var args = Array.prototype.slice.call(arguments);
          var result = ov.call.apply(ov, [this].concat(args));
          log(proc + ' mustCheckPolicies 0x' + result.toString(16) + ' (' + describe(result) + ')');
          return result;
        };
      });
      log('hooked ' + className + '.mustCheckPolicies');
    });
  });

  // Output of the conditional launch.
  guard('getInterfaceDescriptor', function () {
    var C = Java.use(CHECKER);
    C.getInterfaceDescriptor.overloads.forEach(function (ov) {
      ov.implementation = function () {
        var args = Array.prototype.slice.call(arguments);
        var result = ov.call.apply(ov, [this].concat(args));
        log(proc + ' action queue: ' + queueContents(result));
        return result;
      };
    });
    log('hooked ' + CHECKER + '.getInterfaceDescriptor');
  });

  // The page itself. If this fires, the "rooted device" block is on screen.
  guard('onDeviceNonCompliance', function () {
    var C = Java.use(DIALOG);
    C.onDeviceNonCompliance.overloads.forEach(function (ov) {
      ov.implementation = function (action) {
        log(proc + ' onDeviceNonCompliance(' + action + ') <= the block page is showing');
        return ov.call(this, action);
      };
    });
    log('hooked ' + DIALOG + '.onDeviceNonCompliance');
  });

  log('ready');
});
