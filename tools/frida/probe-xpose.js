/*
 * Does the "Xposed detected" gate actually fire on this device?
 *
 * AbstractAppPolicyEndpoint.isDeviceCompliant() is:
 *
 *     boolean ok = !isXposeDetected() && assessComplianceState(pkg);
 *     if (!ok) { expireComplianceTimers(); destroySecrets(pkg, DEVICE_NON_COMPLIANT); }
 *     return ok;
 *
 * MDMAppPolicyEndpoint.isXposeDetected() calls o.appStart.getBaselineAlignedChildIndex()
 * for two literals, which is Class.forName(name, false, this.getClass().getClassLoader()):
 *
 *     de.robv.android.xposed.XposedBridge
 *     de.robv.android.xposed.XC_MethodReplacement
 *
 * This script checks the exact same lookups through the app's own class loader, and
 * reports which loader resolves them. Read-only: nothing is hooked or changed.
 *
 *   frida -U -q -p <companyportal pid> -l probe-xpose.js
 */

'use strict';

const NAMES = [
  'de.robv.android.xposed.XposedBridge',
  'de.robv.android.xposed.XC_MethodReplacement',
];

function log(msg) {
  console.log('[probe] ' + msg);
}

function probeWithLoader(label, loader) {
  NAMES.forEach(function (name) {
    try {
      var c = loader.loadClass(name);
      log(label + ' ' + name + ' -> FOUND ' + c);
    } catch (e) {
      log(label + ' ' + name + ' -> not found');
    }
  });
}

Java.perform(function () {
  var ActivityThread = Java.use('android.app.ActivityThread');
  log('process = ' + ActivityThread.currentProcessName());

  // 1. Frida's own resolver (uses the app class loader chain).
  NAMES.forEach(function (name) {
    try {
      var c = Java.use(name);
      log('Java.use ' + name + ' -> FOUND ' + c.class.getName());
    } catch (e) {
      log('Java.use ' + name + ' -> not found');
    }
  });

  // 2. The application class loader.
  try {
    var app = ActivityThread.currentApplication();
    probeWithLoader('appLoader', app.getClassLoader());
  } catch (e) {
    log('appLoader unavailable: ' + e.message);
  }

  // 3. Every loader Frida can see.
  try {
    var loaders = Java.enumerateClassLoadersSync();
    log('class loaders: ' + loaders.length);
    loaders.forEach(function (l, i) {
      NAMES.forEach(function (name) {
        try {
          l.loadClass(name);
          log('loader[' + i + '] ' + l + ' -> ' + name + ' FOUND');
        } catch (e) {
          /* expected for most loaders */
        }
      });
    });
  } catch (e) {
    log('enumerateClassLoaders failed: ' + e.message);
  }

  // 4. What the gate would answer right now, via the real implementation.
  try {
    var Impl = Java.use('com.microsoft.omadm.apppolicy.MDMAppPolicyEndpoint');
    log('MDMAppPolicyEndpoint resolved, isXposeDetected present = ' +
        (Impl.isXposeDetected !== undefined));
  } catch (e) {
    log('MDMAppPolicyEndpoint not resolvable here: ' + e.message);
  }

  log('done');
});
