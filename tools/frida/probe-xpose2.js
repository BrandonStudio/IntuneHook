/*
 * Reproduce MDMAppPolicyEndpoint.isXposeDetected() exactly.
 *
 * Verified against Company Portal 5.0.7068.0:
 *
 *   com.microsoft.omadm.apppolicy.MDMAppPolicyEndpoint
 *     public isXposeDetected()Z
 *       -> o.appStart.getBaselineAlignedChildIndex(String) for
 *            "de.robv.android.xposed.XposedBridge"
 *            "de.robv.android.xposed.XC_MethodReplacement"
 *       -> returns (a | b)
 *
 *   o.appStart.getBaselineAlignedChildIndex(String)
 *       -> Class.forName(name, <bool>, this.getClass().getClassLoader())
 *          returning non-zero when the lookup throws ClassNotFoundException with a
 *          message from a fixed string table, zero otherwise.
 *
 * The loader that matters is the one that loaded MDMAppPolicyEndpoint, not Frida's.
 * This script asks that loader, then asks every loader Frida can enumerate, so a
 * "not found" from one source is not mistaken for absence.
 *
 *   frida -U -f com.microsoft.windowsintune.companyportal -l probe-xpose2.js
 */

'use strict';

const NAMES = [
  'de.robv.android.xposed.XposedBridge',
  'de.robv.android.xposed.XC_MethodReplacement',
];

function log(m) {
  console.log('[probe2] ' + m);
}

Java.perform(function () {
  var ActivityThread = Java.use('android.app.ActivityThread');
  log('process = ' + ActivityThread.currentProcessName());

  var Impl = Java.use('com.microsoft.omadm.apppolicy.MDMAppPolicyEndpoint');
  var implClass = Impl.class;
  var ownLoader = implClass.getClassLoader();
  log('MDMAppPolicyEndpoint loader = ' + ownLoader);

  var JClass = Java.use('java.lang.Class');
  NAMES.forEach(function (name) {
    try {
      var c = JClass.forName(name, false, ownLoader);
      log('ownLoader Class.forName(' + name + ') -> FOUND ' + c.getName());
    } catch (e) {
      log('ownLoader Class.forName(' + name + ') -> ' + e.className + ': ' + e.message);
    }
  });

  try {
    var loaders = Java.enumerateClassLoadersSync();
    log('enumerated loaders = ' + loaders.length);
    loaders.forEach(function (l) {
      NAMES.forEach(function (name) {
        try {
          l.loadClass(name);
          log('  loader ' + l + ' resolves ' + name);
        } catch (e) { /* not this one */ }
      });
    });
  } catch (e) {
    log('enumerateClassLoaders failed: ' + e.message);
  }

  log('done');
});
