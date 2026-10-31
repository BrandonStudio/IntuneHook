/*
 * Ask Company Portal's own objects, without driving the UI:
 *
 *   com.microsoft.omadm.apppolicy.MDMAppPolicyEndpoint
 *     isXposeDetected()Z            term 1 of isDeviceCompliant()
 *     assessComplianceState(String)Z term 2 of isDeviceCompliant()
 *
 *   o.ConstantsScionAnalyticsMessageType   (RASP / compliance coordinator)
 *     boolean processPartial   cached compliance result, read directly
 *     long    calculateTag     timestamp the cache was written
 *     boolean MediaBrowserCompat(InternalAppPolicy)  and the check body
 *
 * The conditional launch asks this coordinator on every resume
 * (onPostResume(Z)Future). If processPartial is already false, it returns the
 * cached "not compliant" without re-running anything, which is how a single bad
 * result keeps blocking after the cause is gone.
 *
 * Instances are found with Java.choose, so nothing has to be constructed and no
 * screen has to be opened. Wait ~20 s after the process starts: the Dagger graph
 * builds these lazily.
 *
 *   frida -U -f com.microsoft.windowsintune.companyportal -l probe-compliance.js
 */

'use strict';

const IMPL = 'com.microsoft.omadm.apppolicy.MDMAppPolicyEndpoint';
const RASP = 'o.ConstantsScionAnalyticsMessageType';
const WAIT_MS = 20000;

function log(m) {
  console.log('[probe3] ' + m);
}

function tryCall(label, fn) {
  try {
    log(label + ' = ' + fn());
  } catch (e) {
    log(label + ' THREW ' + e);
  }
}

function inspectEndpoint() {
  var pkg = null;
  try {
    var app = Java.use('android.app.ActivityThread').currentApplication();
    pkg = app.getPackageName();
  } catch (e) {
    pkg = 'com.microsoft.windowsintune.companyportal';
  }
  log('package = ' + pkg);

  var seen = 0;
  Java.choose(IMPL, {
    onMatch: function (inst) {
      seen++;
      log('--- MDMAppPolicyEndpoint instance #' + seen);
      tryCall('isXposeDetected()', function () { return inst.isXposeDetected(); });
      tryCall('assessComplianceState(' + pkg + ')', function () { return inst.assessComplianceState(pkg); });
      tryCall('isDeviceCompliant(' + pkg + ')', function () { return inst.isDeviceCompliant(pkg); });
    },
    onComplete: function () {
      log('MDMAppPolicyEndpoint instances = ' + seen);
    }
  });
}

function inspectRasp() {
  var seen = 0;
  Java.choose(RASP, {
    onMatch: function (inst) {
      seen++;
      log('--- RASP coordinator instance #' + seen);
      tryCall('processPartial (cached compliant)', function () { return inst.processPartial.value; });
      tryCall('calculateTag (cache timestamp ms)', function () { return inst.calculateTag.value; });
      tryCall('flight ORIGIN_CHECK_DIAGNOSTICS', function () {
        return inst.deriveKeys.value.isFeatureFlagEnabled(
          Java.use('com.microsoft.intune.mam.client.ipcclient.MAMFeatureFlag').ORIGIN_CHECK_DIAGNOSTICS.value);
      });
    },
    onComplete: function () {
      log('RASP coordinator instances = ' + seen);
    }
  });
}

setTimeout(function () {
  Java.perform(function () {
    log('process = ' + Java.use('android.app.ActivityThread').currentProcessName());
    inspectEndpoint();
    inspectRasp();
    log('done');
  });
}, WAIT_MS);
