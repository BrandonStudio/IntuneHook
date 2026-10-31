/*
 * Dump what a package-blocklist check would see, from inside Company Portal.
 *
 * assessComplianceState(String) was observed iterating ApplicationInfo objects and
 * reading PackageItemInfo.packageName, i.e. it walks installed packages. The static
 * lists it compares against are in analysis/intune-root-detection.md:
 *   12 superuser packages, 9 hiding/hooking frameworks, 27 cracking tools, and
 *   the regex ru.(.*).installer, plus /system/app/Superuser.apk.
 *
 * This prints every installed package, plus the file and PATH facts the same
 * checks look at, so the match can be computed offline instead of guessed.
 *
 *   frida -U -f com.microsoft.windowsintune.companyportal -l probe-packages.js
 */

'use strict';

function log(m) {
  console.log('[pkgs] ' + m);
}

setTimeout(function () {
Java.perform(function () {
  var ActivityThread = Java.use('android.app.ActivityThread');
  log('process = ' + ActivityThread.currentProcessName());
  var app = ActivityThread.currentApplication();
  var ctx = null;
  if (app !== null) {
    ctx = app.getApplicationContext();
  }
  if (ctx === null) {
    // Application not attached yet: the system context still has a PackageManager.
    ctx = ActivityThread.currentActivityThread().getSystemContext();
  }
  log('context = ' + ctx);
  var pm = ctx.getPackageManager();

  var list = pm.getInstalledPackages(0x00020000); // MATCH_ALL
  log('installed packages = ' + list.size());
  var it = list.iterator();
  while (it.hasNext()) {
    var pi = it.next();
    var ai = pi.applicationInfo;
    var where = '';
    try {
      where = ai.sourceDir.value;
    } catch (e) { /* ignore */ }
    log('  ' + pi.packageName.value + '  ' + where);
  }

  // Files the directory / artifact checks look for.
  var File = Java.use('java.io.File');
  ['/system/app/Superuser.apk', '/system/xbin/su', '/system/bin/su', '/sbin/su',
   '/data/local/su', '/data/local/bin/su', '/data/local/xbin/su',
   '/system/bin/.ext/.su', '/system/usr/we-need-root/su-backup',
   '/system/xbin/magisk', '/sbin/magisk'].forEach(function (p) {
    try {
      log('exists ' + p + ' = ' + File.$new(p).exists());
    } catch (e) {
      log('exists ' + p + ' = error');
    }
  });

  log('done');
});
}, 10000);
