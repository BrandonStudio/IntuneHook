/*
 * Locate the MAM startup implementation inside Teams.
 *
 * Runtime evidence: MAMComponents.get(MAMStartupUIBehavior) returns
 * com.microsoft.intune.mam.client.app.startup.MAMStartupUIBehaviorImpl, but that
 * class does not exist in Teams' base dex. It is therefore loaded from somewhere
 * else - a dynamically loaded dex/apk, or a split. This prints where it came from
 * and what it exposes, so the decision code can be read statically instead of
 * guessed at.
 *
 * Read only: reflection, no hooks.
 *
 *   frida -U -f com.microsoft.teams -l probe-teams-mam.js
 */

'use strict';

var TARGETS = [
  'com.microsoft.intune.mam.client.app.startup.MAMStartupUIBehaviorImpl',
  'com.microsoft.intune.mam.client.app.startup.MAMStartupUIBehavior',
  'com.microsoft.intune.mam.client.app.startup.MAMComplianceUIBehavior',
];

function log(m) {
  console.log('[locate] ' + m);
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

function dumpClass(className) {
  var C;
  try {
    C = Java.use(className);
  } catch (e) {
    log('not loadable from default loader: ' + className);
    var found = null;
    try {
      Java.enumerateClassLoaders({
        onMatch: function (l) {
          if (found !== null) return;
          try { found = Java.ClassFactory.get(l).use(className); } catch (e2) { }
        },
        onComplete: function () { },
      });
    } catch (e3) { /* ignore */ }
    if (found === null) {
      log('  no class loader can see it');
      return;
    }
    C = found;
    log('  found through a non-default loader');
  }

  try {
    var cls = C.class;
    log('class = ' + cls.getName());
    var loader = cls.getClassLoader();
    log('loader = ' + loader);
    if (loader !== null) {
      try {
        var urls = loader.getUrls();
        if (urls !== null) {
          for (var i = 0; i < urls.length; i++) log('  url[' + i + '] = ' + urls[i]);
        }
      } catch (e) { /* not a URLClassLoader */ }
    }
    try {
      log('source = ' + cls.getProtectionDomain().getCodeSource().getLocation());
    } catch (e) { /* ignore */ }

    var methods = cls.getDeclaredMethods();
    log('declared methods = ' + methods.length);
    for (var m = 0; m < methods.length; m++) {
      var mm = methods[m];
      var ps = mm.getParameterTypes();
      var names = [];
      for (var p = 0; p < ps.length; p++) names.push(ps[p].getName());
      log('  ' + mm.getName() + '(' + names.join(', ') + ') : ' + mm.getReturnType().getName());
    }

    var fields = cls.getDeclaredFields();
    log('declared fields = ' + fields.length);
    for (var f = 0; f < fields.length; f++) {
      log('  ' + fields[f].getName() + ' : ' + fields[f].getType().getName());
    }
  } catch (e) {
    log('dump failed: ' + e.message);
  }
}

setTimeout(function () {
  Java.perform(function () {
    log('process = ' + Java.use('android.app.ActivityThread').currentProcessName());
    TARGETS.forEach(dumpClass);
    log('done');
  });
}, 15000);
