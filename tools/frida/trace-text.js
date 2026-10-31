/*
 * Who draws the block page?
 *
 * Facts so far, all measured on this device:
 *   - Company Portal's main process never calls isDeviceCompliant,
 *     assessComplianceState, getInterfaceDescriptor or onDeviceNonCompliance
 *     while the two screens are being shown.
 *   - :e:o.zzapb is an isolated process (android:isolatedProcess="true"), it cannot
 *     render UI.
 *   - Teams bundles the MAM client SDK (TrackedOccurrence, MAMCAComplianceStatus,
 *     WipeReason are all present) but has neither ConditionalLaunchDialogFragment
 *     nor the string resource that this page uses.
 *
 * So the page is either drawn as text inside some other process, or loaded into a
 * WebView. This hooks both, and prints only strings that look like this flow.
 *
 * Read only.
 *
 *   frida -U -f com.microsoft.teams -l trace-text.js -o teams.log
 *   frida -U -p <pid> -l trace-text.js
 */

'use strict';

var FILTER = /root|权限|合规|设备|compliant|get access|blocked|unable/i;

function log(m) {
  console.log('[txt] ' + m);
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

function interesting(s) {
  return typeof s === 'string' && s.length > 3 && FILTER.test(s);
}

whenJavaReady(function () {
  var proc = Java.use('android.app.ActivityThread').currentProcessName();
  log('process = ' + proc);

  guard('Activity', function () {
    var I = Java.use('android.app.Instrumentation');
    I.newActivity.overloads.forEach(function (ov) {
      ov.implementation = function (cl, className, intent) {
        log(proc + ' activity ' + className);
        return ov.call(this, cl, className, intent);
      };
    });
  });

  guard('TextView.setText', function () {
    var T = Java.use('android.widget.TextView');
    var ov = T.setText.overload('java.lang.CharSequence');
    ov.implementation = function (cs) {
      if (cs !== null) {
        var s = String(cs);
        if (interesting(s)) log(proc + ' TextView: ' + s);
      }
      return ov.call(this, cs);
    };
    log('hooked TextView.setText');
  });

  guard('WebView', function () {
    var W = Java.use('android.webkit.WebView');
    var names = ['loadUrl', 'loadData', 'loadDataWithBaseURL', 'evaluateJavascript'];
    names.forEach(function (m) {
      if (W[m] === undefined) return;
      W[m].overloads.forEach(function (ov) {
        ov.implementation = function () {
          var args = Array.prototype.slice.call(arguments);
          args.forEach(function (a) {
            if (a === null || a === undefined) return;
            try {
              var s = String(a);
              if (interesting(s)) log(proc + ' WebView.' + m + ': ' + s.substring(0, 400));
            } catch (e) { /* ignore */ }
          });
          return ov.call.apply(ov, [this].concat(args));
        };
      });
    });
    log('hooked WebView load/eval');
  });

  guard('Dialog', function () {
    var D = Java.use('android.app.Dialog');
    var ov = D.show;
    ov.implementation = function () {
      var cls = '?';
      try { cls = this.getClass().getName(); } catch (e) { /* ignore */ }
      log(proc + ' Dialog.show ' + cls);
      return ov.call(this);
    };
    log('hooked Dialog.show');
  });

  log('ready');
});
