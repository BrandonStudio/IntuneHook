/*
 * What does assessComplianceState("com.microsoft.teams") actually read?
 *
 * Verified: com.microsoft.omadm.apppolicy.MDMAppPolicyEndpoint.assessComplianceState(String)Z
 * returns false on this device while isXposeDetected() returns false, so this term is
 * what makes AbstractAppPolicyEndpoint.isDeviceCompliant() false and puts the
 * "device non-compliant" page on screen.
 *
 * The body is R8 output: strings are decrypted at runtime and passed to
 * Class.forName / getDeclaredMethod / Field.getLong / Method.invoke. Rather than
 * reverse the decryptor, this script turns a flag on only while
 * assessComplianceState is on the stack and logs exactly those reflective calls.
 * That yields the class it looks at, the member it reads, the argument and the
 * value it gets back.
 *
 * Read only. Nothing is changed.
 *
 *   uvx --from frida-tools python trace.py --script trace-assess.js --gating
 */

'use strict';

const IMPL = 'com.microsoft.omadm.apppolicy.MDMAppPolicyEndpoint';
const ABSTRACT = 'com.microsoft.intune.mam.client.ipc.AbstractAppPolicyEndpoint';

var DEPTH = 0;
var N = 0;

function log(m) {
  console.log('[assess] ' + m);
}

function on() {
  return DEPTH > 0;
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

whenJavaReady(function () {
  var proc = Java.use('android.app.ActivityThread').currentProcessName();
  log('attached to ' + proc);

  // The method under study.
  guard('assessComplianceState', function () {
    var C = Java.use(IMPL);
    C.assessComplianceState.overloads.forEach(function (ov) {
      ov.implementation = function (pkg) {
        DEPTH++;
        log('>>> assessComplianceState(' + pkg + ') enter');
        try {
          var v = ov.call(this, pkg);
          log('<<< assessComplianceState(' + pkg + ') = ' + v);
          return v;
        } catch (e) {
          log('<<< assessComplianceState threw ' + e);
          throw e;
        } finally {
          DEPTH--;
        }
      };
    });
    log('hooked ' + IMPL + '.assessComplianceState');
  });

  // Class resolution.
  guard('Class.forName', function () {
    var C = Java.use('java.lang.Class');
    C.forName.overload('java.lang.String').implementation = function (name) {
      var r = this.forName(name);
      if (on()) log('  Class.forName("' + name + '")');
      return r;
    };
    C.forName.overload('java.lang.String', 'boolean', 'java.lang.ClassLoader').implementation =
      function (name, init, loader) {
        var r = this.forName(name, init, loader);
        if (on()) log('  Class.forName("' + name + '", init=' + init + ')');
        return r;
      };
    log('hooked java.lang.Class.forName');
  });

  // Member lookup.
  guard('getDeclaredMethod', function () {
    var C = Java.use('java.lang.Class');
    C.getDeclaredMethod.overload('java.lang.String', '[Ljava.lang.Class;').implementation =
      function (name, types) {
        var r = this.getDeclaredMethod(name, types);
        if (on()) log('  getDeclaredMethod("' + name + '")');
        return r;
      };
    C.getDeclaredMethod.overload('java.lang.String').implementation = function (name) {
      var r = this.getDeclaredMethod(name);
      if (on()) log('  getDeclaredMethod("' + name + '")');
      return r;
    };
    log('hooked java.lang.Class.getDeclaredMethod');
  });

  guard('getDeclaredField', function () {
    var C = Java.use('java.lang.Class');
    C.getDeclaredField.overload('java.lang.String').implementation = function (name) {
      var r = this.getDeclaredField(name);
      if (on()) log('  getDeclaredField("' + name + '")');
      return r;
    };
    log('hooked java.lang.Class.getDeclaredField');
  });

  // Field reads.
  guard('Field.getLong', function () {
    var F = Java.use('java.lang.reflect.Field');
    F.getLong.overload('java.lang.Object').implementation = function (obj) {
      var v = this.getLong(obj);
      if (on()) log('  field ' + this.getName() + ' (' + this.getDeclaringClass().getName() +
                    ').getLong(' + obj + ') = ' + v);
      return v;
    };
    F.get.overload('java.lang.Object').implementation = function (obj) {
      var v = this.get(obj);
      if (on()) log('  field ' + this.getName() + ' (' + this.getDeclaringClass().getName() +
                    ').get(' + obj + ') = ' + v);
      return v;
    };
    log('hooked java.lang.reflect.Field');
  });

  // Method calls.
  guard('Method.invoke', function () {
    var M = Java.use('java.lang.reflect.Method');
    M.invoke.overload('java.lang.Object', '[Ljava.lang.Object;').implementation =
      function (target, args) {
        var v = this.invoke(target, args);
        if (on()) log('  invoke ' + this.getDeclaringClass().getName() + '.' + this.getName() +
                      '(' + (args ? Array.prototype.join.call(args, ', ') : '') + ') = ' + v);
        return v;
      };
    log('hooked java.lang.reflect.Method.invoke');
  });

  // The other term, for completeness.
  guard('isXposeDetected', function () {
    var C = Java.use(IMPL);
    C.isXposeDetected.overloads.forEach(function (ov) {
      ov.implementation = function () {
        var v = ov.call(this);
        log('isXposeDetected() = ' + v);
        return v;
      };
    });
  });

  guard('isDeviceCompliant', function () {
    var C = Java.use(ABSTRACT);
    C.isDeviceCompliant.overloads.forEach(function (ov) {
      ov.implementation = function (pkg) {
        var v = ov.call(this, pkg);
        log('isDeviceCompliant(' + pkg + ') = ' + v);
        return v;
      };
    });
  });

  log('ready');
});
