/*
 * Teams — capture the real call chain behind the "get access" screen.
 *
 * Every MAM interface Teams asks for is a dynamic proxy; MAMComponents.get()
 * returns $ProxyN and the InvocationHandler forwards to Company Portal. So the
 * handler's invoke() sees the exact call Teams makes and exactly what comes back -
 * that is the chain, from the Teams side, without guessing from static code.
 *
 * Difference from trace-mam-proxy.js: get() is called thousands of times and
 * logging each one both floods the log and burns CPU inside a hot path, which is
 * what made earlier runs unusable. Here get() is deduplicated per interface and
 * only the first occurrence is logged.
 *
 * Read only. Nothing is modified.
 *
 *   frida -U -f com.microsoft.teams -l trace-teams-chain.js -o teams-chain.log
 */

'use strict';

var CFG = {
  // Interfaces that are pure view plumbing and never decide anything.
  skip: [
    'TextViewBehavior',
    'ViewGroupBehavior',
    'PopupStaticBehavior',
    'PopupInstanceBehavior',
    'DialogBehavior',
    'LayoutInflaterManagementBehavior',
    'FragmentBehavior',
    'ApplicationBehavior',
    'ContextBehavior',
  ],
  maxArgChars: 120,
};

var seenGet = Object.create(null);
var patchedHandlers = Object.create(null);

function log(m) {
  console.log('[chain] ' + m);
}

function skipped(name) {
  for (var i = 0; i < CFG.skip.length; i++) {
    if (name.indexOf(CFG.skip[i]) >= 0) return true;
  }
  return false;
}

function brief(v) {
  try {
    if (v === null) return 'null';
    var s = String(v);
    if (s.length > CFG.maxArgChars) s = s.substring(0, CFG.maxArgChars) + '...';
    return s;
  } catch (e) {
    return '?';
  }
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
  if (n > 4000) {
    log('Java never became available');
    return;
  }
  setTimeout(function () { whenJavaReady(fn, n + 1); }, 50);
}

function invocationHandlerOf(proxy) {
  var ObjectClass = Java.use('java.lang.Object').class;
  var ProxyClass = Java.use('java.lang.reflect.Proxy').class;
  try {
    var m = ProxyClass.getDeclaredMethod('getInvocationHandler',
      Java.array('java.lang.Class', [ObjectClass]));
    m.setAccessible(true);
    return m.invoke(null, Java.array('java.lang.Object', [proxy]));
  } catch (e) {
    var f = ProxyClass.getDeclaredField('h');
    f.setAccessible(true);
    return f.get(proxy);
  }
}

function useInAnyLoader(className) {
  try {
    return Java.use(className);
  } catch (e) { /* fall through */ }
  var found = null;
  try {
    Java.enumerateClassLoaders({
      onMatch: function (loader) {
        if (found !== null) return;
        try { found = Java.ClassFactory.get(loader).use(className); } catch (e) { }
      },
      onComplete: function () { },
    });
  } catch (e) { /* ignore */ }
  return found;
}

function patchHandler(handlerClassName) {
  if (patchedHandlers[handlerClassName]) return;
  patchedHandlers[handlerClassName] = true;
  guard('handler ' + handlerClassName, function () {
    var H = useInAnyLoader(handlerClassName);
    if (H === null) {
      log('handler class not reachable: ' + handlerClassName);
      return;
    }
    H.invoke.overloads.forEach(function (ov) {
      ov.implementation = function () {
        var all = Array.prototype.slice.call(arguments);
        var method = all.length > 1 ? all[1] : null;
        var callArgs = all.length > 2 ? all[2] : null;
        var out = ov.call.apply(ov, [this].concat(all));
        try {
          if (method !== null) {
            var owner = method.getDeclaringClass().getName();
            if (!skipped(owner)) {
              var shown = '';
              if (callArgs !== null) {
                var parts = [];
                for (var i = 0; i < callArgs.length; i++) parts.push(brief(callArgs[i]));
                shown = parts.join(', ');
              }
              log(owner.substring(owner.lastIndexOf('.') + 1) + '.' + method.getName() +
                  '(' + shown + ') -> ' + brief(out));
            }
          }
        } catch (e) { /* ignore */ }
        return out;
      };
    });
    log('patched handler ' + handlerClassName);
  });
}

whenJavaReady(function () {
  log('process = ' + Java.use('android.app.ActivityThread').currentProcessName());

  guard('MAMComponents.get', function () {
    var C = Java.use('com.microsoft.intune.mam.client.app.MAMComponents');
    C.get.overloads.forEach(function (ov) {
      ov.implementation = function (cls) {
        var out = ov.call(this, cls);
        var name = null;
        try { name = cls.getName(); } catch (e) { }
        if (name !== null && added(name)) {
          log('get(' + name.substring(name.lastIndexOf('.') + 1) + ') -> ' +
              (out === null ? 'null' : out.getClass().getName()));
          if (out !== null) {
            try {
              var handler = invocationHandlerOf(out);
              var hc = handler.getClass().getName();
              log('   handler = ' + hc);
              patchHandler(hc);
            } catch (e) {
              log('   handler lookup failed: ' + e.message);
            }
          }
        }
        return out;
      };
    });
    log('hooked MAMComponents.get (deduplicated)');
  });

  log('ready');
});

function added(name) {
  if (seenGet[name]) return false;
  seenGet[name] = true;
  return true;
}
