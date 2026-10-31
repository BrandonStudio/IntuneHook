/*
 * Can mustCheckPolicies be skipped, and what is the queue's head?
 *
 * Chain (verified):
 *   checkPolicy()
 *     -> PolicyChecker.getInterfaceDescriptor(identity, policy, EnumSet.of(initKeyStream))
 *     -> obfuscated trampoline -> queue builder
 *     -> PolicyChecker.getExtras(identity)          <- the bitmask is fetched here
 *     -> AppPolicyEndpoint.mustCheckPolicies(...)   <- IPC proxy, real work in Company Portal
 *
 * This hooks getExtras in the Teams process and returns 0, i.e. "no check bits set",
 * and separately reports the queue head with peek() so the effect is visible:
 *   - if the get-access page still appears, SHOW_GET_ACCESS_SCREEN is not produced
 *     from the mask and the mask is not the lever;
 *   - if it disappears, the mask is the lever and clearing it is a real fix.
 *
 * Two hooks only, logging capped, so the main thread is not slowed down.
 *
 *   frida -U -f com.microsoft.teams -l test-skip-mask.js -o skip-mask.log
 */

'use strict';

var CFG = { forceMaskZero: true, logLimit: 25 };

var logged = 0;

function log(m) {
  console.log('[skip] ' + m);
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

function useInAnyLoader(className) {
  try {
    return Java.use(className);
  } catch (e) { /* fall through */ }
  var found = null;
  try {
    Java.enumerateClassLoaders({
      onMatch: function (l) {
        if (found !== null) return;
        try { found = Java.ClassFactory.get(l).use(className); } catch (e2) { }
      },
      onComplete: function () { },
    });
  } catch (e) { /* ignore */ }
  return found;
}

var doneExtras = false;
var doneQueue = false;

function installExtras() {
  var C = useInAnyLoader('com.microsoft.intune.mam.policy.PolicyChecker');
  if (C === null) return false;

  C.getExtras.overloads.forEach(function (ov) {
    ov.implementation = function (identity) {
      var real = ov.call(this, identity);
      if (logged < CFG.logLimit) {
        log('getExtras original = 0x' + real.toString(16) +
            (CFG.forceMaskZero ? ' -> forced 0x0' : ''));
        logged++;
      }
      return CFG.forceMaskZero ? 0 : real;
    };
  });
  log('hooked getExtras');
  return true;
}

function installQueueProbe() {
  var C = useInAnyLoader('com.microsoft.intune.mam.policy.PolicyChecker');
  if (C === null) return false;

  C.getInterfaceDescriptor.overloads.forEach(function (ov) {
    ov.implementation = function () {
      var args = Array.prototype.slice.call(arguments);
      var q = ov.call.apply(ov, [this].concat(args));
      try {
        var head = q.peek();
        log('queue head = ' + (head === null ? 'null (empty)' : String(head)));
      } catch (e) {
        log('peek failed: ' + e.message);
      }
      return q;
    };
  });
  log('hooked getInterfaceDescriptor (peek only)');
  return true;
}

whenJavaReady(function () {
  log('process = ' + Java.use('android.app.ActivityThread').currentProcessName());
  var attempts = 0;

  function attempt() {
    attempts++;
    if (!doneExtras) {
      try { doneExtras = installExtras(); } catch (e) { log('extras: ' + e.message); }
    }
    if (!doneQueue) {
      try { doneQueue = installQueueProbe(); } catch (e) { log('queue: ' + e.message); }
    }
    if (doneExtras && doneQueue) {
      log('ready after ' + attempts + ' attempt(s)');
      return;
    }
    if (attempts > 200) {
      log('gave up: extras=' + doneExtras + ' queue=' + doneQueue);
      return;
    }
    setTimeout(attempt, 300);
  }
  attempt();
});
