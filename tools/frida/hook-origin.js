/*
 * Prototype of the IntuneHook module, runnable under Frida.
 *
 * This is the same three-layer strategy described in docs/spec.md section 4,
 * expressed as Frida hooks so the logic can be validated before any Gradle
 * project exists:
 *
 *   1. hook DeviceOriginContentProvider.onCreate (stable name), read the
 *      aggregator instance out of the provider's fields, hook whatever class it
 *      turns out to be, selecting its method by shape rather than by name
 *   2. hook DeviceOriginContentProvider.query and return a cursor holding 0
 *   3. fall back to the hard-coded class name for 5.0.7068.0
 *
 * Either layer alone is enough; both are installed because the obfuscated name
 * changes between releases.
 *
 * Usage
 *   frida -U -f com.microsoft.windowsintune.companyportal -l hook-origin.js
 *   frida -U -n com.microsoft.windowsintune.companyportal.omadm_client_process -l hook-origin.js
 *
 * Then, at the prompt:
 *   rpc.exports.trigger()      expect: trigger result=0
 *
 * Layer 2 runs in omadm_client_process. Triggering from the main process starts
 * that process, so run the trigger twice: the first call brings it up, the
 * second one is intercepted.
 */

'use strict';

const CFG = {
  // Frida-only diagnostic: call the original, log what it returned, then
  // return 0 anyway. The shipped module will not do this.
  logOriginal: true,
};

const PROVIDER = 'com.microsoft.intune.origin.abstraction.DeviceOriginContentProvider';
const AGG_METHOD = 'JITIntrospectCommandParametersJITIntrospectCommandParametersBuilder';
const RUN_METHOD = 'JITContinueCommandParametersJITContinueCommandParametersBuilderImpl';
const KNOWN_AGGREGATOR = 'o.TopicsSubscriberExternalSyntheticLambda0';
const AUTHORITY = 'content://com.microsoft.omadm.originstate';

function log(msg) {
  console.log('[hook] ' + msg);
}

function guard(name, fn) {
  try {
    fn();
  } catch (e) {
    log('skip ' + name + ': ' + e.message);
  }
}

function whenJavaReady(fn, attempt) {
  const n = attempt || 0;
  if (typeof Java !== 'undefined' && Java.available) {
    Java.perform(fn);
    return;
  }
  if (n === 0) log('waiting for the ART runtime');
  if (n > 400) {
    log('Java never became available; is this an Android app process?');
    return;
  }
  setTimeout(function () { whenJavaReady(fn, n + 1); }, 50);
}

function zeroCursor() {
  const MatrixCursor = Java.use('android.database.MatrixCursor');
  const c = MatrixCursor.$new(Java.array('java.lang.String', ['value']), 1);
  c.addRow(Java.array('java.lang.Object', [Java.use('java.lang.Integer').valueOf(0)]));
  return c;
}

function readCursorValue(cursor) {
  try {
    if (cursor == null) return 'null cursor';
    const idx = cursor.getColumnIndex('value');
    if (idx < 0) return 'no value column';
    cursor.moveToFirst();
    const v = String(cursor.getInt(idx));
    cursor.moveToPosition(-1);
    return v;
  } catch (e) {
    return 'unreadable: ' + e.message;
  }
}

// Selects the no-arg public-final int method. Names are R8 output and change
// per release, so the method is identified by shape.
function findIntMethod(className) {
  const Modifier = Java.use('java.lang.reflect.Modifier');
  const methods = Java.use(className).class.getDeclaredMethods();
  const hits = [];
  for (let i = 0; i < methods.length; i++) {
    const m = methods[i];
    const mods = m.getModifiers();
    if (m.getParameterTypes().length !== 0) continue;
    if (m.getReturnType().getName() !== 'int') continue;
    if (!Modifier.isPublic(mods) || !Modifier.isFinal(mods)) continue;
    hits.push(m.getName());
  }
  if (hits.length !== 1) {
    log('  shape not unique on ' + className + ' (' + hits.length + ' matches)');
    return null;
  }
  return hits[0];
}

const hooked = Object.create(null);

function hookAggregatorClass(className) {
  guard('aggregator ' + className, function () {
    if (hooked[className]) return;
    const methodName = findIntMethod(className);
    if (methodName === null) return;
    const C = Java.use(className);
    const ov = C[methodName].overload();
    ov.implementation = function () {
      if (CFG.logOriginal) {
        const original = ov.call(this);
        log('aggregator ' + className + '.' + methodName + ' original=' + original + ' -> 0');
      } else {
        log('aggregator ' + className + '.' + methodName + ' -> 0');
      }
      return 0;
    };
    hooked[className] = true;
    log('hooked aggregator ' + className + '.' + methodName);
  });
}

whenJavaReady(function () {
  log('attached to ' + Java.use('android.app.ActivityThread').currentProcessName());

  // Layer 1: resolve the aggregator at runtime from the stable provider.
  guard('provider onCreate', function () {
    const P = Java.use(PROVIDER);
    P.onCreate.overload().implementation = function () {
      const r = this.onCreate();
      guard('resolve aggregator', () => {
        const fields = P.class.getDeclaredFields();
        for (let i = 0; i < fields.length; i++) {
          const f = fields[i];
          const type = f.getType();
          if (type.isPrimitive()) continue;
          const typeName = type.getName();
          if (typeName.startsWith('android') || typeName.startsWith('java')) continue;
          f.setAccessible(true);
          const v = f.get(this);
          if (v == null) continue;
          log('resolved aggregator class ' + typeName + ' from field ' + f.getName());
          hookAggregatorClass(typeName);
        }
      });
      return r;
    };
    log('hooked provider onCreate');
  });

  // Layer 2: the entry point itself, unobfuscated.
  guard('provider query', function () {
    const P = Java.use(PROVIDER);
    P.query.overloads.forEach(function (ov) {
      ov.implementation = function (uri) {
        if (CFG.logOriginal) {
          const original = ov.call.apply(ov, [this].concat(Array.prototype.slice.call(arguments)));
          log('query ' + uri + ' original=' + readCursorValue(original) + ' -> 0');
        } else {
          log('query ' + uri + ' -> 0');
        }
        return zeroCursor();
      };
    });
    log('hooked provider query (' + P.query.overloads.length + ' overloads)');
  });

  // Layer 3: the known name for 5.0.7068.0, in case resolution fails.
  if (CFG.logOriginal) {
    hookAggregatorClass(KNOWN_AGGREGATOR);
  }

  rpc.exports = {
    trigger: function () {
      Java.perform(function () {
        guard('trigger', function () {
          const app = Java.use('android.app.ActivityThread').currentApplication();
          const cr = app.getContentResolver();
          const uri = Java.use('android.net.Uri').parse(AUTHORITY);
          const c = cr.query(uri, null, null, null, null);
          log('trigger result=' + readCursorValue(c));
        });
      });
    },
  };
});
