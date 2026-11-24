/*
 * Intune Company Portal — origin detection runtime tracer
 *
 * Answers the three open questions from docs/spec.md phase 0:
 *   1. is DeviceOriginContentProvider.query() actually called, and by whom
 *   2. does the caller accept 0 as a valid value
 *   3. does the DetectOriginState task persist the value somewhere else
 *
 * It also prints the obfuscated aggregator class resolved at runtime, which is
 * what the LSPosed module will do, so the resolution strategy gets validated
 * before the module is written.
 *
 * Usage
 *   frida -U -f com.microsoft.windowsintune.companyportal -l trace-origin.js
 *   frida -U -n com.microsoft.windowsintune.companyportal -l trace-origin.js
 *   frida -U -n com.microsoft.windowsintune.companyportal.omadm_client_process -l trace-origin.js
 *   python trace.py        # spawn + child gating, covers both processes at once
 *
 * The provider lives in omadm_client_process, separate from the app UI process.
 * Attaching only to the main process shows the caller side; attaching only to
 * the omadm process shows the producing side. Run both, or use trace.py.
 */

'use strict';

const CFG = {
  // Force the result to 0. Turn on to check whether the caller accepts it.
  overrideResult: false,
  // Log every ContentResolver query URI in the calling process, deduplicated.
  traceResolverUri: true,
  // Log a stack for each provider query, to identify the caller.
  stackOnQuery: true,
  // Hard-coded names for 5.0.7068.0, used until onCreate resolves them.
  knownAggregator: 'o.TopicsSubscriberExternalSyntheticLambda0',
  knownChecks: [
    'o.hasPermission',
    'o.TopicsSyncTaskConnectivityChangeReceiver',
    'o.r8lambdat7ts_4_AauwgtOGOXEuv2hjyze8',
    'o.r8lambdaSPUnmvKIM1U5EXlg0L3EuoHoay4',
    'o.WithinAppServiceBinderExternalSyntheticLambda0',
    'o.sendWakefulServiceIntent',
    'o.createScheduledThreadPoolExecutor',
    'o.createPermissionMissingLog',
  ],
};

const RUN_METHOD = 'JITContinueCommandParametersJITContinueCommandParametersBuilderImpl';
const AGG_METHOD = 'JITIntrospectCommandParametersJITIntrospectCommandParametersBuilder';

function log(msg) {
  console.log('[origin] ' + msg);
}

function guard(name, fn) {
  try {
    fn();
  } catch (e) {
    log('skip ' + name + ': ' + e.message);
  }
}

function stackTrace() {
  try {
    const Ex = Java.use('java.lang.Exception');
    const Log = Java.use('android.util.Log');
    return Log.getStackTraceString(Ex.$new());
  } catch (e) {
    return '(stack unavailable)';
  }
}

function processName() {
  try {
    return Java.use('android.app.ActivityThread').currentProcessName();
  } catch (e) {
    return '(unknown)';
  }
}

// The Java bridge is not always defined at the moment a spawned process is
// injected, so wait for it instead of touching Java at load time.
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

// Builds a MatrixCursor with a single column "value" holding one integer row.
function cursorWith(value) {
  const MatrixCursor = Java.use('android.database.MatrixCursor');
  const cols = Java.array('java.lang.String', ['value']);
  const c = MatrixCursor.$new(cols, 1);
  const row = Java.array('java.lang.Object', [Java.use('java.lang.Integer').valueOf(value)]);
  c.addRow(row);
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

// Prints the no-arg public-final int methods of a class. This is the shape the
// module will use to find the aggregator entry point without hard-coding names.
function describeIntMethods(className) {
  guard('describe ' + className, function () {
    const Modifier = Java.use('java.lang.reflect.Modifier');
    const target = Java.use(className);
    const methods = target.class.getDeclaredMethods();
    let matches = 0;
    for (let i = 0; i < methods.length; i++) {
      const m = methods[i];
      const mods = m.getModifiers();
      if (m.getParameterTypes().length !== 0) continue;
      if (m.getReturnType().getName() !== 'int') continue;
      if (!Modifier.isPublic(mods) || !Modifier.isFinal(mods)) continue;
      log('  shape match: ' + className + '.' + m.getName() + '()I');
      matches++;
    }
    log('  shape matches: ' + matches + (matches === 1 ? ' (unambiguous)' : ' (NOT unique)'));
  });
}

function hookAggregator(className) {
  guard('aggregator ' + className, function () {
    const C = Java.use(className);
    const ov = C[AGG_METHOD].overload();
    ov.implementation = function () {
      const r = ov.call(this);
      log('aggregator ' + className + ' -> ' + r);
      return CFG.overrideResult ? 0 : r;
    };
    log('hooked aggregator ' + className);
    describeIntMethods(className);
  });
}

whenJavaReady(function () {
  log('attached to ' + processName());

  // 1. Provider lifecycle: resolves the aggregator and the detector set.
  guard('provider onCreate', function () {
    const P = Java.use('com.microsoft.intune.origin.abstraction.DeviceOriginContentProvider');
    P.onCreate.overload().implementation = function () {
      const r = this.onCreate();
      log('provider onCreate -> ' + r);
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
          log('provider field ' + f.getName() + ' : ' + typeName);
          hookAggregator(typeName);
        }
      });
      return r;
    };
    log('hooked provider onCreate');
  });

  guard('provider query', function () {
    const P = Java.use('com.microsoft.intune.origin.abstraction.DeviceOriginContentProvider');
    P.query.overloads.forEach(function (ov) {
      ov.implementation = function (uri) {
        const started = Date.now();
        const result = ov.call.apply(ov, [this].concat(Array.prototype.slice.call(arguments)));
        log('query uri=' + uri + ' -> value=' + readCursorValue(result) +
            ' (' + (Date.now() - started) + 'ms)');
        if (CFG.stackOnQuery) log(stackTrace());
        return CFG.overrideResult ? cursorWith(0) : result;
      };
    });
    log('hooked provider query (' + P.query.overloads.length + ' overloads)');
  });

  // 2. Fall back to the known names, for when onCreate already ran.
  hookAggregator(CFG.knownAggregator);

  CFG.knownChecks.forEach(function (name) {
    guard('check ' + name, function () {
      const C = Java.use(name);
      C[RUN_METHOD].overload().implementation = function () {
        const r = this[RUN_METHOD]();
        if (r !== 0) log('check hit ' + name + ' -> ' + r);
        return CFG.overrideResult ? 0 : r;
      };
    });
  });
  log('installed ' + CFG.knownChecks.length + ' check hooks');

  // 3. Trigger side: the scheduled task.
  guard('ScheduleReceiver', function () {
    const R = Java.use('com.microsoft.omadm.client.ScheduleReceiver');
    R.onReceive.overload('android.content.Context', 'android.content.Intent')
      .implementation = function (ctx, intent) {
        log('ScheduleReceiver type=' +
            intent.getIntExtra('com.microsoft.omadm.client.PendingIntentType', -1));
        return this.onReceive(ctx, intent);
      };
    log('hooked ScheduleReceiver');
  });

  // 4. Caller side: reveals the URI the task actually uses.
  if (CFG.traceResolverUri) {
    guard('resolver query', function () {
      const CR = Java.use('android.content.ContentResolver');
      // The app hammers its preferences providers, so each URI is logged once.
      // Anything mentioning origin is always logged.
      const seen = Object.create(null);
      CR.query.overloads.forEach(function (ov) {
        ov.implementation = function (uri) {
          const u = String(uri);
          const interesting = u.toLowerCase().indexOf('origin') >= 0;
          if (interesting || !seen[u]) {
            seen[u] = true;
            log((interesting ? 'ORIGIN URI ' : 'resolver.query ') + u);
          }
          return ov.call.apply(ov, [this].concat(Array.prototype.slice.call(arguments)));
        };
      });
      log('hooked resolver.query (' + CR.query.overloads.length + ' overloads)');
    });

  }

  // 5. Become the caller ourselves. Detection is on demand: query() runs the
  //    eight checks synchronously and nothing caches the result, so with no
  //    caller nothing runs and no hook ever fires. Calling this forces a run.
  //    Reach it from the CLI with rpc.exports.trigger(), or with python
  //    trace.py --trigger. Same UID, so the main process can reach the provider
  //    even though the manifest marks it exported=false.
  rpc.exports = {
    trigger: function () {
      Java.perform(function () {
        guard('trigger', function () {
          const app = Java.use('android.app.ActivityThread').currentApplication();
          const cr = app.getContentResolver();
          const uri = Java.use('android.net.Uri').parse('content://com.microsoft.omadm.originstate');
          const c = cr.query(uri, null, null, null, null);
          log('trigger result=' + readCursorValue(c));
        });
      });
    },
  };
});
