package com.intunehook;

import android.util.Log;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.Future;
import java.util.concurrent.FutureTask;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

/**
 * IntuneHook.
 *
 * <p>Neutralises the Intune/MAM conditional launch that puts the "get access" and
 * "device non-compliant (rooted)" screens in front of managed apps.
 *
 * <p>Two groups, because the decision has two halves:
 *
 * <ul>
 *   <li><b>Verdict</b> — {@code AbstractAppPolicyEndpoint.isDeviceCompliant(String)},
 *       {@code MDMAppPolicyEndpoint.isXposeDetected()} and
 *       {@code MDMAppPolicyEndpoint.assessComplianceState(String)}. All three names are
 *       stable; {@code isDeviceCompliant} is final and composes the other two.</li>
 *   <li><b>Orchestration</b> — the RASP coordinator that the host app queries through
 *       {@code PolicyChecker}. Its class name is obfuscated, so it is located by
 *       reflection instead of a literal: walk {@code PolicyChecker}'s declared fields,
 *       pick the one whose type exposes {@code onPostResume(boolean)}, then hook that
 *       method on the concrete instance class. Nothing obfuscated is hardcoded.</li>
 * </ul>
 *
 * <p>Those classes are loaded into the host app's process from Company Portal's apk, so
 * the framework's Company Portal scope injection lands them in that process as well —
 * which is where the decision actually runs.
 *
 * <p>Timing matters: the verdict can be computed before a polling loop gets a turn, so the
 * hooks are also installed from a {@code ClassLoader.loadClass} callback the moment a
 * target class appears.
 */
public class IntuneHook implements IXposedHookLoadPackage {

    private static final String TAG = "IntuneHook";

    private static final String PKG_COMPANY_PORTAL = "com.microsoft.windowsintune.companyportal";
    private static final String PKG_TEAMS = "com.microsoft.teams";

    private static final String CLS_ENDPOINT =
            "com.microsoft.intune.mam.client.ipc.AbstractAppPolicyEndpoint";
    private static final String CLS_MDM_ENDPOINT =
            "com.microsoft.omadm.apppolicy.MDMAppPolicyEndpoint";
    private static final String CLS_POLICY_CHECKER =
            "com.microsoft.intune.mam.policy.PolicyChecker";
    /** Not obfuscated; decides the "get access" screen on its own. */
    private static final String CLS_LOCAL_SETTINGS =
            "com.microsoft.intune.mam.client.app.InternalUserLocalSettings";

    /** Where the discovered coordinator class name is remembered. */
    private static final String COORDINATOR_CACHE = "intunehook-coordinator.txt";

    private static final List<ClassLoader> LOADERS = new ArrayList<ClassLoader>();
    private static volatile ClassLoader appLoader;
    private static volatile boolean loaderWatchInstalled;

    private static volatile boolean hookedVerdict;
    private static volatile boolean hookedXpose;
    private static volatile boolean hookedAssess;
    private static volatile boolean hookedCoordinator;
    private static volatile boolean coordinatorWatcher;
    private static volatile boolean installing;
    /** Hard cap: reflection on every loaded class was the main source of allocation churn. */
    private static volatile int inspected;
    private static final int INSPECT_CAP = 400;
    /** False once the coordinator came from the name cache: no scanning needed then. */
    private static volatile boolean scanAllowed = true;
    private static volatile long lastDiagWrite;
    /** The aggregated check re-caches false, so cap how often the flag is reset. */
    private static volatile int resets;
    private static final int MAX_RESETS = 40;
    private static volatile boolean hookedDialog;

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpparam) {
        if (lpparam == null || lpparam.packageName == null) {
            return;
        }
        final String pkg = lpparam.packageName;
        if (!PKG_COMPANY_PORTAL.equals(pkg) && !PKG_TEAMS.equals(pkg)) {
            return;
        }

        appLoader = lpparam.classLoader;
        log("loaded in " + pkg + " / " + lpparam.processName);

        if (hookCoordinatorFromCache()) {
            scanAllowed = false;
            log("coordinator taken from cache");
        }

        watchClassLoader();

        // Fallback for anything the loadClass trigger missed. Deliberately slow: the
        // trigger is what normally installs the hooks, this only covers late loaders.
        Thread worker = new Thread(new Runnable() {
            @Override
            public void run() {
                for (int i = 0; i < 60; i++) {
                    if (installAll()) {
                        log("all hooks installed (" + pkg + ") in " + processName());
                        return;
                    }
                    try {
                        Thread.sleep(1000L);
                    } catch (InterruptedException e) {
                        return;
                    }
                }
                log("gave up waiting for targets in " + pkg);
            }
        }, "intunehook-installer");
        worker.setDaemon(true);
        worker.start();
    }

    private static boolean installAll() {
        if (!hookedVerdict) {
            hookedVerdict = hookReturnTrue(CLS_ENDPOINT, "isDeviceCompliant", String.class);
        }
        if (!hookedXpose) {
            hookedXpose = hookReturnFalse(CLS_MDM_ENDPOINT, "isXposeDetected");
        }
        if (!hookedAssess) {
            hookedAssess = hookReturnTrue(CLS_MDM_ENDPOINT, "assessComplianceState", String.class);
        }
        if (!hookedCoordinator) {
            hookCoordinatorFromCache();
        }
        if (!coordinatorWatcher) {
            // The watcher is not the hook: only hookCoordinatorInstance() sets
            // hookedCoordinator. Conflating the two made the module report success while the
            // coordinator was never actually intercepted.
            coordinatorWatcher = installCoordinatorWatcher();
        }
        if (!hookedDialog) {
            hookedDialog = hookDialogDismissed();
        }
        return allHooked();
    }

    private static boolean allHooked() {
        return hookedVerdict && hookedXpose && hookedAssess && hookedCoordinator && hookedDialog;
    }

    // ------------------------------------------------------------------- verdict

    private static boolean hookReturnTrue(String className, String methodName, Class<?> argType) {
        Class<?> cls = findClass(className);
        if (cls == null) {
            return false;
        }
        try {
            XposedHelpers.findAndHookMethod(cls, methodName, argType, new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    param.setResult(Boolean.TRUE);
                }
            });
            log("hooked " + className + "." + methodName + " -> true");
            return true;
        } catch (Throwable t) {
            log("cannot hook " + className + "." + methodName + ": " + t);
            return false;
        }
    }

    private static boolean hookReturnFalse(String className, String methodName) {
        Class<?> cls = findClass(className);
        if (cls == null) {
            return false;
        }
        try {
            XposedHelpers.findAndHookMethod(cls, methodName, new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    param.setResult(Boolean.FALSE);
                }
            });
            log("hooked " + className + "." + methodName + " -> false");
            return true;
        } catch (Throwable t) {
            log("cannot hook " + className + "." + methodName + ": " + t);
            return false;
        }
    }

    // -------------------------------------------------------------- orchestration

    /**
     * The coordinator class name is obfuscated and changes between releases. PolicyChecker
     * holds it in a field whose declared type exposes {@code onPostResume(boolean)}, so the
     * field is found by that shape, and the concrete class is taken from the instance.
     *
     * <p>The instance is picked up from {@code PolicyChecker.getInterfaceDescriptor}, which
     * runs right before the verdict is produced. Constructors were the obvious place, but
     * the legacy bridge used by the framework does not provide hookAllConstructors.
     */
    private static boolean installCoordinatorWatcher() {
        final Class<?> checker = findClass(CLS_POLICY_CHECKER);
        if (checker == null) {
            return false;
        }

        Field coordField = null;
        for (Field f : checker.getDeclaredFields()) {
            try {
                f.getType().getMethod("onPostResume", boolean.class);
                coordField = f;
                break;
            } catch (NoSuchMethodException ignored) {
                // not this one
            } catch (Throwable ignored) {
                // not this one
            }
        }
        if (coordField == null) {
            log("no coordinator field on " + CLS_POLICY_CHECKER);
            return false;
        }
        final Field field = coordField;
        field.setAccessible(true);

        Class<?> identity = findClass("com.microsoft.intune.mam.client.identity.MAMIdentity");
        Class<?> policy = findClass("com.microsoft.intune.mam.policy.InternalAppPolicy");
        Class<?> enumSet;
        try {
            enumSet = Class.forName("java.util.EnumSet");
        } catch (Throwable t) {
            return false;
        }
        if (identity == null || policy == null) {
            return false;
        }

        try {
            XposedHelpers.findAndHookMethod(checker, "getInterfaceDescriptor",
                    identity, policy, enumSet, new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            if (hookedCoordinator || param.thisObject == null) {
                                return;
                            }
                            try {
                                Object coord = field.get(param.thisObject);
                                if (coord == null) {
                                    log("coordinator field is null on " + param.thisObject.getClass().getName());
                                    return;
                                }
                                log("coordinator instance: " + coord.getClass().getName());
                                hookCoordinatorInstance(coord.getClass());
                            } catch (Throwable t) {
                                log("coordinator lookup failed: " + t);
                            }
                        }
                    });
            log("watching getInterfaceDescriptor for the coordinator instance");
            return true;
        } catch (Throwable t) {
            log("cannot hook getInterfaceDescriptor: " + t);
            return false;
        }
    }


    /**
     * The coordinator answers from a cached flag before doing any work: while it is false it
     * returns "not compliant" immediately and never asks Company Portal, so a hook on
     * isDeviceCompliant would never fire. Forcing the flag on lets the real check run, and
     * the verdict then comes from the hooked Company Portal method rather than from here.
     */
    private static java.lang.reflect.Field cachedFlag;

    private static void clearCachedNonCompliant(Object coordinator) {
        try {
            if (cachedFlag == null) {
                for (java.lang.reflect.Field f : coordinator.getClass().getDeclaredFields()) {
                    if (f.getType() == boolean.class) {
                        f.setAccessible(true);
                        cachedFlag = f;
                        break;
                    }
                }
            }
            if (cachedFlag == null) {
                return;
            }
            if (Boolean.FALSE.equals(cachedFlag.get(coordinator))) {
                if (resets >= MAX_RESETS) {
                    return;
                }
                resets++;
                cachedFlag.setBoolean(coordinator, true);
                log("cleared cached non-compliant flag (" + cachedFlag.getName() +
                        ", reset " + resets + "/" + MAX_RESETS + ")");
            }
        } catch (Throwable t) {
            log("cannot clear cached flag: " + t);
        }
    }

    private static synchronized void hookCoordinatorInstance(Class<?> cls) {
        if (hookedCoordinator) {
            return;
        }
        try {
            XposedHelpers.findAndHookMethod(cls, "onPostResume", boolean.class, new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    // The aggregated check re-caches "non compliant" every time it runs, so
                    // resetting the cached flag only ever buys "check in progress" and then
                    // falls back to blocked. The boundary itself has to answer.
                    param.setResult(completedFuture(Boolean.TRUE));
                }
            });
            hookedCoordinator = true;
            writeCoordinatorCache(cls.getName());
            log("hooked " + cls.getName() + ".onPostResume (cached non-compliant flag reset)");
        } catch (Throwable t) {
            log("cannot hook " + cls.getName() + ".onPostResume: " + t);
        }
    }

    /**
     * InternalUserLocalSettings.getManagedDialogDismissed(identity)Z — decides the
     * "get access" screen independently of any verdict.
     */
    private static boolean hookDialogDismissed() {
        Class<?> cls = findClass(CLS_LOCAL_SETTINGS);
        if (cls == null) {
            return false;
        }
        try {
            for (Method m : cls.getDeclaredMethods()) {
                if (!"getManagedDialogDismissed".equals(m.getName())
                        || m.getParameterTypes().length != 1) {
                    continue;
                }
                XposedHelpers.findAndHookMethod(cls, "getManagedDialogDismissed",
                        m.getParameterTypes()[0], new XC_MethodHook() {
                            @Override
                            protected void afterHookedMethod(MethodHookParam param) {
                                param.setResult(Boolean.TRUE);
                            }
                        });
                log("hooked getManagedDialogDismissed -> true");
                return true;
            }
            return false;
        } catch (Throwable t) {
            log("cannot hook getManagedDialogDismissed: " + t);
            return false;
        }
    }

    // ------------------------------------------------------------ class resolution

    /**
     * The MAM classes come from Company Portal's apk through a dedicated class loader, so
     * the host app's own loader cannot see them. Record every loader that loads a class
     * from those packages, and install the hooks as soon as a target shows up — the verdict
     * can be computed before a polling loop ever runs.
     */
    private static void watchClassLoader() {
        if (loaderWatchInstalled) {
            return;
        }
        loaderWatchInstalled = true;
        try {
            XposedHelpers.findAndHookMethod(ClassLoader.class, "loadClass", String.class,
                    new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            Object result = param.getResult();
                            if (!(result instanceof Class)) {
                                return;
                            }
                            String name = ((Class<?>) result).getName();
                            if (name.startsWith("com.microsoft.intune.mam")
                                    || name.startsWith("com.microsoft.omadm.apppolicy")) {
                                ClassLoader loader = (ClassLoader) param.thisObject;
                                synchronized (LOADERS) {
                                    boolean known = false;
                                    for (int i = 0; i < LOADERS.size(); i++) {
                                        if (LOADERS.get(i) == loader) {
                                            known = true;
                                            break;
                                        }
                                    }
                                    if (!known) {
                                        LOADERS.add(loader);
                                    }
                                }
                                appLoader = loader;
                                if (!hookedCoordinator && readCoordinatorCache() != null) {
                                    // The loader is known now, so the cached name can be
                                    // resolved directly instead of scanning loaded classes.
                                    if (hookCoordinatorFromCache()) {
                                        scanAllowed = false;
                                    }
                                }
                                if (!allHooked()) {
                                    scheduleInstall();
                                }
                                return;
                            }
                            // The coordinator's class name is obfuscated, so it is recognised
                            // by shape: a class declaring onPostResume(boolean). It has to be
                            // hooked as it loads, because by the time PolicyChecker runs its
                            // first check the cached answer has already been handed out.
                            if (scanAllowed && !hookedCoordinator && inspected < INSPECT_CAP) {
                                inspected++;
                                maybeHookCoordinator((Class<?>) result);
                            }                        }
                    });
        } catch (Throwable t) {
            log("class loader watch not installed: " + t);
        }
    }

    private static void scheduleInstall() {
        if (installing) {
            return;
        }
        installing = true;
        Thread t = new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    installAll();
                } finally {
                    installing = false;
                }
            }
        }, "intunehook-early");
        t.setDaemon(true);
        t.start();
    }

    /**
     * Recognises the RASP coordinator by shape instead of by name: a class declaring
     * {@code onPostResume(boolean)} that returns a Future. The method may be declared on a
     * superclass or an interface, so the whole hierarchy is walked; the declaring class is
     * the one that gets hooked.
     */
    private static void maybeHookCoordinator(Class<?> cls) {
        if (cls == null || hookedCoordinator) {
            return;
        }
        String name = cls.getName();
        if (name.startsWith("java.") || name.startsWith("android.")
                || name.startsWith("androidx.") || name.startsWith("kotlin")
                || name.startsWith("com.google.") || name.startsWith("org.jetbrains")) {
            return;
        }
        ClassLoader loader = cls.getClassLoader();
        if (loader == null) {
            return;
        }
        synchronized (LOADERS) {
            boolean fromMamLoader = false;
            for (int i = 0; i < LOADERS.size(); i++) {
                if (LOADERS.get(i) == loader) {
                    fromMamLoader = true;
                    break;
                }
            }
            if (!fromMamLoader) {
                return;
            }
        }

        Method found = null;
        for (Class<?> c = cls; c != null && found == null; c = c.getSuperclass()) {
            found = declaredOnPostResume(c);
            if (found == null) {
                Class<?>[] ifaces = c.getInterfaces();
                for (int i = 0; i < ifaces.length && found == null; i++) {
                    found = declaredOnPostResume(ifaces[i]);
                }
            }
        }
        if (found == null) {
            return;
        }
        Class<?> declaring = found.getDeclaringClass();
        log("coordinator candidate: " + cls.getName() + " declares onPostResume in " + declaring.getName());
        hookCoordinatorInstance(declaring.isInterface() ? cls : declaring);
    }

    private static Method declaredOnPostResume(Class<?> c) {
        try {
            Method m = c.getDeclaredMethod("onPostResume", boolean.class);
            Class<?> ret = m.getReturnType();
            if (ret != null && Future.class.isAssignableFrom(ret)) {
                return m;
            }
        } catch (NoSuchMethodException ignored) {
            // not declared here
        } catch (Throwable ignored) {
            // not declared here
        }
        return null;
    }

    private static Class<?> findClass(String className) {
        Class<?> found = tryLoad(className, appLoader);
        if (found != null) {
            return found;
        }
        synchronized (LOADERS) {
            for (int i = 0; i < LOADERS.size(); i++) {
                found = tryLoad(className, LOADERS.get(i));
                if (found != null) {
                    return found;
                }
            }
        }
        return null;
    }

    private static Class<?> tryLoad(String className, ClassLoader loader) {
        if (loader == null) {
            return null;
        }
        try {
            return XposedHelpers.findClass(className, loader);
        } catch (Throwable ignored) {
            return null;
        }
    }

    // ---------------------------------------------------------------------- utils

    private static Future<Boolean> completedFuture(final Boolean value) {
        FutureTask<Boolean> task = new FutureTask<Boolean>(new Callable<Boolean>() {
            @Override
            public Boolean call() {
                return value;
            }
        });
        task.run();
        return task;
    }

    /** The process name, read from /proc to avoid the hidden ActivityThread API. */
    private static String processName() {
        java.io.FileInputStream in = null;
        try {
            in = new java.io.FileInputStream("/proc/self/cmdline");
            byte[] buf = new byte[128];
            int n = in.read(buf);
            if (n <= 0) {
                return "?";
            }
            int end = 0;
            while (end < n && buf[end] != 0) {
                end++;
            }
            return new String(buf, 0, end, "UTF-8");
        } catch (Throwable t) {
            return "?";
        } finally {
            if (in != null) {
                try {
                    in.close();
                } catch (Throwable ignored) {
                    // nothing useful to do
                }
            }
        }
    }

    private static void log(String message) {
        XposedBridge.log(TAG + ": " + message);
        Log.i(TAG, message);
        appendDiag(message);
    }

    private static final StringBuilder DIAG = new StringBuilder();

    /**
     * The framework on this device does not forward module logs to logcat and its own log is
     * only visible in the manager UI, so diagnostics also go to a file that adb can read.
     * The whole buffer is rewritten each time, because the host context only becomes
     * available after the earliest hooks are already installed.
     */
    private static void appendDiag(String message) {
        synchronized (DIAG) {
            DIAG.append(message).append('\n');
            try {
                boolean important = message.startsWith("hooked")
                        || message.startsWith("all hooks")
                        || message.startsWith("coordinator")
                        || message.startsWith("cleared");
                long now = android.os.SystemClock.elapsedRealtime();
                if (!important && now - lastDiagWrite < 750L) {
                    return;
                }
                lastDiagWrite = now;
                java.io.File file = diagFile();
                if (file == null) {
                    return;
                }
                if (DIAG.length() > 256 * 1024) {
                    DIAG.setLength(0);
                }
                java.io.FileWriter w = new java.io.FileWriter(file, false);
                try {
                    w.write(DIAG.toString());
                } finally {
                    w.close();
                }
            } catch (Throwable ignored) {
                // diagnostics must never break the hook
            }
        }
    }

    /** The host app's external files dir: writable by the hook, readable over adb. */
    private static java.io.File hostFilesDir() {
        try {
            Class<?> at = Class.forName("android.app.ActivityThread");
            // Prefer the host app's own context: its external files dir is writable and
            // readable over adb. The system context belongs to the "android" package.
            Method currentApp = at.getDeclaredMethod("currentApplication");
            currentApp.setAccessible(true);
            Object app = currentApp.invoke(null);
            android.content.Context ctx = null;
            if (app instanceof android.content.Context) {
                ctx = (android.content.Context) app;
            } else {
                Method cur = at.getDeclaredMethod("currentActivityThread");
                cur.setAccessible(true);
                Object thread = cur.invoke(null);
                Method getCtx = at.getDeclaredMethod("getSystemContext");
                getCtx.setAccessible(true);
                Object sys = getCtx.invoke(thread);
                if (sys instanceof android.content.Context) {
                    ctx = ((android.content.Context) sys)
                            .createPackageContext("com.intunehook", 0);
                }
            }
            if (ctx == null) {
                return null;
            }
            java.io.File dir = ctx.getExternalFilesDir(null);
            if (dir == null) {
                return null;
            }
            dir.mkdirs();
            return dir;
        } catch (Throwable t) {
            return null;
        }
    }

    private static java.io.File diagFile() {
        java.io.File dir = hostFilesDir();
        return dir == null ? null : new java.io.File(dir, "diag.log");
    }

    // ---------------------------------------------------------------- name cache

    /**
     * The coordinator class name is obfuscated, so it is discovered by shape once and then
     * remembered. Scanning every loaded class on every start is what pushed the host app
     * into OOM, and it is unnecessary after the first successful discovery.
     */
    private static volatile String cachedName;
    private static volatile boolean cacheLoaded;

    private static String readCoordinatorCache() {
        if (cacheLoaded) {
            return cachedName;
        }
        java.io.BufferedReader reader = null;
        try {
            java.io.File dir = hostFilesDir();
            if (dir == null) {
                // The host context does not exist yet; keep retrying on later loads.
                return null;
            }
            cacheLoaded = true;
            java.io.File file = new java.io.File(dir, COORDINATOR_CACHE);
            if (!file.exists()) {
                return null;
            }
            reader = new java.io.BufferedReader(new java.io.FileReader(file));
            String line = reader.readLine();
            if (line != null && line.trim().length() > 0) {
                cachedName = line.trim();
            }
        } catch (Throwable t) {
            cachedName = null;
        } finally {
            if (reader != null) {
                try {
                    reader.close();
                } catch (Throwable ignored) {
                    // nothing useful to do
                }
            }
        }
        return cachedName;
    }

    private static void writeCoordinatorCache(String name) {
        if (name == null || name.length() == 0 || name.equals(cachedName)) {
            return;
        }
        cachedName = name;
        cacheLoaded = true;
        java.io.FileWriter writer = null;
        try {
            java.io.File dir = hostFilesDir();
            if (dir == null) {
                return;
            }
            writer = new java.io.FileWriter(new java.io.File(dir, COORDINATOR_CACHE), false);
            writer.write(name);
            writer.write('\n');
        } catch (Throwable ignored) {
            // an unwritable cache only costs one more scan next time
        } finally {
            if (writer != null) {
                try {
                    writer.close();
                } catch (Throwable ignored) {
                    // nothing useful to do
                }
            }
        }
    }

    /** Fast path: hook the coordinator under the name discovered on a previous run. */
    private static boolean hookCoordinatorFromCache() {
        if (hookedCoordinator) {
            return true;
        }
        String name = readCoordinatorCache();
        if (name == null || name.length() == 0) {
            return false;
        }
        Class<?> cls = findClass(name);
        if (cls == null || declaredOnPostResume(cls) == null) {
            // Not loaded yet, or renamed by an update; the shape scan handles both.
            return false;
        }
        hookCoordinatorInstance(cls);
        if (hookedCoordinator) {
            log("coordinator hooked from cache: " + name);
        }
        return hookedCoordinator;
    }
}
