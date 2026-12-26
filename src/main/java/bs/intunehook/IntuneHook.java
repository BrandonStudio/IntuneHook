package bs.intunehook;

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
    // private static final String PKG_TEAMS = "com.microsoft.teams";

    private static final String CLS_ENDPOINT =
            "com.microsoft.intune.mam.client.ipc.AbstractAppPolicyEndpoint";
    private static final String CLS_MDM_ENDPOINT =
            "com.microsoft.omadm.apppolicy.MDMAppPolicyEndpoint";
    private static final String CLS_ROOT_DETECTION_MODULE =
            "com.microsoft.intune.origin.dependencyinjection.modules.RootDetectionModule";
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

    /** Switchable from /sdcard/Android/data/<host>/files/intunehook-flags.txt for A/B tests. */
    private static volatile boolean flagsLoaded;
    private static volatile boolean flagVerdict = true;
    private static volatile boolean flagDialog = true;
    /** 0 = keep hooks forever; otherwise release every hook after this many ms. */
    private static volatile long releaseAfterMs;
    /** trace_main=1 samples the UI thread so a stall can be attributed instead of guessed. */
    private static volatile boolean traceMain;
    private static volatile boolean traceThreads;
    /** dialog_once=1: answer true only for the first calls, then behave normally. */
    private static volatile boolean dialogOnce;
    private static volatile boolean dismissPersisted;
    private static final java.util.concurrent.atomic.AtomicInteger DIALOG_CALLS =
            new java.util.concurrent.atomic.AtomicInteger();
    private static volatile boolean samplerStarted;

    private static volatile boolean hookedVerdict;
    private static volatile boolean hookedXpose;
    private static volatile boolean hookedAssess;
    private static volatile boolean hookedOriginState;
    private static volatile boolean hookedCoordinator;
    private static volatile boolean coordinatorWatcher;
    private static volatile boolean installing;
    /** Hard cap: reflection on every loaded class was the main source of allocation churn. */
    private static volatile int inspected;
    private static final java.util.concurrent.atomic.AtomicInteger CALLS =
            new java.util.concurrent.atomic.AtomicInteger();
    private static volatile long callWindowStart;
    private static final int INSPECT_CAP = 400;
    /** False once the coordinator came from the name cache: no scanning needed then. */
    private static volatile boolean scanAllowed = true;
    /** Set when the coordinator truly cannot be located on this build; it must not stall hooks. */
    private static volatile boolean coordinatorUnavailable;
    private static volatile int coordAttempts;
    private static volatile boolean checkReported;
    private static volatile boolean coordGaveUpLogged;
    /** Serialises every installAll() entry point: the worker loop, scheduleInstall and the
     *  coordinator hook all reach it, and the hook bodies are check-then-act. */
    private static final Object INSTALL_LOCK = new Object();
    private static volatile XC_MethodHook.Unhook loaderWatchHook;
    /** Every unhook handle, so the module can go completely inert once the gate is passed. */
    private static final java.util.List<XC_MethodHook.Unhook> ACTIVE_HOOKS =
            new java.util.ArrayList<XC_MethodHook.Unhook>();
    private static volatile boolean unloaded;
    private static volatile long lastDiagWrite;
    /** The aggregated check re-caches false, so cap how often the flag is reset. */
    private static volatile int resets;
    private static final int MAX_RESETS = 40;
    private static volatile boolean hookedDialog;
    private static volatile boolean hookedDeviceHealth;

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpparam) {
        if (lpparam == null || lpparam.packageName == null) {
            return;
        }
        final String pkg = lpparam.packageName;
        // if (!PKG_COMPANY_PORTAL.equals(pkg) && !PKG_TEAMS.equals(pkg)) {
        //     return;
        // }
        // TODO: scope guard, TBD.

        appLoader = lpparam.classLoader;
        readFlags();
        log("loaded in " + pkg + " / " + lpparam.processName +
                " verdict=" + flagVerdict + " dialog=" + flagDialog);

        if (hookCoordinatorFromCache()) {
            scanAllowed = false;
            log("coordinator taken from cache");
        }

        if (flagVerdict || flagDialog) {
            watchClassLoader();
        }
        if (releaseAfterMs > 0) {
            scheduleRelease(releaseAfterMs);
        }

        // Fallback for anything the loadClass trigger missed. Deliberately slow: the
        // trigger is what normally installs the hooks, this only covers late loaders.
        Thread worker = new Thread(new Runnable() {
            @Override
            public void run() {
                for (int i = 0; i < 20; i++) {
                    if (installAll()) {
                        unhookLoaderWatch();
                        return;
                    }
                    try {
                        Thread.sleep(1000L);
                    } catch (InterruptedException e) {
                        return;
                    }
                }
                log("HOOK CHECK FAILED in " + pkg + " - missing: " + missingHooks()
                        + " (scanned " + inspected + " classes)");
                unhookLoaderWatch();
            }
        }, "intunehook-installer");
        worker.setDaemon(true);
        worker.start();
    }

    private static boolean installAll() {
        synchronized (INSTALL_LOCK) {
            return installAllLocked();
        }
    }

    /** Body of {@link #installAll()}; only ever entered with INSTALL_LOCK held. */
    private static boolean installAllLocked() {
        if (!readFlags()) {
            // Hooking before the flags are known made every A/B run use the defaults.
            return false;
        }
        if ((traceMain || traceThreads) && !samplerStarted) {
            samplerStarted = true;
            if (traceMain) {
                startMainThreadSampler();
            }
            if (traceThreads) {
                startThreadSampler();
            }
        }
        if (!flagVerdict && !flagDialog) {
            return true;
        }
        if (!flagVerdict) {
            hookedVerdict = true;
            hookedXpose = true;
            hookedAssess = true;
            hookedOriginState = true;
        }
        if (!flagDialog) {
            hookedDialog = true;
        }
        if (!hookedVerdict) {
            hookedVerdict = hookReturnTrue(CLS_ENDPOINT, "isDeviceCompliant", String.class);
        }
        if (!hookedXpose) {
            hookedXpose = hookReturnFalse(CLS_MDM_ENDPOINT, "isXposeDetected");
        }
        if (!hookedAssess) {
            hookedAssess = hookReturnTrue(CLS_MDM_ENDPOINT, "assessComplianceState", String.class);
        }
        if (!hookedOriginState) {
            hookedOriginState = hookOriginStateSource();
        }
        if (!hookedCoordinator && !coordinatorUnavailable) {
            hookCoordinatorFromCache();
        }
        if (!coordinatorWatcher && !coordinatorUnavailable) {
            // The watcher is not the hook: only hookCoordinatorInstance() sets
            // hookedCoordinator. Conflating the two made the module report success while the
            // coordinator was never actually intercepted.
            coordAttempts++;
            if (coordAttempts > 5) {
                coordinatorUnavailable = true;
                if (!coordGaveUpLogged) {
                    coordGaveUpLogged = true;
                    log("coordinator not available on this build; continuing without it");
                }
            } else {
                coordinatorWatcher = installCoordinatorWatcher();
            }
        }
        if (!hookedDialog) {
            hookedDialog = hookDialogDismissed();
        }
        if (!hookedDeviceHealth) {
            hookedDeviceHealth = hookDeviceHealth();
        }
        boolean ok = allHooked();
        if (ok && !checkReported) {
            checkReported = true;
            log("HOOK CHECK OK in " + processName());
        }
        return ok;
    }

    /**
     * The coordinator is optional: on builds where PolicyChecker no longer exposes it by shape,
     * waiting for it would keep the retry loop and the class-load watcher alive and make the
     * host app crawl. Everything that is actually required is listed here.
     */
    private static boolean allHooked() {
        return hookedVerdict && hookedXpose && hookedAssess && hookedOriginState
                && hookedDialog && hookedCoordinator;
    }

    /**
     * A silent gap is worse than a noisy failure: on 5.0.7137.0 the coordinator method had been
     * renamed, the module still reported success, and the result was an app that started but
     * never loaded content. Every required hook is now asserted explicitly.
     */
    private static String missingHooks() {
        StringBuilder sb = new StringBuilder();
        if (!hookedVerdict) sb.append(" isDeviceCompliant");
        if (!hookedXpose) sb.append(" isXposeDetected");
        if (!hookedAssess) sb.append(" assessComplianceState");
        if (!hookedOriginState) sb.append(" originState");
        if (!hookedDialog) sb.append(" getManagedDialogDismissed");
        if (!hookedCoordinator) sb.append(" coordinator");
        return sb.toString().trim();
    }

    /**
     * Locate the MamOriginState repository through the stable Dagger binding module. The
     * repository's class and method names are obfuscated, but the module exposes it as a
     * parameter type, so no per-release o.* name is embedded here.
     */
    private static boolean hookOriginStateSource() {
        Class<?> module = findClass(CLS_ROOT_DETECTION_MODULE);
        if (module == null) {
            return false;
        }
        for (Method binding : module.getDeclaredMethods()) {
            for (Class<?> candidate : binding.getParameterTypes()) {
                if (!isOriginRepository(candidate)) {
                    continue;
                }
                return hookOriginRepository(candidate);
            }
        }
        return false;
    }

    private static boolean isOriginRepository(Class<?> candidate) {
        if (candidate == null || candidate.isInterface()) {
            return false;
        }
        boolean volatileResult = false;
        for (Field f : candidate.getDeclaredFields()) {
            if (f.getType() == Boolean.class && java.lang.reflect.Modifier.isVolatile(f.getModifiers())) {
                volatileResult = true;
                break;
            }
        }
        if (!volatileResult) {
            return false;
        }
        boolean cached = false;
        boolean async = false;
        for (Method m : candidate.getDeclaredMethods()) {
            Class<?>[] args = m.getParameterTypes();
            if (args.length == 0 && m.getReturnType() == Boolean.class) {
                cached = true;
            } else if (args.length == 2 && m.getReturnType() == Object.class
                    && "kotlin.coroutines.Continuation".equals(args[1].getName())) {
                async = true;
            }
        }
        return cached && async;
    }

    private static boolean hookOriginRepository(Class<?> repository) {
        int hooked = 0;
        int expected = 0;
        for (final Method m : repository.getDeclaredMethods()) {
            final Class<?>[] args = m.getParameterTypes();
            boolean cached = args.length == 0 && m.getReturnType() == Boolean.class;
            boolean async = args.length == 2 && m.getReturnType() == Object.class
                    && "kotlin.coroutines.Continuation".equals(args[1].getName());
            if (!cached && !async) {
                continue;
            }
            expected++;
            Object[] hookArgs = new Object[args.length + 1];
            System.arraycopy(args, 0, hookArgs, 0, args.length);
            hookArgs[args.length] = new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    // MamOriginState.result == false means that no origin/root condition exists.
                    param.setResult(Boolean.FALSE);
                }
            };
            try {
                remember(XposedHelpers.findAndHookMethod(repository, m.getName(), hookArgs));
                hooked++;
                log("hooked origin source " + repository.getName() + "." + m.getName() + " -> false");
            } catch (Throwable t) {
                log("cannot hook origin source " + repository.getName() + "." + m.getName() + ": " + t);
            }
        }
        return expected >= 2 && hooked == expected;
    }

    // ------------------------------------------------------------------- verdict

    private static boolean hookReturnTrue(String className, String methodName, Class<?> argType) {
        Class<?> cls = findClass(className);
        if (cls == null) {
            return false;
        }
        try {
            remember(XposedHelpers.findAndHookMethod(cls, methodName, argType, new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    countCall();
                    param.setResult(Boolean.TRUE);
                }
            }));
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
            remember(XposedHelpers.findAndHookMethod(cls, methodName, new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    countCall();
                    param.setResult(Boolean.FALSE);
                }
            }));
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
            if (declaredOnPostResume(f.getType()) != null) {
                coordField = f;
                break;
            }
        }
        if (coordField == null) {
            if (!coordGaveUpLogged) {
                coordGaveUpLogged = true;
                log("no coordinator-shaped field on " + CLS_POLICY_CHECKER);
            }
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

        Method queueBuilder = findQueueBuilder(checker, identity, policy, enumSet);
        if (queueBuilder == null) {
            log("no queue builder on " + CLS_POLICY_CHECKER);
            return false;
        }
        log("queue builder: " + queueBuilder.getName());

        try {
            remember(XposedHelpers.findAndHookMethod(checker, queueBuilder.getName(),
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
                    }));
            log("watching " + queueBuilder.getName() + " for the coordinator instance");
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
            Method target = declaredOnPostResume(cls);
            if (target == null) {
                log("no boolean->Future method on " + cls.getName());
                return;
            }
            remember(XposedHelpers.findAndHookMethod(cls, target.getName(), boolean.class, new XC_MethodHook() {
                @Override
                protected void beforeHookedMethod(MethodHookParam param) {
                    // Replace the boundary before the real method runs. An after-hook still
                    // submits the real origin check; its completion callback recreates the
                    // foreground activity, which starts another check and makes Teams loop.
                    param.setResult(completedFuture(Boolean.TRUE));
                }
            }));
            hookedCoordinator = true;
            writeCoordinatorCache(cls.getName());
            log("hooked " + cls.getName() + "." + target.getName() + " -> completedFuture(true)");
            installAll();
        } catch (Throwable t) {
            log("cannot hook the coordinator method on " + cls.getName() + ": " + t);
        }
    }

    /**
     * o.TypeAdapters4 is the device-origin use case. MAM check-in computes DeviceHealth from
     * setTitleMarginEnd(package) directly (not through MDMAppPolicyEndpoint.assessComplianceState),
     * and the MAM service blocks a COMPLIANT response when DeviceHealth is true. Force healthy.
     */
    private static boolean hookDeviceHealth() {
        Class<?> cls = findClass("o.TypeAdapters4");
        if (cls == null) {
            return false;
        }
        int hooked = 0;
        for (Method m : cls.getDeclaredMethods()) {
            try {
                if ("setTitleMarginEnd".equals(m.getName())
                        && m.getParameterTypes().length == 1
                        && m.getParameterTypes()[0] == String.class
                        && m.getReturnType() == boolean.class) {
                    m.setAccessible(true);
                    remember(XposedBridge.hookMethod(m, new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            countCall();
                            param.setResult(Boolean.FALSE);
                        }
                    }));
                    hooked++;
                    log("hooked o.TypeAdapters4.setTitleMarginEnd -> false (DeviceHealth)");
                } else if ("CodeMarkerManager1".equals(m.getName())
                        && m.getParameterTypes().length == 0
                        && m.getReturnType() == boolean.class) {
                    m.setAccessible(true);
                    remember(XposedBridge.hookMethod(m, new XC_MethodHook() {
                        @Override
                        protected void beforeHookedMethod(MethodHookParam param) {
                            param.setResult(Boolean.FALSE);
                        }
                    }));
                    hooked++;
                    log("hooked o.TypeAdapters4.CodeMarkerManager1 -> false");
                }
            } catch (Throwable t) {
                log("cannot hook TypeAdapters4." + m.getName() + ": " + t);
            }
        }
        return hooked > 0;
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
                remember(XposedHelpers.findAndHookMethod(cls, "getManagedDialogDismissed",
                        m.getParameterTypes()[0], new XC_MethodHook() {
                            @Override
                            protected void afterHookedMethod(MethodHookParam param) {
                                countCall();
                                // Persist the setting instead of answering "true" forever.
                                // A permanent override turned out to cost memory on every
                                // policy evaluation, while the real flag costs nothing.
                                if (param.args != null && param.args.length == 1) {
                                    persistDismissed(param.thisObject, param.args[0]);
                                }
                                param.setResult(Boolean.TRUE);
                            }
                        }));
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
            loaderWatchHook = XposedHelpers.findAndHookMethod(ClassLoader.class, "loadClass",
                    String.class, new XC_MethodHook() {
                        @Override
                        protected void afterHookedMethod(MethodHookParam param) {
                            Object result = param.getResult();
                            if (!(result instanceof Class)) {
                                return;
                            }
                            String name = ((Class<?>) result).getName();
                            if (name.startsWith("com.microsoft.intune.mam")
                                    || name.startsWith("com.microsoft.intune.origin")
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
                                if (!allHooked()) {
                                    scheduleInstall();
                                }
                                return;
                            }
                            // The coordinator's class name is obfuscated, so it is recognised
                            // by shape: a class declaring onPostResume(boolean). It has to be
                            // hooked as it loads, because by the time PolicyChecker runs its
                            // first check the cached answer has already been handed out.
                            if (scanAllowed && !coordinatorUnavailable
                                    && !hookedCoordinator && inspected < INSPECT_CAP) {
                                inspected++;
                                maybeHookCoordinator((Class<?>) result);
                            }                        }
                    });
        } catch (Throwable t) {
            log("class loader watch not installed: " + t);
        }
    }

    private static boolean readFlags() {
        if (flagsLoaded) {
            return true;
        }
        java.io.BufferedReader reader = null;
        try {
            java.io.File dir = hostFilesDir();
            if (dir == null) {
                // Context not ready yet; report failure so the caller can retry.
                return false;
            }
            flagsLoaded = true;
            java.io.File file = new java.io.File(dir, "intunehook-flags.txt");
            if (!file.exists()) {
                // No override file: defaults apply, but the context is ready now.
                return true;
            }
            reader = new java.io.BufferedReader(new java.io.FileReader(file));
            String line;
            while ((line = reader.readLine()) != null) {
                line = line.trim();
                if (line.startsWith("verdict=")) {
                    flagVerdict = !"0".equals(line.substring(8).trim());
                } else if (line.startsWith("dialog=")) {
                    flagDialog = !"0".equals(line.substring(7).trim());
                } else if (line.startsWith("dialog_once=")) {
                    dialogOnce = !"0".equals(line.substring(12).trim());
                } else if (line.startsWith("trace_threads=")) {
                    traceThreads = !"0".equals(line.substring(14).trim());
                } else if (line.startsWith("trace_main=")) {
                    traceMain = !"0".equals(line.substring(11).trim());
                } else if (line.startsWith("release_after_ms=")) {
                    try {
                        releaseAfterMs = Long.parseLong(line.substring(17).trim());
                    } catch (Throwable ignored) {
                        releaseAfterMs = 0L;
                    }
                }
            }
        } catch (Throwable ignored) {
            // keep defaults
        } finally {
            if (reader != null) {
                try {
                    reader.close();
                } catch (Throwable ignored) {
                    // nothing useful to do
                }
            }
        }
        return flagsLoaded;
    }


    /** Logs how often the hooked policy methods are actually invoked, per 30s window. */
    private static void countCall() {
        int n = CALLS.incrementAndGet();
        long now = android.os.SystemClock.elapsedRealtime();
        if (callWindowStart == 0L) {
            callWindowStart = now;
            return;
        }
        if (now - callWindowStart >= 30000L) {
            long seconds = (now - callWindowStart) / 1000L;
            log("CALL RATE " + n + " in " + seconds + "s");
            CALLS.set(0);
            callWindowStart = now;
        }
    }


    /**
     * Calls the real setter once so the launch dialog stays dismissed afterwards. The app does
     * the same thing for shared devices, so this is its own mechanism, not a synthetic state.
     */
    private static void persistDismissed(Object settings, Object identity) {
        if (dismissPersisted || settings == null || identity == null) {
            return;
        }
        try {
            Method setter = null;
            Class<?> c = settings.getClass();
            while (c != null && setter == null) {
                Method[] ms = c.getDeclaredMethods();
                for (int i = 0; i < ms.length; i++) {
                    Method m = ms[i];
                    if (!"setManagedDialogDismissed".equals(m.getName())) {
                        continue;
                    }
                    Class<?>[] types = m.getParameterTypes();
                    if (types.length == 2 && types[1] == boolean.class) {
                        setter = m;
                        break;
                    }
                }
                c = c.getSuperclass();
            }
            if (setter == null) {
                log("setManagedDialogDismissed not found");
                return;
            }
            setter.setAccessible(true);
            setter.invoke(settings, identity, Boolean.TRUE);
            dismissPersisted = true;
            log("persisted managed-dialog-dismissed for this identity");
        } catch (Throwable t) {
            log("cannot persist dismissed flag: " + t);
        }
    }

    private static void remember(XC_MethodHook.Unhook hook) {
        if (hook == null) {
            return;
        }
        synchronized (ACTIVE_HOOKS) {
            ACTIVE_HOOKS.add(hook);
        }
    }

    /**
     * Releases every hook a while after the process starts. Used to answer one question: does
     * the module still cost anything once the gate is behind us?
     */
    private static void scheduleRelease(final long delayMs) {
        Thread t = new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    Thread.sleep(delayMs);
                } catch (InterruptedException e) {
                    return;
                }
                releaseAll();
            }
        }, "intunehook-release");
        t.setDaemon(true);
        t.start();
    }

    private static void releaseAll() {
        if (unloaded) {
            return;
        }
        unloaded = true;
        int n = 0;
        synchronized (ACTIVE_HOOKS) {
            for (int i = 0; i < ACTIVE_HOOKS.size(); i++) {
                try {
                    ACTIVE_HOOKS.get(i).unhook();
                    n++;
                } catch (Throwable ignored) {
                    // keep going
                }
            }
            ACTIVE_HOOKS.clear();
        }
        unhookLoaderWatch();
        log("released " + n + " hooks");
    }

    /** Aggregates the top frames of every live thread, to see what is actually running. */
    private static void startThreadSampler() {
        Thread t = new Thread(new Runnable() {
            @Override
            public void run() {
                for (int round = 0; round < 12; round++) {
                    try {
                        Thread.sleep(5000L);
                    } catch (InterruptedException e) {
                        return;
                    }
                    try {
                        java.util.Map<Thread, StackTraceElement[]> all =
                                Thread.getAllStackTraces();
                        java.util.HashMap<String, Integer> top =
                                new java.util.HashMap<String, Integer>();
                        for (java.util.Map.Entry<Thread, StackTraceElement[]> e : all.entrySet()) {
                            StackTraceElement[] st = e.getValue();
                            if (st == null || st.length == 0) {
                                continue;
                            }
                            String key = st[0].getClassName() + "." + st[0].getMethodName();
                            Integer c = top.get(key);
                            top.put(key, c == null ? 1 : c + 1);
                        }
                        java.util.List<java.util.Map.Entry<String, Integer>> list =
                                new java.util.ArrayList<java.util.Map.Entry<String, Integer>>(
                                        top.entrySet());
                        java.util.Collections.sort(list,
                                new java.util.Comparator<java.util.Map.Entry<String, Integer>>() {
                                    @Override
                                    public int compare(java.util.Map.Entry<String, Integer> a,
                                                       java.util.Map.Entry<String, Integer> b) {
                                        return b.getValue() - a.getValue();
                                    }
                                });
                        StringBuilder sb = new StringBuilder("THREADS " + (round * 5) + "s n=")
                                .append(all.size());
                        for (int i = 0; i < Math.min(4, list.size()); i++) {
                            sb.append(" | ").append(list.get(i).getValue()).append('x')
                              .append(' ').append(list.get(i).getKey());
                        }
                        log(sb.toString());
                    } catch (Throwable ignored) {
                        // never break the app
                    }
                }
            }
        }, "intunehook-threads");
        t.setDaemon(true);
        t.start();
    }

    private static void startMainThreadSampler() {
        Thread t = new Thread(new Runnable() {
            @Override
            public void run() {
                for (int i = 0; i < 40; i++) {
                    try {
                        Thread.sleep(2000L);
                    } catch (InterruptedException e) {
                        return;
                    }
                    try {
                        Thread main = android.os.Looper.getMainLooper().getThread();
                        StackTraceElement[] st = main.getStackTrace();
                        StringBuilder sb = new StringBuilder("MAIN ").append(i * 2).append("s");
                        int depth = Math.min(7, st.length);
                        for (int k = 0; k < depth; k++) {
                            sb.append(" | ").append(st[k].getClassName())
                              .append('.').append(st[k].getMethodName());
                        }
                        log(sb.toString());
                    } catch (Throwable ignored) {
                        // sampling must never break anything
                    }
                }
            }
        }, "intunehook-mainsampler");
        t.setDaemon(true);
        t.start();
    }

    private static void unhookLoaderWatch() {
        XC_MethodHook.Unhook hook = loaderWatchHook;
        loaderWatchHook = null;
        if (hook == null) {
            return;
        }
        try {
            hook.unhook();
            log("class loader watch removed");
        } catch (Throwable t) {
            log("cannot remove class loader watch: " + t);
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
     * The queue builder was renamed as well: 5.0.7068.0 exposes getInterfaceDescriptor, while
     * 5.0.7137.0 exposes INotificationSideChannel with the same parameters. Match on the
     * signature instead of the name.
     */
    private static Method findQueueBuilder(Class<?> checker, Class<?> identity,
                                           Class<?> policy, Class<?> enumSet) {
        try {
            Method[] methods = checker.getDeclaredMethods();
            for (int i = 0; i < methods.length; i++) {
                Method m = methods[i];
                Class<?>[] types = m.getParameterTypes();
                if (types.length != 3) {
                    continue;
                }
                if (!types[0].equals(identity) || !types[1].equals(policy)
                        || !types[2].equals(enumSet)) {
                    continue;
                }
                Class<?> ret = m.getReturnType();
                if (ret != null && java.util.Queue.class.isAssignableFrom(ret)) {
                    return m;
                }
            }
        } catch (Throwable ignored) {
            // no match
        }
        return null;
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

    /**
     * The coordinator's method was renamed between releases: 5.0.7068.0 calls
     * {@code onPostResume(boolean)}, 5.0.7137.0 calls {@code onSupportNavigateUp(boolean)}.
     * Both take a boolean and return a Future, so the name is not part of the match.
     */
    private static Method declaredOnPostResume(Class<?> c) {
        try {
            Method[] declared = c.getDeclaredMethods();
            for (int i = 0; i < declared.length; i++) {
                Method m = declared[i];
                Class<?>[] types = m.getParameterTypes();
                if (types.length != 1 || types[0] != boolean.class) {
                    continue;
                }
                Class<?> ret = m.getReturnType();
                if (ret != null && Future.class.isAssignableFrom(ret)) {
                    return m;
                }
            }
        } catch (Throwable ignored) {
            // treat as not declared here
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

    /**
     * One completed future, reused for every call. Building a FutureTask per invocation was a
     * pure allocation cost, and the coordinator method can be called very often.
     */
    private static final Future<Boolean> TRUE_FUTURE = completed(Boolean.TRUE);

    private static Future<Boolean> completedFuture(Boolean value) {
        return Boolean.TRUE.equals(value) ? TRUE_FUTURE : completed(value);
    }

    private static Future<Boolean> completed(final Boolean value) {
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
            // Uptime prefix, because a hook that installs late is indistinguishable from one
            // that installs on the first pass without a timestamp, and logcat does not carry
            // this module's output on every framework.
            DIAG.append(android.os.SystemClock.elapsedRealtime()).append("ms ")
                    .append(message).append('\n');
            try {
                boolean important = message.startsWith("hooked")
                        || message.startsWith("HOOK CHECK")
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
                    // Keep the newest half. Clearing it first meant the next write replaced the
                    // whole file with an empty string, so a long session lost every diagnostic.
                    DIAG.delete(0, DIAG.length() / 2);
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
                            .createPackageContext("bs.intunehook", 0);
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
