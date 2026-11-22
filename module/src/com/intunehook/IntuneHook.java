package com.intunehook;

import android.util.Log;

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
 * <p>Where the code actually runs: Teams does not bundle the MAM implementation. At
 * runtime it loads those classes from Company Portal's own base.apk through
 * {@code com.microsoft.intune.mam.MAMClassLoader}. So two groups of hooks are needed:
 *
 * <ul>
 *   <li>Company Portal processes: the verdict itself.
 *       {@code AbstractAppPolicyEndpoint.isDeviceCompliant} composes
 *       {@code !isXposeDetected() && assessComplianceState(pkg)}.</li>
 *   <li>Teams process: the orchestration. The MAM classes loaded from Company
 *       Portal's apk execute there, including the RASP coordinator
 *       {@code o.ConstantsScionAnalyticsMessageType}.</li>
 * </ul>
 *
 * <p>Both groups are on by default because the verdict alone is not enough: the
 * coordinator short-circuits on a cached "not compliant" and never asks Company
 * Portal, which was measured on the target device.
 */
public class IntuneHook implements IXposedHookLoadPackage {

    private static final String TAG = "IntuneHook";

    private static final String PKG_COMPANY_PORTAL = "com.microsoft.windowsintune.companyportal";
    private static final String PKG_TEAMS = "com.microsoft.teams";

    /** Verdict side, in Company Portal. */
    private static final boolean HOOK_INPUT_VERDICT = true;
    /** Orchestration side, in whichever process loads the MAM classes from CP's apk. */
    private static final boolean HOOK_TEAMS_GATE = true;

    private static final String CLS_ENDPOINT =
            "com.microsoft.intune.mam.client.ipc.AbstractAppPolicyEndpoint";
    private static final String CLS_MDM_ENDPOINT =
            "com.microsoft.omadm.apppolicy.MDMAppPolicyEndpoint";
    private static final String CLS_COORDINATOR = "o.ConstantsScionAnalyticsMessageType";
    private static final String CLS_LOCAL_SETTINGS =
            "com.microsoft.intune.mam.client.app.InternalUserLocalSettings";

    private static final List<ClassLoader> LOADERS = new ArrayList<ClassLoader>();
    private static ClassLoader appLoader;
    private static volatile boolean loaderWatchInstalled;

    private static volatile boolean hookedVerdict;
    private static volatile boolean hookedXpose;
    private static volatile boolean hookedAssess;
    private static volatile boolean hookedCoordinator;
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

        watchClassLoader();

        // The MAM classes may not be loaded yet when this runs, so resolution is
        // retried from a background thread instead of assuming they exist.
        Thread worker = new Thread(new Runnable() {
            @Override
            public void run() {
                for (int i = 0; i < 240; i++) {
                    boolean allDone = installAll(pkg);
                    if (allDone) {
                        log("all hooks installed for " + pkg);
                        return;
                    }
                    try {
                        Thread.sleep(500L);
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

    // ---------------------------------------------------------------- hook groups

    private boolean installAll(String pkg) {
        boolean ok = true;

        if (HOOK_INPUT_VERDICT && PKG_COMPANY_PORTAL.equals(pkg)) {
            if (!hookedVerdict) {
                hookedVerdict = hookReturnTrue(CLS_ENDPOINT, "isDeviceCompliant", String.class);
            }
            if (!hookedXpose) {
                hookedXpose = hookReturnFalse(CLS_MDM_ENDPOINT, "isXposeDetected");
            }
            if (!hookedAssess) {
                hookedAssess = hookReturnTrue(CLS_MDM_ENDPOINT, "assessComplianceState", String.class);
            }
            ok = hookedVerdict && hookedXpose && hookedAssess;
        }

        if (HOOK_TEAMS_GATE && PKG_TEAMS.equals(pkg)) {
            if (!hookedCoordinator) {
                hookedCoordinator = hookCoordinator();
            }
            if (!hookedDialog) {
                hookedDialog = hookDialogDismissed();
            }
            ok = hookedCoordinator && hookedDialog;
        }
        return ok;
    }

    /**
     * AbstractAppPolicyEndpoint.isDeviceCompliant(String)Z — the verdict Company Portal
     * hands to the host app.
     */
    private boolean hookReturnTrue(String className, String methodName, Class<?> argType) {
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

    private boolean hookReturnFalse(String className, String methodName) {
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

    /**
     * o.ConstantsScionAnalyticsMessageType.onPostResume(boolean)Future — the RASP /
     * compliance coordinator. PolicyChecker reads it as
     * {@code f.get() ? NONE : DEVICE_NON_COMPLIANCE}, and returns early on a cached
     * false without asking Company Portal at all, so this is the point that has to
     * answer "compliant" for the gate to open.
     */
    private boolean hookCoordinator() {
        Class<?> cls = findClass(CLS_COORDINATOR);
        if (cls == null) {
            return false;
        }
        try {
            XposedHelpers.findAndHookMethod(cls, "onPostResume", boolean.class, new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    param.setResult(completedFuture(Boolean.TRUE));
                }
            });
            log("hooked " + CLS_COORDINATOR + ".onPostResume -> completedFuture(true)");
            return true;
        } catch (Throwable t) {
            log("cannot hook coordinator: " + t);
            return false;
        }
    }

    /**
     * InternalUserLocalSettings.getManagedDialogDismissed(identity)Z — decides the
     * "get access" screen independently of any check result:
     * {@code if (!dismissed && !isSharedDevice) queue.add(SHOW_GET_ACCESS_SCREEN)}.
     */
    private boolean hookDialogDismissed() {
        Class<?> cls = findClass(CLS_LOCAL_SETTINGS);
        if (cls == null) {
            return false;
        }
        try {
            for (Method m : cls.getDeclaredMethods()) {
                if (!"getManagedDialogDismissed".equals(m.getName())) {
                    continue;
                }
                if (m.getParameterTypes().length != 1) {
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
            log("getManagedDialogDismissed not found on " + CLS_LOCAL_SETTINGS);
            return false;
        } catch (Throwable t) {
            log("cannot hook getManagedDialogDismissed: " + t);
            return false;
        }
    }

    // ------------------------------------------------------------ class resolution

    /**
     * The MAM classes come from Company Portal's apk through a dedicated class loader,
     * so the app's own loader cannot see them. Record every loader that successfully
     * loads a class from the MAM package and search those later.
     */
    private void watchClassLoader() {
        if (loaderWatchInstalled) {
            return;
        }
        loaderWatchInstalled = true;
        try {
            XposedHelpers.findAndHookMethod(ClassLoader.class, "loadClass", String.class, new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) {
                    Object result = param.getResult();
                    if (result == null) {
                        return;
                    }
                    String name = ((Class<?>) result).getName();
                    if (!name.startsWith("com.microsoft.intune.mam")
                            && !CLS_COORDINATOR.equals(name)) {
                        return;
                    }
                    ClassLoader loader = (ClassLoader) param.thisObject;
                    synchronized (LOADERS) {
                        for (ClassLoader known : LOADERS) {
                            if (known == loader) {
                                return;
                            }
                        }
                        LOADERS.add(loader);
                    }
                }
            });
        } catch (Throwable t) {
            log("class loader watch not installed: " + t);
        }
    }

    private Class<?> findClass(String className) {
        Class<?> found = tryLoad(className, appLoader);
        if (found != null) {
            return found;
        }
        synchronized (LOADERS) {
            for (ClassLoader loader : LOADERS) {
                found = tryLoad(className, loader);
                if (found != null) {
                    return found;
                }
            }
        }
        return null;
    }

    private Class<?> tryLoad(String className, ClassLoader loader) {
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

    private static void log(String message) {
        XposedBridge.log(TAG + ": " + message);
        Log.i(TAG, message);
    }
}
