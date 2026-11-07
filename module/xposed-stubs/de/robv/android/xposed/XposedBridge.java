package de.robv.android.xposed;

import java.lang.reflect.Constructor;

/** Compile-time stub. */
public final class XposedBridge {
    public static void log(String text) {}
    public static void log(Throwable t) {}
    public static XC_MethodHook.Unhook hookAllConstructors(Class<?> clazz, XC_MethodHook callback) { return null; }
    public static XC_MethodHook.Unhook hookAllMethods(Class<?> clazz, String methodName, XC_MethodHook callback) { return null; }
    public static Constructor<?>[] getConstructors(Class<?> clazz) { return null; }
}
