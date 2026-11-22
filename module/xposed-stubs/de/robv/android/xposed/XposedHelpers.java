package de.robv.android.xposed;

/** Compile-time stub. Signatures mirror the framework API. */
public final class XposedHelpers {

    public static Class<?> findClass(String className, ClassLoader classLoader) { return null; }

    public static XC_MethodHook.Unhook findAndHookMethod(
            Class<?> clazz, String methodName, Object... parameterTypesAndCallback) { return null; }

    public static XC_MethodHook.Unhook findAndHookMethod(
            String className, ClassLoader classLoader, String methodName,
            Object... parameterTypesAndCallback) { return null; }

    public static Object callMethod(Object obj, String methodName, Object... args) { return null; }

    public static Object getObjectField(Object obj, String fieldName) { return null; }

    public static boolean getBooleanField(Object obj, String fieldName) { return false; }

    public static void setBooleanField(Object obj, String fieldName, boolean value) {}

    public static void setObjectField(Object obj, String fieldName, Object value) {}
}
