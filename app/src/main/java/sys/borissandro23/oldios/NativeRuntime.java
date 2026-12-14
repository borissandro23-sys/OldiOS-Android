package sys.borissandro23.oldios;

public final class NativeRuntime {
    private static final boolean AVAILABLE;
    private static final String LOAD_ERROR;

    static {
        boolean loaded = false;
        String error = "";
        try {
            System.loadLibrary("ikernel6_jni");
            loaded = true;
        } catch (UnsatisfiedLinkError e) {
            error = e.getMessage() == null ? "native library unavailable" : e.getMessage();
        }
        AVAILABLE = loaded;
        LOAD_ERROR = error;
    }

    private NativeRuntime() {}

    public static String inspectExecutable(String path) {
        if (!AVAILABLE) {
            return "Нативная библиотека ikernel-6 не загрузилась: " + LOAD_ERROR;
        }
        try {
            return inspectExecutableNative(path);
        } catch (UnsatisfiedLinkError e) {
            return "Не найдена JNI-функция ikernel-6: " + e.getMessage();
        }
    }

    private static native String inspectExecutableNative(String path);
}
