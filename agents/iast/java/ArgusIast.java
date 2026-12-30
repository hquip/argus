import java.io.IOException;
import java.io.OutputStream;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.Statement;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

/**
 * JVM side of Argus IAST: observes sinks and reports their location, call stack
 * and parameter names, never values or SQL text. JDK only.
 *
 * <p>Wrap connections with {@link #wrap(Connection)} (for example in the test
 * profile's DataSource), or call {@code ArgusIast.sink("command")} next to any
 * other sink. Configured by ARGUS_URL, ARGUS_SCAN_ID and optionally
 * ARGUS_SERVICE, ARGUS_APP_PACKAGE (such as "com.example.") and ARGUS_COOKIE.
 */
public final class ArgusIast {
    private static final ThreadLocal<Map<String, Sink>> REQUEST = new ThreadLocal<>();
    private static final ThreadPoolExecutor SENDER = new ThreadPoolExecutor(1, 1, 0, TimeUnit.SECONDS,
            new ArrayBlockingQueue<>(1000), task -> {
                Thread thread = new Thread(task, "argus-iast");
                thread.setDaemon(true);
                return thread;
            }, new ThreadPoolExecutor.DiscardPolicy());

    private record Sink(String kind, String file, int line, List<String> stack) {
    }

    private ArgusIast() {
    }

    static void begin() {
        REQUEST.set(new LinkedHashMap<>());
    }

    /** Records that the current request reached a sink of this kind. */
    public static void sink(String kind) {
        Map<String, Sink> seen = REQUEST.get();
        if (seen == null) {
            return;
        }
        String own = System.getenv().getOrDefault("ARGUS_APP_PACKAGE", "");
        List<String> stack = new ArrayList<>();
        String file = null;
        int line = 0;
        for (StackTraceElement frame : new Throwable().getStackTrace()) {
            String type = frame.getClassName();
            if (type.startsWith("ArgusIast") || type.startsWith("jdk.") || type.startsWith("java.")
                    || type.contains("$Proxy") || !type.startsWith(own) || frame.getFileName() == null
                    || stack.size() >= 20) {
                continue;
            }
            int dot = type.lastIndexOf('.');
            String path = type.substring(0, dot + 1).replace('.', '/') + frame.getFileName();
            if (file == null) {
                file = path;
                line = frame.getLineNumber();
            }
            stack.add(path + ":" + frame.getLineNumber() + " in " + frame.getMethodName());
        }
        if (file != null) {
            seen.put(kind + " " + file + ":" + line, new Sink(kind, file, line, stack));
        }
    }

    /** A connection whose statements are observed as SQL sinks. */
    public static Connection wrap(Connection connection) {
        return proxy(Connection.class, connection);
    }

    @SuppressWarnings("unchecked")
    private static <T> T proxy(Class<T> type, T target) {
        return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type}, (self, method, args) -> {
            String name = method.getName();
            if (name.startsWith("prepare") || name.startsWith("execute") || name.equals("addBatch") && args != null) {
                sink("sql");
            }
            try {
                Object result = method.invoke(target, args);
                return name.equals("createStatement") ? proxy(Statement.class, (Statement) result) : result;
            } catch (InvocationTargetException e) {
                throw e.getCause();
            }
        });
    }

    static void end(String route, String method, List<String> names) {
        Map<String, Sink> seen = REQUEST.get();
        REQUEST.remove();
        String scan = System.getenv("ARGUS_SCAN_ID");
        if (seen == null || seen.isEmpty() || scan == null) {
            return;
        }
        String service = System.getenv().getOrDefault("ARGUS_SERVICE", "java-app");
        List<String> events = new ArrayList<>();
        for (Sink s : seen.values()) {
            if (events.size() < 100) {
                events.add("{\"route\":" + quote(route) + ",\"method\":" + quote(method)
                        + ",\"sink_kind\":" + quote(s.kind()) + ",\"file\":" + quote(s.file())
                        + ",\"line\":" + s.line() + ",\"stack_trace\":" + array(s.stack())
                        + ",\"param_names\":" + array(names.subList(0, Math.min(names.size(), 50)))
                        + ",\"observed_at\":" + quote(Instant.now().toString())
                        + ",\"service_name\":" + quote(service) + "}");
            }
        }
        String base = System.getenv().getOrDefault("ARGUS_URL", "http://127.0.0.1:7878");
        String body = "{\"events\":[" + String.join(",", events) + "]}";
        SENDER.execute(() -> post(base.replaceAll("/+$", "") + "/api/scans/" + scan + "/iast/events", body));
    }

    private static void post(String url, String body) {
        try {
            HttpURLConnection http = (HttpURLConnection) new URL(url).openConnection(java.net.Proxy.NO_PROXY);
            http.setRequestMethod("POST");
            http.setConnectTimeout(5000);
            http.setReadTimeout(5000);
            http.setInstanceFollowRedirects(false);
            http.setRequestProperty("Content-Type", "application/json");
            http.setRequestProperty("X-Argus", "1");
            String cookie = System.getenv("ARGUS_COOKIE");
            if (cookie != null) {
                http.setRequestProperty("Cookie", cookie);
            }
            http.setDoOutput(true);
            try (OutputStream out = http.getOutputStream()) {
                out.write(body.getBytes(StandardCharsets.UTF_8));
            }
            if (http.getResponseCode() >= 300) {
                System.err.println("argus-iast: cannot report: HTTP " + http.getResponseCode());
            }
            http.disconnect();
        } catch (IOException e) {
            System.err.println("argus-iast: cannot report: " + e.getMessage());
        }
    }

    private static String quote(String text) {
        StringBuilder out = new StringBuilder("\"");
        for (char c : String.valueOf(text).toCharArray()) {
            if (c == '"' || c == '\\') {
                out.append('\\').append(c);
            } else if (c < 0x20) {
                out.append(String.format("\\u%04x", (int) c));
            } else {
                out.append(c);
            }
        }
        return out.append('"').toString();
    }

    private static String array(List<String> items) {
        return "[" + String.join(",", items.stream().map(ArgusIast::quote).toList()) + "]";
    }
}
