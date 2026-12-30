import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;

/**
 * Argus IAST servlet filter, for local and staging test environments only.
 * Register it for "/*"; sinks are observed by {@link ArgusIast}.
 * For javax.servlet containers, change the imports.
 */
public class ArgusIastFilter implements Filter {
    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        HttpServletRequest http = (HttpServletRequest) request;
        ArgusIast.begin();
        try {
            chain.doFilter(request, response);
        } finally {
            // parameter names only, read after the application has consumed the body
            ArgusIast.end(route(http), http.getMethod(),
                    new ArrayList<>(Collections.list(http.getParameterNames())));
        }
    }

    /** The path inside the application, with identifiers left out. */
    private static String route(HttpServletRequest request) {
        return request.getRequestURI().substring(request.getContextPath().length())
                .replaceAll("/(\\d+|[0-9a-fA-F-]{16,}|[\\w.~-]{24,})(?=/|$)", "/{id}");
    }
}
