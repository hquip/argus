package demo;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.util.List;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.util.HtmlUtils;

@RestController
public class SafeController {
    private static final List<String> ALLOWED_HOSTS = List.of("db.internal", "cache.internal");
    private Connection connection;

    @GetMapping("/safe/users")
    public Object search(@RequestParam String name) throws Exception {
        PreparedStatement statement = connection.prepareStatement("SELECT * FROM users WHERE name = ?");
        statement.setString(1, name);
        return statement.executeQuery();
    }

    @GetMapping("/safe/hello")
    public String hello(@RequestParam String name, javax.servlet.http.HttpServletResponse response) throws Exception {
        response.getWriter().println(HtmlUtils.htmlEscape(name));
        return "ok";
    }

    @GetMapping("/safe/files/{file}")
    public byte[] download(@PathVariable String file) throws Exception {
        Path base = Paths.get("/srv/reports");
        Path target = base.resolve(file).normalize();
        if (!target.startsWith(base)) {
            throw new IllegalArgumentException("outside report directory");
        }
        return Files.readAllBytes(target);
    }

    @GetMapping("/safe/ping")
    public void ping(@RequestParam String host) throws Exception {
        if (!ALLOWED_HOSTS.contains(host)) {
            return;
        }
        new ProcessBuilder("ping", "-c", "1", host).start();
    }
}
