package demo;

import java.nio.file.Files;
import java.nio.file.Paths;
import java.sql.Connection;
import java.sql.Statement;
import org.springframework.web.client.RestTemplate;

public class UserService {
    private Connection connection;
    private final RestTemplate http = new RestTemplate();

    public Object findByName(String name) throws Exception {
        Statement statement = connection.createStatement();
        return statement.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
    }

    public byte[] readReport(String file) throws Exception {
        return Files.readAllBytes(Paths.get("/srv/reports/" + file));
    }

    public void ping(String host) throws Exception {
        new ProcessBuilder("sh", "-c", "ping -c 1 " + host).start();
    }

    public String fetch(String url) {
        return http.getForObject(url, String.class);
    }
}
