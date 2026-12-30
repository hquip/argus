package demo;

import javax.servlet.http.HttpServletRequest;
import org.springframework.web.bind.annotation.*;

@RestController
public class UserController {
    private final UserService users;
    private final UserMapper mapper;

    public UserController(UserService users, UserMapper mapper) {
        this.users = users;
        this.mapper = mapper;
    }

    @GetMapping("/users")
    public Object search(@RequestParam String name) throws Exception {
        return users.findByName(name);
    }

    @GetMapping("/files/{file}")
    public byte[] download(@PathVariable String file) throws Exception {
        return users.readReport(file);
    }

    @PostMapping("/ping")
    public void ping(@RequestBody PingRequest body) throws Exception {
        users.ping(body.getHost());
    }

    @GetMapping("/proxy")
    public String proxy(@RequestHeader("X-Target") String target) {
        return users.fetch(target);
    }

    @GetMapping("/sorted")
    public Object sorted(HttpServletRequest request) {
        return mapper.ordered(request.getParameter("column"));
    }
}
