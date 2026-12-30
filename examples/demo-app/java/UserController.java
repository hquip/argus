package com.example.demo;

import java.io.File;
import java.io.ObjectInputStream;
import java.sql.Connection;
import java.sql.Statement;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.apache.logging.log4j.LogManager;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class UserController {
    private final Connection connection;
    private final UserRepository repository;

    public UserController(Connection connection, UserRepository repository) {
        this.connection = connection;
        this.repository = repository;
    }

    @GetMapping("/users")
    public Object users(@RequestParam String sort) throws Exception {
        return repository.listSorted(sort);
    }

    @GetMapping("/export")
    public File export(HttpServletRequest request) {
        String name = request.getParameter("name");
        return new File("/var/reports/" + name);
    }

    public void greet(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String who = request.getParameter("who");
        response.getWriter().println("<h1>Hello " + who + "</h1>");
    }

    public Object restore(HttpServletRequest request) throws Exception {
        return new ObjectInputStream(request.getInputStream()).readObject();
    }

    public void go(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.sendRedirect(request.getParameter("next"));
    }

    public void byId(HttpServletRequest request) throws Exception {
        int id = Integer.parseInt(request.getParameter("id"));
        Statement statement = connection.createStatement();
        statement.executeQuery("SELECT * FROM users WHERE id = " + id);
    }

    @GetMapping("/audit")
    public void audit(HttpServletRequest request) {
        LogManager.getLogger(UserController.class).error(request.getHeader("User-Agent"));
    }
}
