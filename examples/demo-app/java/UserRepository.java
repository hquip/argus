package com.example.demo;

import org.springframework.jdbc.core.JdbcTemplate;

public class UserRepository {
    private JdbcTemplate jdbcTemplate;

    public Object listSorted(String column) {
        String sql = "SELECT * FROM users ORDER BY " + column;
        return jdbcTemplate.queryForList(sql);
    }
}
