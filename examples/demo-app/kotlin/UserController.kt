package demo

import java.io.File
import javax.servlet.http.HttpServletRequest
import org.springframework.jdbc.core.JdbcTemplate
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController

@RestController
class UserController(private val jdbc: JdbcTemplate) {

    @GetMapping("/users")
    fun find(@RequestParam name: String): List<Any> {
        val sql = "SELECT * FROM users WHERE name = '$name'"
        return jdbc.queryForList(sql)
    }

    @GetMapping("/report")
    fun report(request: HttpServletRequest): String {
        val file = request.getParameter("file")
        return File("/var/reports/" + file).readText()
    }

    @GetMapping("/run")
    fun run(@RequestParam cmd: String) {
        Runtime.getRuntime().exec("sh -c ${cmd}")
    }
}
