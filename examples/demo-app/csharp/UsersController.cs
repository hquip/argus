using System.Data.SqlClient;
using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

namespace Demo;

[ApiController]
public class UsersController : ControllerBase
{
    private readonly SqlConnection _connection;

    public UsersController(SqlConnection connection)
    {
        _connection = connection;
    }

    [HttpGet("users")]
    public IActionResult Find([FromQuery] string name)
    {
        var sql = $"SELECT * FROM users WHERE name = '{name}'";
        using var command = new SqlCommand(sql, _connection);
        return Ok(command.ExecuteReader());
    }

    [HttpGet("ping")]
    public IActionResult Ping()
    {
        var host = Request.Query["host"];
        Process.Start("ping", "-c 1 " + host);
        return Ok();
    }

    [HttpGet("files")]
    public IActionResult Download([FromQuery] string file)
    {
        var safe = Path.GetFileName(file);
        System.IO.File.ReadAllText("/srv/public/" + safe);
        return Ok(System.IO.File.ReadAllText("/srv/files/" + file));
    }

    [HttpGet("go")]
    public IActionResult Go([FromQuery] string url) => Redirect(url);
}
