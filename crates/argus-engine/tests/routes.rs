use argus_engine::routes::{routes, Route};

fn scan(list: &[(&str, &str)]) -> Vec<Route> {
    let files: Vec<_> = list
        .iter()
        .map(|(p, s)| (p.to_string(), s.to_string()))
        .collect();
    routes(&files)
}

fn table(found: &[Route]) -> Vec<String> {
    found
        .iter()
        .map(|r| {
            format!(
                "{} {} {} {}:{}",
                r.method, r.path, r.auth, r.handler, r.line
            )
        })
        .collect()
}

#[test]
fn spring() {
    let found = scan(&[(
        "src/UserController.java",
        r#"@RestController
@RequestMapping("/api/users")
class UserController {
  // @GetMapping("/commented")
  @GetMapping("/{id}")
  public String show(String id) { return id; }

  @PreAuthorize("hasRole('ADMIN')")
  @DeleteMapping(value = "/{id}", produces = "text/plain")
  public String remove(String id) { return id; }

  @RequestMapping(path = "/bulk", method = RequestMethod.PUT)
  @Secured("ROLE_X")
  public void bulk() {}

  @PostMapping
  @RolesAllowed("a")
  public void create() {}
}
"#,
    )]);
    assert_eq!(
        table(&found),
        [
            "POST /api/users protected UserController.create:18",
            "PUT /api/users/bulk protected UserController.bulk:14",
            "DELETE /api/users/{id} protected UserController.remove:10",
            "GET /api/users/{id} unauthenticated UserController.show:6",
        ]
    );
}

#[test]
fn spring_security_config_makes_unannotated_routes_unknown() {
    let found = scan(&[
        (
            "A.java",
            "class A {\n  @GetMapping(\"/a\")\n  void a() {}\n}\n",
        ),
        (
            "Sec.java",
            "class Sec {\n  SecurityFilterChain chain() { return null; }\n}\n",
        ),
    ]);
    assert_eq!(table(&found), ["GET /a unknown A.a:3"]);
}

#[test]
fn gin_and_net_http() {
    let found = scan(&[(
        "main.go",
        r#"package main
import "github.com/gin-gonic/gin"
func ping(c *gin.Context) {}
func find(c *gin.Context) {}
func main() {
	r := gin.Default()
	r.GET("/ping", ping)
	g := r.Group("/api", AuthMiddleware())
	g.POST("/find", find)
	http.HandleFunc("GET /health", ping)
	http.Handle("/admin", requireLogin(http.HandlerFunc(find)))
	http.HandleFunc("/odd", wrap(find))
	http.Get("http://example.com/")
}
"#,
    )]);
    assert_eq!(
        table(&found),
        [
            "ANY /admin protected find:4",
            "POST /api/find protected find:4",
            "GET /health unauthenticated ping:3",
            "ANY /odd unknown find:4",
            "GET /ping unauthenticated ping:3",
        ]
    );
}

#[test]
fn express_fastify_and_mounted_routers() {
    let found = scan(&[
        (
            "app.js",
            r#"const express = require('express');
const users = require('./routes/users');
const app = express();
app.get('/open', (req, res) => res.send('ok'));
app.use('/api/users', requireAuth, users);
app.get('/me', passport.authenticate('jwt'), me);
function me(req, res) {}
const cache = new Map(); cache.get('/x');
axios.get('/remote', { timeout: 1 });
"#,
        ),
        (
            "routes/users.js",
            "const router = require('express').Router();\nrouter.route('/:id').get(show).delete(checkThing, show);\nfunction show(req, res) {}\n",
        ),
        (
            "f.ts",
            "const server = fastify();\nserver.route({ method: 'POST', url: '/f', preHandler: [verifyToken], handler: h });\nfunction h() {}\n",
        ),
    ]);
    assert_eq!(
        table(&found),
        [
            "DELETE /api/users/:id protected show:3",
            "GET /api/users/:id protected show:3",
            "POST /f protected h:3",
            "GET /me protected me:7",
            "GET /open unauthenticated 匿名函数:4",
        ]
    );
}

#[test]
fn flask_fastapi_and_django() {
    let found = scan(&[
        (
            "web.py",
            r#"from flask import Flask
app = Flask(__name__)

@app.route("/a", methods=["GET", "POST"])
def a():
    pass

@app.route("/b")
@login_required
def b():
    pass
"#,
        ),
        (
            "api.py",
            r#"from fastapi import APIRouter, Depends
router = APIRouter(prefix="/v1")

@router.get("/me")
def me(user=Depends(get_current_user)):
    pass

@router.post("/open")
def open_item(db=Depends(get_db)):
    pass
"#,
        ),
        (
            "site/urls.py",
            "from . import views\nurlpatterns = [\n    path('page/', views.page),\n    path('mine/', views.Mine.as_view()),\n    path('wrapped/', login_required(views.page)),\n]\n",
        ),
        (
            "site/views.py",
            "def page(request):\n    pass\n\nclass Mine(LoginRequiredMixin, View):\n    pass\n",
        ),
    ]);
    assert_eq!(
        table(&found),
        [
            "GET /a unauthenticated a:5",
            "POST /a unauthenticated a:5",
            "GET /b protected b:10",
            "ANY /mine protected views.Mine:4",
            "ANY /page unauthenticated views.page:1",
            "GET /v1/me protected me:5",
            "POST /v1/open unauthenticated open_item:9",
            "ANY /wrapped protected views.page:1",
        ]
    );
}

#[test]
fn laravel_and_thinkphp() {
    let found = scan(&[
        (
            "routes/web.php",
            r#"<?php
Route::get('/open', 'PageController@open');
Route::middleware(['auth:api'])->prefix('admin')->group(function () {
    Route::post('/users', [UserController::class, 'store']);
});
Route::get('/one', function () { return 1; })->middleware('auth');
"#,
        ),
        (
            "app/PageController.php",
            "<?php\nclass PageController {\n  public function open() {}\n}\n",
        ),
        (
            "route/app.php",
            "<?php\nuse think\\facade\\Route;\nRoute::rule('hello/:name', 'index/hello', 'GET')->middleware(Auth::class);\n",
        ),
    ]);
    assert_eq!(
        table(&found),
        [
            "POST /admin/users protected UserController@store:4",
            "GET /hello/:name protected index@hello:3",
            "GET /one protected 匿名函数:6",
            "GET /open unauthenticated PageController@open:3",
        ]
    );
}

#[test]
fn aspnet() {
    let found = scan(&[(
        "C.cs",
        r#"[ApiController]
[Route("api/[controller]")]
[Authorize]
public class UsersController {
    [HttpGet("{id}")]
    public string Show(int id) { return ""; }

    [HttpPost, AllowAnonymous]
    public void Create() {}
}
class P { void M(App app) { app.MapGet("/ping", () => "pong"); app.MapDelete("/x", () => 1).RequireAuthorization(); } }
"#,
    )]);
    assert_eq!(
        table(&found),
        [
            "POST /api/Users unauthenticated UsersController.Create:9",
            "GET /api/Users/{id} protected UsersController.Show:6",
            "GET /ping unauthenticated 匿名函数:11",
            "DELETE /x protected 匿名函数:11",
        ]
    );
}

#[test]
fn axum_and_actix() {
    let found = scan(&[
        (
            "axum.rs",
            r#"fn app() -> Router {
    let secure = Router::new()
        .route("/s", get(list).post(create))
        .route_layer(middleware::from_fn(require_auth));
    Router::new().route("/open", get(list)).merge(secure)
}
async fn list() {}
async fn create() {}
"#,
        ),
        (
            "actix.rs",
            r#"use actix_web::*;
#[get("/attr")]
async fn attr(user: AuthUser) {}
fn cfg(c: &mut ServiceConfig) {
    c.service(web::scope("/api").wrap(Authentication).route("/r", web::post().to(attr2)));
}
async fn attr2() {}
"#,
        ),
    ]);
    assert_eq!(
        table(&found),
        [
            "POST /api/r protected attr2:7",
            "GET /attr protected attr:3",
            "GET /open unauthenticated list:7",
            "GET /s protected list:7",
            "POST /s protected create:8",
        ]
    );
}

#[test]
fn handlers_resolve_within_their_own_package() {
    let files = [
        (
            "other/main.go",
            "package main\n\ntype Server struct{}\n\nfunc (s *Server) Search() {}\n",
        ),
        (
            "gin/main.go",
            "package main\n\nimport \"github.com/gin-gonic/gin\"\n\nfunc main() {\n\tr := gin.Default()\n\tr.GET(\"/users\", handlers.Search)\n}\n",
        ),
        (
            "gin/handlers/users.go",
            "package handlers\n\nfunc Search(c *gin.Context) {}\n",
        ),
    ]
    .map(|(p, t)| (p.to_string(), t.to_string()));
    let found = argus_engine::routes::routes(&files);
    assert_eq!(found[0].file, "gin/handlers/users.go");
}
