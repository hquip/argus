use argus_engine::routes::{routes, Route};
use argus_engine::{scan, Options};

fn files(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter()
        .map(|(p, t)| (p.to_string(), t.to_string()))
        .collect()
}

fn access(found: &[Route]) -> Vec<String> {
    found
        .iter()
        .map(|r| format!("{} {} {}", r.method, r.path, r.access))
        .collect()
}

const SECURITY: &str = r#"package demo;
@Configuration
@EnableWebSecurity
class SecurityConfig {
  static final String[] OPEN = {"/login", "/assets/**"};
  @Bean
  SecurityFilterChain chain(HttpSecurity http) throws Exception {
    http.authorizeHttpRequests(a -> a
        .requestMatchers(OPEN).permitAll()
        .requestMatchers(HttpMethod.GET, "/news/*").permitAll()
        .requestMatchers("/ops/**").hasRole("OPS")
        .anyRequest().authenticated());
    return http.build();
  }
}
"#;

const CONTROLLER: &str = r#"package demo;
@RestController
class OrderController {
  private OrderService orders;
  private OrderRepository repository;

  @GetMapping("/login") String login() { return "x"; }
  @GetMapping("/news/{id}") Object news(@PathVariable Long id) { return repository.findById(id); }
  @PostMapping("/news/{id}") void edit(@PathVariable Long id) { log.info("x"); }
  @GetMapping("/ops/orders/{id}") Object ops(@PathVariable Long id) { return repository.findById(id); }

  @GetMapping("/orders/{id}")
  Object read(@PathVariable Long id) {
    return orders.load(id);
  }

  @DeleteMapping("/orders/{id}")
  void delete(@PathVariable Long id) {
    log.info("by {}", SecurityUtils.getUserId());
    repository.deleteById(id);
  }

  @GetMapping("/mine/{id}")
  Object mine(@PathVariable Long id, @AuthenticationPrincipal User user) {
    return repository.findByIdAndOwnerId(id, user.getId());
  }

  @GetMapping("/checked/{id}")
  Object checked(@PathVariable Long id) {
    Order order = repository.findById(id);
    if (!order.getOwnerId().equals(SecurityUtils.getUserId())) throw new Forbidden();
    return order;
  }

  @GetMapping("/scoped/{id}")
  Object scoped(@PathVariable Long id) {
    return orders.owned(id);
  }
}
"#;

const SERVICE: &str = r#"package demo;
@Service
class OrderService {
  private OrderRepository repository;
  Object load(Long orderId) {
    return repository.findById(orderId);
  }
  Object owned(Long orderId) {
    Long me = SecurityContextHolder.getContext().getAuthentication().getName();
    return repository.findByIdAndOwnerId(orderId, me);
  }
}
"#;

#[test]
fn spring_security_rules_decide_each_route() {
    let found = routes(&files(&[
        ("SecurityConfig.java", SECURITY),
        ("OrderController.java", CONTROLLER),
    ]));
    let access = access(&found);
    for expected in [
        "GET /login public",
        "GET /news/{id} public",
        "POST /news/{id} authenticated",
        "GET /ops/orders/{id} role-restricted",
        "GET /orders/{id} authenticated",
    ] {
        assert!(
            access.iter().any(|a| a == expected),
            "{expected}: {access:?}"
        );
    }
    let ops = found.iter().find(|r| r.path == "/ops/orders/{id}").unwrap();
    assert_eq!(ops.chain[0].file, "SecurityConfig.java");
    assert_eq!(ops.chain[0].line, 11);
}

#[test]
fn unreadable_permit_rules_leave_routes_unknown() {
    let config = SECURITY.replace(
        "requestMatchers(OPEN)",
        "requestMatchers(properties.open())",
    );
    let found = routes(&files(&[
        ("SecurityConfig.java", &config),
        ("OrderController.java", CONTROLLER),
    ]));
    let order = found.iter().find(|r| r.path == "/orders/{id}").unwrap();
    assert_eq!(order.access, "unknown");
}

#[test]
fn interceptors_guard_the_paths_they_are_registered_for() {
    let web = r#"class WebConfig implements WebMvcConfigurer {
  private LoginInterceptor login;
  public void addInterceptors(InterceptorRegistry registry) {
    registry.addInterceptor(login).addPathPatterns("/**").excludePathPatterns("/login");
  }
}
"#;
    let interceptor = r#"class LoginInterceptor implements HandlerInterceptor {
  public boolean preHandle(HttpServletRequest q, HttpServletResponse r, Object h) {
    if (q.getSession().getAttribute("user") == null) { r.setStatus(401); return false; }
    return true;
  }
}
"#;
    let found = routes(&files(&[
        ("WebConfig.java", web),
        ("LoginInterceptor.java", interceptor),
        ("OrderController.java", CONTROLLER),
    ]));
    let access = access(&found);
    assert!(
        access.contains(&"GET /login public".to_string()),
        "{access:?}"
    );
    assert!(
        access.contains(&"GET /orders/{id} authenticated".to_string()),
        "{access:?}"
    );
}

#[test]
fn shiro_filter_map_is_applied_in_order() {
    let config = r#"class ShiroConfig {
  ShiroFilterFactoryBean filter() {
    map.put("/login", "anon,captcha");
    map.put("/**", "user,kickout");
  }
}
"#;
    let found = routes(&files(&[
        ("ShiroConfig.java", config),
        ("OrderController.java", CONTROLLER),
    ]));
    let access = access(&found);
    assert!(
        access.contains(&"GET /login public".to_string()),
        "{access:?}"
    );
    assert!(
        access.contains(&"GET /orders/{id} authenticated".to_string()),
        "{access:?}"
    );
}

fn idor(list: &[(&str, &str)]) -> Vec<String> {
    let dir = std::env::temp_dir().join(format!(
        "argus-authz-{}-{}",
        std::process::id(),
        list[0].0.replace('/', "_")
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for (path, text) in list {
        std::fs::write(dir.join(path), text).unwrap();
    }
    let result = scan(&dir, Options::default()).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    result
        .findings
        .iter()
        .filter(|f| f.rule_id == "authz/idor")
        .map(|f| {
            let entry = &f.trace[0];
            format!("{} -> {}:{}", entry.function, f.file, f.line)
        })
        .collect()
}

#[test]
fn flags_only_objects_reached_without_an_ownership_check() {
    let mut found = idor(&[
        ("SecurityConfig.java", SECURITY),
        ("OrderController.java", CONTROLLER),
        ("OrderService.java", SERVICE),
    ]);
    found.sort();
    assert_eq!(
        found,
        [
            "OrderController.delete -> OrderController.java:20",
            "OrderController.read -> OrderService.java:6",
        ]
    );
}

#[test]
fn express_and_flask_routes() {
    let js = r#"const express = require('express');
const app = express();
app.get('/orders/:id', requireAuth, async (req, res) => {
  const order = await Order.findByPk(req.params.id);
  res.json(order);
});
app.get('/mine/:id', requireAuth, async (req, res) => {
  const order = await Order.findOne({ where: { id: req.params.id, userId: req.user.id } });
  res.json(order);
});
app.get('/open/:id', async (req, res) => {
  res.json(await Order.findByPk(req.params.id));
});
"#;
    assert_eq!(idor(&[("app.js", js)]).len(), 1);
    let py = r#"from flask import Flask
app = Flask(__name__)

@app.route("/docs/<int:doc_id>")
@login_required
def read(doc_id):
    return Document.query.get(doc_id)

@app.route("/own/<int:doc_id>")
@login_required
def own(doc_id):
    return Document.query.filter_by(id=doc_id, owner=current_user.id).first()
"#;
    assert_eq!(idor(&[("web.py", py)]).len(), 1);
}

#[test]
fn middleware_chains_in_other_frameworks() {
    let express = r#"const express = require('express');
const app = express();
app.get('/health', (req, res) => res.send('ok'));
app.use(requireAuth);
app.get('/me', (req, res) => res.send('me'));
app.get('/admin', requireRole('admin'), (req, res) => res.send('x'));
"#;
    let go = r#"package main
import "github.com/gin-gonic/gin"
func main() {
	r := gin.Default()
	r.GET("/ping", ping)
	api := r.Group("/api")
	api.Use(AuthMiddleware())
	api.GET("/items/:id", item)
}
"#;
    let fastapi = r#"from fastapi import FastAPI, Depends
app = FastAPI()

@app.get("/open")
def open_route():
    return 1

@app.get("/me")
def me(user=Depends(get_current_user)):
    return user
"#;
    let flask = r#"from flask import Flask, abort, session
app = Flask(__name__)

@app.before_request
def gate():
    if "uid" not in session:
        abort(401)

@app.route("/things")
def things():
    return "x"
"#;
    let django = r#"from django.urls import path
urlpatterns = [path("reports/", reports)]

def reports(request):
    return None
"#;
    let settings = r#"MIDDLEWARE = ["django.contrib.auth.middleware.LoginRequiredMiddleware"]
"#;
    let check = |list: &[(&str, &str)], expected: &[&str]| {
        let found = access(&routes(&files(list)));
        for e in expected {
            assert!(found.iter().any(|a| a == e), "{e}: {found:?}");
        }
    };
    check(
        &[("app.js", express)],
        &[
            "GET /health public",
            "GET /me authenticated",
            "GET /admin role-restricted",
        ],
    );
    check(
        &[("main.go", go)],
        &["GET /ping public", "GET /api/items/:id authenticated"],
    );
    check(
        &[("api.py", fastapi)],
        &["GET /open public", "GET /me authenticated"],
    );
    check(&[("web.py", flask)], &["GET /things authenticated"]);
    check(
        &[("urls.py", django), ("settings.py", settings)],
        &["ANY /reports authenticated"],
    );
}

#[test]
fn servlet_filters_guard_their_url_patterns() {
    let filter = r#"@WebFilter(urlPatterns = "/orders/*")
class AuthFilter implements Filter {
  public void doFilter(ServletRequest q, ServletResponse r, FilterChain c) {
    if (((HttpServletRequest) q).getHeader("Authorization") == null) {
      ((HttpServletResponse) r).sendError(401);
      return;
    }
    c.doFilter(q, r);
  }
}
"#;
    let found = access(&routes(&files(&[
        ("AuthFilter.java", filter),
        ("OrderController.java", CONTROLLER),
    ])));
    assert!(
        found.contains(&"GET /orders/{id} authenticated".to_string()),
        "{found:?}"
    );
    assert!(
        found.contains(&"GET /login public".to_string()),
        "{found:?}"
    );
}
