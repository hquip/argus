use argus_engine::{scan, Options};
use std::collections::BTreeSet;

/// Rule, file and line of the sink, and the file of the source (empty for a
/// pattern hit).
fn found(name: &str, files: &[(&str, &str)]) -> BTreeSet<(String, String, String)> {
    let dir = std::env::temp_dir().join(format!("argus-stacks-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for (path, text) in files {
        let path = dir.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    let findings = scan(&dir, Options::default()).unwrap().findings;
    std::fs::remove_dir_all(dir).unwrap();
    findings
        .iter()
        .map(|f| {
            let line = files
                .iter()
                .find(|(p, _)| *p == f.file)
                .and_then(|(_, text)| text.lines().nth(f.line - 1))
                .unwrap_or_default();
            let source = f.trace.first().map(|s| s.file.clone()).unwrap_or_default();
            (f.rule_id.clone(), line.trim().to_string(), source)
        })
        .collect()
}

/// Exactly these sinks are reached; everything else in the project is safe.
fn expect(name: &str, files: &[(&str, &str)], wanted: &[(&str, &str)]) {
    let wanted: BTreeSet<_> = wanted
        .iter()
        .map(|(line, source)| {
            let rule = "taint/sql-injection".to_string();
            (rule, line.to_string(), source.to_string())
        })
        .collect();
    assert_eq!(found(name, files), wanted);
}

const GO_GO_MOD: &str = r#"module example.com/shop

go 1.22
"#;

const GO_MAIN_GO: &str = r#"package main

import (
	"github.com/gin-gonic/gin"
	"example.com/shop/handler"
	"example.com/shop/service"
	"example.com/shop/repo"
	"gorm.io/gorm"
)

func main() {
	var db *gorm.DB
	store := repo.NewUserRepo(db)
	svc := &service.UserService{Repo: store}
	h := handler.NewUserHandler(svc)
	r := gin.Default()
	r.GET("/raw", h.Raw)
	r.GET("/exec", h.Exec)
	r.GET("/where", h.Where)
	r.GET("/order", h.Order)
	r.GET("/safe", h.Safe)
	r.GET("/sqlsafe", h.SQLSafe)
	r.GET("/sql", h.SQL)
	r.Run()
}
"#;

const GO_HANDLER_USER_GO: &str = r#"package handler

import (
	"github.com/gin-gonic/gin"
	"example.com/shop/service"
)

type UserHandler struct {
	svc service.Users
}

func NewUserHandler(svc service.Users) *UserHandler {
	return &UserHandler{svc: svc}
}

func (h *UserHandler) Raw(c *gin.Context) {
	h.svc.Raw(c.Query("name"))
}

func (h *UserHandler) Exec(c *gin.Context) {
	h.svc.Exec(c.Param("id"))
}

func (h *UserHandler) Where(c *gin.Context) {
	h.svc.Where(c.Query("name"))
}

func (h *UserHandler) Order(c *gin.Context) {
	h.svc.Order(c.DefaultQuery("sort", "id"))
}

func (h *UserHandler) Safe(c *gin.Context) {
	h.svc.Safe(c.Query("id"))
}

func (h *UserHandler) SQLSafe(c *gin.Context) {
	h.svc.SQLSafe(c.Query("id"))
}

func (h *UserHandler) SQL(c *gin.Context) {
	h.svc.SQL(c.PostForm("id"))
}
"#;

const GO_SERVICE_USER_GO: &str = r#"package service

import "example.com/shop/repo"

type Users interface {
	Raw(name string)
	Exec(id string)
	Where(name string)
	Order(sort string)
	Safe(id string)
	SQLSafe(id string)
	SQL(id string)
}

type UserService struct {
	Repo repo.UserStore
}

func (s *UserService) Raw(name string)    { s.Repo.Raw(name) }
func (s *UserService) Exec(id string)     { s.Repo.Exec(id) }
func (s *UserService) Where(name string)  { s.Repo.Where(name) }
func (s *UserService) Order(sort string)  { s.Repo.Order(sort) }
func (s *UserService) Safe(id string)     { s.Repo.Safe(id) }
func (s *UserService) SQLSafe(id string)  { s.Repo.SQLSafe(id) }
func (s *UserService) SQL(id string)      { s.Repo.SQL(id) }
"#;

const GO_REPO_USER_GO: &str = r#"package repo

import (
	"database/sql"
	"fmt"

	"gorm.io/gorm"
)

type User struct{ ID int }

type UserStore interface {
	Raw(name string)
	Exec(id string)
	Where(name string)
	Order(sort string)
	Safe(id string)
	SQLSafe(id string)
	SQL(id string)
}

type gormUsers struct {
	db  *gorm.DB
	raw *sql.DB
}

func NewUserRepo(db *gorm.DB) UserStore {
	return &gormUsers{db: db}
}

func (r *gormUsers) Raw(name string) {
	var u User
	r.db.Raw("SELECT * FROM users WHERE name = '" + name + "'").Scan(&u)
}

func (r *gormUsers) Exec(id string) {
	r.db.Exec(fmt.Sprintf("DELETE FROM users WHERE id = %s", id))
}

func (r *gormUsers) Where(name string) {
	var u []User
	r.db.Where(fmt.Sprintf("name = '%s'", name)).Find(&u)
}

func (r *gormUsers) Order(sort string) {
	var u []User
	r.db.Model(&User{}).Order(sort).Find(&u)
}

func (r *gormUsers) Safe(id string) {
	var u []User
	r.db.Where("id = ?", id).Find(&u)
	r.db.Raw("SELECT * FROM users WHERE id = ?", id).Scan(&u)
	r.db.Exec("DELETE FROM users WHERE id = ?", id)
	r.db.Where(&User{}).Order("id desc").First(&u, "id = ?", id)
	r.db.Where(map[string]interface{}{"id": id}).Find(&u)
}

func (r *gormUsers) SQLSafe(id string) {
	r.raw.Query("SELECT * FROM users WHERE id = $1", id)
}

func (r *gormUsers) SQL(id string) {
	r.raw.Query("SELECT * FROM users WHERE id = " + id)
}
"#;

const PY_APP_MAIN_PY: &str = r#"from fastapi import FastAPI, Depends, APIRouter
from app.services import UserService, get_user_service, OrderService
from app.db import get_db
from sqlalchemy.orm import Session

app = FastAPI()

@app.get("/search")
def search(name: str, svc: UserService = Depends(get_user_service)):
    return svc.search(name)

@app.get("/orders")
def orders(sort: str, svc: OrderService = Depends()):
    return svc.ordered(sort)

@app.get("/extra")
def extra(q: str, svc=Depends(get_user_service)):
    return svc.extra(q)

@app.get("/rawsql")
async def rawsql(q: str, svc: "UserService" = Depends(get_user_service)):
    return svc.rawsql(q)

@app.get("/safe")
def safe(name: str, svc: UserService = Depends(get_user_service)):
    return svc.safe(name)

def filter_param(q: str):
    return q

@app.get("/dep")
def dep(q: str = Depends(filter_param), db: Session = Depends(get_db)):
    db.execute("select * from t where a = '%s'" % q)
"#;

const PY_APP_DB_PY: &str = r#"from sqlalchemy.orm import sessionmaker
SessionLocal = sessionmaker()

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
"#;

const PY_APP_REPO_PY: &str = r#"from django.db import connection
from django.db.models.expressions import RawSQL
from sqlalchemy import text
from app.models import User

class UserRepo:
    def __init__(self, session):
        self.session = session

    def search(self, name):
        with connection.cursor() as cursor:
            cursor.execute("SELECT * FROM users WHERE name = '%s'" % name)

    def by_text(self, sort):
        self.session.execute(text(f"SELECT * FROM orders ORDER BY {sort}"))

    def extra(self, q):
        return User.objects.extra(where=["name = '" + q + "'"])

    def rawsql(self, q):
        return User.objects.annotate(v=RawSQL("select %s" % q, []))

    def safe(self, name):
        with connection.cursor() as cursor:
            cursor.execute("SELECT * FROM users WHERE name = %s", [name])
        self.session.execute(text("SELECT * FROM users WHERE name = :n"), {"n": name})
        User.objects.extra(where=["name = %s"], params=[name])
        User.objects.annotate(v=RawSQL("select %s", [name]))
        User.objects.filter(name=name)
        User.objects.raw("select * from users where name = %s", [name])
        self.session.query(User).filter(User.name == name)
"#;

const PY_APP_SERVICES_PY: &str = r#"from app.repo import UserRepo

class UserService:
    def __init__(self, repo: UserRepo):
        self.repo = repo

    def search(self, name):
        self.repo.search(name)

    def extra(self, q):
        self.repo.extra(q)

    def rawsql(self, q):
        self.repo.rawsql(q)

    def safe(self, name):
        self.repo.safe(name)

class OrderService:
    repo = UserRepo(None)

    def ordered(self, sort):
        self.repo.by_text(sort)

def get_user_service():
    return UserService(UserRepo(None))
"#;

const PY_APP_VIEWS_PY: &str = r#"from django.views import View
from app.services import UserService
from app.repo import UserRepo

class SearchView(View):
    service = UserService(UserRepo(None))

    def get(self, request):
        self.service.search(request.GET.get("name"))

class SafeView(View):
    def __init__(self):
        self.service = UserService(UserRepo(None))

    def post(self, request, pk):
        self.service.safe(request.POST["name"])
"#;

const PHP_APP_HTTP_CONTROLLERS_USERCONTROLLER_PHP: &str = r#"<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use App\Services\UserService;
use App\Services\Finder;

class UserController extends Controller
{
    private $service;

    public function __construct(UserService $service, private Finder $finder)
    {
        $this->service = $service;
    }

    public function raw(Request $request)
    {
        return $this->service->raw($request->input('name'));
    }

    public function where(Request $request)
    {
        return $this->service->where($request->query('name'));
    }

    public function order(Request $request)
    {
        return $this->finder->order($request->get('sort'));
    }

    public function safe(Request $request)
    {
        return $this->service->safe($request->input('name'));
    }
}
"#;

const PHP_APP_SERVICES_USERSERVICE_PHP: &str = r#"<?php

namespace App\Services;

use App\Models\User;

class UserService
{
    public function __construct(protected User $users) {}

    public function raw($name)
    {
        return $this->users->findRaw($name);
    }

    public function where($name)
    {
        return User::whereRaw("name = '$name'")->get();
    }

    public function safe($name)
    {
        DB::select('select * from users where name = ?', [$name]);
        User::whereRaw('name = ?', [$name])->get();
        User::where('name', $name)->orderByRaw('FIELD(id, ?)', [$name])->get();
        DB::table('users')->where('name', '=', $name)->select(DB::raw('count(*)'))->get();
        return $this->users->safeFind($name);
    }
}
"#;

const PHP_APP_SERVICES_FINDER_PHP: &str = r#"<?php

namespace App\Services;

use Illuminate\Support\Facades\DB;

interface Finder
{
    public function order($sort);
}
"#;

const PHP_APP_SERVICES_SQLFINDER_PHP: &str = r#"<?php

namespace App\Services;

use Illuminate\Support\Facades\DB;

class SqlFinder implements Finder
{
    public function order($sort)
    {
        return DB::table('users')->orderByRaw($sort)->get();
    }
}
"#;

const PHP_APP_MODELS_USER_PHP: &str = r#"<?php

namespace App\Models;

use Illuminate\Support\Facades\DB;

class User extends Model
{
    public function findRaw($name)
    {
        return DB::select(DB::raw("select * from users where name = '" . $name . "'"));
    }

    public function safeFind($name)
    {
        return DB::table('users')->where('name', $name)->first();
    }
}
"#;

const PHP_APPLICATION_INDEX_CONTROLLER_ORDER_PHP: &str = r#"<?php

namespace app\index\controller;

use app\common\model\Order as OrderModel;
use think\Controller;

class Order extends Controller
{
    public function query()
    {
        $model = new OrderModel();
        $model->byStatus(input('status'));
    }

    public function cond()
    {
        $map = $this->request->param('filter');
        model('Order')->byCond($map);
    }

    public function safe()
    {
        $id = input('id');
        OrderModel::safe($id);
    }
}
"#;

const PHP_APPLICATION_COMMON_MODEL_ORDER_PHP: &str = r#"<?php

namespace app\common\model;

use think\Db;
use think\Model;

class Order extends Model
{
    public function byStatus($status)
    {
        return Db::query("select * from orders where status = " . $status);
    }

    public function byCond($map)
    {
        return Db::name('order')->where($map)->select();
    }

    public static function safe($id)
    {
        Db::query('select * from orders where id = ?', [$id]);
        Db::name('order')->where('id', $id)->select();
        Db::name('order')->where(['id' => $id])->find();
        Db::name('order')->whereRaw('id = :id', ['id' => $id])->select();
    }
}
"#;

const TS_SRC_USERS_CONTROLLER_TS: &str = r#"import { Controller, Get, Query, Param, Body, Post } from '@nestjs/common';
import { UsersService } from './users.service';

@Controller('users')
export class UsersController {
  constructor(private readonly usersService: UsersService) {}

  @Get('raw')
  raw(@Query('name') name: string) {
    return this.usersService.raw(name);
  }

  @Get(':id')
  exec(@Param('id') id: string) {
    return this.usersService.exec(id);
  }

  @Post()
  orm(@Body() dto: SearchDto) {
    return this.usersService.orm(dto.sort);
  }

  @Get('safe')
  safe(@Query('name') name: string) {
    return this.usersService.safe(name);
  }
}
"#;

const TS_SRC_USERS_SERVICE_TS: &str = r#"import { Injectable, Inject } from '@nestjs/common';
import { UsersRepository, USERS_REPO } from './users.repository';

@Injectable()
export class UsersService {
  constructor(@Inject(USERS_REPO) private readonly repo: UsersRepository) {}

  raw(name: string) {
    return this.repo.raw(name);
  }

  exec(id: string) {
    return this.repo.exec(id);
  }

  orm(sort: string) {
    return this.repo.orm(sort);
  }

  safe(name: string) {
    return this.repo.safe(name);
  }
}
"#;

const TS_SRC_USERS_REPOSITORY_TS: &str = r#"export const USERS_REPO = 'USERS_REPO';
export interface UsersRepository {
  raw(name: string): Promise<unknown>;
  exec(id: string): Promise<unknown>;
  orm(sort: string): Promise<unknown>;
  safe(name: string): Promise<unknown>;
}
"#;

const TS_SRC_PRISMA_USERS_REPOSITORY_TS: &str = r#"import { Injectable } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import { Prisma } from '@prisma/client';
import { PrismaService } from './prisma.service';
import { UsersRepository } from './users.repository';
import { User } from './user.entity';

@Injectable()
export class PrismaUsersRepository implements UsersRepository {
  constructor(
    private prisma: PrismaService,
    @InjectRepository(User) private users: Repository<User>,
  ) {}

  raw(name: string) {
    return this.prisma.$queryRawUnsafe(`SELECT * FROM users WHERE name = '${name}'`);
  }

  exec(id: string) {
    return this.prisma.$executeRawUnsafe('DELETE FROM users WHERE id = ' + id);
  }

  orm(sort: string) {
    return this.users.query(`SELECT * FROM users ORDER BY ${sort}`);
  }

  async safe(name: string) {
    await this.prisma.$queryRaw`SELECT * FROM users WHERE name = ${name}`;
    await this.prisma.$executeRaw`DELETE FROM users WHERE name = ${name}`;
    await this.prisma.$queryRaw(Prisma.sql`SELECT * FROM users WHERE name = ${name}`);
    await this.prisma.$queryRawUnsafe('SELECT * FROM users WHERE name = $1', name);
    await this.users.query('SELECT * FROM users WHERE name = $1', [name]);
    await this.users.createQueryBuilder('u').where('u.name = :name', { name }).getMany();
    return this.users.findOneBy({ name });
  }
}
"#;

const TS_EXPRESS_APP_TS: &str = r#"import express from 'express';
import { UserDao } from './dao';

const app = express();
const dao = new UserDao();

app.get('/u', (req, res) => {
  dao.find(req.query.name as string);
});
app.get('/s', (req, res) => {
  dao.findSafe(req.query.name as string);
});
"#;

const TS_EXPRESS_DAO_TS: &str = r#"import { PrismaClient } from '@prisma/client';
const prisma = new PrismaClient();

export class UserDao {
  find(name: string) {
    return prisma.$queryRawUnsafe(`SELECT * FROM u WHERE n = '${name}'`);
  }
  findSafe(name: string) {
    return prisma.$queryRaw`SELECT * FROM u WHERE n = ${name}`;
  }
}
"#;

const PHP_APPLICATION_ADMIN_SEARCH_PHP: &str = r#"<?php

namespace app\admin;

use think\Db;

class Search
{
    public function go()
    {
        $map['name'] = input('name');
        (new Dao())->search($map);
        $inline = [];
        $inline['id'] = input('id');
        Db::name('user')->where($inline)->select();
    }

    public function raw()
    {
        $where = "name = '" . input('name') . "'";
        Db::name('user')->where($where)->select();
    }
}

class Dao
{
    public function search($map)
    {
        return Db::name('user')->where($map)->select();
    }
}
"#;

#[test]
fn go_gin_interfaces_and_gorm() {
    expect(
        "go",
        &[
            ("go.mod", GO_GO_MOD),
            ("main.go", GO_MAIN_GO),
            ("handler/user.go", GO_HANDLER_USER_GO),
            ("service/user.go", GO_SERVICE_USER_GO),
            ("repo/user.go", GO_REPO_USER_GO),
        ],
        &[
            (
                r#"r.db.Raw("SELECT * FROM users WHERE name = '" + name + "'").Scan(&u)"#,
                "handler/user.go",
            ),
            (
                r#"r.db.Exec(fmt.Sprintf("DELETE FROM users WHERE id = %s", id))"#,
                "handler/user.go",
            ),
            (
                r#"r.db.Where(fmt.Sprintf("name = '%s'", name)).Find(&u)"#,
                "handler/user.go",
            ),
            (
                "r.db.Model(&User{}).Order(sort).Find(&u)",
                "handler/user.go",
            ),
            (
                r#"r.raw.Query("SELECT * FROM users WHERE id = " + id)"#,
                "handler/user.go",
            ),
        ],
    );
}

#[test]
fn python_depends_views_and_orm() {
    expect(
        "python",
        &[
            ("app/main.py", PY_APP_MAIN_PY),
            ("app/db.py", PY_APP_DB_PY),
            ("app/repo.py", PY_APP_REPO_PY),
            ("app/services.py", PY_APP_SERVICES_PY),
            ("app/views.py", PY_APP_VIEWS_PY),
        ],
        &[
            (
                r#"db.execute("select * from t where a = '%s'" % q)"#,
                "app/main.py",
            ),
            (
                r#"cursor.execute("SELECT * FROM users WHERE name = '%s'" % name)"#,
                "app/views.py",
            ),
            (
                r#"self.session.execute(text(f"SELECT * FROM orders ORDER BY {sort}"))"#,
                "app/main.py",
            ),
            (
                r#"return User.objects.extra(where=["name = '" + q + "'"])"#,
                "app/main.py",
            ),
            (
                r#"return User.objects.annotate(v=RawSQL("select %s" % q, []))"#,
                "app/main.py",
            ),
        ],
    );
}

#[test]
fn laravel_controller_service_model() {
    expect(
        "laravel",
        &[
            (
                "Http/Controllers/UserController.php",
                PHP_APP_HTTP_CONTROLLERS_USERCONTROLLER_PHP,
            ),
            ("Services/UserService.php", PHP_APP_SERVICES_USERSERVICE_PHP),
            ("Services/Finder.php", PHP_APP_SERVICES_FINDER_PHP),
            ("Services/SqlFinder.php", PHP_APP_SERVICES_SQLFINDER_PHP),
            ("Models/User.php", PHP_APP_MODELS_USER_PHP),
        ],
        &[
            (
                r#"return DB::select(DB::raw("select * from users where name = '" . $name . "'"));"#,
                "Http/Controllers/UserController.php",
            ),
            (
                "return DB::table('users')->orderByRaw($sort)->get();",
                "Http/Controllers/UserController.php",
            ),
            (
                r#"return User::whereRaw("name = '$name'")->get();"#,
                "Http/Controllers/UserController.php",
            ),
        ],
    );
}

#[test]
fn thinkphp_models_and_conditions() {
    expect(
        "thinkphp",
        &[
            (
                "index/controller/Order.php",
                PHP_APPLICATION_INDEX_CONTROLLER_ORDER_PHP,
            ),
            (
                "common/model/Order.php",
                PHP_APPLICATION_COMMON_MODEL_ORDER_PHP,
            ),
            ("admin/Search.php", PHP_APPLICATION_ADMIN_SEARCH_PHP),
        ],
        &[
            (
                r#"return Db::query("select * from orders where status = " . $status);"#,
                "index/controller/Order.php",
            ),
            (
                "return Db::name('order')->where($map)->select();",
                "index/controller/Order.php",
            ),
            (
                "Db::name('user')->where($where)->select();",
                "admin/Search.php",
            ),
        ],
    );
}

#[test]
fn nestjs_injection_and_raw_queries() {
    expect(
        "nestjs",
        &[
            ("src/users.controller.ts", TS_SRC_USERS_CONTROLLER_TS),
            ("src/users.service.ts", TS_SRC_USERS_SERVICE_TS),
            ("src/users.repository.ts", TS_SRC_USERS_REPOSITORY_TS),
            (
                "src/prisma-users.repository.ts",
                TS_SRC_PRISMA_USERS_REPOSITORY_TS,
            ),
            ("express/app.ts", TS_EXPRESS_APP_TS),
            ("express/dao.ts", TS_EXPRESS_DAO_TS),
        ],
        &[
            (
                "return prisma.$queryRawUnsafe(`SELECT * FROM u WHERE n = '${name}'`);",
                "express/app.ts",
            ),
            (
                "return this.prisma.$queryRawUnsafe(`SELECT * FROM users WHERE name = '${name}'`);",
                "src/users.controller.ts",
            ),
            (
                "return this.prisma.$executeRawUnsafe('DELETE FROM users WHERE id = ' + id);",
                "src/users.controller.ts",
            ),
            (
                "return this.users.query(`SELECT * FROM users ORDER BY ${sort}`);",
                "src/users.controller.ts",
            ),
        ],
    );
}
