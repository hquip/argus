import express from "express";
import { exec } from "child_process";
import fs from "fs";
import mysql from "mysql";

const app = express();
const db = mysql.createConnection({ host: "localhost" });
const API_TOKEN = "q8Zr2LmV7xKp4TnB9wYc";

app.get("/users", (req, res) => {
  const id = req.query.id;
  db.query(`SELECT * FROM users WHERE id = ${id}`, (err, rows) => res.json(rows));
});

app.get("/dns", (req, res) => {
  exec("nslookup " + req.query.domain, (err, stdout) => res.json({ stdout }));
});

app.get("/file", (req, res) => {
  const content = fs.readFileSync("./public/" + req.query.path, "utf8");
  res.send(content);
});

app.get("/welcome", (req, res) => {
  res.send(`<h1>Welcome ${req.query.name}</h1>`);
});

app.post("/calc", (req, res) => {
  res.json({ result: eval(req.body.expression) });
});

app.get("/page", (req, res) => {
  const page = parseInt(req.query.page as string, 10);
  db.query("SELECT * FROM posts LIMIT " + page);
});

app.listen(3000);
