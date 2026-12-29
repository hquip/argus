<?php

require_once __DIR__ . '/repository.php';

$db = new PDO('sqlite:app.db');
$repo = new UserRepository($db);

$repo->findByName($_GET['name']);

system('ping -c 1 ' . $_POST['host']);
system('ping -c 1 ' . escapeshellarg($_POST['host']));

echo '<h1>' . $_GET['title'] . '</h1>';
echo '<h1>' . htmlspecialchars($_GET['title']) . '</h1>';

include $_GET['page'] . '.php';

$prefs = unserialize($_COOKIE['prefs']);

$token = md5($_SERVER['REQUEST_TIME']);
