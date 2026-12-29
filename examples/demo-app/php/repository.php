<?php

class UserRepository
{
    private PDO $db;

    public function __construct(PDO $db)
    {
        $this->db = $db;
    }

    public function findByName($name)
    {
        $sql = "SELECT * FROM users WHERE name = '$name'";
        return $this->db->query($sql);
    }
}
