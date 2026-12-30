package demo;

import org.apache.ibatis.annotations.Select;

public interface UserMapper {
    @Select("SELECT * FROM users ORDER BY ${column}")
    Object ordered(String column);
}
