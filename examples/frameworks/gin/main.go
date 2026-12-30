package main

import (
	"example.com/shop/handlers"
	"github.com/gin-gonic/gin"
)

func main() {
	r := gin.Default()
	r.GET("/users", handlers.Search)
	r.GET("/export", handlers.Export)
	r.POST("/fetch", handlers.Fetch)
	r.GET("/safe/users", handlers.SafeSearch)
	r.GET("/safe/export", handlers.SafeExport)
	r.Run()
}
