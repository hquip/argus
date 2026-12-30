package handlers

import (
	"example.com/shop/store"
	"github.com/gin-gonic/gin"
)

type Fetching struct {
	URL string `json:"url"`
}

func Search(c *gin.Context) {
	name := c.Query("name")
	store.FindUsers(name)
}

func Export(c *gin.Context) {
	store.Archive(c.Query("name"))
	store.ReadReport(c.Param("file"))
}

func Fetch(c *gin.Context) {
	var req Fetching
	if err := c.ShouldBindJSON(&req); err != nil {
		return
	}
	store.Download(req.URL)
}
