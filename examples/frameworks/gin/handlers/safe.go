package handlers

import (
	"example.com/shop/store"
	"github.com/gin-gonic/gin"
)

func SafeSearch(c *gin.Context) {
	store.FindUsersSafely(c.Query("name"))
}

func SafeExport(c *gin.Context) {
	store.ReadReportSafely(c.Query("file"))
}
