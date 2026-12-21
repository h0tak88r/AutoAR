package api

import (
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"

	"github.com/h0tak88r/AutoAR/internal/db"
)

func apiAssetGraphNodes(c *gin.Context) {
	nodes, total, err := db.ListAssetNodes(db.AssetNodeFilter{
		Type:    c.Query("type"),
		Program: c.Query("program"),
		Value:   c.Query("value"),
		Limit:   queryInt(c, "limit", 500),
		Offset:  queryInt(c, "offset", 0),
	})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"nodes": nodes, "total": total})
}

func apiAssetGraphFull(c *gin.Context) {
	program := c.Query("program")
	if program == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "program is required"})
		return
	}
	nodes, edges, err := db.ProgramAssetGraph(program, queryInt(c, "limit", 2000))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"nodes": nodes, "edges": edges})
}

func apiAssetGraphNeighbors(c *gin.Context) {
	id := c.Param("id")
	edges, err := db.AssetNeighbors(id)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	node, _ := db.GetAssetNode(id)
	c.JSON(http.StatusOK, gin.H{"node": node, "edges": edges})
}

func apiAssetGraphStats(c *gin.Context) {
	stats, err := db.AssetGraphStats(c.Query("program"))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, stats)
}

func apiAssetGraphUpsertNode(c *gin.Context) {
	var req db.AssetNode
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	node, err := db.UpsertAssetNode(req)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, node)
}

func apiAssetGraphUpsertEdge(c *gin.Context) {
	var req db.AssetEdge
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	edge, err := db.UpsertAssetEdge(req)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, edge)
}

func apiAssetGraphDeleteNode(c *gin.Context) {
	id := c.Param("id")
	if err := db.DeleteAssetNode(id); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func queryInt(c *gin.Context, key string, def int) int {
	v := c.Query(key)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return def
	}
	return n
}
