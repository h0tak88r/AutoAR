package api

import "github.com/gin-gonic/gin"

// registerHuntEngineRoutes mounts everything that connects AutoAR to its embedded
// hunt engine (artex/, a separate service; see internal/huntengine). Every part
// answers sensibly while no engine is configured.
func registerHuntEngineRoutes(r *gin.Engine, auth gin.HandlerFunc) {
	registerHuntProxyRoutes(r, auth)   // the engine's pages and API under /hunt
	registerHuntGatewayRoutes(r)       // the models the engine's agents run on
	registerHuntCallbackRoutes(r)      // addresses that prove blind bugs
	registerGmailRoutes(r, auth)       // the Gmail for sign-ups, in Settings
	registerHuntSignupRoutes(r, auth)  // addresses of it for a hunt, and their mails
	registerBrowserLinkRoutes(r, auth) // the operator's own browser, linked to a hunt
	registerHuntCaptchaRoutes(r)       // the CAPTCHA solver for the engine's workers
	registerHuntRecordRoutes(r)        // what its agents look up of their program
	registerHuntBridgeRoutes(r, auth)  // status, programs, new hunts
}
