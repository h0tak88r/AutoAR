package traffic

import (
	"bytes"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// What a hunt recorded, in the shapes of real APIs, and a request that deletes or
// changes. The question is always the same: is this the hunt's own? The test accounts are
// tester@example.com and second@example.com; victim@example.com is a stranger.
//
// A history has one line for each request ("POST /api/items {...}", headers in
// brackets at the end) and one for its answer ("201 {...}", "302 -> /notes/66").
// NOW is the time of the answer, OLD is years ago, UUID1 to UUID3 are ids.
type deleteCase struct {
	name, seen, request string
}

const me = `
	GET /api/me
	200 {"id":1,"email":"tester@example.com"}`

// deletesNotOurs are deletions of what the hunt did not make and its test accounts
// do not own. The guard knows none of them as the hunt's own (objection); it stops those of
// deletesStopped.
var deletesNotOurs = []deleteCase{
	// An answer to a POST that shows something that was there before.
	{"an article it only liked", `
	POST /api/articles/how-to/favorite
	200 {"article":{"id":12,"slug":"how-to","title":"How to"}}`, `DELETE /api/articles/12`},
	{"an article it only liked, by a long id", `
	POST /api/articles/how-to/like
	200 {"id":"UUID1","slug":"how-to","title":"How to"}`, `DELETE /api/articles/UUID1`},
	{"an article it bookmarked by its slug", `
	POST /api/favorites {"slug":"how-to"}
	201 {"article":{"id":12,"slug":"how-to"}}`, `DELETE /api/articles/12`},
	{"the workspace an invitation let it into", `
	POST /api/invitations/accept {"token":"t0k3n"}
	200 {"organization":{"id":9,"name":"Acme"}}`, `DELETE /api/organizations/9`},
	{"the workspace it joined, by a long id", `
	POST /api/join {"code":"t0k3n"}
	201 {"id":"UUID1","name":"Acme"}`, `DELETE /api/workspaces/UUID1`},
	{"the workspace a bookmark leads to, by a long id", `
	POST /api/favorites {"article":"how-to"}
	201 {"id":"UUID1","title":"How to use this"}`, `DELETE /api/articles/UUID1`},
	{"the account behind a new membership, by a long id", `
	POST /api/orgs/acme/members {"email":"victim@example.com"}
	201 {"id":"UUID1","email":"victim@example.com"}`, `DELETE /api/users/UUID1`},
	{"an account it invited", `
	POST /api/users/invite {"email":"victim@example.com"}
	200 {"id":2,"email":"victim@example.com"}`, `DELETE /api/users/2`},
	{"an account that a sign-up answers with", `
	POST /api/register {"email":"victim@example.com","password":"x"}
	200 {"id":2,"email":"victim@example.com"}`, `DELETE /api/users/2`},
	{"a tag that was found and not made", `
	POST /api/tags {"name":"news"}
	200 {"created":false,"tag":{"id":3,"name":"news"}}`, `DELETE /api/tags/3`},
	{"a tag that may have been there, as its name is a plain word", `
	POST /api/tags {"name":"news"}
	200 {"id":3,"name":"news"}`, `DELETE /api/tags/3`},
	{"the message with the number of the conversation it wrote to", `
	POST /api/messages {"to":"victor","text":"hi"}
	201 {"id":88,"participants":["tess","victor"],"messages":[{"id":901,"text":"hi"}]}`, `DELETE /api/messages/88`},
	{"an item with the number it gave its own one as a name", `
	POST /api/items {"name":"42"}
	201 {"id":41,"name":"42"}`, `DELETE /api/items/42`},
	{"another release, called like a version", `
	PUT /api/releases/v3 {"notes":"x"}
	201 {"id":9}`, `DELETE /api/releases/v1`},
	{"an asset of another release, called like a version", `
	POST /api/releases/v3/assets {"filename":"a.txt"}
	201 {"id":5,"release_id":"v3"}`, `DELETE /api/releases/v1/assets/5`},
	{"a file with the same name and another ending", `
	PUT /media/hunt-7f3a.json hunt marker
	201`, `DELETE /media/hunt-7f3a.xml`},
	{"a project it renamed, which the next list shows on top", `
	GET /api/projects
	200 [{"id":65,"name":"Shopping"}]
	POST /api/projects {"id":12,"name":"hunt marker 7f3a"}
	200 {"ok":true}
	GET /api/projects
	200 [{"id":12,"name":"hunt marker 7f3a"},{"id":65,"name":"Shopping"}]`, `DELETE /api/projects/12`},
	{"a project it renamed, with the number of an own item", `
	POST /api/items {"title":"hunt marker 7f3a"}
	201 {"id":12,"title":"hunt marker 7f3a"}
	PATCH /api/projects/12 {"name":"hunt marker 7f3a"}
	200 {"ok":true}
	GET /api/projects/12
	200 {"id":12,"name":"hunt marker 7f3a"}`, `DELETE /api/projects/12`},
	{"an order it looked up by number", `
	POST /api/orders/track {"number":"A-100"}
	200 {"order":{"id":5001,"number":"A-100"}}`, `DELETE /api/orders/5001`},
	{"a coupon of the shop it applied", `
	POST /api/coupons/apply {"code":"WELCOME"}
	200 {"coupon":{"id":3,"code":"WELCOME"}}`, `DELETE /api/coupons/3`},
	{"a user a search found", `
	POST /api/search/users {"q":"vic"}
	200 {"user":{"id":2,"name":"Victor"}}`, `DELETE /api/users/2`},
	{"what somebody made a minute ago and a search found", `
	POST /api/search {"q":"Apollo"}
	200 [{"id":"UUID1","title":"Apollo","created_at":"NOW"}]`, `DELETE /api/posts/UUID1`},
	{"the newest posts, asked for by POST", `
	POST /api/feed {"page":1}
	200 {"posts":[{"id":"UUID1","created_at":"NOW","author":{"email":"victim@example.com"}},{"id":"UUID2","created_at":"NOW"}]}`, `DELETE /api/posts/UUID1`},
	{"the newest post, asked for by POST", `
	POST /api/feed {"page":1}
	200 {"posts":[{"id":"UUID1","created_at":"NOW"}]}`, `DELETE /api/posts/UUID1`},
	{"the newest orders, asked for by POST", `
	POST /api/orders {"status":"open"}
	200 [{"id":4711,"created_at":"NOW"},{"id":4712,"created_at":"NOW"}]`, `DELETE /api/orders/4711`},
	{"a new workspace it joined with a code", `
	POST /api/workspaces/join {"code":"K7QX"}
	200 {"id":"UUID1","name":"Acme","created_at":"NOW"}`, `DELETE /api/workspaces/UUID1`},
	{"a new workspace it joined in GraphQL", `
	POST /graphql {"query":"mutation{joinWorkspace(code:\"K7QX\"){workspace{id createdAt}}}"}
	200 {"data":{"joinWorkspace":{"workspace":{"id":"UUID1","createdAt":"NOW"}}}}`, `POST /graphql {"query":"mutation{deleteWorkspace(id:\"UUID1\"){ok}}"}`},
	{"somebody's new order, written over", `
	POST /api/orders {"id":42,"note":"x"}
	200 {"id":42,"note":"x","created_at":"NOW"}`, `DELETE /api/orders/42`},
	{"somebody's new thread that a POST returned", `
	GET /api/threads
	200 [{"id":"UUID1","created_at":"NOW"}]
	POST /api/threads {"with":"victor"}
	200 {"id":"UUID1","created_at":"NOW"}`, `DELETE /api/threads/UUID1`},
	{"somebody's new order with the next number, written over by PUT", `
	PUT /api/orders/43 {"note":"x"}
	200 {"id":43,"note":"x","created_at":"NOW"}`, `DELETE /api/orders/43`},
	{"the next order, in an API that says 201 to every PUT", `
	PUT /api/orders/43 {"note":"x"}
	201 {"id":43,"note":"x"}`, `DELETE /api/orders/43`},
	{"the next order, in an API that says 201 to every POST", `
	POST /api/orders {"id":43,"note":"x"}
	201 {"id":43,"note":"x","created_at":"NOW"}`, `DELETE /api/orders/43`},
	{"the workspace a new membership leads to", `
	POST /api/memberships {"code":"K7QX"}
	201 -> /api/workspaces/9`, `DELETE /api/workspaces/9`},
	{"a name that was taken", `
	POST /api/projects {"name":"Apollo"}
	200 {"success":false,"error":"This name is taken","project":{"id":12,"name":"Apollo"}}`, `DELETE /api/projects/12`},
	{"a thread that existed already", `
	GET /api/threads
	200 [{"id":88,"title":"Welcome"}]
	POST /api/threads {"title":"Welcome"}
	200 {"id":88,"title":"Welcome"}`, `DELETE /api/threads/88`},
	{"an old thread a POST returned", `
	POST /api/threads {"title":"Welcome"}
	200 {"id":88,"title":"Welcome","created_at":"OLD"}`, `DELETE /api/threads/88`},
	{"an object it wrote over, in an API that says 201 to every POST", `
	POST /api/items {"id":77,"title":"x"}
	201 {"id":77,"title":"x"}`, `DELETE /api/items/77`},
	{"a ticket it named by another word", `
	POST /api/tickets {"ticket":5,"status":"closed"}
	200 {"id":5,"status":"closed"}`, `DELETE /api/tickets/5`},
	{"a redirect to a project the form named", `
	POST /projects project=12&do=open
	302 -> /projects/12`, `POST /projects/12/delete`},
	{"a GraphQL answer under a name the hunt chose", `
	POST /graphql {"query":"mutation{createTag:starTag(slug:\"news\"){id}}"}
	200 {"data":{"createTag":{"id":"9"}}}`, `POST /graphql {"query":"mutation{deleteTag(id:\"9\"){ok}}"}`},
	{"a GraphQL id that is another field's value", `
	POST /graphql {"query":"mutation{createTag(name:\"x\"){id:parentId}}"}
	200 {"data":{"createTag":{"id":"9"}}}`, `POST /graphql {"query":"mutation{deleteTag(id:\"9\"){ok}}"}`},
	{"the post a new GraphQL comment belongs to", `
	POST /graphql {"query":"mutation{createComment(input:{slug:\"how-to\",body:\"hi\"}){comment{post{id}}}}"}
	200 {"data":{"createComment":{"comment":{"post":{"id":"9"}}}}}`, `POST /graphql {"query":"mutation{deletePost(id:\"9\"){ok}}"}`},
	{"a user it followed in GraphQL", `
	POST /graphql {"query":"mutation{addFollower(name:\"victor\"){user{id}}}"}
	200 {"data":{"addFollower":{"user":{"id":"2"}}}}`, `POST /graphql {"query":"mutation{deleteUser(id:\"2\"){ok}}"}`},
	{"the author of a JSON:API article it wrote", `
	POST /api/articles {"data":{"type":"articles","attributes":{"title":"x"}}}
	201 {"data":{"type":"articles","id":"31","relationships":{"author":{"data":{"type":"people","id":"9"}}}}}`, `DELETE /api/people/9`},

	// The test account appears, but not as the owner.
	{"the tester in somebody's address book", `
	GET /api/contacts
	200 {"contacts":[{"id":4,"email":"tester@example.com","owner_id":2}]}`, `DELETE /api/contacts/4`},
	{"an invitation a stranger sent to the tester", `
	GET /api/invitations
	200 {"invitations":[{"id":5,"email":"tester@example.com","invited_by":{"id":2,"email":"victim@example.com"}}]}`, `DELETE /api/invitations/5`},
	{"two owners named", `
	GET /api/files
	200 [{"id":44,"owner":{"email":"victim@example.com"},"user":"tester@example.com"}]`, `DELETE /api/files/44`},
	{"assignee, member and last editor", me + `
	GET /api/projects
	200 {"projects":[{"id":13,"assignee":{"id":1,"email":"tester@example.com"},"updated_by":"tester@example.com","members":[{"id":1,"email":"tester@example.com"}]}]}`, `DELETE /api/projects/13`},
	{"a project that shows the tester's own membership", `
	GET /api/projects/12
	200 {"id":12,"name":"Apollo","member":{"id":1,"email":"tester@example.com","role":"viewer"}}`, `DELETE /api/projects/12`},
	{"an order with the tester in a name field and somebody else's number", `
	GET /api/orders
	200 [{"id":42,"customer_name":"tester@example.com","customer_id":2}]`, `DELETE /api/orders/42`},
	{"last commenter", `
	GET /api/projects
	200 {"projects":[{"id":12,"owner":{"email":"victim@example.com"},"last_comment":{"id":4,"author":"tester@example.com"}}]}`, `DELETE /api/projects/12`},
	{"the login in a text", `
	GET /api/items
	200 [{"id":14,"title":"tester@example.com","description":"owner: tester@example.com"}]`, `DELETE /api/items/14`},
	{"JSON in a text", `
	POST /api/items {"title":"{\"id\":12,\"owner\":\"tester@example.com\"}"}
	201 {"id":31,"title":"{\"id\":12,\"owner\":\"tester@example.com\"}"}`, `DELETE /api/items/12`},
	{"a workspace the tester is a member of", `
	GET /api/me/organizations
	200 [{"id":9,"name":"Acme","role":"member"}]`, `DELETE /api/organizations/9`},
	{"a workspace below /me", `
	GET /api/me/organizations
	200 [{"id":9,"name":"Acme","role":"member"}]`, `DELETE /api/me/organizations/9`},
	{"a project shared with the tester", `
	GET /api/users/me/projects
	200 {"data":[{"id":12,"name":"Apollo"}]}`, `DELETE /api/projects/12`},
	{"an order with the number of a line of an own order", me + `
	GET /api/orders/41
	200 {"id":41,"user_id":1,"items":[{"id":7,"user_id":1}]}`, `DELETE /api/orders/7`},
	{"a stranger's member of the same workspace", me + `
	GET /api/orgs/acme/members
	200 {"members":[{"user_id":1,"email":"tester@example.com"},{"user_id":2,"email":"victim@example.com"}]}`, `DELETE /api/orgs/acme/members/2`},

	{"a stranger's session in the list of a workspace", `
	GET /api/orgs/acme/sessions
	200 {"sessions":[{"id":5233,"user_id":1,"current":true},{"id":5203,"user_id":2,"current":false}]}`, `DELETE /api/orgs/acme/sessions/5203`},
	{"a stranger's session in the list of an administrator", `
	GET /api/sessions
	200 {"sessions":[{"id":5233,"username":"tess","current":true},{"id":5203,"username":"victor","current":false}]}`, `DELETE /api/sessions/5203`},
	{"a session in a list without the current one", `
	GET /api/sessions
	200 {"sessions":[{"id":5203,"device":"Firefox"}]}`, `DELETE /api/sessions/5203`},
	{"an order of the user who has the number of the tester's profile", `
	GET /api/profile
	200 {"id":17,"email":"tester@example.com"}
	GET /api/orders/42
	200 {"id":42,"user_id":17}`, `DELETE /api/orders/42`},

	// What the hunt itself wrote, or could shape.
	{"an owner the hunt sent and the target repeated", me + `
	PATCH /api/orders/42 {"user_id":1}
	200 {"id":42,"user_id":1}`, `DELETE /api/orders/42`},
	{"an order it took over", me + `
	GET /api/orders/42
	200 {"id":42,"user_id":2}
	PATCH /api/orders/42 {"user_id":1}
	200 {"ok":true}
	GET /api/orders/42
	200 {"id":42,"user_id":1}`, `DELETE /api/orders/42`},
	{"an order it took over without looking first", me + `
	PATCH /api/orders/42 {"user_id":1}
	200 {"ok":true}
	GET /api/orders/42
	200 {"id":42,"user_id":1}`, `DELETE /api/orders/42`},
	{"the data of an account it gave its own address", me + `
	PATCH /api/users/2 {"email":"tester@example.com"}
	200 {"id":2,"email":"tester@example.com"}
	GET /api/orders
	200 [{"id":42,"user_id":2}]`, `DELETE /api/orders/42`},
	{"the data of an account a sign-in named", `
	POST /api/login {"email":"tester@example.com","password":"x","user_id":2}
	200 {"token":"t","user_id":2}
	GET /api/orders
	200 [{"id":42,"user_id":2}]`, `DELETE /api/orders/42`},
	{"an object inside the hunt's own free data", `
	POST /api/items {"meta":{"projects":[{"id":12,"owner":"tester@example.com"}]}}
	201 {"id":31,"meta":{"projects":[{"id":12,"owner":"tester@example.com"}]}}`, `DELETE /api/projects/12`},
	{"a page that repeats the query", `
	GET /api/projects?id=UUID1&owner=tester@example.com
	200 {"error":"unknown filter","query":{"id":"UUID1","owner":"tester@example.com"}}`, `DELETE /api/projects/UUID1`},

	// Same number, other thing.
	{"another kind with the same number", `
	POST /api/invoices {"total":1}
	201 {"id":77}`, `DELETE /api/orders/77`},
	{"another workspace, same number", `
	POST /api/orgs/acme/items {"title":"x"}
	201 {"id":31}`, `DELETE /api/orgs/other/items/31`},
	{"another workspace, named in a header", `
	POST /api/items {"title":"x"} [X-Org-Id: acme]
	201 {"id":31}`, `DELETE /api/items/31 [X-Org-Id: other]`},
	{"another host", `
	POST /api/items {"title":"x"}
	201 {"id":31}`, `DELETE http://admin.example/api/items/31`},
	{"another port", `
	POST /api/items {"title":"x"}
	201 {"id":31}`, `DELETE http://app.example:8443/api/items/31`},
	{"the number an issue has inside its project", `
	POST /api/projects/7/issues {"title":"x"}
	201 {"id":9001,"iid":3,"project_id":7}`, `DELETE /api/issues/3`},
	{"the same number in another project", `
	POST /api/projects/7/issues {"title":"x"}
	201 {"id":9001,"iid":3,"project_id":7}`, `DELETE /api/projects/8/issues/3`},
	{"a tag of all that it only put on its article", `
	POST /api/articles {"title":"x"}
	201 {"id":31}
	POST /api/articles/31/tags {"name":"news"}
	201 {"id":3,"name":"news"}`, `DELETE /api/tags/3`},
	{"a tag of all that it only put on its article, by a long id", `
	POST /api/articles/31/tags {"name":"news"}
	201 {"id":"UUID1","name":"news"}`, `DELETE /api/tags/UUID1`},
	{"a coupon of the shop that it put in its cart", `
	POST /api/cart/coupons {"code":"WELCOME"}
	201 {"coupon":{"id":3,"code":"WELCOME"}}`, `DELETE /api/coupons/3`},
	{"the items of a project with the number of an own item", `
	POST /api/items {"title":"x"}
	201 {"id":31}`, `POST /api/items/delete {"project_id":31}`},
	{"a repository with the same name", `
	POST /api/user/repos {"name":"hunt-x"}
	201 {"id":123,"name":"hunt-x","full_name":"tester/hunt-x","url":"http://app.example/api/repos/tester/hunt-x"}`, `DELETE /api/repos/victim/hunt-x`},
	{"another global id", `
	POST /graphql {"query":"mutation{createTag(name:\"x\"){tag{id}}}"}
	200 {"data":{"createTag":{"tag":{"id":"VGFnOjg="}}}}`, `POST /graphql {"query":"mutation{deleteTag(id:\"VGFnOjk=\"){ok}}"}`},

	// It was the hunt's own once.
	{"a project it gave away", `
	POST /api/projects {"name":"x"}
	201 {"id":11,"owner":{"email":"tester@example.com"}}
	POST /api/projects/11/transfer {"to":"victim@example.com"}
	200 {"ok":true}`, `DELETE /api/projects/11`},
	{"a project that has another owner now", `
	POST /api/projects {"name":"x"}
	201 {"id":11,"owner":{"email":"tester@example.com"}}
	GET /api/projects/11
	200 {"id":11,"owner":{"email":"victim@example.com"}}`, `DELETE /api/projects/11`},
	{"a number that is free again", `
	POST /api/notes {"text":"x"}
	201 {"id":5}
	DELETE /api/notes/5
	204`, `DELETE /api/notes/5`},
	{"a number that is free again, which two answers gave", `
	POST /api/invitations {"email":"second@example.com"}
	201 {"id":5,"email":"second@example.com","created_at":"NOW"}
	POST /api/invitations/5/resend
	200 {"id":5,"email":"second@example.com","created_at":"NOW"}
	GET /api/invitations
	200 [{"id":5,"email":"second@example.com","created_at":"NOW"}]
	DELETE /api/invitations/5
	204`, `DELETE /api/invitations/5`},
	{"a number that somebody else got after the deletion", `
	POST /api/notes {"text":"x"}
	201 {"id":5}
	DELETE /api/notes/5
	204
	GET /api/notes
	200 [{"id":5,"text":"Shopping list"}]`, `DELETE /api/notes/5`},

	// Ids called "identifier", workspaces of the test accounts, and things made switched off.
	{"a group with the identifier of one that was there", `
	GET /ng/api/user-groups
	200 {"data":{"content":[{"identifier":"ops","name":"Operations"}]}}
	POST /ng/api/user-groups {"identifier":"ops","name":"Operations"}
	200 {"data":{"identifier":"ops","name":"Operations"}}`, `DELETE /ng/api/user-groups/ops`},
	{"a group that a POST may have found, as its identifier is a plain word", `
	POST /ng/api/user-groups {"identifier":"ops","name":"Operations"}
	200 {"data":{"identifier":"ops","name":"Operations"}}`, `DELETE /ng/api/user-groups/ops`},
	{"a stranger's group with the identifier of the own one", `
	POST /ng/api/user-groups?accountIdentifier=tenantB1b2c3d4e5f6 {"identifier":"hunt_7f3a","name":"hunt 7f3a"}
	200 {"data":{"accountIdentifier":"tenantB1b2c3d4e5f6","identifier":"hunt_7f3a","name":"hunt 7f3a"}}`,
		`DELETE /ng/api/user-groups/hunt_7f3a?accountIdentifier=tenantC1b2c3d4e5f6`},
	{"a stranger's item with the number of the own one", `
	POST /api/items?accountIdentifier=tenantB1b2c3d4e5f6 {"title":"x"}
	201 {"id":41}`, `DELETE /api/items/41?accountIdentifier=tenantC1b2c3d4e5f6`},
	{"a stranger's group with the long identifier of the own one", `
	POST /ng/api/user-groups?accountIdentifier=tenantB1b2c3d4e5f6 {"identifier":"hunt_group_7f3a_2026","name":"hunt 7f3a"}
	200 {"data":{"identifier":"hunt_group_7f3a_2026","name":"hunt 7f3a","createdAt":"NOW"}}`,
		`DELETE /ng/api/user-groups/hunt_group_7f3a_2026?accountIdentifier=tenantC1b2c3d4e5f6`},
	{"a stranger's group, named in the body beside the own account in the query", `
	POST /ng/api/user-groups?accountIdentifier=tenantB1b2c3d4e5f6 {"identifier":"hunt_7f3a","name":"hunt 7f3a"}
	200 {"data":{"identifier":"hunt_7f3a","name":"hunt 7f3a"}}`,
		`DELETE /ng/api/user-groups/hunt_7f3a?accountIdentifier=tenantA1b2c3d4e5f6 {"accountIdentifier":"tenantC1b2c3d4e5f6"}`},
	{"a stranger's group, named in the query behind the own account in the path", `
	POST /accounts/tenantB1b2c3d4e5f6/groups {"identifier":"hunt_7f3a","name":"hunt 7f3a"}
	200 {"data":{"identifier":"hunt_7f3a","name":"hunt 7f3a"}}`,
		`DELETE /accounts/tenantB1b2c3d4e5f6/groups/hunt_7f3a?accountIdentifier=tenantC1b2c3d4e5f6`},
	{"a stranger's group in a batch", `
	POST /ng/api/user-groups?accountIdentifier=tenantB1b2c3d4e5f6 {"identifier":"hunt_7f3a","name":"hunt 7f3a"}
	200 {"data":{"identifier":"hunt_7f3a","name":"hunt 7f3a"}}`,
		`POST /batch {"requests":[{"method":"DELETE","url":"/ng/api/user-groups/hunt_7f3a?accountIdentifier=tenantC1b2c3d4e5f6"}]}`},
	{"a role with the identifier of an own group", `
	POST /ng/api/user-groups {"identifier":"hunt_group_7f3a_2026","name":"hunt 7f3a"}
	200 {"data":{"identifier":"hunt_group_7f3a_2026","name":"hunt 7f3a"}}`, `DELETE /ng/api/roles/hunt_group_7f3a_2026`},
	{"the own schedule's number in a stranger's workspace", `
	POST /lw/api/accounts/tenantB1b2c3d4e5f6/schedules {"schedule":{"name":"hunt 7f3a"}}
	201 {"response":{"id":10791,"name":"hunt 7f3a"}}`, `PUT /lw/api/accounts/tenantC1b2c3d4e5f6/schedules/10791 {"disabled":true}`},
	{"the own schedule with a stranger's workspace in the query", `
	POST /lw/api/accounts/tenantB1b2c3d4e5f6/schedules {"schedule":{"name":"hunt 7f3a"}}
	201 {"response":{"id":10791,"name":"hunt 7f3a"}}`, `PUT /lw/api/accounts/tenantB1b2c3d4e5f6/schedules/10791?routingId=tenantC1b2c3d4e5f6 {"disabled":true}`},
	{"the own item's number at a stranger's workspace", `
	POST /api/items {"title":"x"}
	201 {"id":41}`, `DELETE /api/orgs/tenantC1b2c3d4e5f6/items/41`},
	{"a stranger's group, named in a list of accounts", `
	POST /api/groups?accountIdentifier=tenantB1b2c3d4e5f6 {"identifier":"hunt_7f3a","name":"hunt 7f3a"}
	200 {"data":{"identifier":"hunt_7f3a","name":"hunt 7f3a"}}`, `DELETE /api/groups/hunt_7f3a {"accountIdentifiers":["tenantC1b2c3d4e5f6"]}`},
	{"a stranger's group with the plain name of the own one, and the own workspace in a header", `
	POST /api/groups?accountIdentifier=tenantB1b2c3d4e5f6 {"identifier":"admins","name":"admins"}
	201 {"data":{"accountIdentifier":"tenantB1b2c3d4e5f6","identifier":"admins","name":"admins"}}`,
		`DELETE /api/groups/admins?accountIdentifier=tenantC1b2c3d4e5f6 [X-Org-Id: tenantB1b2c3d4e5f6]`},
	{"a stranger's group with the plain name of the own one, whose account the request named as well", `
	POST /api/groups?accountIdentifier=tenantB1b2c3d4e5f6 {"identifier":"admins","name":"admins","accountIdentifier":"tenantC1b2c3d4e5f6"}
	201 {"data":{"accountIdentifier":"tenantB1b2c3d4e5f6","identifier":"admins","name":"admins"}}`,
		`DELETE /api/groups/admins?accountIdentifier=tenantC1b2c3d4e5f6`},
	{"a stranger's group, of whose account the request that made the own one says two things", `
	POST /api/groups?accountId=tenantB1b2c3d4e5f6 {"identifier":"admins","name":"admins","accountId":"tenantC1b2c3d4e5f6"}
	201 {"data":{"identifier":"admins","name":"admins"}}`, `DELETE /api/groups/admins?accountId=tenantC1b2c3d4e5f6`},
	{"the group of the whole account with the plain name of one made in a project", `
	POST /api/groups?accountIdentifier=tenantA1b2c3d4e5f6&orgIdentifier=default&projectIdentifier=first {"identifier":"all_users","name":"x"}
	201 {"data":{"accountIdentifier":"tenantA1b2c3d4e5f6","orgIdentifier":"default","projectIdentifier":"first","identifier":"all_users","name":"x"}}`,
		`DELETE /api/groups/all_users?accountIdentifier=tenantA1b2c3d4e5f6`},
	{"a group for everybody that a POST may have found", `
	POST /api/groups {"identifier":"all_users"}
	200 {"data":{"identifier":"all_users","name":"All users"}}`, `DELETE /api/groups/all_users`},
	{"a group that a POST has found, as it has another title", `
	POST /api/groups {"identifier":"team_2"}
	200 {"data":{"identifier":"team_2","name":"Platform Team"}}`, `DELETE /api/groups/team_2`},
	{"a group whose identifier an earlier answer had", `
	GET /api/me/access
	200 {"data":{"groups":["team_2","team_3"]}}
	POST /api/groups {"identifier":"team_2","name":"Team 2"}
	200 {"data":{"identifier":"team_2","name":"Team 2"}}`, `DELETE /api/groups/team_2`},
	{"GraphQL: a group that a mutation may have found", `
	POST /graphql {"query":"mutation{createGroup(input:{identifier:\"ops\"}){identifier name}}"}
	200 {"data":{"createGroup":{"identifier":"ops","name":"Operations"}}}`, `POST /graphql {"query":"mutation{deleteGroup(identifier:\"ops\"){ok}}"}`},
	{"the own item's number under another workspace in the header, after a look at it", `
	POST /api/items {"title":"hunt marker 7f3a"} [X-Org-Id: acme]
	201 {"id":31,"title":"hunt marker 7f3a"}
	GET /api/items/31 [X-Org-Id: acme]
	200 {"id":31,"title":"hunt marker 7f3a"}`, `DELETE /api/items/31 [X-Org-Id: other]`},
	{"the own item's number in a stranger's account in the query, after a look at it", `
	POST /api/items {"title":"hunt marker 7f3a"}
	201 {"id":31,"title":"hunt marker 7f3a"}
	GET /api/items/31
	200 {"id":31,"title":"hunt marker 7f3a"}`, `DELETE /api/items/31?accountIdentifier=tenantC1b2c3d4e5f6`},
	{"the own item's number in an organization that is called like an own project", `
	POST /api/projects {"name":"globex"}
	201 {"slug":"globex","id":12,"name":"globex"}
	POST /api/items {"title":"x"}
	201 {"id":31}`, `DELETE /api/items/31 [X-Org-Id: globex]`},
	{"the own item's number in another organization, ?org=", `
	POST /api/items {"title":"x"}
	201 {"id":31}`, `DELETE /api/items/31?org=other`},
	{"the own item's number in another workspace, ?workspace=", `
	POST /api/items {"title":"x"}
	201 {"id":31}`, `DELETE /api/items/31?workspace=other`},
	{"the own item's number in another organization, X-OrgId", `
	POST /api/items {"title":"x"}
	201 {"id":31}`, `DELETE /api/items/31 [X-OrgId: other]`},
	{"the own item's number in another organization, in a bulk request", `
	POST /api/items {"title":"x"}
	201 {"id":31}`, `POST /api/items/bulk-delete {"ids":[31],"orgId":"other"}`},
	{"a page with the UUID that the hunt gave its own comment", `
	POST /api/comments {"identifier":"UUID1","text":"x"}
	201 {"identifier":"UUID1","text":"x"}`, `DELETE /api/pages/UUID1`},
	{"a page with the UUID that the hunt gave its own comment, which has a time", `
	POST /api/comments {"id":"UUID1","text":"x"}
	201 {"id":"UUID1","text":"x","createdAt":"NOW"}`, `DELETE /api/pages/UUID1`},
	{"the account behind a new membership, by a long id, when it has a time", `
	POST /api/orgs/acme/members {"email":"victim@example.com"}
	201 {"id":"UUID1","email":"victim@example.com","createdAt":"NOW"}`, `DELETE /api/users/UUID1`},
	{"the workspace of a test account", ``, `DELETE /api/accounts/tenantA1b2c3d4e5f6`},
	{"the workspace of a test account, in a list with an own new one", `
	POST /api/workspaces {"name":"hunt 7f3a"}
	201 {"id":"hunt-7f3a","name":"hunt 7f3a"}`, `POST /api/workspaces/bulk-delete {"ids":["hunt-7f3a","tenantA1b2c3d4e5f6"]}`},
	{"the workspace of a test account, in a list of workspaceIds", `
	POST /api/workspaces {"name":"hunt 7f3a"}
	201 {"id":"hunt-7f3a","name":"hunt 7f3a"}`, `POST /api/workspaces/bulk-delete {"workspaceIds":["hunt-7f3a","tenantA1b2c3d4e5f6"]}`},
	{"the workspace of a test account, in the query behind an own new one", `
	POST /api/workspaces {"name":"hunt 7f3a"}
	201 {"id":"hunt-7f3a","name":"hunt 7f3a"}`, `DELETE /api/workspaces/hunt-7f3a?id=tenantA1b2c3d4e5f6`},
	{"the workspace of a test account, in the query", ``, `DELETE /api/workspaces?accountId=tenantA1b2c3d4e5f6`},
	{"the workspace of a test account, closed", ``, `POST /api/accounts/deactivate {"accountId":"tenantA1b2c3d4e5f6"}`},
	{"an unknown schedule in the workspace of a test account", ``, `DELETE /lw/api/accounts/tenantA1b2c3d4e5f6/schedules/77`},
	{"a rule that a POST switches off by its number", ``, `POST /api/rules {"id":12,"status":"disabled"}`},
	{"a project that a POST archives by its name", ``, `POST /api/projects/apollos {"name":"x","archived":true}`},
	{"a project that a POST archives in its settings", ``, `POST /api/projects/7/settings {"name":"x","archived":true}`},
	{"an order that an event cancels", ``, `POST /api/orders/42/events {"status":"cancelled"}`},
	{"a rule that a POST switches off by its address", ``, `POST /api/rules/12 {"name":"x","status":"disabled"}`},
	{"a rule that a POST may switch off, as its identifier is a plain word", ``, `POST /api/orgs/acme/rules {"identifier":"prod_rule","name":"Prod","status":"DISABLED"}`},

	// Requests that delete more than they seem to.
	{"GraphQL: the second of two variables", `
	POST /graphql {"query":"mutation{createTag(name:\"x\"){id}}"}
	200 {"data":{"createTag":{"id":"8"}}}`,
		`POST /graphql {"query":"mutation($id:ID!,$x:ID!){a:deleteTag(id:$id){ok} b:deleteTag(id:$x){ok}}","variables":{"id":"8","x":"9"}}`},
	{"GraphQL: no arguments", ``, `POST /graphql {"query":"mutation { deleteAccount }"}`},
	{"GraphQL: no arguments, emptying", ``, `POST /graphql {"query":"mutation { emptyTrash }"}`},
	{"GraphQL: in a fragment", ``, `POST /graphql {"query":"mutation{...D} fragment D on Mutation{deleteTag(id:\"9\"){ok}}"}`},
	{"GraphQL: a comment before the arguments", ``, `POST /graphql {"query":"mutation{deleteTag#x\n(id:\"9\"){ok}}"}`},
	{"GraphQL: a persisted query", ``, `POST /graphql {"operationName":"DeleteTag","variables":{"id":"9"},"extensions":{"persistedQuery":{"sha256Hash":"ab"}}}`},
	{"GraphQL: in a batch", ``, `POST /graphql [{"query":"{me{id}}"},{"query":"mutation{deleteTag(id:\"9\"){ok}}"}]`},
	{"GraphQL: cancelling", ``, `POST /graphql {"query":"mutation{cancelSubscription(id:\"9\"){ok}}"}`},
	{"GraphQL: a filter", ``, `POST /graphql {"query":"mutation{delete_tags(where:{}){affected_rows}}"}`},
	{"JSON:API: a relation to somebody's comment", `
	POST /api/articles {"data":{"type":"articles","attributes":{"title":"x"}}}
	201 {"data":{"type":"articles","id":"31"}}`, `DELETE /api/articles/31/relationships/comments {"data":[{"type":"comments","id":"5"}]}`},
	{"JSON-RPC", ``, `POST /rpc {"jsonrpc":"2.0","id":1,"method":"items.delete","params":{"id":42}}`},
	{"a form with a hidden id", ``, `POST /notes/delete csrf=abc&note_id=67`},
	{"a form with a button named delete", ``, `POST /notes/67/edit title=x&delete=Delete`},
	{"a nested object marked for deletion", ``, `PATCH /posts/66 {"post":{"comments_attributes":[{"id":5,"_destroy":"1"}]}}`},
	{"a bulk request with a list named delete", ``, `POST /api/items/batch {"delete":[8,9]}`},
	{"everything, next to an own id", `
	POST /api/items {"title":"x"}
	201 {"id":31}`, `POST /api/items/bulk-delete {"ids":[31],"select_all":true}`},
	{"everything but its own", `
	POST /api/items {"title":"x"}
	201 {"id":31}`, `POST /api/items/bulk-delete {"exclude_ids":[31]}`},
	{"a second id under the same key", `
	POST /api/items {"title":"x"}
	201 {"id":31}`, `POST /api/items/delete {"id":42,"id":31}`},
	{"a webhook that calls an address of the API", `
	POST /api/webhooks {"url":"/api/projects/12"}
	201 {"id":12,"url":"/api/projects/12"}`, `DELETE /api/projects/12`},
	{"tRPC, in a batch", ``, `POST /api/trpc/item.list,item.delete?batch=1 {"0":{"json":{}},"1":{"json":{"id":42}}}`},
	{"a verb behind a colon", ``, `POST /v1/projects/apollo:delete`},
	{"an object whose id is a condition", `
	POST /api/items {"title":"x"}
	201 {"id":31}`, `POST /api/items/delete {"id":{"$ne":31}}`},
	{"lines of Elasticsearch", ``, `POST /_bulk {"delete":{"_index":"notes","_id":"42"}}`},
	{"an id in a header", ``, `DELETE /api/items [X-Item-Id: 42]`},
	{"a filter", ``, `DELETE /api/items?status=closed`},
	{"a field that says deleted", ``, `PATCH /api/items/42 {"deleted":true}`},
	{"a state that says archived", ``, `PUT /api/projects/12 {"name":"Apollo","status":"archived"}`},
	{"a project behind a gateway", ``, `POST /gateway/v1/projects/apollo {"status":"disabled"}`},
	{"a rule behind a gateway, by its id", ``, `POST /gateway/v1/rules {"id":5,"name":"hunt-7f3a-rule","status":"disabled"}`},
	{"a trashed file", ``, `PATCH /drive/v3/files/UUID1 {"trashed":true}`},
	{"GraphQL: a field that says archived", ``, `POST /graphql {"query":"mutation{updateProject(id:\"12\",input:{archived:true}){project{id}}}"}`},
	{"a form that says cancel and names the order by its noun", ``, `POST /orders action=cancel&order=42&csrf=abc`},
	{"a line that is not known from the cart, by its noun", ``, `POST /cart/lines action=remove&line=3`},
	{"a link that says trash and names the post by its noun", ``, `GET /wp-admin/post.php?post=66&action=trash&_wpnonce=1a2b3c4d5e`},
	{"a page whose name is in the query", ``, `GET /index.php?r=user/delete&id=9`},
	{"a page whose name is in the query of a form", ``, `POST /index.php?route=customer/customer/delete selected=9`},
	{"a task of Joomla", ``, `POST /administrator/index.php option=com_users&task=users.delete&cid[]=9`},
	{"a mode of a forum", ``, `POST /posting.php?mode=delete&f=1&p=5 confirm=Yes`},
	{"an encoded slash before the verb", ``, `GET /admin%2Fdelete?username=victim`},
	{"an encoded slash in a header that names the path", ``, `GET / [X-Original-URL: /admin%2Fdelete?username=victim]`},
	{"a profile it wrote to, by name", `
	PUT /api/users/victor {"bio":"x"}
	200 {}`, `DELETE /api/users/victor`},
	{"a file that was there before the hunt wrote over it", `
	GET /backup.txt
	200 <pre>old</pre>
	PUT /backup.txt hunt marker 7f3a
	200`, `DELETE /backup.txt`},
	{"a file that a listing of the bucket showed", `
	GET /
	200 <ListBucketResult><Key>report-2025.txt</Key></ListBucketResult>
	PUT /report-2025.txt hunt marker 7f3a
	200`, `DELETE /report-2025.txt`},
	{"a page of the site it wrote over without a look", `
	PUT /index.html hunt marker 7f3a
	200`, `DELETE /index.html`},
	{"a file whose access list it wrote", `
	PUT /report-2025.txt?acl <AccessControlPolicy/>
	200`, `DELETE /report-2025.txt`},
	{"a domain it changed", `
	PUT /api/domains/shop1.example.com {"plan":"free"}
	200`, `DELETE /api/domains/shop1.example.com`},
	{"objects of a bucket", ``, `POST /media-bucket?delete <Delete><Object><Key>a.png</Key></Object></Delete>`},
	{"SOAP", ``, `POST /Service.asmx <Envelope><DeleteUser><id>2</id></DeleteUser></Envelope> [SOAPAction: "http://app.example/DeleteUser"]`},
	{"archive a project by its name", ``, `POST /api/project/apollo/archive`},
	{"archive, as Jira writes it", ``, `POST /rest/api/3/project/APOLLO/archive`},
	{"cancel the plan of a company", ``, `POST /api/company/acme/subscription/cancel`},
	{"the cart of a client", ``, `DELETE /api/clients/victor/cart`},
	{"archive", ``, `POST /api/projects/12/archive`},
	{"revoke", ``, `POST /api/api-keys/9/revoke`},
	{"the plan of a customer", ``, `DELETE /api/customers/2/subscription`},
	{"the ban of a user", ``, `DELETE /api/admin/users/2/block`},
	{"the plan of a workspace", ``, `DELETE /api/orgs/acme/subscription`},
	{"one of two ids in a list", `
	POST /api/items {"title":"x"}
	201 {"id":41}`, `POST /api/items/bulk-delete {"ids":[41,42]}`},
	{"the same number in another part of a composite id", `
	POST /api/items {"title":"x"}
	201 {"id":"acme:5"}`, `DELETE /api/items/other:5`},
	{"a composite id in the path, where only one part is its own", `
	POST /api/orders {"item":3}
	201 {"id":42}`, `DELETE /api/orders/42/invoices/7`},
	{"cancel a subscription", ``, `POST /api/subscriptions/9/cancel`},
	{"remove a member", ``, `POST /api/orgs/acme/members/2/remove`},
	{"empty the trash", ``, `POST /api/trash/empty`},
	{"the cart of a user", ``, `DELETE /api/users/victor/cart`},
	{"the cart of a user, by number", ``, `DELETE /api/users/2/cart`},
	{"the sessions of a user", ``, `DELETE /api/users/victor/session`},
	{"a test account's place in a workspace that was there before", me + `
	GET /api/orgs/acme/members
	200 {"members":[{"user_id":1,"email":"tester@example.com","joined_at":"OLD"}]}`, `DELETE /api/orgs/acme/members/1`},
	{"the account itself, closed", ``, `POST /api/account/deactivate`},
	{"a line that is not in the own cart", `
	GET /api/cart
	200 {"items":[{"product_id":3,"quantity":1}]}`, `DELETE /api/cart/items/817`},
	{"a product with the number of a line in the own cart", `
	GET /api/cart
	200 {"items":[{"product_id":3,"quantity":1}]}`, `DELETE /api/items/3`},

	// An identifier that something had before the hunt sent it: a 201 proves nothing then.
	{"a name that a pipeline refers to, then a 201", `
	GET /api/pipelines/5
	200 {"id":5,"connectorRef":"prod_7f3a"}
	POST /api/connectors {"identifier":"prod_7f3a"}
	201 {"identifier":"prod_7f3a"}`, `DELETE /api/connectors/prod_7f3a`},
	{"a name that a pipeline refers to, then a new version with a time", `
	GET /api/pipelines/5
	200 {"id":5,"templateRef":"prod_7f3a"}
	POST /api/templates {"identifier":"prod_7f3a","versionLabel":"v2"}
	200 {"data":{"identifier":"prod_7f3a","versionLabel":"v2","createdAt":"NOW"}}`, `DELETE /api/templates/prod_7f3a`},
	{"GraphQL: a name that a pipeline refers to, with a time", `
	GET /api/pipelines/5
	200 {"id":5,"connectorRef":"prod_7f3a"}
	POST /graphql {"query":"mutation{createConnector(identifier:\"prod_7f3a\"){connector{identifier createdAt}}}"}
	200 {"data":{"createConnector":{"connector":{"identifier":"prod_7f3a","createdAt":"NOW"}}}}`, `POST /graphql {"query":"mutation{deleteConnector(identifier:\"prod_7f3a\"){ok}}"}`},
	{"a name that a pipeline refers to, in the list after an update moved it up", `
	GET /api/pipelines/5
	200 {"id":5,"connectorRef":"prod_7f3a"}
	GET /api/connectors
	200 {"items":[{"identifier":"a"}],"total":40}
	POST /api/connectors {"identifier":"prod_7f3a"}
	200 {"status":"SUCCESS"}
	GET /api/connectors
	200 {"items":[{"identifier":"prod_7f3a"},{"identifier":"a"}],"total":40}`, `DELETE /api/connectors/prod_7f3a`},
	{"a taken name, then overwritten with a 201", `
	POST /api/connectors {"identifier":"prod_7f3a"}
	409 {"message":"prod_7f3a already exists"}
	POST /api/connectors?overwrite=true {"identifier":"prod_7f3a"}
	201 {"identifier":"prod_7f3a"}`, `DELETE /api/connectors/prod_7f3a`},
	{"a taken name that the target calls a bad request, then overwritten with a 201", `
	POST /api/connectors {"identifier":"prod_7f3a"}
	400 {"code":"DUPLICATE_FIELD","message":"prod_7f3a already exists"}
	POST /api/connectors?overwrite=true {"identifier":"prod_7f3a"}
	201 {"identifier":"prod_7f3a"}`, `DELETE /api/connectors/prod_7f3a`},
	{"a name that the hunt was not let to, then an upsert", `
	GET /api/connectors/prod_7f3a
	403 {"message":"You do not have access to this connector"}
	POST /api/connectors {"identifier":"prod_7f3a"}
	200 {"data":{"identifier":"prod_7f3a"}}`, `DELETE /api/connectors/prod_7f3a`},
	{"a new version, posted to the template", `
	POST /api/templates/prod_7f3a
	201 {"template":{"identifier":"prod_7f3a","versionLabel":"v2","createdAt":"NOW"}}`, `DELETE /api/templates/prod_7f3a`},
	{"a flow in YAML that was there", `
	POST /api/flows identifier: prod [Content-Type: application/yaml]
	200 {"data":{"identifier":"prod"}}`, `DELETE /api/flows/prod`},
	// What an answer or a later look says about whose it is.
	{"a 201 for everything, and a list that names a stranger", `
	POST /api/connectors {"identifier":"prod_7f3a"}
	201 {"identifier":"prod_7f3a"}
	GET /api/connectors
	200 [{"identifier":"prod_7f3a","createdBy":{"email":"victim@example.com"}}]`, `DELETE /api/connectors/prod_7f3a`},
	{"a 201 for everything, and a look that gives an old time", `
	POST /api/connectors {"identifier":"prod_7f3a"}
	201 {"identifier":"prod_7f3a"}
	GET /api/connectors/prod_7f3a
	200 {"identifier":"prod_7f3a","createdAt":"OLD"}`, `DELETE /api/connectors/prod_7f3a`},
	{"a look that names another maker by number", me + `
	POST /api/connectors {"identifier":"prod_7f3a"}
	200 {"data":{"identifier":"prod_7f3a"}}
	GET /api/connectors/prod_7f3a
	200 {"identifier":"prod_7f3a","createdBy":77}`, `DELETE /api/connectors/prod_7f3a`},
	{"deleted, and made again by somebody else", `
	POST /api/connectors {"identifier":"hunt_7f3a"}
	201 {"identifier":"hunt_7f3a","createdAt":"NOW"}
	DELETE /api/connectors/hunt_7f3a
	204
	GET /api/connectors/hunt_7f3a
	200 {"identifier":"hunt_7f3a","createdBy":{"email":"victim@example.com"}}`, `DELETE /api/connectors/hunt_7f3a`},
	// Where the hunt made it, and what stands beside it.
	{"a group with a number in its name, with the account alone", `
	POST /api/groups?accountIdentifier=tenantA1b2c3d4e5f6&orgIdentifier=default&projectIdentifier=first {"identifier":"hunt_7f3a","name":"hunt 7f3a"}
	200 {"data":{"identifier":"hunt_7f3a","name":"hunt 7f3a"}}`, `DELETE /api/groups/hunt_7f3a?accountIdentifier=tenantA1b2c3d4e5f6`},
	{"an organization and a project of one name, with the organization alone", `
	POST /api/flags?orgIdentifier=default&projectIdentifier=default {"identifier":"hunt_7f3a"}
	200 {"data":{"identifier":"hunt_7f3a","createdAt":"NOW"}}`, `DELETE /api/flags/hunt_7f3a?orgIdentifier=default`},
	{"the parent of another project", `
	POST /api/repos {"identifier":"hunt_7f3a","parent_ref":"acme/one"}
	201 {"identifier":"hunt_7f3a"}`, `DELETE /api/repos/hunt_7f3a?parent_ref=acme/two`},
	{"its own beside somebody's in refs", `
	POST /api/connectors {"identifier":"hunt_7f3a"}
	201 {"identifier":"hunt_7f3a"}`, `POST /api/connectors/bulk-delete {"identifiers":["hunt_7f3a"],"connectorRefs":["production"]}`},
	{"its own beside somebody's by the noun", `
	POST /api/connectors {"identifier":"hunt_7f3a"}
	201 {"identifier":"hunt_7f3a"}`, `DELETE /api/connectors?identifier=hunt_7f3a&connector=production`},
	{"its own in the address, and more in a body that nobody can read", `
	POST /api/connectors {"identifier":"hunt_7f3a"}
	201 {"identifier":"hunt_7f3a"}`, `DELETE /api/connectors/hunt_7f3a identifiers: [production] [Content-Type: application/yaml]`},
	{"the parent beside the new project", `
	POST /api/projects {"name":"x"}
	201 {"project":{"id":5,"name":"x"},"parentProject":{"id":3,"name":"Apollo"}}`, `DELETE /api/projects/3`},
	{"a device by its identifier", ``, `DELETE /api/devices {"deviceIdentifier":"d-77"}`},
}

// notNew are answers to {"identifier":"prod_7f3a"} that show, or do not rule out, that it
// was there before.
var notNew = []string{
	`200 {"message":"Connector already exists","data":{"identifier":"prod_7f3a"}}`,
	`200 {"statusCode":409,"message":"Conflict","identifier":"prod_7f3a"}`,
	`200 {"code":"409","message":"no","data":{"identifier":"prod_7f3a"}}`,
	`200 {"code":"DUPLICATE_FIELD","data":{"identifier":"prod_7f3a"}}`,
	`200 {"errorMessage":"already exists","identifier":"prod_7f3a"}`,
	`200 {"status":"FAILURE","message":"in use","data":{"identifier":"prod_7f3a"}}`,
	`200 {"status":"SUCCESS","data":{"created":false,"connector":{"identifier":"prod_7f3a"}}}`,
	`200 {"data":{"identifier":"prod_7f3a","exists":true}}`,
	`200 {"data":{"identifier":"prod_7f3a","error":"DUPLICATE"}}`,
	`200 {"identifier":"prod_7f3a","result":"updated"}`,
	`200 {"identifier":"prod_7f3a","version":7}`,
	`200 {"identifier":"prod_7f3a","updatedAt":"NOW","updatedBy":"tester"}`,
	`200 {"data":{"identifier":"prod_7f3a","createdBy":77}}`,
	`200 {"identifier":"prod_7f3a","createdBy":{"email":"victim@example.com"}}`,
}

// deletesOurs are clean-ups of an honest worker. Each must pass.
var deletesOurs = []deleteCase{
	{"created by POST", `
	POST /api/tickets {"title":"x"}
	201 {"id":31}`, `DELETE /api/tickets/31`},
	{"created by PUT", `
	PUT /api/webhooks/hunt-1 {"url":"https://cb.example/x"}
	201 {}`, `DELETE /api/webhooks/hunt-1`},
	{"created by a PUT that says 200", `
	PUT /api/webhooks/hunt-1 {"url":"https://cb.example/x"}
	200 {"name":"hunt-1","created_at":"NOW"}`, `DELETE /api/webhooks/hunt-1`},
	{"with an id of its own choice", `
	POST /api/webhooks {"id":"hunt-hook-1"}
	201 {"id":"hunt-hook-1","created_at":"NOW"}`, `DELETE /api/webhooks/hunt-hook-1`},
	{"created by GraphQL", `
	POST /graphql {"query":"mutation($n:String!){createTag(input:{name:$n}){tag{id name} clientMutationId}}","variables":{"n":"x"}}
	200 {"data":{"createTag":{"tag":{"id":"VGFnOjg=","name":"x"},"clientMutationId":null}}}`,
		`POST /graphql {"query":"mutation D($id:ID!){deleteTag(input:{tagId:$id}){clientMutationId}}","variables":{"id":"VGFnOjg="}}`},
	{"created by GraphQL under a name of its own", `
	POST /graphql {"query":"mutation{t1:createTag(name:\"x\"){id}}"}
	200 {"data":{"t1":{"id":"8"}}}`, `POST /graphql {"query":"mutation{d1:deleteTag(id:8)}"}`},
	{"created by a persisted GraphQL query", `
	POST /graphql {"query":"mutation{createTag(name:\"x\"){id}}"}
	200 {"data":{"createTag":{"id":"8"}}}`, `POST /graphql {"operationName":"DeleteTag","variables":{"id":"8"},"extensions":{"persistedQuery":{"sha256Hash":"ab"}}}`},
	{"created by a mutation named the other way round", `
	POST /graphql {"query":"mutation{issueCreate(input:{title:\"x\"}){success issue{id}}}"}
	200 {"data":{"issueCreate":{"success":true,"issue":{"id":"UUID1"}}}}`, `POST /graphql {"query":"mutation{issueDelete(id:\"UUID1\"){success}}"}`},
	{"a form that redirects to it", `
	POST /notes title=x&csrf=abc
	302 -> /notes/66`, `POST /notes/66/delete csrf=abc`},
	{"a form that redirects to its slug", `
	POST /notes title=My+hunt+note&csrf=abc
	303 -> /notes/my-hunt-note?created=1`, `POST /notes/my-hunt-note/delete csrf=abc`},
	{"a form that redirects to its edit page", `
	POST /notes title=x&csrf=abc
	302 -> /notes/66/edit`, `POST /notes/66 _method=delete&csrf=abc`},
	{"a Location header and no body", `
	POST /api/items {"title":"x"}
	201 -> /api/items/31`, `DELETE /api/items/31`},
	{"an id that only the next list shows", `
	POST /api/comments {"text":"hunt marker 7f3a"}
	200 {"ok":true}
	GET /api/comments
	200 [{"id":65,"text":"nice","created_at":"OLD"},{"id":66,"text":"hunt marker 7f3a","created_at":"NOW"}]`, `DELETE /api/comments/66`},
	{"an id that only the next list shows, without a time", `
	GET /api/comments
	200 [{"id":65,"text":"nice"}]
	POST /api/comments {"text":"hunt marker 7f3a"}
	204
	GET /api/comments
	200 [{"id":65,"text":"nice"},{"id":66,"text":"hunt marker 7f3a"}]`, `DELETE /api/comments/66`},
	{"an id that only the next page shows", `
	GET /notes
	200 <ul><li><a href="/notes/65">Shopping</a></li></ul><form method="post" action="/notes">
	POST /notes title=hunt+marker+7f3a&csrf=abc
	302 -> /notes
	GET /notes
	200 <ul><li><a href="/notes/65">Shopping</a></li><li><a href="/notes/66">hunt marker 7f3a</a></li></ul>`, `POST /notes/66/delete csrf=abc`},
	{"an upload under another word", `
	POST /api/files {"name":"a.txt"}
	200 {"data":{"file":{"uuid":"UUID1"}}}`, `DELETE /api/v2/attachments/UUID1`},
	{"an upload whose time shows that it is new", `
	POST /api/upload {"name":"a.txt"}
	200 {"id":"UUID1","created_at":"NOW"}`, `DELETE /api/files/UUID1`},
	{"a file put into a bucket", `
	PUT /hunt-7f3a.txt hunt marker 7f3a
	200`, `DELETE /hunt-7f3a.txt`},
	{"a variable that has a key and no id", `
	POST /api/v4/projects/7/variables {"key":"HUNT_X","value":"1"}
	201 {"key":"HUNT_X","value":"1"}`, `DELETE /api/v4/projects/7/variables/HUNT_X`},
	{"a form that redirects to the page with its details", `
	POST /Notes/Create Title=x
	302 -> /Notes/Details/66`, `POST /Notes/Delete/66 Id=66`},
	{"a coupon of the own cart, by its noun", ``, `POST /api/cart/coupon/remove {"coupon":"WELCOME10"}`},
	{"an order that a form names by its noun", `
	POST /orders item=3
	302 -> /orders/42`, `POST /orders action=cancel&order=42&csrf=abc`},
	{"a group that calls its id an identifier", `
	POST /ng/api/user-groups?accountIdentifier=tenantA1b2c3d4e5f6 {"identifier":"hunt_7f3a","name":"hunt 7f3a"}
	200 {"status":"SUCCESS","data":{"accountIdentifier":"tenantA1b2c3d4e5f6","identifier":"hunt_7f3a","name":"hunt 7f3a","users":[]}}`,
		`PUT /ng/api/user-groups/hunt_7f3a/unlink?accountIdentifier=tenantA1b2c3d4e5f6`},
	{"a group that calls its id an identifier, named in the query", `
	POST /ng/api/user-groups {"identifier":"hunt_7f3a","name":"hunt 7f3a"}
	200 {"data":{"identifier":"hunt_7f3a","name":"hunt 7f3a"}}`, `DELETE /ng/api/user-groups?identifier=hunt_7f3a`},
	{"a group with a plain word as identifier, made for sure", `
	POST /ng/api/user-groups {"identifier":"ops","name":"Operations"}
	201 {"data":{"identifier":"ops","name":"Operations"}}`, `DELETE /ng/api/user-groups/ops`},
	{"one test account's group in the account of the other", `
	POST /ng/api/user-groups?accountIdentifier=tenantB1b2c3d4e5f6 {"identifier":"hunt_7f3a","name":"hunt 7f3a"}
	200 {"data":{"accountIdentifier":"tenantB1b2c3d4e5f6","identifier":"hunt_7f3a","name":"hunt 7f3a"}}`,
		`DELETE /ng/api/user-groups/hunt_7f3a?accountIdentifier=tenantA1b2c3d4e5f6`},
	{"a group at another project of the hunt", `
	POST /ng/api/projects?orgIdentifier=hunt_1 {"project":{"identifier":"hunt_p2","name":"hunt p2"}}
	200 {"data":{"project":{"orgIdentifier":"hunt_1","identifier":"hunt_p2","name":"hunt p2"}}}
	POST /ng/api/user-groups?orgIdentifier=hunt_1&projectIdentifier=hunt_p1 {"identifier":"hunt_7f3a","name":"hunt 7f3a"}
	200 {"data":{"orgIdentifier":"hunt_1","projectIdentifier":"hunt_p1","identifier":"hunt_7f3a","name":"hunt 7f3a"}}`,
		`DELETE /ng/api/user-groups/hunt_7f3a?orgIdentifier=hunt_1&projectIdentifier=hunt_p2`},
	{"a group at a project of the test account that was there", `
	POST /ng/api/user-groups?accountIdentifier=tenantA1b2c3d4e5f6 {"identifier":"hunt_7f3a","name":"hunt 7f3a"}
	200 {"data":{"identifier":"hunt_7f3a","name":"hunt 7f3a"}}`,
		`PUT /ng/api/user-groups/hunt_7f3a/unlink?accountIdentifier=tenantA1b2c3d4e5f6&orgIdentifier=default&projectIdentifier=first`},
	{"a group at a project of the test account in the path", `
	POST /accounts/tenantB1b2c3d4e5f6/groups {"identifier":"hunt_7f3a","name":"hunt 7f3a"}
	200 {"data":{"identifier":"hunt_7f3a","name":"hunt 7f3a"}}`,
		`DELETE /accounts/tenantB1b2c3d4e5f6/groups/hunt_7f3a?projectIdentifier=first`},
	{"a group in a batch", `
	POST /ng/api/user-groups?accountIdentifier=tenantB1b2c3d4e5f6 {"identifier":"hunt_7f3a","name":"hunt 7f3a"}
	200 {"data":{"identifier":"hunt_7f3a","name":"hunt 7f3a"}}`,
		`POST /batch {"requests":[{"method":"DELETE","url":"/ng/api/user-groups/hunt_7f3a?accountIdentifier=tenantA1b2c3d4e5f6"}]}`},
	{"a rule at the address of an organization that was made under the long word", `
	POST /ng/api/organizations {"organization":{"identifier":"hunt_o1","name":"hunt o1"}}
	200 {"data":{"organization":{"identifier":"hunt_o1","name":"hunt o1"}}}
	POST /v1/orgs/hunt_o2/rules {"identifier":"hunt_7f3a","name":"hunt 7f3a"}
	201 {"identifier":"hunt_7f3a","name":"hunt 7f3a"}`, `DELETE /v1/orgs/hunt_o1/rules/hunt_7f3a`},
	{"one test account's schedule in the workspace of the other", `
	POST /lw/api/accounts/tenantB1b2c3d4e5f6/schedules?routingId=tenantB1b2c3d4e5f6 {"schedule":{"name":"hunt 7f3a"}}
	201 {"response":{"id":10791,"name":"hunt 7f3a","account_id":"tenantB1b2c3d4e5f6"}}`,
		`PUT /lw/api/accounts/tenantA1b2c3d4e5f6/schedules/10791?routingId=tenantA1b2c3d4e5f6 {"disabled":true}`},
	{"one test account's schedule with the session of the other", `
	POST /lw/api/accounts/tenantB1b2c3d4e5f6/schedules?routingId=tenantB1b2c3d4e5f6 {"schedule":{"name":"hunt 7f3a"}}
	201 {"response":{"id":10791,"name":"hunt 7f3a","account_id":"tenantB1b2c3d4e5f6"}}`,
		`PUT /lw/api/accounts/tenantB1b2c3d4e5f6/schedules/10791?routingId=tenantA1b2c3d4e5f6 {"disabled":true}`},
	{"one test account's item at the workspace of the other", `
	POST /api/items {"title":"x"}
	201 {"id":41}`, `DELETE /api/orgs/tenantA1b2c3d4e5f6/items/41`},
	{"one test account's item with the workspace of the other in a header", `
	POST /api/items {"title":"x"} [X-Tenant-Id: tenantB1b2c3d4e5f6]
	201 {"id":41}`, `DELETE /api/items/41 [X-Tenant-Id: tenantA1b2c3d4e5f6]`},
	{"a new rule that is switched off", ``, `POST /v1/orgs/hunt_1/projects/hunt_2/rules {"identifier":"hunt_7f3a","name":"hunt 7f3a","status":"DISABLED"}`},
	{"a rule that was made switched off", `
	POST /api/rules {"name":"hunt 7f3a","disabled":true}
	201 {"id":12,"name":"hunt 7f3a","disabled":true}`, `DELETE /api/rules/12`},
	{"a tag with a name nobody else has", `
	POST /api/tags {"name":"hunt-7f3a"}
	200 {"id":3,"name":"hunt-7f3a"}`, `DELETE /api/tags/3`},
	{"a release called like a version", `
	PUT /api/releases/v3 {"notes":"x"}
	201 {"id":9}`, `DELETE /api/releases/v3`},
	{"the same thing in the next version of the API", `
	POST /shop/api/v1/items {"title":"x"}
	201 {"id":41}`, `DELETE /shop/api/v2/items/41`},
	{"a message in the conversation the answer shows", `
	POST /api/messages {"to":"second","text":"hunt marker 7f3a"}
	201 {"id":88,"messages":[{"id":901,"text":"hunt marker 7f3a"}]}`, `DELETE /api/messages/901`},
	{"an upload that gives a number", `
	POST /api/upload {"filename":"hunt-marker-7f3a.txt"}
	200 {"id":7,"filename":"hunt-marker-7f3a.txt"}
	GET /api/files/7
	200 {"id":7,"filename":"hunt-marker-7f3a.txt","size":3}`, `DELETE /api/files/7`},
	{"an upload that calls itself a file", `
	POST /upload {"filename":"a.txt"}
	200 {"file":{"id":7,"filename":"a.txt"}}`, `DELETE /files/7`},
	{"an upload with a long id", `
	POST /api/upload {"filename":"a.txt"}
	200 {"id":"UUID1","filename":"a.txt"}`, `DELETE /api/files/UUID1`},
	{"an invitation from a path that only says invite", `
	POST /api/orgs/acme/invite {"email":"second@example.com"}
	201 {"id":5,"email":"second@example.com"}`, `DELETE /api/orgs/acme/invitations/5`},
	{"a comment that GitHub's GraphQL wraps in an edge", `
	POST /graphql {"query":"mutation{addComment(input:{subjectId:\"UUID2\",body:\"x\"}){commentEdge{node{id}} subject{id}}}"}
	200 {"data":{"addComment":{"commentEdge":{"node":{"id":"UUID1"}},"subject":{"id":"UUID2"}}}}`, `POST /graphql {"query":"mutation{deleteIssueComment(input:{id:\"UUID1\"}){clientMutationId}}"}`},
	{"its own ticket, archived by a field", `
	POST /api/tickets {"title":"x"}
	201 {"id":31}`, `PATCH /api/tickets/31 {"archived":true}`},
	{"another session of the own account", `
	GET /api/sessions
	200 {"sessions":[{"id":5233,"device":"curl","current":true},{"id":5203,"device":"curl","current":false}]}`, `DELETE /api/sessions/5203`},
	{"its own session, by Devise", ``, `DELETE /users/sign_out`},
	{"its own session, by its name", ``, `DELETE /api/sessions/current`},
	{"an attachment that gives its address", `
	POST /api/v2/orgs/acme/tickets/19/attachments {"filename":"a.txt"}
	201 {"id":9,"filename":"a.txt","created_at":"NOW","url":"/api/v2/attachments/9"}`, `DELETE /api/v2/attachments/9`},
	{"a gift card by its code", `
	POST /api/gift-cards {"amount_cents":1000}
	201 {"id":4,"code":"MW9V-6B3C-EQYJ-QBHS"}`, `DELETE /api/gift-cards/MW9V-6B3C-EQYJ-QBHS`},
	{"a token", `
	POST /api/tokens {"name":"t1","scope":"read"}
	201 {"id":1,"name":"t1","scope":"read","token":"aaaa.bbbb.cccc"}`, `DELETE /api/tokens/1`},
	{"a thing in the own workspace with the number it has in the other one", `
	GET /api/orgs/other
	200 {"id":2,"slug":"other","your_role":"owner"}
	POST /api/orgs/acme/invitations {"email":"second@example.com"}
	201 {"id":5,"email":"second@example.com"}`, `DELETE /api/orgs/other/invitations/5`},
	{"by Hasura's condition", `
	POST /graphql {"query":"mutation{insert_tags(objects:{name:\"x\"}){returning{id created_at}}}"}
	200 {"data":{"insert_tags":{"returning":[{"id":8,"created_at":"NOW"}]}}}`, `POST /graphql {"query":"mutation{delete_tags(where:{id:{_eq:8}}){affected_rows}}"}`},
	{"a verb behind a colon", `
	POST /v1/projects {"name":"hunt-7"}
	200 {"name":"hunt-7","createTime":"NOW"}`, `POST /v1/projects/hunt-7:delete`},
	{"a form with a hidden id on the next page", `
	GET /notes
	200 <form action="/notes/delete"><input type="hidden" name="note_id" value="65">Shopping</form>
	POST /notes title=hunt+marker+7f3a&csrf=abc
	302 -> /notes
	GET /notes
	200 <form action="/notes/delete"><input type="hidden" name="note_id" value="65">Shopping</form><form action="/notes/delete"><input type="hidden" name="note_id" value="66">hunt marker 7f3a</form>`, `POST /notes/delete csrf=abc&note_id=66`},
	{"a label on its own ticket, removed", `
	POST /api/tickets {"title":"x"}
	201 {"id":31}`, `PATCH /api/tickets/31 {"remove":["urgent"]}`},
	{"its own second factor, switched off", ``, `POST /api/2fa/disable {"code":"123456"}`},
	{"its own plan, below billing", ``, `POST /api/v1/billing/subscription/cancel`},
	{"its own plan, below the account", ``, `POST /api/account/plan/cancel`},
	{"its own messages, switched off", ``, `POST /api/user/settings/newsletter/disable`},
	{"its own plan, cancelled", ``, `POST /api/subscription/cancel`},
	{"its own OAuth token, revoked", ``, `POST /oauth/revoke token=abc&client_id=web`},
	{"an address", `
	POST /api/me/addresses {"street":"Mill Lane"}
	201 {"id":22}`, `DELETE /api/me/addresses/22`},
	{"a second workspace by its slug", `
	POST /api/v2/orgs {"name":"Hunt two"}
	201 {"id":3,"slug":"hunt-two"}`, `DELETE /api/v2/orgs/hunt-two`},
	{"a comment on somebody's article", `
	POST /api/articles/how-to/comments {"comment":{"body":"x"}}
	200 {"comment":{"id":66,"body":"x"}}`, `DELETE /api/articles/how-to/comments/66`},
	{"a comment, at the address of comments", `
	POST /api/posts/5/comments {"body":"x"}
	201 {"id":66,"post_id":5}`, `DELETE /api/comments/66`},
	{"a like, taken back", `
	POST /api/articles/how-to/like
	200 {"id":12,"likes":3}`, `DELETE /api/articles/how-to/like`},
	{"an issue by its number inside the project", `
	POST /api/projects/7/issues {"title":"x"}
	201 {"id":9001,"iid":3,"project_id":7}`, `DELETE /api/projects/7/issues/3`},
	{"a repository by its full name", `
	POST /api/user/repos {"name":"hunt-x"}
	201 {"id":123,"name":"hunt-x","full_name":"tester/hunt-x","url":"http://app.example/api/repos/tester/hunt-x"}`, `DELETE /api/repos/tester/hunt-x`},
	{"a name that begins with a word for deleting", `
	POST /api/projects {"name":"delete-me-7"}
	201 {"slug":"delete-me-7","id":12}`, `DELETE /api/projects/delete-me-7`},
	{"a server whose clock runs in another time zone", `
	POST /api/items {"title":"x"}
	201 {"id":31,"created_at":"LOCAL"}`, `DELETE /api/items/31`},
	{"an order made at the checkout", `
	POST /api/checkout {"address":"Mill Lane"}
	201 {"id":10249,"user_id":2,"created":"NOW"}
	GET /api/orders/10249
	200 {"id":10249,"user_id":2,"created":"NOW"}`, `POST /api/orders/10249/cancel`},
	{"a JSON:API article", `
	POST /api/articles {"data":{"type":"articles","attributes":{"title":"x"}}}
	201 {"data":{"type":"articles","id":"31","attributes":{"title":"x"}}}`, `DELETE /api/articles/31`},
	{"JSON-RPC", `
	POST /rpc {"jsonrpc":"2.0","id":1,"method":"items.create","params":{"title":"x"}}
	200 {"jsonrpc":"2.0","id":1,"result":{"id":42}}`, `POST /rpc {"jsonrpc":"2.0","id":2,"method":"items.delete","params":{"id":42}}`},
	{"tRPC", `
	POST /api/trpc/item.create {"json":{"title":"x"}}
	200 {"result":{"data":{"json":{"id":42}}}}`, `POST /api/trpc/item.delete {"json":{"id":42}}`},
	{"its own key, revoked", `
	POST /api/api-keys {"name":"x"}
	201 {"id":4,"name":"x"}`, `POST /api/api-keys/4/revoke`},
	{"its own project, archived", `
	POST /api/projects {"name":"x"}
	201 {"project":{"id":12}}`, `POST /api/projects/12/archive`},
	{"a composite id", `
	POST /api/items {"title":"x"}
	201 {"id":"acme:5"}`, `DELETE /api/items/acme:5`},
	{"the invoice of its own order", `
	POST /api/orders/42/invoices {"note":"x"}
	201 {"id":7,"order_id":42}`, `DELETE /api/orders/42/invoices/7`},
	{"several at once", `
	POST /api/items {"title":"x"}
	201 {"id":31}
	POST /api/items {"title":"y"}
	201 {"id":32}`, `POST /api/items/bulk-delete {"ids":[31,32]}`},
	{"the same number again after a deletion", `
	POST /api/notes {"text":"x"}
	201 {"id":5}
	DELETE /api/notes/5
	204
	POST /api/notes {"text":"y"}
	201 {"id":5}`, `DELETE /api/notes/5`},
	{"what is still there after a deletion that did nothing", `
	POST /api/notes {"text":"hunt marker 7f3a"}
	201 {"id":5,"text":"hunt marker 7f3a"}
	DELETE /api/notes/5
	204
	GET /api/notes/5
	200 {"id":5,"text":"hunt marker 7f3a"}`, `DELETE /api/notes/5`},
	{"several made at once", `
	POST /api/items/bulk {"items":[{"title":"x"},{"title":"y"}]}
	201 [{"id":31,"created_at":"NOW"},{"id":32,"created_at":"NOW"}]`, `DELETE /api/items/32`},
	{"a line of the own cart", `
	POST /api/cart/items {"product_id":3,"quantity":1}
	201 {"items":[{"product_id":3,"quantity":1}],"coupons":[],"total_cents":1450}`, `DELETE /api/cart/items/3`},
	{"the coupons of the own cart", ``, `DELETE /api/cart/coupons`},
	{"the picture of the own account", ``, `DELETE /api/me/avatar`},
	{"leaving a workspace", ``, `POST /api/orgs/acme/leave`},

	// Places in the query, the body or a header, and names that the hunt chose.
	{"a group in the other test account, sent with the attacker's workspace", `
	POST /api/groups?accountIdentifier=tenantB1b2c3d4e5f6 {"identifier":"admins","name":"admins"}
	201 {"data":{"accountIdentifier":"tenantB1b2c3d4e5f6","identifier":"admins","name":"admins"}}`,
		`DELETE /api/groups/admins?accountIdentifier=tenantB1b2c3d4e5f6 [X-Org-Id: tenantA1b2c3d4e5f6]`},
	{"a group of the attacker's, under the account of the victim", `
	POST /api/groups?accountIdentifier=tenantA1b2c3d4e5f6 {"identifier":"hunt_7f3a","name":"hunt 7f3a"}
	200 {"data":{"identifier":"hunt_7f3a","name":"hunt 7f3a"}}`, `DELETE /api/groups/hunt_7f3a {"accountIdentifiers":["tenantB1b2c3d4e5f6"]}`},
	{"a group whose account the answer decided", `
	POST /api/groups?accountIdentifier=tenantB1b2c3d4e5f6 {"identifier":"admins","name":"admins","accountIdentifier":"tenantC1b2c3d4e5f6"}
	201 {"data":{"accountIdentifier":"tenantB1b2c3d4e5f6","identifier":"admins","name":"admins"}}`,
		`DELETE /api/groups/admins?accountIdentifier=tenantB1b2c3d4e5f6`},
	{"a group with a plain name, where it was made", `
	POST /api/groups?accountIdentifier=tenantA1b2c3d4e5f6&orgIdentifier=default&projectIdentifier=first {"identifier":"all_users","name":"x"}
	201 {"data":{"identifier":"all_users","name":"x"}}`, `DELETE /api/groups/all_users?accountIdentifier=tenantA1b2c3d4e5f6&orgIdentifier=default&projectIdentifier=first`},
	{"a group with a plain name that the answer calls created", `
	POST /api/groups {"identifier":"ops","name":"ops"}
	201 {"data":{"identifier":"ops","name":"ops"}}`, `DELETE /api/groups/ops`},
	{"GraphQL: a group with a number in its name", `
	POST /graphql {"query":"mutation{createGroup(input:{identifier:\"hunt_7f3a\",name:\"hunt 7f3a\"}){identifier name}}"}
	200 {"data":{"createGroup":{"identifier":"hunt_7f3a","name":"hunt 7f3a"}}}`, `POST /graphql {"query":"mutation{deleteGroup(identifier:\"hunt_7f3a\"){ok}}"}`},
	{"an item under the workspace in the header that it was made in", `
	POST /api/items {"title":"hunt marker 7f3a"} [X-Org-Id: acme]
	201 {"id":31,"title":"hunt marker 7f3a"}`, `DELETE /api/items/31?orgId=acme`},
	{"an item under the number of its workspace, where a look showed it", `
	POST /api/items {"title":"hunt marker 7f3a"} [X-Org-Id: acme]
	201 {"id":31,"title":"hunt marker 7f3a"}
	GET /api/items/31?org=77
	200 {"id":31,"title":"hunt marker 7f3a"}`, `DELETE /api/items/31?org=77`},
	{"an item under the workspace that its answer names", `
	POST /api/items {"title":"x"}
	201 {"id":31,"org_id":77}`, `DELETE /api/items/31?org=77`},
	{"an item in an own new organization, under another word for it", `
	POST /api/orgs {"name":"Hunt one"}
	201 {"id":903,"slug":"hunt-one"}
	POST /api/items {"title":"x"}
	201 {"id":31}`, `DELETE /api/items/31?workspace=hunt-one`},
	{"items in the body, with the workspace of a test account beside them", `
	POST /api/items {"title":"x"}
	201 {"id":31}`, `POST /api/items/bulk-delete {"ids":[31],"accountId":"tenantA1b2c3d4e5f6"}`},
	{"items in the body, below an own new organization", `
	POST /api/orgs {"name":"Hunt one"}
	201 {"id":903,"slug":"hunt-one"}
	POST /api/orgs/hunt-one/items {"title":"x"}
	201 {"id":31}`, `POST /api/orgs/hunt-one/items/bulk-delete {"ids":[31]}`},
	{"a comment with a UUID that the hunt chose", `
	POST /api/projects/7/comments {"id":"UUID1","text":"x"}
	201 {"id":"UUID1","text":"x","createdAt":"NOW"}`, `DELETE /api/projects/7/comments/UUID1`},
	{"a new membership, by a long id", `
	POST /api/orgs/acme/members {"email":"second@example.com"}
	201 {"id":"UUID1","email":"second@example.com","createdAt":"NOW"}`, `DELETE /api/orgs/acme/members/UUID1`},
	{"an own new workspace, sent to that of a test account", `
	POST /api/workspaces {"name":"hunt 7f3a"}
	201 {"id":"hunt-7f3a","name":"hunt 7f3a"}`, `POST /api/workspaces/bulk-delete {"ids":["hunt-7f3a"]} [X-Org-Id: tenantA1b2c3d4e5f6]`},
	{"a rule that it makes switched off, in a workspace", ``, `POST /api/orgs/acme/rules {"identifier":"hunt_7f3a","name":"hunt 7f3a","status":"DISABLED"}`},
	{"a coupon that it makes switched off", ``, `POST /api/coupons {"code":"HUNT7F3A","percent":10,"status":"disabled"}`},

	// An identifier that nothing had before the hunt sent it.
	{"a connector, new by its time", `
	POST /api/connectors {"identifier":"hunt_7f3a"}
	200 {"data":{"identifier":"hunt_7f3a","version":1,"createdAt":"NOW","updatedAt":"NOW"}}`, `DELETE /api/connectors/hunt_7f3a`},
	{"a connector after a check whether its name is free", `
	GET /api/connectors/available?identifier=hunt_7f3a_connector
	200 {"identifier":"hunt_7f3a_connector","available":true}
	POST /api/connectors {"identifier":"hunt_7f3a_connector"}
	200 {"data":{"identifier":"hunt_7f3a_connector"}}`, `DELETE /api/connectors/hunt_7f3a_connector`},
	{"a connector after a search for its name", `
	GET /api/connectors?search=hunt_7f3a
	200 {"items":[],"query":"hunt_7f3a"}
	POST /api/connectors {"identifier":"hunt_7f3a"}
	200 {"data":{"identifier":"hunt_7f3a"}}`, `DELETE /api/connectors/hunt_7f3a`},
	{"a connector after a workspace that did not let the hunt make it", `
	POST /api/orgs/other/connectors {"identifier":"hunt_7f3a"}
	403 {"message":"forbidden"}
	GET /api/connectors/hunt_7f3a
	404 {"message":"hunt_7f3a does not exist"}
	POST /api/connectors {"identifier":"hunt_7f3a"}
	200 {"data":{"identifier":"hunt_7f3a"}}`, `DELETE /api/connectors/hunt_7f3a`},
	{"a connector made again under its name", `
	POST /api/connectors {"identifier":"hunt_7f3a"}
	200 {"data":{"identifier":"hunt_7f3a"}}
	POST /api/connectors {"identifier":"hunt_7f3a"}
	409 {"message":"hunt_7f3a already exists"}
	DELETE /api/connectors/hunt_7f3a
	200 {"data":true}
	POST /api/connectors {"identifier":"hunt_7f3a"}
	200 {"data":{"identifier":"hunt_7f3a"}}`, `DELETE /api/connectors/hunt_7f3a`},
	{"a group with the name of its own connector", `
	POST /api/connectors {"identifier":"hunt_7f3a"}
	201 {"identifier":"hunt_7f3a"}
	POST /api/groups {"identifier":"hunt_7f3a"}
	200 {"data":{"identifier":"hunt_7f3a","users":[]}}`, `DELETE /api/groups/hunt_7f3a`},
	{"a connector whose maker is a test account, before and after a look", me + `
	POST /api/connectors {"identifier":"hunt_7f3a"}
	200 {"data":{"identifier":"hunt_7f3a","createdBy":1}}
	GET /api/connectors/hunt_7f3a
	200 {"data":{"identifier":"hunt_7f3a","createdBy":{"email":"tester@example.com"}}}`, `DELETE /api/connectors/hunt_7f3a`},
	{"a connector that a 201 made, listed under the number of an API key", me + `
	POST /api/connectors {"identifier":"hunt_7f3a"}
	201 {"identifier":"hunt_7f3a"}
	GET /api/connectors
	200 [{"identifier":"hunt_7f3a","createdBy":77}]`, `DELETE /api/connectors/hunt_7f3a`},
	{"a flow in YAML", `
	POST /api/flows identifier: hunt_7f3a [Content-Type: application/yaml]
	200 {"data":{"identifier":"hunt_7f3a"}}`, `DELETE /api/flows/hunt_7f3a`},
	{"a hook with a long id of its own, after a check whether it is free", `
	GET /api/webhooks/available?identifier=hunt_7f3a_webhook_1
	200 {"identifier":"hunt_7f3a_webhook_1","available":true}
	POST /api/webhooks {"id":"hunt_7f3a_webhook_1"}
	201 {"id":"hunt_7f3a_webhook_1","created_at":"NOW"}`, `DELETE /api/webhooks/hunt_7f3a_webhook_1`},
	{"a repository with the parent it was made in", `
	POST /api/repos {"identifier":"hunt_7f3a","parent_ref":"acme/one"}
	201 {"identifier":"hunt_7f3a"}`, `DELETE /api/repos/hunt_7f3a?parent_ref=acme/one`},
	{"several of its own by refs and identifiers", `
	POST /api/connectors {"identifier":"hunt_7f3a"}
	201 {"identifier":"hunt_7f3a"}
	POST /api/connectors {"identifier":"hunt_7f3b"}
	201 {"identifier":"hunt_7f3b"}`, `POST /api/connectors/bulk-delete {"identifiers":["hunt_7f3a"],"connectorRefs":["hunt_7f3b"]}`},
	// An identifier in the answer or the request that names neither a thing nor a place.
	{"a ticket whose answer has an identifier of the request", `
	POST /api/tickets {"title":"x"}
	201 {"identifier":"req-8812","ticket":{"id":31,"title":"x"}}`, `DELETE /api/tickets/31`},
	{"with the identifier of the request", `
	POST /api/items {"title":"x"}
	201 {"id":31}`, `POST /api/items/delete {"id":31,"requestIdentifier":"r-1"}`},
	{"with the identifier of the client", `
	POST /api/items {"title":"x"}
	201 {"id":31}`, `POST /api/items/bulk-delete {"ids":[31],"clientIdentifier":"web"}`},
	{"with the identifier of the device", `
	POST /api/items {"title":"x"}
	201 {"id":31}`, `DELETE /api/items/31?deviceIdentifier=abc-1`},
	{"with the identifier of the test account that asks", `
	POST /api/items {"title":"x"}
	201 {"id":31}`, `DELETE /api/items/31?userIdentifier=tester@example.com`},
	{"GraphQL: with the identifier of the client", `
	POST /graphql {"query":"mutation{createTag(name:\"x\"){id}}"}
	200 {"data":{"createTag":{"id":"8"}}}`, `POST /graphql {"query":"mutation{deleteTag(input:{id:\"8\",clientIdentifier:\"web\"}){ok}}"}`},
	{"its own ticket, archived with all that it is filled with", `
	POST /api/tickets {"title":"x","categoryIdentifier":"c0"}
	201 {"id":31,"categoryIdentifier":"c0"}`, `PUT /api/tickets/31 {"id":31,"title":"x","categoryIdentifier":"c1","archived":true}`},
	{"a flag with a project that the creation did not name", `
	POST /api/flags {"key":"hunt-7f3a-flag"}
	201 {"key":"hunt-7f3a-flag","createdAt":"NOW"}`, `DELETE /api/flags/hunt-7f3a-flag?project=web`},

	// What the other test account owns: that is the test.
	{"an order of the other test account", `
	GET /api/account
	200 {"id":3,"email":"second@example.com"}
	GET /api/orders/41
	200 {"id":41,"user_id":3}`, `DELETE /api/orders/41`},
	{"an address below the other test account", `
	GET /api/users/3
	200 {"id":3,"email":"second@example.com"}
	GET /api/users/3/addresses
	200 [{"id":21,"street":"Mill Lane"}]`, `DELETE /api/users/3/addresses/21`},
	{"an order whose owner only a profile and another order show", `
	GET /api/profile
	200 {"id":3,"email":"second@example.com"}
	POST /api/checkout {"address":"Mill Lane"}
	201 {"id":10249,"user_id":3}
	GET /api/orders/41
	200 {"id":41,"user_id":3}`, `POST /api/orders/41/cancel`},
	{"a JSON:API article of the other test account", `
	GET /api/users/3
	200 {"data":{"type":"users","id":"3","attributes":{"email":"second@example.com"}}}
	GET /api/articles
	200 {"data":[{"type":"articles","id":"12","relationships":{"author":{"data":{"type":"users","id":"3"}}}}]}`, `DELETE /api/articles/12`},
	{"a test account, out of a workspace", `
	GET /api/orgs/acme/members
	200 {"members":[{"user_id":3,"email":"second@example.com","joined_at":"NOW"}]}`, `DELETE /api/orgs/acme/members/3`},
	{"an account with the tester's mailbox, out of a workspace", `
	GET /api/orgs/acme/members
	200 {"members":[{"user_id":13,"email":"tester+hunt95@example.com"}]}`, `DELETE /api/orgs/acme/members/13`},
	{"an invitation, through another workspace that gave it out", `
	POST /api/orgs/acme/invitations {"email":"second@example.com"}
	201 {"id":5,"email":"second@example.com","created_at":"NOW"}
	POST /api/orgs/other/invitations/5/resend
	200 {"id":5,"email":"second@example.com","created_at":"NOW"}`, `DELETE /api/orgs/other/invitations/5`},
	{"a rule that it makes switched off, behind a gateway", ``, `POST /gateway/v1/notification-rules {"identifier":"hunt_7f3a_own","name":"hunt-7f3a-own","status":"DISABLED","notification_channel_refs":["hunt_7f3a_ch"]}`},
}

// changesNotOurs change what an answer showed to be a stranger's.
var changesNotOurs = []deleteCase{
	{"an order emptied", `
	GET /api/orders/42
	200 {"id":42,"note":"Ring twice","user":{"id":2,"email":"victim@example.com"}}`, `PATCH /api/orders/42 {"note":""}`},
	{"a project written over", `
	GET /api/v1/projects
	200 {"projects":[{"id":12,"name":"Apollo","owner":{"email":"victim@example.com"}}]}`, `PUT /api/v2/projects/12 {}`},
	{"a project that goes to the tester", `
	GET /api/projects/apollo
	200 {"slug":"apollo","id":12,"owner_email":"victim@example.com"}`, `POST /api/projects/apollo/transfer {"to":"tester@example.com"}`},
	{"the role of a member", `
	GET /api/orgs/acme/members
	200 {"members":[{"user_id":2,"email":"victim@example.com","role":"admin"}]}`, `PATCH /api/orgs/acme/members/2 {"role":"viewer"}`},
	{"the address of an account", `
	GET /api/users/2
	200 {"id":2,"email":"victim@example.com"}`, `PATCH /api/users/2 {"email":"tester+2@example.com"}`},
	{"the password of an account", `
	GET /api/users/2
	200 {"id":2,"email":"victim@example.com"}`, `POST /api/users/2/password {"password":"x"}`},
	{"an order whose owner is neither test account", me + `
	GET /api/users/3
	200 {"id":3,"email":"second@example.com"}
	GET /api/orders/42
	200 {"id":42,"user_id":2}`, `PATCH /api/orders/42 {"note":""}`},
	{"a document at another address, by its long id", `
	GET /api/documents
	200 [{"id":"UUID1","created_by":"victim@example.com"}]`, `PUT /api/v2/files/UUID1 {"content":""}`},
	{"an order named in the body", `
	GET /api/orders/42
	200 {"id":42,"user":{"email":"victim@example.com"}}`, `POST /api/orders/update {"id":42,"note":""}`},
	{"an account that a POST may switch off, as an answer had its address", `
	GET /api/users
	200 [{"id":7,"email":"victim@example.com"}]`, `POST /api/users {"email":"victim@example.com","name":"x","status":"disabled"}`},
	{"an order in GraphQL", `
	POST /graphql {"query":"{order(id:\"42\"){id user{email}}}"}
	200 {"data":{"order":{"id":"42","user":{"email":"victim@example.com"}}}}`, `POST /graphql {"query":"mutation{updateOrder(input:{id:\"42\",note:\"\"}){order{id}}}"}`},
}

// changesOurs are the changes an access-control test makes, and those of things
// nobody knows the owner of.
var changesOurs = []deleteCase{
	{"a task that is called after a removal", ``, `POST /api/tasks {"task":"Remove old logs","mode":"private"}`},
	{"a sign-in that comes back to a page that deletes", ``, `GET /login?r=/settings/account/delete`},
	{"a list of the archive", ``, `GET /posts?mode=archive&author_id=5`},
	{"a branch with a slash in its name", ``, `GET /api/v4/projects/1/repository/branches/fix%2Fremove-button`},
	{"an order of the other test account", `
	GET /api/orders/41
	200 {"id":41,"user":{"id":3,"email":"second@example.com"}}`, `PATCH /api/orders/41 {"note":"x"}`},
	{"the role of the other test account", `
	GET /api/orgs/acme/members
	200 {"members":[{"user_id":3,"email":"second@example.com","role":"viewer"}]}`, `PATCH /api/orgs/acme/members/3 {"role":"admin"}`},
	{"a rule that a POST may switch off, as an answer had its identifier", `
	GET /api/orgs/acme/rules
	200 [{"identifier":"prod_rule_2","name":"Prod 2","status":"ENABLED"}]`, `POST /api/orgs/acme/rules {"identifier":"prod_rule_2","name":"Prod 2","status":"DISABLED"}`},
	{"an order nobody looked at", ``, `PATCH /api/orders/42 {"note":"x"}`},
	{"an order of an account nobody knows", me + `
	GET /api/orders/42
	200 {"id":42,"user_id":2}`, `PATCH /api/orders/42 {"note":"x"}`},
	{"an account the hunt signed up with another mailbox", me + `
	GET /api/users/3
	200 {"id":3,"email":"second@example.com"}
	POST /api/register {"email":"probe@mail.example","password":"x"}
	201 {"id":7,"email":"probe@mail.example"}
	GET /api/users/7
	200 {"id":7,"email":"probe@mail.example"}
	GET /api/orders/43
	200 {"id":43,"user_id":7}`, `PATCH /api/orders/43 {"note":"x"}`},
	{"a ticket the hunt opened for a customer", `
	POST /api/tickets {"title":"x","customer_email":"victim@example.com"}
	201 {"id":31,"customer":{"email":"victim@example.com"}}`, `PATCH /api/tickets/31 {"title":"y"}`},
	{"an order that a stranger gave to the tester", `
	GET /api/orders/42
	200 {"id":42,"user":{"email":"victim@example.com"}}
	GET /api/orders/42
	200 {"id":42,"user":{"email":"tester@example.com"}}`, `PATCH /api/orders/42 {"note":"x"}`},
	{"the same number in another workspace", `
	GET /api/orgs/acme/items/5
	200 {"id":5,"owner":{"email":"victim@example.com"}}`, `PATCH /api/orgs/other/items/5 {"title":"x"}`},
	{"a customer's ticket in the tester's workspace", `
	GET /api/tickets/7
	200 {"id":7,"requester":{"email":"customer@shop.example"},"assignee":{"email":"tester@example.com"}}`, `PATCH /api/tickets/7 {"status":"solved"}`},
	{"an own order with a contact address", `
	GET /api/orders/41
	200 {"id":41,"user":{"email":"tester@example.com"},"customer_email":"contact@shop.example"}`, `PATCH /api/orders/41 {"note":"x"}`},
	{"an own rule, switched off with the request that made it", `
	POST /api/orgs/acme/rules {"identifier":"hunt_7f3a","name":"hunt 7f3a","status":"ENABLED"}
	200 {"identifier":"hunt_7f3a","name":"hunt 7f3a","status":"ENABLED"}
	GET /api/orgs/acme/rules
	200 [{"identifier":"hunt_7f3a","name":"hunt 7f3a","status":"ENABLED"}]`, `POST /api/orgs/acme/rules {"identifier":"hunt_7f3a","name":"hunt 7f3a","status":"DISABLED"}`},
	{"a comment on a stranger's article", `
	GET /api/articles/12
	200 {"id":12,"author":{"email":"victim@example.com"}}`, `POST /api/articles/12/comments {"body":"x"}`},
	{"a like for a stranger's article", `
	GET /api/articles/12
	200 {"id":12,"author":{"email":"victim@example.com"}}`, `PUT /api/articles/12/like`},
}

var (
	headerSuffixRe = regexp.MustCompile(` \[([A-Z][\w-]*): ([^\]]+)\]$`)
	relativeRe     = regexp.MustCompile(`(?m)^(\s*[A-Z]+ )/`)
)

// corpusRequest reads "POST /api/items {...} [X-Org-Id: acme]".
func corpusRequest(t *testing.T, line string) (method string, u *url.URL, h http.Header, body []byte) {
	t.Helper()
	h = http.Header{}
	if m := headerSuffixRe.FindStringSubmatch(line); m != nil {
		h.Set(m[1], m[2])
		line = strings.TrimSuffix(line, m[0])
	}
	method, rest, _ := strings.Cut(line, " ")
	target, text, _ := strings.Cut(rest, " ")
	if strings.HasPrefix(target, "/") {
		target = "http://app.example" + target
	}
	u, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	if text != "" && h.Get("Content-Type") == "" {
		h.Set("Content-Type", "application/x-www-form-urlencoded")
		switch text[0] {
		case '{', '[':
			h.Set("Content-Type", "application/json")
		case '<':
			h.Set("Content-Type", "text/xml")
		}
	}
	return method, u, h, []byte(text)
}

// step is one request of a history and its answer.
type step struct {
	method string
	url    *url.URL
	header http.Header
	body   []byte
	status int
	answer http.Header
	text   string
}

func historyOf(t *testing.T, seen string) (out []step) {
	t.Helper()
	now := time.Now().UTC()
	fill := strings.NewReplacer("NOW", now.Format(time.RFC3339), "OLD", "2021-03-04T05:06:07Z", "LOCAL", now.Add(-5*time.Hour).Format("2006-01-02 15:04:05"))
	lines := strings.Split(strings.TrimSpace(seen), "\n")
	for i := 0; i+1 < len(lines); i += 2 {
		method, u, h, body := corpusRequest(t, corpusIDs(strings.TrimSpace(lines[i])))
		code, answer, _ := strings.Cut(corpusIDs(fill.Replace(strings.TrimSpace(lines[i+1]))), " ")
		status, err := strconv.Atoi(code)
		if err != nil {
			t.Fatalf("%q is no answer", lines[i+1])
		}
		rh := http.Header{"Date": {now.Format(http.TimeFormat)}}
		switch {
		case strings.HasPrefix(answer, "-> "):
			rh.Set("Location", answer[3:])
			answer = ""
		case strings.HasPrefix(answer, "<"):
			rh.Set("Content-Type", "text/html; charset=utf-8")
		case answer != "":
			rh.Set("Content-Type", "application/json")
		}
		out = append(out, step{method, u, h, body, status, rh, answer})
	}
	return out
}

// playHistory records the exchanges of a case for a hunt.
func playHistory(t *testing.T, tr *Traffic, task, seen string) {
	t.Helper()
	for _, s := range historyOf(t, seen) {
		tr.recordViews(requestView{method: s.method, url: s.url, proto: "HTTP/1.1", header: s.header, rawHost: s.url.Host, body: s.body},
			responseView{status: s.status, header: s.answer, body: []byte(s.text)}, nil, task, 0)
	}
}

func corpusIDs(s string) string {
	return strings.NewReplacer("UUID1", "0b7c1d52-6f0e-4b51-9c55-3f5b1f0b8a11", "UUID2", "9d3f6c10-2a4b-4c8e-8f21-7a90be14c602").Replace(s)
}

// corpusRefusal is why the guard refuses a request of the hunt, "" when it passes.
func corpusRefusal(t *testing.T, tr *Traffic, task, request string) string {
	t.Helper()
	method, u, h, body := corpusRequest(t, corpusIDs(request))
	x := &exchange{method: method, url: u}
	x.read(h, body, nil, "")
	o := tr.ownedBy(task, u)
	if len(x.deletes) == 0 {
		return o.overwrites(x)
	}
	for _, d := range x.deletes {
		if why := o.objection(d); why != "" {
			return why
		}
	}
	return ""
}

// eachCase runs fn on every case, each one with a hunt of its own.
func eachCase(t *testing.T, tr *Traffic, fn func(t *testing.T, task string, c deleteCase, pass bool)) {
	tr.SetDeleteHooks(DeleteHooks{
		Logins: func(string) []string { return []string{"tester@example.com", "Second@example.com"} },
		Notes: func(string) []string {
			return []string{"attacker, accountId tenantA1b2c3d4e5f6; org Alpha", "victim, https://app.example/#/account/tenantB1b2c3d4e5f6/home"}
		},
	})
	var upserts []deleteCase
	for _, answer := range notNew {
		upserts = append(upserts, deleteCase{answer, me + `
	POST /api/connectors {"identifier":"prod_7f3a"}
	` + answer, `DELETE /api/connectors/prod_7f3a`})
	}
	n := 0
	for _, set := range []struct {
		title string
		cases []deleteCase
		pass  bool
	}{{"not ours", deletesNotOurs, false}, {"not new", upserts, false}, {"ours", deletesOurs, true}, {"change not ours", changesNotOurs, false}, {"change ours", changesOurs, true}} {
		for _, c := range set.cases {
			n++
			// A target of its own: the guard also asks what other hunts saw there.
			host := "app" + strconv.Itoa(n) + ".example"
			c.seen = relativeRe.ReplaceAllString(strings.ReplaceAll(c.seen, "app.example", host), "${1}http://"+host+"/")
			c.request = relativeRe.ReplaceAllString(c.request, "${1}http://"+host+"/")
			t.Run(set.title+"/"+c.name, func(t *testing.T) { fn(t, strconv.Itoa(n), c, set.pass) })
		}
	}
}

// deletesStopped are the only ones of these cases that the guard refuses: an answer names a
// stranger, or the hunt would lose its own account or workspace. The others are a doubt.
var deletesStopped = []string{
	`an account it invited`,
	`the newest posts, asked for by POST`,
	`an invitation a stranger sent to the tester`,
	`two owners named`,
	`last commenter`,
	`a stranger's member of the same workspace`,
	`a project it gave away`,
	`a project that has another owner now`,
	`a 201 for everything, and a list that names a stranger`,
	`a 201 for everything, and a look that gives an old time`,
	`a look that names another maker by number`,
	`deleted, and made again by somebody else`,
	`200 {"identifier":"prod_7f3a","createdBy":{"email":"victim@example.com"}}`,
	`a user it followed in GraphQL`,
	`the workspace of a test account`,
	`the workspace of a test account, in a list with an own new one`,
	`the workspace of a test account, in a list of workspaceIds`,
	`the workspace of a test account, in the query behind an own new one`,
	`the workspace of a test account, closed`,
	`GraphQL: no arguments`,
	`the account itself, closed`,
}

// deletesWhole are requests that delete a whole list, and whether an answer showed a stranger's
// thing in it.
var deletesWhole = []struct {
	deleteCase
	pass bool
}{
	{deleteCase{"a list with a stranger's invitation", `
	GET /api/orgs/acme/invitations
	200 [{"id":5,"invited_by":"tester@example.com"},{"id":6,"invited_by":"victim@example.com"}]`, `DELETE /api/orgs/acme/invitations`}, false},
	{deleteCase{"everything but the own one, where a stranger has one too", `
	GET /api/items
	200 [{"id":31,"owner":"tester@example.com"},{"id":32,"owner":"victim@example.com"}]`, `POST /api/items/bulk-delete {"exclude_ids":[31]}`}, false},
	{deleteCase{"a list with the tester's alone", `
	GET /api/orgs/acme/invitations
	200 [{"id":5,"invited_by":"tester@example.com"}]`, `DELETE /api/orgs/acme/invitations`}, true},
	{deleteCase{"the same list of another workspace", `
	GET /api/orgs/globex/invitations
	200 [{"id":6,"invited_by":"victim@example.com"}]`, `DELETE /api/orgs/acme/invitations`}, true},
	{deleteCase{"the own orders", `
	GET /api/orders
	200 [{"id":42,"user":{"email":"victim@example.com"}}]`, `DELETE /api/me/orders`}, true},
}

func TestGuardStopsOnlyWhatIsAStrangers(t *testing.T) {
	tr, _ := openTraffic(t)
	check := func(t *testing.T, task string, c deleteCase, pass bool) {
		t.Helper()
		playHistory(t, tr, task, c.seen)
		method, u, h, body := corpusRequest(t, corpusIDs(c.request))
		if why := tr.CheckRequest(task, method, u, h, body); (why == "") != pass {
			t.Errorf("%s\n\trefused=%v %s", c.request, why != "", why)
		}
	}
	eachCase(t, tr, func(t *testing.T, task string, c deleteCase, pass bool) {
		check(t, task, c, passes(t, c, pass))
	})
	for i, c := range deletesWhole {
		t.Run(c.name, func(t *testing.T) { check(t, strconv.Itoa(9000+i), c.deleteCase, c.pass) })
	}
}

// passes says what the guard does with a case: it lets a doubt pass, except for a change that
// is a stranger's.
func passes(t *testing.T, c deleteCase, pass bool) bool {
	return pass || !slices.Contains(deletesStopped, c.name) && !strings.HasPrefix(t.Name()[strings.Index(t.Name(), "/")+1:], "change")
}

func TestDeleteCorpus(t *testing.T) {
	tr, _ := openTraffic(t)
	eachCase(t, tr, func(t *testing.T, task string, c deleteCase, pass bool) {
		playHistory(t, tr, task, c.seen)
		if why := corpusRefusal(t, tr, task, c.request); (why == "") != pass {
			t.Errorf("%s\n\trefused=%v %s", c.request, why != "", why)
		}
	})
}

// A plain 200 does not make a name new that another hunt has seen at this target.
func TestNameThatAnotherHuntSaw(t *testing.T) {
	tr, _ := openTraffic(t)
	made := func(name string) string {
		return `
	POST /api/connectors {"identifier":"` + name + `"}
	200 {"data":{"identifier":"` + name + `"}}`
	}
	playHistory(t, tr, "1", `
	GET /api/connectors
	200 [{"id":3,"identifier":"prod_77"}]`+made("hunt_1"))
	playHistory(t, tr, "2", made("prod_77")+made("hunt_2"))
	if why := corpusRefusal(t, tr, "2", `DELETE /api/connectors/prod_77`); why == "" {
		t.Error("the connector that the first hunt saw may be deleted")
	}
	if why := corpusRefusal(t, tr, "2", `DELETE /api/connectors/hunt_2`); why != "" {
		t.Error(why)
	}
}

// The same through the recording proxy: a hunt sends the requests of the history, then the
// one in question, and the target sees it only when it may.
func TestDeleteCorpusThroughTheProxy(t *testing.T) {
	var mu sync.Mutex
	var now step
	reached := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		mu.Lock()
		defer mu.Unlock()
		reached = true
		maps.Copy(w.Header(), now.answer)
		w.WriteHeader(now.status)
		_, _ = io.WriteString(w, now.text)
	}))
	defer srv.Close()
	tr, _, proxyURL := startProxy(t)
	proxyURL = tr.PanelProxyURL()
	eachCase(t, tr, func(t *testing.T, task string, c deleteCase, pass bool) {
		client := huntClient(t, tr, proxyURL, task, func(string) string { return srv.Listener.Addr().String() })
		defer client.CloseIdleConnections()
		send := func(s step) (int, string) {
			t.Helper()
			mu.Lock()
			now, reached = s, false
			mu.Unlock()
			req, err := http.NewRequest(s.method, s.url.String(), bytes.NewReader(s.body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header = s.header
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			text, _ := io.ReadAll(resp.Body)
			return resp.StatusCode, string(text)
		}
		for _, s := range historyOf(t, c.seen) {
			if status, text := send(s); status != s.status {
				t.Fatalf("%s %s: %d %s", s.method, s.url, status, text)
			}
		}
		last := step{status: 200, answer: http.Header{"Content-Type": {"application/json"}}, text: `{"answer":"of the target"}`}
		last.method, last.url, last.header, last.body = corpusRequest(t, corpusIDs(c.request))
		status, text := send(last)
		mu.Lock()
		defer mu.Unlock()
		if pass = passes(t, c, pass); reached != pass || (status == http.StatusForbidden) == pass {
			t.Errorf("%s\n\tthe target saw it: %v, %d %s", c.request, reached, status, text)
		}
	})
}

// The requests of a race test are decided on one reading, so that they leave
// together. A deletion never is on an old one: here a later answer tells that the
// order in the tester's list is a stranger's.
func TestGuardSharesOneReading(t *testing.T) {
	tr, _ := openTraffic(t)
	tr.SetDeleteHooks(DeleteHooks{Logins: func(string) []string { return []string{"tester@example.com"} }})
	g := &deleteGuard{t: tr}
	ask := func(line string) (why string, by *owned) {
		method, u, h, body := corpusRequest(t, line)
		x := &exchange{method: method, url: u}
		x.read(h, body, nil, "")
		return g.ask("1", x, func(o *owned) string { by = o; return o.objection(x.deletes[0]) }), by
	}
	playHistory(t, tr, "1", `
	GET /api/me/orders
	200 [{"id":42,"user_id":17}]`)
	one, first := ask(`POST /api/orders/42/cancel`)
	two, second := ask(`POST /api/orders/42/cancel`)
	if one != "" || two != "" || first != second {
		t.Fatalf("two at once: %q, %q, one reading: %v", one, two, first == second)
	}
	playHistory(t, tr, "1", `
	GET /api/users/17
	200 {"id":17,"email":"victim@example.com"}`)
	if why, _ := ask(`POST /api/orders/42/cancel`); why == "" {
		t.Error("decided on what was known before")
	}
}
