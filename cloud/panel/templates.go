package main

// pageTmpl holds the three panel pages. Plain server-rendered HTML with a little
// fetch() glue for the action buttons.
const pageTmpl = `
{{define "head"}}<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>AutoAR panel</title>
<style>
body{font:15px/1.5 system-ui,sans-serif;max-width:900px;margin:24px auto;padding:0 16px;color:#111}
h1{font-size:22px}h2{font-size:17px;margin-top:28px}
a{color:#1d4ed8}.muted{color:#666;font-size:13px}
table{border-collapse:collapse;width:100%;margin-top:10px}th,td{text-align:left;padding:8px 10px;border-bottom:1px solid #eee;font-size:14px}
th{color:#555;font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.04em}
input,select,button{font:inherit;padding:8px 10px;border:1px solid #ccc;border-radius:8px}
button{background:#111;color:#fff;border:none;cursor:pointer}button.ghost{background:#f3f4f6;color:#111;border:1px solid #ddd}
button.danger{background:#b91c1c}
.pill{display:inline-block;padding:2px 9px;border-radius:999px;font-size:12px}
.active{background:#dcfce7;color:#065f46}.suspended{background:#fef3c7;color:#92400e}.removed,.unknown{background:#f1f5f9;color:#475569}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-top:12px}
.err{color:#b91c1c;font-size:13px}
.top{display:flex;justify-content:space-between;align-items:center}
</style></head><body>{{end}}

{{define "login"}}{{template "head"}}
<h1>AutoAR panel</h1>
{{if .Err}}<p class="err">Wrong password.</p>{{end}}
<form method="post" action="/login" class="row">
<input type="password" name="password" placeholder="Operator password" autofocus style="flex:1">
<button>Sign in</button></form>
</body></html>{{end}}

{{define "dashboard"}}{{template "head"}}
<div class="top"><h1>Instances</h1><form method="post" action="/logout"><button class="ghost">Sign out</button></form></div>
<h2>New instance</h2>
<div class="row">
<input id="nsub" placeholder="name" style="width:160px"><span class="muted">.{{.BaseDom}}</span>
<input id="nemail" placeholder="email" style="flex:1">
<button onclick="provision()">Provision</button></div>
<div id="pout" class="muted" style="white-space:pre-wrap;margin-top:8px"></div>

<h2>Instances ({{len .Tenants}})</h2>
<table><thead><tr><th>Name</th><th>Email</th><th>Status</th><th>Container</th><th>Health</th><th>Actions</th></tr></thead><tbody>
{{range .Tenants}}<tr>
<td><a href="/tenant/{{.Subdomain}}">{{.Subdomain}}</a></td>
<td class="muted">{{.Email}}</td>
<td><span class="pill {{.Status}}">{{.Status}}</span></td>
<td class="muted">{{.State}}</td>
<td>{{if and (eq .Status "active") .Health}}OK{{else if eq .Status "active"}}<span class="err">down</span>{{else}}—{{end}}</td>
<td class="row" style="margin:0">
{{if eq .Status "active"}}<button class="ghost" onclick="act('{{.Subdomain}}','suspend')">Suspend</button>{{end}}
{{if or (eq .Status "suspended") (eq .Status "removed")}}<button class="ghost" onclick="act('{{.Subdomain}}','resume')">Resume</button>{{end}}
<button class="danger" onclick="deprov('{{.Subdomain}}')">Remove</button>
</td></tr>{{else}}<tr><td colspan="6" class="muted">No instances yet.</td></tr>{{end}}
</tbody></table>
<script>
async function provision(){const sub=nsub.value.trim().toLowerCase(),email=nemail.value.trim();
pout.textContent='Provisioning '+sub+'…';
const r=await fetch('/api/tenants',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({sub,email})});
const j=await r.json();if(r.ok){pout.textContent=j.output;setTimeout(()=>location.reload(),1500);}else{pout.textContent='Error: '+(j.error||r.status);}}
async function act(sub,a){if(!confirm(a+' '+sub+'?'))return;const r=await fetch('/api/tenants/'+sub+'/'+a,{method:'POST'});if(r.ok)location.reload();else alert((await r.json()).error);}
async function deprov(sub){const purge=confirm('Remove '+sub+'.\n\nOK = also DELETE its database + data (irreversible).\nCancel = keep data, just stop it.');
const r=await fetch('/api/tenants/'+sub+'/deprovision',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({purge})});
if(r.ok)location.reload();else alert((await r.json()).error);}
</script>
</body></html>{{end}}

{{define "tenant"}}{{template "head"}}
<div class="top"><h1>{{.Sub}}</h1><a href="/">← all instances</a></div>
<p class="muted">{{.Info.Email}} · <span class="pill {{.Info.Status}}">{{.Info.Status}}</span> · container {{.State}} ·
<a href="https://{{.Sub}}.{{.BaseDom}}" target="_blank" rel="noopener">open<svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" style="vertical-align:-1px;margin-left:3px"><path d="M7 17L17 7M9 7h8v8"/></svg></a></p>

<h2>Users</h2>
{{if .UsersErr}}<p class="err">{{.UsersErr}}</p>{{else}}
<table><thead><tr><th>User</th><th>Role</th><th>State</th><th>Actions</th></tr></thead><tbody>
{{range .Users}}<tr>
<td>{{.Username}}</td>
<td>{{.Role}}</td>
<td>{{if .Disabled}}<span class="pill suspended">disabled</span>{{else}}<span class="pill active">enabled</span>{{end}}</td>
<td class="row" style="margin:0">
<button class="ghost" onclick="setRole({{.ID}},'{{if eq .Role "admin"}}member{{else}}admin{{end}}')">Make {{if eq .Role "admin"}}member{{else}}admin{{end}}</button>
<button class="ghost" onclick="setDisabled({{.ID}},{{if .Disabled}}false{{else}}true{{end}})">{{if .Disabled}}Enable{{else}}Disable{{end}}</button>
<button class="ghost" onclick="resetPw({{.ID}})">Reset pw</button>
<button class="danger" onclick="delUser({{.ID}})">Delete</button>
</td></tr>{{end}}
</tbody></table>

<h2>Add user</h2>
<div class="row">
<input id="uname" placeholder="username" style="width:180px">
<input id="upass" placeholder="password" style="width:180px">
<select id="urole"><option value="member">member</option><option value="admin">admin</option></select>
<button onclick="addUser()">Add</button></div>
<div id="uerr" class="err"></div>
{{end}}
<script>
const SUB={{.Sub}};
async function U(path,body,method){const r=await fetch('/api/tenants/'+SUB+'/users'+path,{method:method||'POST',headers:body?{'Content-Type':'application/json'}:{},body:body?JSON.stringify(body):null});
if(r.ok){location.reload();return;}const j=await r.json().catch(()=>({}));(document.getElementById('uerr')||{}).textContent='Error: '+(j.error||r.status);}
function addUser(){const username=uname.value.trim(),password=upass.value,role=urole.value;if(!username||!password){uerr.textContent='username + password required';return;}U('',{username,password,role});}
function setRole(id,role){U('/'+id,{role});}
function setDisabled(id,disabled){U('/'+id,{disabled});}
function resetPw(id){const p=prompt('New password for this user:');if(p)U('/'+id,{password:p});}
function delUser(id){if(confirm('Delete this user?'))U('/'+id+'/delete',null);}
</script>
</body></html>{{end}}
`
