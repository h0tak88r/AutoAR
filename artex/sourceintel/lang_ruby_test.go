package sourceintel

import (
	"path"
	"strings"
	"testing"
)

func TestRubyRoutes(t *testing.T) {
	for name, tc := range map[string]struct{ file, src, want string }{
		"rails": {"config/routes.rb", `Rails.application.routes.draw do
  # get "/comment", to: "a#b"
  root "home#index"
  get "/about", to: "pages#about"
  get "legal" => "pages#legal", as: :legal
  post :search, to: "search#create"
  match "/both(.:format)", to: "both#go", via: [:get, :post]
  match "/any" => "both#any", via: :all
  get "posts/preview"
  get "/old", to: redirect("/new")
  get "/data/*path", controller: "data", action: "show"
  get "#{prefix}/hidden", to: "a#b"
  mount Sidekiq::Web => "/sidekiq"
  mount Api::Root, at: "/grape"

  resources :posts, only: [:index, :show] do
    resources :comments, only: %i[create destroy],
                         path: "remarks"
    member do
      post :publish
    end
    collection { get :drafts }
    get :preview, on: :member
    get "stats", on: :collection
  end
  resource :profile, except: [:new, :edit, :destroy]
  resources :books, param: :isbn, controller: "library", only: :show

  namespace :admin do
    resources :users, only: :index
    get "stats", to: "stats#show"
    scope module: "deep" do
      get "/x", to: "x#y"
    end
  end
  scope "/v1", module: :v1 do
    root to: "home#index"
    resources :items, only: [:destroy]
  end
  scope path: "/p" do get "/one", to: "one#two" end
  controller :sessions do
    get "login" => :new
    delete "logout", action: :destroy
  end
  authenticate :user do
    get "/secret", to: "secret#show"
  end
  constraints ->(r) { r.session[:admin] } do
    get "/console", to: "console#show"
  end
  constraints subdomain: "api" do
    get "/open", to: "open#show"
  end
  concern :likeable do
    resources :likes
  end
  if Rails.env.development?
    get "/dev", to: "dev#show"
  end
  shallow do
    resources :shops, only: [] do
      resources :pets, only: [:index, :show]
    end
  end
  get "/last", to: "last#show"
end
`, `
3 GET / home@index unknown
4 GET /about pages@about unknown
5 GET /legal pages@legal unknown
6 POST /search search@create unknown
7 GET /both both@go unknown
7 POST /both both@go unknown
8 ANY /any both@any unknown
9 GET /posts/preview posts@preview unknown
10 GET /old inline unknown
11 GET /data/*path data@show unknown path
13 ANY /sidekiq Sidekiq::Web unknown
14 ANY /grape Api::Root unknown
16 GET /posts posts@index unknown
16 GET /posts/:id posts@show unknown id
17 POST /posts/:post_id/remarks comments@create unknown post_id
17 DELETE /posts/:post_id/remarks/:id comments@destroy unknown id,post_id
20 POST /posts/:id/publish posts@publish unknown id
22 GET /posts/drafts posts@drafts unknown
23 GET /posts/:id/preview posts@preview unknown id
24 GET /posts/stats posts@stats unknown
26 GET /profile profiles@show unknown
26 PATCH /profile profiles@update unknown
26 POST /profile profiles@create unknown
27 GET /books/:isbn library@show unknown isbn
30 GET /admin/users admin/users@index unknown
31 GET /admin/stats admin/stats@show unknown
33 GET /admin/x admin/deep/x@y unknown
37 GET /v1 v1/home@index unknown
38 DELETE /v1/items/:id v1/items@destroy unknown id
40 GET /p/one one@two unknown
42 GET /login sessions@new public
43 DELETE /logout sessions@destroy unknown
46 GET /secret secret@show protected
49 GET /console console@show protected
52 GET /open open@show unknown
58 GET /dev dev@show unknown
62 GET /pets/:id pets@show unknown id
62 GET /shops/:shop_id/pets pets@index unknown shop_id
65 GET /last last@show unknown
`},
		"devise": {"config/routes/users.rb", `
devise_for :users, controllers: { sessions: "users/sessions", registrations: 'users/signup' }
devise_for :admins, path: "staff"
`, `
2 POST /users users/signup@create public
2 POST /users/password devise/passwords@create public
2 POST /users/sign_in users/sessions@create public
3 POST /staff devise/registrations@create public
3 POST /staff/password devise/passwords@create public
3 POST /staff/sign_in devise/sessions@create public
`},
		"hanami":                {"config/routes.rb", "module Shop\n  class Routes < Hanami::Routes\n    get \"/books/:id\", to: \"books.show\"\n  end\nend\n", "3 GET /books/:id books.show unknown id"},
		"a line without a name": {"config/routes.rb", "(\nnamespace :a do get \"/b\", to: \"c#d\" end\n", "2 GET /a/b a/c@d unknown"},
		"sinatra": {"app.rb", `require "sinatra/base"
class App < Sinatra::Base
  def one = 1
  class Failed < StandardError; end
  get "/" do
    erb :index
  end
  get "/hello/:name/*" do |name, rest|
    "hello #{name}"
  end
  post("/items") { create }
  put '/admin/items/:id', auth: :admin do
    if params[:x]
      update
    end
  end
  delete "/items/:id" do
    protected!
    remove
  end
  get %r{/raw/(\d+)} do
    "x"
  end
  get "/#{base}/x" do
  end
  namespace "/api" do
    before { authenticate! }
    get "/users" do
      get "/inner" do
      end
    end
  end
  get "/after" do
  end
  def helper
    get "/no" do
    end
  end
  client.get "/no" do
  end
  response = get "/no"
  get "/no"
end
`, `
5 GET / inline unknown
8 GET /hello/:name/* inline unknown name
11 POST /items inline unknown
12 PUT /admin/items/:id inline protected id
17 DELETE /items/:id inline protected id
28 GET /api/users inline protected
33 GET /after inline unknown
`},
		"sinatra with a filter": {"app.rb", "before '/admin/*' do\n  authenticate!\nend\nget '/a' do\nend\nbefore do\n  verify_authenticity_token\nend\nget '/b' do\nend\nbefore do\n  require_login\nend\nget '/c' do\nend\n", `
4 GET /a inline unknown
9 GET /b inline unknown
14 GET /c inline protected
`},
		"grape": {"api.rb", `module Shop
  class API < Grape::API
    prefix :api
    version "v1", using: :path
    helpers do
      def x; end
    end
    resource :books do
      desc "All"
      get do
        Book.all
      end
      params do
        requires :id, type: Integer
      end
      route_param :id do
        before { authenticate! }
        get do
          Book.find(params[:id])
        end
        delete("/pages/:page") { }
      end
      post ":id/copy" do
      end
    end
  end
  class Other < Grape::API
    version "v2", using: :header, vendor: "x"
    get :status do
    end
  end
end
`, `
10 GET /api/v1/books inline unknown
18 GET /api/v1/books/:id inline protected id
21 DELETE /api/v1/books/:id/pages/:page inline protected id,page
23 POST /api/v1/books/:id/copy inline unknown id
29 GET /status inline public
`},
		"rack": {"config.ru", "require './app'\nmap \"/admin\" do\n  use Rack::Auth::Basic do |u, p|\n  end\n  run Admin::App\nend\nmap '/api' do\n  run API.new\nend\nrun App\n", `
5 ANY /admin Admin::App protected
8 ANY /api API unknown
`},
		"no routes": {"spec_helper.rb", "it 'x' do\n  get '/a'\n  get 'b', params: {}\n  post '/c', to: 'd#e'\nend\nmap 'x' do\nend\n", ""},
	} {
		for _, src := range []string{tc.src, strings.ReplaceAll(tc.src, "\n", "\r\n")} {
			checkLines(t, name, routeLines(ScanFile(tc.file, src).Routes), tc.want)
		}
	}
}

func TestRailsGuards(t *testing.T) {
	routes := `Rails.application.routes.draw do
  resources :posts, only: [:index, :show, :create]
  resources :open, only: :index
  resources :plain, only: :index
  namespace :admin do
    resources :users, only: [:index, :show]
    resources :logs, only: :index
  end
  get "/login", to: "sessions#new"
  get "/basic", to: "basic#show"
  get "/concern", to: "with_concern#show"
  get "/loop", to: "loop#show"
  get "/csrf", to: "csrf#show"
  authenticate(:user) do
    get "/kept", to: "sessions#new"
  end
  get "/twice", to: "twice#show"
end
`
	files := map[string]string{
		"config/routes.rb":                             routes,
		"app/controllers/application_controller.rb":    "class ApplicationController < ActionController::Base\n  before_action :authenticate_user!, :set_locale\nend\n",
		"app/controllers/posts_controller.rb":          "class PostsController < ApplicationController\n  skip_before_action :authenticate_user!, only: [:index,\n    :show]\n  def index; end\nend\n",
		"app/controllers/open_controller.rb":           "class OpenController < ApplicationController\n  # before_action :require_login\n  allow_unauthenticated_access\nend\n",
		"app/controllers/plain_controller.rb":          "class PlainController < ActionController::Base\n  before_action :set_locale\nend\n",
		"app/controllers/admin/base_controller.rb":     "class Admin::BaseController < ApplicationController\n  skip_before_action :authenticate_user!\n  before_action :require_admin, except: %i[index]\nend\n",
		"app/controllers/admin/users_controller.rb":    "module Admin\n  class UsersController < BaseController\n  end\nend\n",
		"app/controllers/admin/logs_controller.rb":     "class Admin::LogsController < Admin::BaseController\n  before_filter :ensure_signed_in\nend\n",
		"app/controllers/sessions_controller.rb":       "class SessionsController < ApplicationController\n  skip_before_action :authenticate_user!, only: :new\nend\n",
		"app/controllers/basic_controller.rb":          "class BasicController < ActionController::Base\n  http_basic_authenticate_with name: \"a\", password: Rails.application.credentials.x\nend\n",
		"app/controllers/with_concern_controller.rb":   "class WithConcernController < ActionController::Base\n  include TokenAuth, Other::Thing\nend\n",
		"app/controllers/concerns/token_auth.rb":       "module TokenAuth\n  extend ActiveSupport::Concern\n  included do\n    before_action :doorkeeper_authorize!\n  end\nend\n",
		"app/controllers/loop_controller.rb":           "class LoopController < LoopController\n  include LoopController\nend\n",
		"app/controllers/csrf_controller.rb":           "class CsrfController < ActionController::Base\n  before_action :verify_authenticity_token\nend\n",
		"app/controllers/twice_controller.rb":          "class TwiceController < ActionController::Base\n  before_action :require_login\nend\n",
		"engine/app/controllers/twice_controller.rb":   "class TwiceController < ActionController::Base\n  before_action :require_login\nend\n",
		"spec/controllers/not_a_controller_helpers.rb": "before_action :authenticate_user!\n",
	}
	checkLines(t, "guards", routeLines(extractFiles(t, files).Routes), `
2 GET /posts posts@index public
2 POST /posts posts@create protected
2 GET /posts/:id posts@show public id
3 GET /open open@index public
4 GET /plain plain@index unknown
6 GET /admin/users admin/users@index public
6 GET /admin/users/:id admin/users@show protected id
7 GET /admin/logs admin/logs@index protected
9 GET /login sessions@new public
10 GET /basic basic@show protected
11 GET /concern with_concern@show protected
12 GET /loop loop@show unknown
13 GET /csrf csrf@show unknown
15 GET /kept sessions@new protected
17 GET /twice twice@show unknown
`)
	for class, want := range map[string]string{"Admin::BlogPostsController": "admin/blog_posts", "HTMLController": "html", "V1::APIKeysController": "v1/api_keys", "Users": "users"} {
		if got := railsName(class); got != want {
			t.Errorf("%s is %q, want %q", class, got, want)
		}
	}
}

func TestRubySinks(t *testing.T) {
	for line, want := range map[string]string{
		"system, home = dirs, 1":                 "",
		"return system, home":                    "",
		"exec: name, raw: value":                 "",
		"if a && !raw then b end":                "",
		"Config.cache = Cache::Typhoeus.new(a)":  "",
		"::Net::HTTP.get(url)":                   SinkSSRF,
		"value.html_safe?":                       "",
		"copy = Marshal.load Marshal.dump copy":  "",
		"out = `ls #{dir.to_s.shellescape}`":     "",
		"system(\"ls #{Shellwords.escape(a)}\")": "",
		"page.execute(\"scrollTo(#{x})\")":       "",
		"Curl.select(max + 1, a)":                "",
		"out = `ls #{dir}`":                      SinkRCE,
		"out = `ls -l`":                          "",
		`out = %x(ls #{dir})`:                    SinkRCE,
		`out = %x[ls]`:                           "",
		`system("ls #{dir}")`:                    SinkRCE,
		`system "ls", dir`:                       "",
		`system cmd if cmd`:                      SinkRCE,
		`system("ls") if cmd`:                    "",
		`system(*args)`:                          SinkRCE,
		`Kernel.exec(cmd)`:                       SinkRCE,
		`redis.exec(cmd)`:                        "",
		`def system(cmd)`:                        "",
		`def exec(sql) = connection.execute("DELETE FROM a WHERE b = #{sql}")`: SinkSQLi,
		`pid = spawn(env, "x")`:                                      SinkRCE,
		`system = "x"`:                                               "",
		`exec?`:                                                      "",
		`Open3.capture3("git #{x}")`:                                 SinkRCE,
		`Open3.capture3("git", "log")`:                               "",
		`IO.popen("ls #{dir}")`:                                      SinkRCE,
		`IO.popen(["ls", dir])`:                                      "",
		`open("|ls #{dir}")`:                                         SinkRCE,
		`eval(code)`:                                                 SinkRCE,
		`eval("1 + 1")`:                                              "",
		`puts "eval(code)"`:                                          "",
		`klass.class_eval(code)`:                                     SinkRCE,
		`klass.class_eval do`:                                        "",
		`klass.instance_eval { x }`:                                  "",
		`klass.instance_eval(&block)`:                                "",
		`user.send(params[:method])`:                                 SinkRCE,
		`user.send(:name, params[:x])`:                               "",
		`user.public_send(name)`:                                     "",
		`params[:type].constantize.new`:                              SinkRCE,
		`name.constantize`:                                           "",
		`User.where("name = '#{name}'")`:                             SinkSQLi,
		`User.where("name = '" + name + "'")`:                        SinkSQLi,
		`User.where("name = '%s'" % name)`:                           SinkSQLi,
		`User.where("name = ?", name)`:                               "",
		`User.where(name: name)`:                                     "",
		`User.where(name: "#{name}")`:                                "",
		`User.where(params[:q])`:                                     SinkSQLi,
		`User.where(params.permit(:name))`:                           "",
		`User.where("id = #{id.to_i}")`:                              "",
		`User.where("#{table_name}.id = 1")`:                         "",
		`User.where.not("a = #{a}")`:                                 "",
		`User.order(params[:sort])`:                                  SinkSQLi,
		`User.order("#{column} #{dir}")`:                             SinkSQLi,
		`User.order(created_at: :desc)`:                              "",
		`User.pluck(params[:field])`:                                 SinkSQLi,
		`User.exists?(params[:id])`:                                  SinkSQLi,
		`User.exists?(id: params[:id])`:                              "",
		`User.find_by_sql "SELECT * FROM users WHERE a = #{a}"`:      SinkSQLi,
		`connection.execute("DELETE FROM a WHERE b = #{b}")`:         SinkSQLi,
		`command.execute(b)`:                                         "",
		`sql = "SELECT * FROM a WHERE b = '#{b}'"`:                   SinkSQLi,
		`logger.info "DELETE FROM a for #{b}"`:                       "",
		`File.read(path)`:                                            SinkPathTraversal,
		`File.read(Rails.root.join("a.txt"))`:                        "",
		`File.read(File.join(__dir__, "a.txt"))`:                     "",
		`File.read(Rails.root.join("files", name))`:                  SinkPathTraversal,
		`File.open("a.txt", mode)`:                                   "",
		`File.read(File.join(root, File.basename(name)))`:            SinkPathTraversal,
		`File.exist?(path)`:                                          "",
		`send_file path, type: "text/plain"`:                         SinkPathTraversal,
		`send_file "public/a.pdf"`:                                   "",
		`render file: path`:                                          SinkPathTraversal,
		`render file: "public/404.html"`:                             "",
		`Net::HTTP.get(URI(url))`:                                    SinkSSRF,
		`Net::HTTP.get(URI("http://a.test/#{id}"))`:                  "",
		`Net::HTTP.get(URI("http://#{host}/x"))`:                     SinkSSRF,
		`Net::HTTP.get(URI.parse(params[:url]))`:                     SinkSSRF,
		`URI.open(url)`:                                              SinkSSRF,
		`URI.open("http://a.test/")`:                                 "",
		`HTTParty.get(url, headers: {})`:                             SinkSSRF,
		`HTTParty.get("#{config.base_url}/x")`:                       "",
		`RestClient.post "#{host}/x", body`:                          SinkSSRF,
		`Faraday.new(url: "http://a.test")`:                          "",
		`open(url)`:                                                  SinkSSRF,
		`open(name)`:                                                 "",
		`Marshal.load(data)`:                                         SinkDeserialization,
		`Marshal.load(Marshal.dump(object))`:                         "",
		`YAML.load(text)`:                                            SinkDeserialization,
		`YAML.safe_load(text)`:                                       "",
		`YAML.load(text, permitted_classes: [Symbol])`:               "",
		`YAML.load_file(Rails.root.join("a.yml"))`:                   "",
		`YAML.load(File.read("a.yml"))`:                              "",
		`Oj.load(text, mode: :object)`:                               SinkDeserialization,
		`Oj.load(text)`:                                              "",
		`Oj.object_load(text)`:                                       SinkDeserialization,
		`raw(comment)`:                                               SinkXSS,
		`raw = comment`:                                              "",
		`raw("<br>")`:                                                "",
		`raw(t("a.b"))`:                                              "",
		`raw(@data.to_json)`:                                         "",
		`comment.body.html_safe`:                                     SinkXSS,
		`"<b>#{name}</b>".html_safe`:                                 SinkXSS,
		`"<b>".html_safe + name`:                                     "",
		`"<b>#{h(name)}</b>".html_safe`:                              "",
		`ERB.new(text).result(binding)`:                              SinkSSTI,
		`ERB.new(File.read("a.erb")).result`:                         "",
		`ERB.new("<%= 1 %>")`:                                        "",
		`render inline: "<b>#{name}</b>"`:                            SinkSSTI,
		`render inline: "<b>"`:                                       "",
		`render :show, locals: { a: params[:a] }`:                    "",
		`erb "<b>#{params[:a]}</b>"`:                                 SinkSSTI,
		`erb :index`:                                                 "",
		`Liquid::Template.parse(text)`:                               "",
		`redirect_to params[:url]`:                                   SinkOpenRedirect,
		`redirect_to(return_url)`:                                    SinkOpenRedirect,
		`redirect_to request.referer`:                                SinkOpenRedirect,
		`redirect_to users_path(params[:x])`:                         "",
		`redirect_to @user`:                                          "",
		`redirect_to action: params[:x]`:                             "",
		`redirect_to root_url`:                                       "",
		`redirect_to url_for(params.merge(only_path: true))`:         "",
		`redirect "/users/#{params[:id]}"`:                           "",
		`redirect params["next"]`:                                    SinkOpenRedirect,
		`password = ENV["DB_PASSWORD"]`:                              "",
		`password = ENV.fetch("DB_PASSWORD", "not-a-real-password")`: "",
		`password = Rails.application.credentials.db_password`:       "",
		`password = "correct-horse-battery"`:                         SinkHardcodedSecret,
	} {
		var kinds []string
		for _, s := range ScanFile("a.rb", line+"\n").Sinks {
			kinds = append(kinds, s.Kind)
		}
		if got := strings.Join(kinds, " "); got != want {
			t.Errorf("%s\n  is %q, want %q", line, got, want)
		}
	}
	heredoc := "puts <<~TEXT\n  system(cmd)\n  eval(code)\n  Run `a #{b}`\nTEXT\nsql = <<~SQL\n  SELECT 1\nSQL\nsystem(cmd)\n"
	checkLines(t, "text", sinkLines(ScanFile("a.rb", heredoc).Sinks), "9 rce system  ()")
}

func TestRubyDataFlow(t *testing.T) {
	files := map[string]string{"config/routes.rb": `Rails.application.routes.draw do
  resources :tools, only: [:index, :show, :create]
  post "/tools/load", to: "tools#restore"
  get "/tools/go", to: "tools#go"
  get "/tools/html", to: "tools#html"
  get "/tools/page", to: "tools#page"
  get "/tools/fetch", to: "tools#fetch"
  namespace :admin do
    resources :tools, only: :index
  end
end
`, "app/controllers/tools_controller.rb": `class ToolsController < ApplicationController
  def index
    name = clean(params[:cmd])
    system("ls #{name}")
  rescue ArgumentError
    system("log #{name}")
  ensure
    system("end #{params["last"]}")
  end

  def show
    file = params.fetch(:id)
    if file
      send_file File.join(ROOT, file)
    end
    send_file(file)
  end

  def create
    user = params.require(:user).permit(:name, :role)
    User.where("name = '#{user[:name]}'")
  end

  def restore
    data = Base64.decode64(request.body.read)
    Marshal.load(data)
  end

  def go = redirect_to(params[:next])

  def html
    title = cookies[:title]
    safe = cookies.signed[:title]
    raw(title)
    raw(safe)
  end

  def page
    template = request.headers["X-Template"]
    [1].each do |x|
      render inline: template
    end
  end

  def fetch
    %w[a b].each { |x| p x }
    url = params.dig(:remote, :url)
    Net::HTTP.get(URI(url))
  end

  private

  def clean(x) = x.strip

  def unused(x)
    system(x)
  end
end
`, "app/controllers/admin/tools_controller.rb": "module Admin\n  class ToolsController < Admin::BaseController\n    def index\n      eval(params[:code])\n    end\n  end\nend\n",
		"web.rb": `get "/hello/:name" do |who|
  who = who.strip
  system("echo #{who}")
end
post "/run" do
  payload = JSON.parse(request.body.read)
  system(payload["cmd"])
end
get("/x") { eval(params["x"]) }
`}
	want := []string{
		"rce GET /tools (cmd) app/controllers/tools_controller.rb:4",
		"rce GET /tools (last) app/controllers/tools_controller.rb:8",
		"path_traversal GET /tools/:id (id) app/controllers/tools_controller.rb:14",
		"sqli POST /tools (name) app/controllers/tools_controller.rb:21",
		"deserialization POST /tools/load () app/controllers/tools_controller.rb:26",
		"open_redirect GET /tools/go (next) app/controllers/tools_controller.rb:29",
		"xss GET /tools/html (title) app/controllers/tools_controller.rb:34",
		"xss GET /tools/html () app/controllers/tools_controller.rb:35",
		"ssti GET /tools/page (X-Template) app/controllers/tools_controller.rb:41",
		"ssrf GET /tools/fetch (remote) app/controllers/tools_controller.rb:48",
		"rce GET /admin/tools (code) app/controllers/admin/tools_controller.rb:4",
		"rce GET /hello/:name (name) web.rb:3",
		"rce POST /run (cmd) web.rb:7",
		"rce GET /x (x) web.rb:9",
	}
	checkLeads(t, extractFiles(t, files), want...)
	checkLines(t, "calls", sinkLines(ScanFile("a.rb", files["app/controllers/tools_controller.rb"]).Sinks), `
4 rce system ToolsController.index (cmd)
6 rce system ToolsController.index (cmd)
8 rce system ToolsController.index (last)
14 path_traversal send_file ToolsController.show (id)
16 path_traversal send_file ToolsController.show (id)
21 sqli where ToolsController.create (name)
26 deserialization Marshal.load ToolsController.restore ()
29 open_redirect redirect_to ToolsController.go (next)
34 xss raw ToolsController.html (title)
35 xss raw ToolsController.html ()
41 ssti render inline ToolsController.page (X-Template)
48 ssrf Net::HTTP ToolsController.fetch (remote)
56 rce system ToolsController.unused ()
`)
	for name, src := range files {
		files[name] = strings.ReplaceAll(src, "\n", "\r\n")
	}
	checkLeads(t, extractFiles(t, files), want...)
}

// A value that is written over is gone, unless that happens in a branch only.
func TestRubyValuesWrittenOver(t *testing.T) {
	checkLeads(t, extractFiles(t, map[string]string{"app.rb": `get "/over" do
  host = params[:host]
  host = "localhost"
  system("ping #{host}")
end
get "/kept" do
  host = params[:host]
  if ENV["LOCAL"]
    host = "localhost"
  end
  system("ping #{host}")
end
def ping(name)
  host = name
  host = params[:name]
  host = "localhost"
  system("ping #{host}")
end
get("/method") { ping("a") }
`}),
		"rce GET /over () app.rb:4",
		"rce GET /kept (host) app.rb:11",
	)
}

func TestRubyFunctions(t *testing.T) {
	checkLines(t, "functions", sinkLines(ScanFile("a.rb", `module A
  class B::C
    def self.one(x)
      if x
        system(x)
      end
      system(x)
    end

    private def two? = system(x)

    def three!
      x.each do |y|
        system(y)
      end
      system(x) unless x
    rescue StandardError => e
      system(e)
    ensure
      system(x)
    end
    protected
    system(x)
    define_method(:four) do |x|
      system(x)
    end
  end
  def five
    system(x)
  end
end
system(x)
class D
private
  def six
    system(x)
  end
end
`).Sinks), `
5 rce system C.one ()
7 rce system C.one ()
10 rce system C.two? ()
14 rce system C.three! ()
16 rce system C.three! ()
18 rce system C.three! ()
20 rce system C.three! ()
23 rce system  ()
25 rce system C.four ()
29 rce system A.five ()
32 rce system  ()
36 rce system D.six ()
`)
}

func TestRubyPages(t *testing.T) {
	for name, tc := range map[string]struct{ file, src, want string }{
		"page": {"app/views/a.html.erb", `<h1 title="it's">system(x)</h1>
<%# raw(x) %>
<%= raw(@comment.body) %>
<%== params[:q] %>
<%= link_to "a", raw_path %> raw(x)
<%= @comment.body %>
<% ` + "`ls #{params[:dir]}`" + ` %>
`, `
3 xss raw  ()
4 xss <%==  (q)
7 rce shell  (dir)
`},
		"starts with text":        {"app/views/mail.text.erb", "Hello, it's for you\n<%= raw(x) %>\neval(x)\n", "2 xss raw  ()"},
		"program with a template": {"a.rb", "x = 'it'\nt = \"\n<%= raw(x) %>\n\"\nsystem(x)\n", "5 rce system  ()"},
	} {
		checkLines(t, name, sinkLines(ScanFile(tc.file, tc.src).Sinks), tc.want)
	}
}

func TestRubyEntrypoints(t *testing.T) {
	for file, tc := range map[string]struct{ src, want string }{
		"tool.rb":   {"def main; end\nif __FILE__ == $0\n  main\nend\nif __FILE__ == \"x\"\nend\n", "2 main main"},
		"tool2.rb":  {"if $PROGRAM_NAME == __FILE__\nend\n", "1 main main"},
		"config.ru": {"require './app'\nrun Rails.application\nrun Shop::App\n# run Old\n", "2 network Rails\n3 network Shop::App"},
		"app/jobs/a.rb": {"class CleanJob < ApplicationJob\n  def perform(id)\n  end\nend\nclass Mail\n  include Sidekiq::Job\n  def perform\n  end\nend\nclass Show\n  def perform\n  end\nend\n",
			"2 job CleanJob.perform\n7 job Mail.perform"},
		"lib/a.rake": {"namespace :db do\n  namespace :data do\n    task :clean => :environment do\n    end\n  end\n  task load: :environment do\n  end\nend\ntask \"all\"\ntask name\n",
			"3 job db:data:clean\n6 job db:load\n9 job all"},
		"handler.rb": {"def lambda_handler(event:, context:)\nend\nclass H\n  def self.process(event:, context:)\n  end\n  def other(event)\n  end\nend\n",
			"1 serverless lambda_handler\n4 serverless H.process"},
		"middleware.rb": {"class M\n  def call(env)\n  end\n  def call(x)\n  end\nend\n", "2 network M.call"},
		"channel.rb":    {"class Chat < ApplicationCable::Channel\n  def subscribed\n  end\n  def receive(data)\n  end\nend\nclass X\n  def subscribed\n  end\nend\n", "2 network Chat.subscribed\n4 network Chat.receive"},
	} {
		for _, src := range []string{tc.src, strings.ReplaceAll(tc.src, "\n", "\r\n")} {
			checkLines(t, file, entryLines(ScanFile(file, src).Entrypoints), tc.want)
		}
	}
}

func TestRubyFirstParty(t *testing.T) {
	for rel, want := range map[string]bool{
		"app/models/user.rb": true, "app/models/contest.rb": true, "lib/latest.rb": true, "app/schema.rb.erb": true,
		"spec/user_spec.rb": false, "lib/user_spec.rb": false, "lib/user_test.rb": false, "lib/test_user.rb": false, "db/schema.rb": false, "lib/a_pb.rb": false,
	} {
		if got := FirstPartyPath(rel); got != want {
			t.Errorf("%s: %v, want %v", rel, got, want)
		}
	}
}

func TestRailsHandlerRef(t *testing.T) {
	r := SourceRoute{File: "config/routes.rb", Handler: "admin/blog_posts@show"}
	if h := handlerOf(r); h.owner != "Admin::BlogPostsController" || h.name != "show" {
		t.Errorf("%+v", h)
	}
	r.File = "routes/web.php"
	r.Handler = "UserController@show"
	if h := handlerOf(r); h.owner != "UserController" || h.name != "show" {
		t.Errorf("%+v", h)
	}
}

func TestRubyAndCSharpLimits(t *testing.T) {
	long := strings.Repeat("a", maxRoutePath)
	for file, src := range map[string]string{
		"config/routes.rb": "get \"/" + long + "\", to: \"a#b\"\n" + strings.Repeat("get \"/a\", to: \"a#b\"\n", maxFileRoutes+9),
		"a.cs":             "public class AController : Controller {\n[HttpGet(\"/" + long + "\")] public int A() => 1;\n" + strings.Repeat("[HttpGet(\"/a\")] public int A() => 1;\n", maxFileRoutes+9) + "}\n",
	} {
		lang := languageForExt(path.Ext(file))
		routes := moreLanguages[lang].routes(file, nil, strings.Split(src, "\n"))
		if len(routes) < maxFileRoutes-1 || len(routes) > maxFileRoutes || routes[0].Path != "/a" {
			t.Errorf("%s: %d routes, the first is %.20s", file, len(routes), routes[0].Path)
		}
	}
	for file, src := range map[string]string{
		"config/routes.rb": strings.Repeat("resources :a, :b\n", maxFileRoutes),
		"a.cs":             strings.Repeat("app.MapMethods(\"/a\", new[] { \"GET\", \"PUT\", \"POST\" }, a);\n", maxFileRoutes),
		"b.cs":             "public class AController : Controller {\n" + strings.Repeat("[HttpGet(\"/a\"), HttpPut(\"/b\"), HttpPost(\"/c\")] public int A() => 1;\n", maxFileRoutes) + "}\n",
	} {
		if n := len(ScanFile(file, src).Routes); n != maxFileRoutes {
			t.Errorf("%s: %d routes", file, n)
		}
	}
}
