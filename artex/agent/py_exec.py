# The persistent Python interpreter behind the py_exec tool (py_exec.go). It reads
# this program from its standard input, holds the variables of one session and runs
# one request at a time. Without the sandbox it is a child of the server, with the
# socket for the requests as descriptor 3 (role "local"). In a worker container each
# call runs this program from the command line as a "client", which finds the
# interpreter of its session (role "serve") on a Unix socket or starts it. Each
# request brings the pipe for its output, so a process that an earlier call left in
# the background cannot write into it. Before a local interpreter starts, a process of
# the role "check" compiles the code that waits for it.
import base64
import functools
import hashlib
import io
import json
import linecache
import os
import pathlib
import re
import socket
import sys
import time
import traceback
import types
import urllib.parse
import urllib.request
import warnings

# Each call has its own proxy token, and capture can be switched between calls,
# so these variables are set or removed before every request.
ENV = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
       "http_proxy", "https_proxy", "all_proxy", "no_proxy", "NODE_USE_ENV_PROXY",
       "SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "GIT_SSL_CAINFO", "NODE_EXTRA_CA_CERTS")


class EnvProxyHandler(urllib.request.ProxyHandler):
    """Reads the proxy variables at each request unless it is given proxies, so an
    opener kept from an earlier call follows the proxy of the current one."""

    def __init__(self, proxies=None):
        super().__init__({} if proxies is None else proxies)
        if proxies is None:
            for kind in ("http", "https", "ftp"):
                setattr(self, kind + "_open", functools.partial(self._from_env, kind))

    def _from_env(self, kind, req):
        proxy = urllib.request.getproxies().get(kind)
        return self.proxy_open(req, proxy, kind) if proxy else None


class BadCode(SystemExit):
    """The code of a call does not compile. The argument is what the model reads: an
    interpreter prints it and gives the call exit code 1, as for each SystemExit."""


def compiled(source, filename):
    """Compiles the code of a call. compile also refuses what ast.parse lets pass, for
    example a return outside of a function."""
    try:
        return compile(source, filename, "exec")
    except (SyntaxError, ValueError, MemoryError, RecursionError) as e:
        error = e

    def plain(text):
        return "".join(c if c.isprintable() else repr(c)[1:-1] for c in text)

    head, reason, excerpt = type(error).__name__, str(error) or "the code is nested too deeply", ""
    if isinstance(error, SyntaxError):
        reason = error.msg
        if error.lineno:
            line, column = error.text, max(0, error.offset or 0)
            if line is None:
                # An error found after the parser: it has no line, and its column counts bytes.
                line = "".join(re.split("\r\n|\r|\n", source)[error.lineno - 1:error.lineno])
                if column:
                    column = len(line.encode()[:column - 1].decode(errors="ignore")) + 1
            head += " at line %d" % error.lineno
            if column:
                head += ", column %d" % column
            # At most 200 characters of the line, around the column.
            at = max(0, column - 1)
            start = max(0, at - 100)
            before = "    " + ("..." if start else "") + plain(line[start:at])
            excerpt = "\n" + before + plain(line[at:start + 200].rstrip("\r\n"))
            if column:
                excerpt += "\n" + " " * len(before) + "^"
    raise BadCode("%s: %s%s\nNothing was run; the session and its variables are unchanged."
                  % (head, reason[:300], excerpt))


def check(source):
    """Compiles the code of a call whose interpreter is still to start, so bad code
    neither starts it nor stops the one it replaces. That one shows the warnings."""
    warnings.simplefilter("ignore")
    compiled(source, "<py_exec>")


def interpret(requests, private):
    """Runs the requests of a generator: pairs of a request and the descriptor of
    its output. private lists the descriptors a forked child must not keep."""
    pid = os.getpid()
    null = os.open(os.devnull, os.O_RDWR)
    urllib.request.ProxyHandler = EnvProxyHandler
    main = types.ModuleType("__main__")
    names = main.__dict__
    names.update(json=json, re=re, base64=base64, hashlib=hashlib, urllib=urllib, pathlib=pathlib)
    http = None
    try:
        import requests as client_library
        http = names["http"] = client_library.Session()
    except ImportError:
        pass
    given = set(names) | {"SHARED_DIR"}
    sys.modules["__main__"] = main
    sys.argv = [""]
    # Last, so a file of the work directory never replaces a standard module.
    sys.path.append("")

    def forget():
        while private:
            os.close(private.pop())

    if hasattr(os, "register_at_fork"):
        os.register_at_fork(after_in_child=forget)

    def attach(out):
        """Points the standard streams at out, whatever user code did to them."""
        for source, fd in ((null, 0), (out, 1), (out, 2)):
            os.dup2(source, fd)
        sys.stdout, sys.stderr = (
            io.TextIOWrapper(open(fd, "wb", 0, closefd=False), encoding="utf-8",
                             errors="backslashreplace", newline="\n", write_through=True)
            for fd in (1, 2))

    def report(error):
        """Prints an exception and returns the exit code of the call."""
        if error is None:
            return 0
        if isinstance(error, SystemExit):
            if error.code is None or isinstance(error.code, int):
                code = int(error.code or 0)
                if -(1 << 63) <= code < (1 << 63):
                    return code
                return 1
            print(error.code, file=sys.stderr)
            return 1
        # tb_next skips the frame of this file.
        traceback.print_exception(type(error), error, error.__traceback__.tb_next)
        return 1

    last, count = None, 0
    for req, out in requests:
        attach(out)
        env = req["env"]
        changed = [name for name in ENV if os.environ.get(name) != env.get(name)]
        for name in changed:
            if name in env:
                os.environ[name] = env[name]
            else:
                del os.environ[name]
        if changed and http:
            http.close()  # drops the connections made with the token of an earlier call
        status = {}
        if last not in (None, req["who"]):
            own = sorted(n for n, v in list(names.items())
                         if isinstance(n, str) and n.isidentifier() and n[0] != "_"
                         and n not in given and not isinstance(v, types.ModuleType))
            text = ", ".join(own[:20])
            status = {"prev": last, "names": text[:300] + (", ..." if len(own) > 20 or len(text) > 300 else "")}
        last = req["who"]
        source, error = req["code"], None
        count += bool(source)
        filename = "<py_exec %d>" % count
        linecache.cache[filename] = (len(source), None, source.splitlines(True), filename)
        try:
            code = compiled(source, filename)
            os.chdir(req["cwd"])
            names["SHARED_DIR"] = pathlib.Path(os.path.abspath("../shared"))
            exec(code, names)
        except BaseException as e:
            error = e
        if os.getpid() != pid:
            os._exit(report(error) & 255)  # a child of os.fork must never read the next request
        for stream in (sys.stdout, sys.stderr):
            try:
                stream.flush()
            except Exception:
                pass
        attach(out)
        try:
            status["exit"] = report(error)
            os.write(out, (req["mark"] + json.dumps(status) + "\n").encode())
        except OSError:
            pass  # the client is gone
        error = None
        for fd in (1, 2):
            os.dup2(null, fd)


def receive(conn, private):
    """Reads a request, one line, and the descriptor of its output, which comes with
    the first byte. None: the other side closed the connection before the end."""
    data, fds, _, _ = socket.recv_fds(conn, 1, 1)
    if not fds:
        return None
    private += fds
    os.set_inheritable(fds[0], False)
    while not data.endswith(b"\n"):
        chunk = conn.recv(65536)
        if not chunk:
            os.close(fds[0])
            return None
        data += chunk
    return json.loads(data), fds[0]


def local_requests(private):
    channel = socket.socket(socket.AF_UNIX, fileno=os.dup(3))
    os.close(3)
    while True:
        private[:] = [channel.fileno()]
        request = receive(channel, private)
        if not request:
            os._exit(0)  # the server closed the channel
        yield request
        os.close(request[1])


def socket_requests(path, ready, private):
    expired = socket.timeout  # before user code can replace it
    listener = socket.socket(socket.AF_UNIX)
    try:
        listener.bind(path)
        listener.listen(128)
        listener.settimeout(2)
        own = os.stat(path).st_ino
    except OSError as e:
        os.write(ready, str(e).encode())
        os._exit(1)
    os.write(ready, b"ok")
    os.close(ready)
    while True:
        private[:] = [listener.fileno()]
        try:
            conn, _ = listener.accept()
        except expired:
            try:
                if os.stat(path).st_ino == own:
                    continue
            except OSError:
                pass
            os.killpg(0, 9)  # /tmp was emptied: no call can reach, count or stop this one
        conn.settimeout(None)  # user code can set a default timeout
        private.append(conn.fileno())
        request = receive(conn, private)
        if request:  # else a client that only counts the sessions
            yield request
            os.close(request[1])
        conn.close()


class Refused(Exception):
    """The call cannot run; the argument is part of the status."""


class Stopped(Exception):
    pass


class Output:
    """The first bytes of an output that ends with the mark and a status line."""

    def __init__(self, mark, limit, max_status):
        self.mark, self.limit, self.max_status = mark, limit, max_status
        self.head, self.rest, self.cut, self.status = bytearray(), b"", False, None

    def feed(self, chunk):
        self.rest += chunk
        at = self.rest.find(self.mark)
        self.keep(at if at >= 0 else max(0, len(self.rest) - len(self.mark) + 1))
        if at >= 0:
            line, end, _ = self.rest[len(self.mark):].partition(b"\n")
            if end or len(line) > self.max_status:
                self.status = line

    def keep(self, size):
        room = self.limit - len(self.head)
        self.cut = self.cut or size > room
        self.head += self.rest[:min(size, room)]
        self.rest = self.rest[size:]


def client(opt, code):
    import fcntl
    import select
    import signal
    import struct

    def stop(*_):
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        raise Stopped

    def dial(name):
        """Connects to a session. None: nothing answers there."""
        conn = socket.socket(socket.AF_UNIX)
        conn.settimeout(1)
        try:
            conn.connect(opt["dir"] + "/" + name)
        except (FileNotFoundError, ConnectionRefusedError):
            conn.close()
            return None
        return conn

    def leader(conn):
        # The interpreter leads its own process group and called listen itself.
        return struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[0]

    def crowded(conn):
        """Whether the threads and processes of the interpreter leave fewer than "spare"
        free in the container. With none free no command starts, not even a reset."""
        try:
            with open(opt["pids"] + "max") as most, open(opt["pids"] + "current") as now:
                if int(most.read()) - int(now.read()) >= opt["spare"]:
                    return False
        except (OSError, ValueError):
            return False  # no limit, or none to read
        pid, count = leader(conn), 0
        for name in filter(str.isdigit, os.listdir("/proc")):
            try:
                with open("/proc/" + name + "/stat", "rb") as f:
                    fields = f.read().rpartition(b")")[2].split()
            except OSError:
                continue  # it has ended
            if int(fields[2]) == pid:
                count += int(fields[17])
        return count >= opt["spare"]

    def kill(conn):
        pid = leader(conn)
        # The socket goes too: a child of user code must not answer for it.
        try:
            os.unlink(opt["dir"] + "/" + sock)
        except FileNotFoundError:
            pass
        try:
            os.killpg(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass

    def start():
        """Starts the interpreter as an orphan, so it outlives this command."""
        with open("/proc/self/cmdline", "rb") as f:
            argv = f.read().split(b"\0")
        at = argv.index(b"-c")
        # The program goes in on standard input. In the command line it would fill each
        # list of the processes and match what a worker stops its own ones by.
        program = os.memfd_create("py_exec")
        os.write(program, argv[at + 1])
        os.lseek(program, 0, os.SEEK_SET)
        done, ready = os.pipe()
        if os.fork() == 0:
            try:
                if os.fork() == 0:
                    os.setsid()
                    null = os.open(os.devnull, os.O_RDWR)
                    for source, fd in ((program, 0), (null, 1), (null, 2)):
                        os.dup2(source, fd)
                    os.set_inheritable(ready, True)
                    os.execv(sys.executable, argv[:at] + ["-", "serve", opt["dir"] + "/" + sock, str(ready)])
            finally:
                os._exit(0)
        os.close(ready)
        os.wait()
        if not select.select([done], [], [], max(0, limit - time.monotonic()))[0]:
            raise Refused({"error": "the interpreter did not start in time"})
        text = os.read(done, 4096)
        if text != b"ok":
            raise Refused({"error": "the interpreter did not start: " + text.decode(errors="replace")})

    def connect():
        conn = dial(sock)
        if conn and not opt["reset"]:
            return conn  # it compiles the code itself, under the limits the session has set
        check(code)
        with open(opt["dir"] + "/lock", "w") as lock:
            while True:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() > limit:
                        raise Refused({"error": "another session of the task is still starting"})
                    time.sleep(0.05)
            if conn:
                kill(conn)
            others = []
            for name in os.listdir(opt["dir"]):
                if name == "lock":
                    continue
                other = dial(name)
                if other:
                    other.close()
                    others.append(name[:-2])
                else:
                    os.unlink(opt["dir"] + "/" + name)
            if len(others) >= opt["cap"]:
                raise Refused({"full": sorted(others)})
            status["new"] = True
            start()
        return dial(sock)

    sock = opt["session"] + ".s"
    limit = time.monotonic() + 10
    mark = os.urandom(16).hex()
    output, status, conn = Output(mark.encode(), opt["max_output"], opt["max_status"]), {}, None
    signal.signal(signal.SIGTERM, stop)
    try:
        os.makedirs(opt["dir"], 0o700, exist_ok=True)
        conn = connect()
        deadline = time.monotonic() + opt["timeout_ms"] / 1000
        read, write = os.pipe()
        # The interpreter gets a pipe of its own, never this command's output: a
        # background process of user code would keep the command open.
        socket.send_fds(conn, [b" "], [write])
        os.close(write)
        conn.settimeout(opt["timeout_ms"] / 1000)
        conn.sendall(json.dumps({
            "code": code, "cwd": os.getcwd(), "who": opt["who"], "mark": mark,
            "env": {name: os.environ[name] for name in ENV if name in os.environ},
        }).encode() + b"\n")
        sources, end, drain_left = [read, conn], "timeout", None
        while output.status is None:
            left = deadline - time.monotonic()
            if left <= 0 and drain_left is None:
                # Freeze the final drain strictly to bytes already buffered in
                # the pipe at deadline expiry so late writes cannot be accepted.
                sources = [read]
                try:
                    import fcntl, termios
                    drain_left = struct.unpack(
                        "i", fcntl.ioctl(read, termios.FIONREAD, b"\x00\x00\x00\x00")
                    )[0]
                except (ImportError, OSError):
                    break
                if drain_left <= 0:
                    break
            timeout = left if conn in sources else 0
            readable = select.select(sources, [], [], max(timeout, 0))[0]
            if conn in readable:
                # The interpreter ended the request or is dead: all it wrote is in the pipe.
                sources, end = [read], "died"
            if read in readable:
                limit = 65536 if drain_left is None else min(65536, drain_left)
                if limit <= 0:
                    break
                chunk = os.read(read, limit)
                if not chunk:
                    end = "died"
                    break
                output.feed(chunk)
                if drain_left is not None:
                    drain_left -= len(chunk)
                    if drain_left <= 0:
                        break
            elif not readable:
                break  # timed out or the pipe is empty
        if output.status is None:
            status[end] = True
            kill(conn)
        elif crowded(conn):
            status["crowded"] = True
            kill(conn)
    except Refused as e:
        status = e.args[0]
    except BadCode as e:
        output.head += e.code.encode() + b"\n"
        output.status = b'{"exit": 1}'
    except Stopped:
        status["stopped"] = True
        if conn:
            kill(conn)
    except socket.timeout:
        status["timeout"] = True
        kill(conn)
    except OSError as e:
        status = {"error": str(e)}
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    if output.status is None:
        output.keep(len(output.rest))
    else:
        status["line"] = output.status.decode(errors="replace")
    status["cut"] = output.cut
    sys.stdout.buffer.write(json.dumps(status).encode() + b"\n" + output.head)
    sys.stdout.flush()
    # The runner explains a refusal of the file policy only for a command that failed.
    sys.exit(output.status is not None and not output.status.endswith(b'"exit": 0}'))


role = sys.argv[1]
if role == "client":
    client(json.loads(sys.argv[2]), base64.urlsafe_b64decode(sys.argv[3]).decode())
elif role == "check":
    try:
        check(sys.stdin.buffer.read().decode())
    except BadCode as e:
        print(json.dumps({"problem": e.code}))
elif role == "serve":
    keep = {0, 1, 2, int(sys.argv[3])}
    for number in os.listdir("/proc/self/fd"):
        if int(number) not in keep:
            try:
                os.close(int(number))
            except OSError:
                pass  # the descriptor of the listing itself
    descriptors = []
    interpret(socket_requests(sys.argv[2], int(sys.argv[3]), descriptors), descriptors)
else:
    # AutoAR: a session keeps its memory between calls. When memory runs out, it has to end and
    # not the engine, which all hunts share (firstToGo in server/run_browser_linux.go).
    try:
        pathlib.Path("/proc/self/oom_score_adj").write_text("700")
    except OSError:
        pass  # not on Linux
    descriptors = []
    interpret(local_requests(descriptors), descriptors)
