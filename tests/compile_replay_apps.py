#!/usr/bin/python3
"""Application Manager applications (CMP-01) equivalence: the lab compiler (reference) compiles edited copies of the recorded lab
inputs with Passenger includes of each application kind and with every refused case, and the product compiler must produce
byte-identical output for each (tests/compile_replay.php with a scenario file)."""
import json
import os
import re
import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "build/vm-qualification"))
import app_servers as apps
import tenant_isolation_probe as iso

PHP = "/usr/local/cpanel/3rdparty/php/84/bin/php"
FIXTURE = json.loads((ROOT / "tests/Fixtures/lab-snapshot/compile-production.json").read_text())
A = "olstest1.example.test"
B = "olstest2.example.test"
VHOST = "blog.olstest1.example.test"
USER = "olscpa"
HOME = "/home/olscpa"
NODE, PYTHON, RUBY = "/opt/cpanel/ea-nodejs20/bin/node", "/usr/bin/python3.9", "/opt/cpanel/ea-ruby27/root/usr/bin/ruby"
RUNUSER = ["/usr/sbin/runuser", "-u", USER, "--"]


def read(user, path):
    return ["/usr/sbin/runuser", "-u", user, "--", "/usr/bin/cat", f"/home/{user}/public_html/{path}"]


def include(scheme, name="app.conf", vhost=VHOST, user=USER):
    return f"{apps.INCLUDE_ROOT}/{scheme}/2_4/{user}/{vhost}/{name}"


def passenger(kind, uri, root, extra="", binary=None, startup=None):
    binary = binary or {"node": NODE, "wsgi": PYTHON, "rack": RUBY}[kind]
    field = {"node": "PassengerNodejs", "wsgi": "PassengerPython", "rack": "PassengerRuby"}[kind]
    startup = startup or {"node": "app.js", "wsgi": "passenger_wsgi.py", "rack": "config.ru"}[kind]
    return (f"<IfModule passenger_module>\n    PassengerAppRoot \"{root}\"\n    PassengerBaseURI \"{uri}\"\n    PassengerAppType {kind}\n"
            f"    PassengerStartupFile {startup}\n    {field} \"{binary}\"\n    PassengerAppEnv production\n{extra}</IfModule>\n")


CATCH_ALL = "RewriteRule . /index.php [L]\n"


class Scenario:
    """The recorded calls with the includes of one vhost, and the probes of the applications, added."""

    def __init__(self, text=None, listing=None, **options):
        self.calls = json.loads(json.dumps(FIXTURE["calls"]))
        self.listed = []
        if options.get("rewrites"):
            # The site's own rewrite rules (the account's root .htaccess leads every vhost's); RV-69: they are proven not to match
            # the application's URIs, or they keep the vhost on Apache.
            for call in self.calls:
                if call["argv"] == read(USER, ".htaccess"):
                    call["stdout"] += "RewriteEngine On\n" + (options["rewrites"] if isinstance(options["rewrites"], str) else CATCH_ALL)
            # The probes of the URI's directories, recorded only where the compile reaches them (the walk stops at a link).
            walk = ""
            for part in options.get("uri", "/app").strip("/").split("/") if options.get("probe") else []:
                walk += "/" + part
                state = options.get("link", {}).get(walk)
                self.set([*RUNUSER, "/usr/bin/find", "-P", f"{HOME}/public_html/blog{walk}", "-maxdepth", "0", "-type", "d", "-readable",
                          "-printf", "%u\\0"], 1 if state is None else 0, USER + "\0" if state == "dir" else "")
                if state == "link":
                    break
        if options.get("sub"):
            # A .htaccess inside the document root, in the directory of the application's URI.
            for call in self.calls:
                if call["argv"][4:6] == ["/usr/bin/find", "-H"] and call["argv"][6] == f"{HOME}/public_html/blog":
                    call["stdout"] += f"f{HOME}/public_html/blog{options['uri']}/.htaccess\0"
            self.set([*RUNUSER, "/usr/bin/cat", f"{HOME}/public_html/blog{options['uri']}/.htaccess"], 0, options["sub"])
        self.options = options
        if text is not None:
            self.include(text, **{k: v for k, v in options.items() if k in ("vhost", "user", "std", "ssl")})

    def include(self, text, vhost=VHOST, user=USER, std=None, ssl=None):
        for scheme, body in (("std", text if std is None else std), ("ssl", text if ssl is None else ssl)):
            if body is False:
                continue
            path = include(scheme, vhost=vhost, user=user)
            self.listed.append(path)
            self.set(["/usr/bin/cat", path], 0, body)
        self.listing()

    def listing(self, exit_code=0, paths=None):
        self.set(apps.LISTING, exit_code, "".join(p + "\0" for p in (self.listed if paths is None else paths)))

    def set(self, argv, exit_code, stdout):
        self.calls = [c for c in self.calls if c["argv"] != argv]
        self.calls.append({"name": "added", "argv": argv, "exit_code": exit_code, "stdout": stdout})

    def probes(self, kind, root, startup, binary, fail=(), built=None):
        """The account-side checks of one application; `fail` names the probes that fail (root, startup, binary, starter, ...)."""
        find = lambda path, shape: [*RUNUSER, "/usr/bin/find", "-P", path, "-maxdepth", "0", "-type", shape, "-readable", "-printf", "%u\\0"]
        self.set(find(f"{HOME}/public_html/blog", "d"), 0 if "docroot" not in fail else 1, USER + "\0" if "docroot" not in fail else "")
        if "docroot" in fail:
            return self  # nothing else is probed
        self.set(find(root, "d"), 1 if "root" in fail else 0, "" if "root" in fail else USER + "\0")
        self.set([*RUNUSER, "/usr/bin/find", "-P", f"{HOME}/logs", "-maxdepth", "0", "-type", "d", "-readable", "-writable", "-printf", "%u\\0"],
                 1 if "logs" in fail else 0, "" if "logs" in fail else USER + "\0")
        self.set(find(f"{root}/{startup}", "f"), 1 if "startup" in fail else 0, "" if "startup" in fail else USER + "\0")
        self.set(["/usr/bin/test", "-x", binary], 1 if "binary" in fail else 0, "")
        starter = {"node": apps.NODE_ESM_STARTER if startup.endswith(".mjs") else apps.NODE_STARTER, "rack": apps.RACK_STARTER,
                   "wsgi": apps.WSGI_STARTER}[kind]
        self.set(["/usr/bin/test", "-f", starter], 1 if "starter" in fail else 0, "")
        if kind == "wsgi" and "starter" not in fail:
            self.set(["/usr/bin/cat", apps.WSGI_STARTER], 0, "\x7fELF\x02\x01\0libpython" + (built or binary.rsplit("python", 1)[1]) + ".so.1.0\0")
        if kind == "rack" and "starter" not in fail:
            self.set([*RUNUSER, binary, "-e", apps.RUBY_CHECK], 1 if "gems" in fail else 0, "")
        return self


def native(kind, uri="/app", root=f"{HOME}/app", extra="", startup=None, fail=(), built=None, **options):
    startup = startup or {"node": "app.js", "wsgi": "passenger_wsgi.py", "rack": "config.ru"}[kind]
    binary = {"node": NODE, "wsgi": PYTHON, "rack": RUBY}[kind]
    return Scenario(passenger(kind, uri, root, extra, startup=startup), uri=uri, **options).probes(kind, root, startup, binary, fail, built)


def cpanel(uri="/nodeapp", root=f"{HOME}/nodeapp", location=None, directory=None, env="", directory_lines=None, extra_section=""):
    """The include cPanel's Application Manager writes (all three interpreters, no type, no startup file)."""
    lines = directory_lines or ["Allow from all", "Options -MultiViews", "Options -Indexes", "Require all granted"]
    return (f"<Location \"{location or uri}\">\n    <IfModule mod_passenger.c>\n        PassengerAppEnv \"production\"\n\n"
            f"        PassengerEnabled on\n        PassengerBaseURI \"{uri}\"\n        PassengerAppRoot \"{root}\"\n"
            f"        PassengerAppGroupName \"{USER} - cmp01node\"\n{env}        PassengerRuby /usr/bin/ruby\n"
            f"        PassengerPython /usr/bin/python3.9\n        PassengerNodejs {NODE}\n    </IfModule>\n</Location>\n{extra_section}"
            f"<Directory \"{directory or root}\">\n" + "".join(f"    {line}\n" for line in lines) + "</Directory>\n")


def detected(scenario, root, present):
    """The autodetection probes of one application root: which of config.ru, passenger_wsgi.py, app.js are files of the account."""
    for file in ("config.ru", "passenger_wsgi.py", "app.js"):
        ok = file in present
        scenario.set([*RUNUSER, "/usr/bin/find", "-P", f"{root}/{file}", "-maxdepth", "0", "-type", "f", "-readable", "-printf", "%u\\0"],
                     0 if ok else 1, USER + "\0" if ok else "")
    return scenario


SCENARIOS = {}
EXPECT = {}


def accept(label, scenario, vhost=VHOST):
    SCENARIOS[label] = scenario.calls
    EXPECT[label] = ("native", vhost)


def refuse(label, scenario, text, vhost=VHOST):
    SCENARIOS[label] = scenario.calls
    EXPECT[label] = ("hybrid", vhost, text)


accept("node", native("node", extra="    SetEnv API_URL \"https://example.test/api\"\n    SetEnv EMPTY \"\"\n"))
accept("node-esm", native("node", startup="server.mjs"))
accept("python-wsgi", native("wsgi", uri="/py/shop", root=f"{HOME}/apps/shop"))
accept("ruby-rack", native("rack", uri="/rb"))
accept("development-mode", Scenario(passenger("node", "/app", f"{HOME}/app").replace("production", "development")).probes(
    "node", f"{HOME}/app", "app.js", NODE))
# RV-72: cPanel 11.138.0.37 and later write PassengerAppType nodejs / python (its interface's names); Passenger takes both.
accept("type-nodejs", Scenario(passenger("node", "/app", f"{HOME}/app").replace("PassengerAppType node\n", "PassengerAppType nodejs\n")).probes(
    "node", f"{HOME}/app", "app.js", NODE))
accept("type-python", Scenario(passenger("wsgi", "/app", f"{HOME}/app").replace("PassengerAppType wsgi\n", "PassengerAppType python\n")).probes(
    "wsgi", f"{HOME}/app", "passenger_wsgi.py", PYTHON))
# Two applications of one vhost, one of each kind, and the type taken from the interpreter directive.
two = Scenario(passenger("node", "/n", f"{HOME}/n") + passenger("wsgi", "/p", f"{HOME}/p").replace("    PassengerAppType wsgi\n", ""))
two.probes("node", f"{HOME}/n", "app.js", NODE).probes("wsgi", f"{HOME}/p", "passenger_wsgi.py", PYTHON)
accept("two-applications", two)

# cPanel's own include (Location, IfModule, Directory; three interpreters and no type): the type is what Passenger autodetects.
CP_ROOT = f"{HOME}/nodeapp"
# Environment variables as cPanel writes them (verified on the lab with edit_application envvar_name/envvar_value): a mod_env
# block first inside the Location, name and value quoted, then a whitespace-only line.
RECORDED_ENV = (ROOT / "tests/Fixtures/passenger/cmp01node-env.conf").read_text().replace("ltst01", USER)
assert apps.parse(RECORDED_ENV)[2] == [] and apps.parse(RECORDED_ENV)[0][0]["setenv"] == [("FOO_VAR", "bar1")], apps.parse(RECORDED_ENV)
accept("cpanel-node", detected(Scenario(cpanel()), CP_ROOT, ["app.js"]).probes("node", CP_ROOT, "app.js", NODE))
accept("cpanel-node-env", detected(Scenario(RECORDED_ENV), CP_ROOT, ["app.js"]).probes("node", CP_ROOT, "app.js", NODE))
MOD_ENV = "    <IfModule mod_env.c>\n        SetEnv \"A\" \"b\"\n    </IfModule>\n"
accept("cpanel-env-and-vhost-env", detected(Scenario(RECORDED_ENV.replace("<Location", "SetEnv \"V\" \"1\"\nSetEnv \"FOO_VAR\" \"old\"\n<Location", 1)),
                                           CP_ROOT, ["app.js"]).probes("node", CP_ROOT, "app.js", NODE))
refuse("cpanel-env-other-line", Scenario(RECORDED_ENV.replace('SetEnv "FOO_VAR" "bar1"', 'Header set X-A 1')),
       "Header is not supported in a mod_env section")
refuse("cpanel-env-reserved", detected(Scenario(RECORDED_ENV.replace('"FOO_VAR"', '"NODE_ENV"')), CP_ROOT, ["app.js"]), "cannot be passed on")
refuse("cpanel-env-outside-location", Scenario(MOD_ENV + cpanel()), "unsupported section <IfModule mod_env.c>")

accept("cpanel-python", detected(Scenario(cpanel(root=f"{HOME}/py", uri="/py")), f"{HOME}/py", ["passenger_wsgi.py"]).probes(
    "wsgi", f"{HOME}/py", "passenger_wsgi.py", "/usr/bin/python3.9"))
accept("cpanel-rack", detected(Scenario(cpanel(root=f"{HOME}/rb", uri="/rb")), f"{HOME}/rb", ["config.ru"]).probes(
    "rack", f"{HOME}/rb", "config.ru", "/usr/bin/ruby"))
accept("cpanel-options-one-line", detected(Scenario(cpanel(directory_lines=["allow from all", "OPTIONS -Indexes -MultiViews", "require all granted"])),
                                           CP_ROOT, ["app.js"]).probes("node", CP_ROOT, "app.js", NODE))
# The file cPanel 11.138 wrote for a registered Node.js application (lab, verbatim apart from the account's name), std and ssl.
RECORDED = (ROOT / "tests/Fixtures/passenger/cmp01node.conf").read_text().replace("ltst01", USER)
assert apps.parse(RECORDED)[2] == [] and apps.parse(RECORDED)[0][0]["uri"] == "/nodeapp", apps.parse(RECORDED)
accept("cpanel-recorded", detected(Scenario(RECORDED), CP_ROOT, ["app.js"]).probes("node", CP_ROOT, "app.js", NODE))
refuse("cpanel-uri-mismatch", Scenario(cpanel(location="/other")), "is not the PassengerBaseURI")
refuse("cpanel-directory-mismatch", Scenario(cpanel(directory=f"{HOME}/elsewhere")),
       "is not the PassengerAppRoot")
refuse("cpanel-directory-extra", Scenario(cpanel(directory_lines=["Allow from all", "Header set X-A 1"])),
       "Header is not supported in a Directory section")
refuse("cpanel-directory-options", Scenario(cpanel(directory_lines=["Options +Includes"])),
       "Options is not supported in a Directory section")
refuse("cpanel-directory-twice", Scenario(cpanel(directory_lines=["Options -Indexes", "Options -Indexes"])),
       "Options is not supported in a Directory section")
refuse("cpanel-files-section", Scenario(cpanel(extra_section="<Files \"x.php\">\n    Require all denied\n</Files>\n")),
       "unsupported section <Files")
refuse("cpanel-unbalanced", Scenario(cpanel().replace("</Directory>\n", "")), "unbalanced section")
refuse("cpanel-extra-close", Scenario(cpanel() + "</Directory>\n"), "unbalanced section")
refuse("cpanel-no-startup-file", detected(Scenario(cpanel()), CP_ROOT, []), "application type cannot be detected")
refuse("cpanel-ambiguous", detected(Scenario(cpanel()), CP_ROOT, ["app.js", "config.ru"]), "application type is ambiguous")
refuse("cpanel-detected-no-interpreter", detected(Scenario(cpanel().replace(f"        PassengerNodejs {NODE}\n", "")),
                                             CP_ROOT, ["app.js"]), "no interpreter line")
refuse("directory-without-location", Scenario(passenger("node", "/app", f"{HOME}/app") + f"<Directory \"{HOME}/app\">\n</Directory>\n"),
       "is not the PassengerAppRoot")
refuse("root-uri", Scenario(passenger("node", "/", f"{HOME}/app")), "root URI")
refuse("reserved-uri", Scenario(passenger("node", "/cgi-sys/x", f"{HOME}/app")), "base URI")
refuse("odd-uri", Scenario(passenger("node", "/a b", f"{HOME}/app")), "base URI")
refuse("outside-home", Scenario(passenger("node", "/app", "/opt/app")), "not below the account's home")
refuse("other-home", Scenario(passenger("node", "/app", "/home/olscpb/app")), "not below the account's home")
refuse("dotdot-root", Scenario(passenger("node", "/app", f"{HOME}/a/../b")), "not a plain absolute path")
refuse("unknown-type", Scenario(passenger("node", "/app", f"{HOME}/app").replace("AppType node", "AppType meteor")), "application type")
refuse("unknown-option", Scenario(passenger("node", "/app", f"{HOME}/app", "    PassengerMaxPoolSize 2\n")),
       "PassengerMaxPoolSize is not supported")
refuse("other-directive", Scenario(passenger("node", "/app", f"{HOME}/app", "    Header set X-A 1\n")), "Header is not a Passenger directive")
refuse("section", Scenario(passenger("node", "/app", f"{HOME}/app", "<Directory /home>\n</Directory>\n")), "unsupported section")
refuse("user-interpreter", Scenario(passenger("node", "/app", f"{HOME}/app", binary=f"{HOME}/nodevenv/app/20/bin/node")),
       "not a system interpreter")
refuse("startup-escape", Scenario(passenger("node", "/app", f"{HOME}/app", startup="../x.js")), "startup file")
refuse("rack-startup", Scenario(passenger("rack", "/app", f"{HOME}/app", startup="other.ru")), "startup file")
refuse("staging-typo", Scenario(passenger("node", "/app", f"{HOME}/app").replace("production", "prod")), "environment")
refuse("reserved-env", Scenario(passenger("node", "/app", f"{HOME}/app", "    SetEnv NODE_ENV test\n")), "cannot be passed on")
refuse("env-dollar", Scenario(passenger("node", "/app", f"{HOME}/app", "    SetEnv PRICE \"$5\"\n")), "cannot be passed on")
refuse("overlap", Scenario(passenger("node", "/a", f"{HOME}/a") + passenger("node", "/a/b", f"{HOME}/b")), "overlap")
refuse("same-uri", Scenario(passenger("node", "/a", f"{HOME}/a") + passenger("node", "/a/", f"{HOME}/b")), "overlap")
only_std = Scenario(passenger("node", "/app", f"{HOME}/app"), ssl=False)
refuse("only-http", only_std, "not the same for http and https")
refuse("scheme-differs", Scenario(passenger("node", "/app", f"{HOME}/app"), ssl=passenger("node", "/other", f"{HOME}/app")),
       "not the same for http and https")
broken = Scenario(passenger("node", "/app", f"{HOME}/app"))
broken.set(["/usr/bin/cat", include("ssl")], 1, "")
refuse("unreadable-include", broken, "is unreadable")
refuse("root-missing", native("node", fail=("root",)), "is not a readable directory")
refuse("startup-missing", native("node", fail=("startup",)), "is not a readable file")
refuse("logs-missing", native("node", fail=("logs",)), "logs directory")
refuse("user-ls-stderr-env", Scenario(passenger("node", "/app", f"{HOME}/app", "    SetEnv LS_STDERR_LOG /tmp/x\n")), "cannot be passed on")
refuse("docroot-other-owner", native("node", fail=("docroot",)), "would not run as")
refuse("interpreter-missing", native("node", fail=("binary",)), "is not installed")
refuse("node-starter-missing", native("node", fail=("starter",)), "starter")
refuse("rack-starter-missing", native("rack", fail=("starter",)), "starter")
refuse("wsgi-starter-missing", native("wsgi", fail=("starter",)), "starter")
refuse("wsgi-other-python", native("wsgi", built="3.12"),
       "lswsgi is not built for")
refuse("rack-gems-missing", native("rack", fail=("gems",)), "rack and lsapi gems")
def bare(kind, uri="/app", root=f"{HOME}/app", **options):
    """An application whose compile is refused before the account-side probes of the application run."""
    return Scenario(passenger(kind, uri, root), uri=uri, **options)


# RV-69: the site's rewrite rules keep the application native only when they are proven not to match its URIs. OLS runs the "/"
# context's rules for /app/... (the application's context has none of its own), so the proof is on the rules themselves.
WORDPRESS = "RewriteCond %{REQUEST_FILENAME} !-f\nRewriteCond %{REQUEST_FILENAME} !-d\nRewriteRule . /index.php [L]\n"
refuse("site-rewrites", Scenario(passenger("node", "/app", f"{HOME}/app"), rewrites=True), "rewrite rules")
refuse("wordpress-catch-all", bare("node", rewrites="RewriteRule ^index\\.php$ - [L]\n" + WORDPRESS), "RewriteRule . /index.php")
accept("rewrites-miss-the-application", native("node", probe=True, rewrites="RewriteRule ^old$ /new [R=301,L]\nRewriteRule ^index\\.php$ - [L]\n"
                                                                 "RewriteRule ^blog/(.*)$ /news/$1 [L,NC]\nRewriteRule ^shopx/ /y [L]\n"))
refuse("rewrite-prefix-of-uri", bare("node", rewrites="RewriteRule ^ap /x [L]\n"), "can match /app")
refuse("rewrite-optional-literal", bare("node", rewrites="RewriteRule ^app? /x [L]\n"), "can match /app")
refuse("rewrite-names-uri", bare("node", rewrites="RewriteRule ^app/(.*)$ /x/$1 [L]\n"), "can match /app")
refuse("rewrite-case-insensitive-uri", bare("node", rewrites="RewriteRule ^APP/ /x [L,NC]\n"), "can match /app")
refuse("rewrite-alternation", bare("node", rewrites="RewriteRule ^old$|^app/ /x [L]\n"), "can match /app")
refuse("rewrite-negated", bare("node", rewrites="RewriteRule !^old$ /x [L]\n"), "can match /app")
refuse("rewrite-class-first", bare("node", rewrites="RewriteRule ^[a-z]+/ /x [L]\n"), "can match /app")
refuse("rewrite-slash-anchor", bare("node", rewrites="RewriteRule ^/app/ /x [L]\n"), "can match /app")
refuse("app-root-inside-docroot", bare("node", root=f"{HOME}/public_html/blog/nodeapp", rewrites="RewriteRule ^old$ /new [L]\n"),
       "is inside the document root")
refuse("htaccess-on-the-uri-path", bare("node", rewrites="RewriteRule ^old$ /new [L]\n", sub="RewriteEngine On\nRewriteRule ^x$ /y [L]\n"),
       "on the path of /app")
refuse("uri-directory-is-a-link", bare("node", probe=True, rewrites="RewriteRule ^old$ /new [L]\n", link={"/app": "link"}), "is not a plain directory")
accept("uri-directory-exists", native("node", probe=True, rewrites="RewriteRule ^old$ /new [L]\n", link={"/app": "dir"}))
accept("nested-uri-misses", native("wsgi", probe=True, uri="/py/shop", root=f"{HOME}/apps/shop", rewrites="RewriteRule ^pyx/ /x [L]\nRewriteRule ^shop/ /x [L]\n"))
refuse("nested-uri-parent-link", bare("wsgi", probe=True, uri="/py/shop", root=f"{HOME}/apps/shop", rewrites="RewriteRule ^old$ /x [L]\n",
                                          link={"/py": "link"}), "is not a plain directory")
# Includes that are not one vhost's own: the account's other files and the unknown paths.
for label, path, text in (("user-level-include", f"{apps.INCLUDE_ROOT}/std/2_4/{USER}/all.conf", "applies to every vhost of the account"),
                          ("global-include", f"{apps.INCLUDE_ROOT}/std/2_4/all.conf", "applies to every vhost"),
                          ("unknown-vhost", include("std", vhost="nothere.olstest1.example.test"), "belongs to no vhost"),
                          ("other-version", f"{apps.INCLUDE_ROOT}/std/2_2/{USER}/{VHOST}/x.conf", "applies to every vhost")):
    scenario = Scenario()
    scenario.listing(paths=[path])
    refuse(label, scenario, text)
scenario = Scenario()
scenario.listing(exit_code=2, paths=[])
refuse("listing-fails", scenario, "cannot be listed")
# An include of an account the product does not serve changes nothing.
other = native("node")
other.listed.append(include("std", user="nobody", vhost="elsewhere.example.test"))
other.listing()
accept("foreign-account", other)


ISSUED = set()  # every argv the compiler issued in an accepted scenario (the broker's allowlist must accept each)


def compile_reference(calls, record=False):
    results = {}
    for call in calls:
        results.setdefault(json.dumps(call["argv"]), {"exit_code": call["exit_code"], "stdout": call["stdout"], "stderr": ""})

    def step(name, command, limit=300):
        if record:
            ISSUED.add(json.dumps(command))
        return results[json.dumps(command)]

    summary = {}
    compiled = iso.compile_lab(step, summary, production=True, hybrid_ports=(81, 444))
    return {"production": True, "hybrid_ports": [81, 444], "calls": calls, "summary": summary,
            "compiled": {"config": compiled["config"], "vhconf": compiled["vhconf"]}}


scenarios = {label: compile_reference(calls, record=EXPECT[label][0] == "native") for label, calls in SCENARIOS.items()}
for label, expect in EXPECT.items():
    summary = scenarios[label]["summary"]
    vhconf = scenarios[label]["compiled"]["vhconf"]
    if expect[0] == "native":
        assert expect[1] not in summary["hybrid_vhosts"], (label, summary.get("hybrid_reasons"), summary.get("htaccess_blockers"))
        assert "apps" in summary, label
    else:
        assert expect[1] in summary["hybrid_vhosts"] or expect[1].startswith("nothere"), (label, summary["hybrid_vhosts"])
        reasons = summary["hybrid_reasons"]
        found = [r for name, rs in reasons.items() for r in rs if expect[2] in r]
        assert found and "apps" not in summary, (label, reasons)
        assert all(r.startswith("Passenger application: ") for rs in reasons.values() for r in rs), (label, reasons)
        assert all("type                    appserver" not in t for t in vhconf.values()), label
# The argv of every accepted scenario against the committed list that the broker's Rust test checks (recorded_app_compiles_are_accepted).
ARGV_FIXTURE = ROOT / "tests/Fixtures/lab-snapshot/compile-apps-argv.json"
issued = {"calls": [{"argv": json.loads(a)} for a in sorted(ISSUED)]}
if os.environ.get("OLS_WRITE_ARGV_FIXTURE"):
    ARGV_FIXTURE.write_text(json.dumps(issued, indent=1) + "\n")
else:
    assert json.loads(ARGV_FIXTURE.read_text()) == issued, (
        "the argv the compiler issues for applications changed; regenerate the fixture with "
        "OLS_WRITE_ARGV_FIXTURE=1 python3 tests/compile_replay_apps.py and run the broker tests (cargo test)")
assert any("-writable" in c["argv"] for c in issued["calls"])
# What the native applications compile to.
config = scenarios["node"]["compiled"]["vhconf"][VHOST]
assert config.endswith(
    f"context /app/ {{\n  type                    appserver\n  location                {HOME}/app/\n  binPath                 {NODE}\n"
    "  appType                 node\n  startupFile             app.js\n  maxConns                100\n  appserverEnv            1\n"
    f"  env                     LS_STDERR_LOG={HOME}/logs/ols-app-{VHOST}+app.stderr.log\n"
    "  env                     PASSENGER_APP_ENV=production\n  env                     API_URL=https://example.test/api\n"
    "  env                     EMPTY=\n}\n"), config[-500:]
assert f"binPath                 {apps.WSGI_STARTER}\n  appType                 wsgi\n" in scenarios["python-wsgi"]["compiled"]["vhconf"][VHOST]
rack = scenarios["ruby-rack"]["compiled"]["vhconf"][VHOST]
assert "appType                 rails\n  startupFile             config.ru\n" in rack and "env                     RACK_ENV=production\n" in rack
assert "appserverEnv            0\n" in scenarios["development-mode"]["compiled"]["vhconf"][VHOST]
assert scenarios["two-applications"]["compiled"]["vhconf"][VHOST].count("type                    appserver") == 2
two_conf = scenarios["two-applications"]["compiled"]["vhconf"][VHOST]
assert (f"  env                     LS_STDERR_LOG={HOME}/logs/ols-app-{VHOST}+n.stderr.log\n" in two_conf
        and f"  env                     LS_STDERR_LOG={HOME}/logs/ols-app-{VHOST}+p.stderr.log\n" in two_conf), two_conf
assert two_conf.count("LS_STDERR_LOG") == 2 and len(set(re.findall(r"LS_STDERR_LOG=(\S+)", two_conf))) == 2
nested = scenarios["python-wsgi"]["compiled"]["vhconf"][VHOST]
assert f"LS_STDERR_LOG={HOME}/logs/ols-app-{VHOST}+py+shop.stderr.log\n" in nested, nested
# LS_STDERR_LOG comes first among the env lines, so the account's own variables follow it.
assert nested.index("LS_STDERR_LOG") < nested.index("PASSENGER_APP_ENV")
assert "appserver" not in scenarios["node"]["compiled"]["vhconf"][A]  # the other vhosts of the account are untouched
with tempfile.NamedTemporaryFile("w", suffix=".json") as handle:
    json.dump(scenarios, handle)
    handle.flush()
    result = subprocess.run([PHP, "-n", str(ROOT / "tests/compile_replay.php"), handle.name], capture_output=True, text=True)
print(result.stdout.splitlines()[-1] if result.returncode == 0 else result.stdout[-2000:] + result.stderr[-2000:])
sys.exit(result.returncode)
