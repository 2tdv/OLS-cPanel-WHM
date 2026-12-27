#!/usr/bin/python3
"""cPanel Application Manager applications (Passenger: Node.js, Python WSGI, Ruby Rack) served by OpenLiteSpeed's application
servers (CMP-01). Lab twin of src/Ols/Compiler/AppServers.php: tests/compiler_equivalence.py and the compile replays require
byte-identical output.

cPanel's Application Manager writes the Passenger directives of each registered application into the Apache includes of the
vhost (/etc/apache2/conf.d/userdata/{std,ssl}/2_4/<user>/<vhost>/*.conf). Those include files are what Apache runs, so they are
the input: the compile lists every file that mentions Passenger, reads those of the account's vhosts and reproduces each
application as an OLS `appserver` context, or keeps the whole vhost on Apache (the hybrid profile) with the reason. Nothing is
guessed: an unknown directive, an unreadable file, a missing interpreter or starter, or anything OLS cannot express is a reason.

Both of cPanel's include shapes are read: bare directives (optionally in <IfModule>), and what Application Manager itself writes
(<Location "BaseURI"> with <IfModule mod_passenger.c>, then <Directory "AppRoot"> with only Allow from all, Options -MultiViews,
Options -Indexes, Require all granted), nothing looser. cPanel writes all three interpreter lines and no type or startup file, so
then the type is what Passenger's own autodetection of the application root finds (config.ru for Rack, passenger_wsgi.py for
Python WSGI, app.js for Node.js; the probes are account-side file checks); none found, or several, keeps the vhost on Apache.
"""
import posixpath
import re

import cpanel_vhosts

INCLUDE_ROOT = "/etc/apache2/conf.d/userdata"
LISTING = ["/usr/bin/grep", "-r", "-I", "-l", "-i", "-Z", "-e", "passenger", "--", INCLUDE_ROOT]
FCGI = "/usr/local/lsws/fcgi-bin"
NODE_STARTER, NODE_ESM_STARTER, RACK_STARTER, WSGI_STARTER = (f"{FCGI}/lsnode.js", f"{FCGI}/lsnodesm.js", f"{FCGI}/RackRunner.rb",
                                                              f"{FCGI}/lswsgi")
RUBY_CHECK = 'require "rack"; require "lsapi"'

PATH = re.compile(r"/[A-Za-z0-9._/@+-]*")
URI = re.compile(r"/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*")
FILE = re.compile(r"[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*")
ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
ENV_VALUE = re.compile(r"[\x21-\x7e](?:[\x20-\x7e]*[\x21-\x7e])?|")
ENV_FORBIDDEN = set("$#{}`\\")
RESERVED_ENV = re.compile(r"(?:LSNODE_|LS_|LSAPI_|PASSENGER_).*|NODE_ENV|RACK_ENV|RAILS_ENV|WSGI_ENV|WSGI_ROOT|RAILS_ROOT|PYTHONPATH|HOME")
RESERVED_URI = ("cgi-sys", "cgi-bin", ".well-known", "cpanelwebcall", "mailman", "pipermail", "img-sys", "java-sys", "bandwidth",
                "sys_cpanel", "Microsoft-Server-ActiveSync", "controlpanel", "cpanel", "kpanel", "securecontrolpanel", "securecpanel",
                "securewhm", "webmail", "whm", "autodiscover", "Autodiscover")
INTERPRETER = {"node": re.compile(r"/opt/cpanel/ea-nodejs[0-9]+/bin/node|/usr(?:/local)?/bin/node(?:js)?"),
               "wsgi": re.compile(r"/usr(?:/local)?/bin/python[0-9.]*|/opt/alt/python[0-9]+/bin/python[0-9.]*"),
               "rack": re.compile(r"/opt/cpanel/ea-ruby[0-9]+/root/usr/bin/ruby|/usr(?:/local)?/bin/ruby[0-9.]*")}
TYPE_ALIAS = {"nodejs": "node", "python": "wsgi", "ruby": "rack"}
DEFAULT_STARTUP = {"node": "app.js", "wsgi": "passenger_wsgi.py", "rack": "config.ru"}
STARTUP_TYPE = {"app.js": "node", "passenger_wsgi.py": "wsgi", "config.ru": "rack"}
MODES = {"development": 0, "production": 1, "staging": 2}
MAX_CONNS = {"node": 100, "wsgi": 6, "rack": 6}
OLS_TYPE = {"node": "node", "wsgi": "wsgi", "rack": "rails"}
SINGLE = {"passengerapproot": "root", "passengerbaseuri": "uri", "passengerapptype": "type", "passengerstartupfile": "startup",
          "passengernodejs": "node", "passengerpython": "python", "passengerruby": "ruby", "passengerappenv": "mode"}
IGNORED = ("passengerappgroupname",)
INCLUDE_PATH = re.compile(re.escape(INCLUDE_ROOT) + r"/(std|ssl)/2_4/([^/]+)/([^/]+)/([^/]+)")
USER_INCLUDE_PATH = re.compile(re.escape(INCLUDE_ROOT) + r"/(?:std|ssl)/2_4/([^/]+)/[^/]+")


def q(text):
    """A value quoted in a reason (no escaping; the PHP twin does the same)."""
    return "'" + text[:80] + "'"


def tokens(rest):
    """The words of a directive's arguments, with Apache's double and single quotes; None when a quote is not closed."""
    out, i = [], 0
    while i < len(rest):
        if rest[i] in " \t":
            i += 1
            continue
        if rest[i] in "\"'":
            end = rest.find(rest[i], i + 1)
            if end < 0:
                return None
            out.append(rest[i + 1:end])
            i = end + 1
            continue
        end = i
        while end < len(rest) and rest[end] not in " \t":
            end += 1
        out.append(rest[i:end])
        i = end
    return out


def parse(text):
    """(groups, env, problems) of one Passenger include. A group is one application (a new one starts at each <Location> and at
    each PassengerAppRoot after the first); SetEnv lines are the vhost's and reach every application.

    Two shapes are understood. The plain one is bare directives, optionally inside <IfModule ...passenger...>. cPanel's own
    (Application Manager) is exactly: <Location "BaseURI"> with a nested <IfModule mod_passenger.c> holding the directives, then
    <Directory "AppRoot"> holding only `Allow from all`, `Options -MultiViews`, `Options -Indexes` (or both on one line) and
    `Require all granted`. Environment variables of an application are a `<IfModule mod_env.c>` directly inside its Location,
    holding only SetEnv lines; they belong to that application (SetEnv elsewhere is the vhost's and reaches every application).
    The Location argument must equal the group's PassengerBaseURI and the Directory argument its
    PassengerAppRoot; any other section, any other line in a Directory and any unbalanced section is a problem."""
    groups, env, problems, current = [], [], [], {}
    stack, location, armed, options = [], None, False, []
    for raw in re.split(r"\r\n|\n|\r", text):
        line = raw.strip(" \t")
        if line == "" or line.startswith("#"):
            continue
        if line.startswith("<"):
            closing = re.fullmatch(r"</(IfModule|Location|Directory)>", line, re.I)
            if closing:
                kind = closing.group(1).lower()
                popped = stack.pop() if stack else None
                if popped != kind and not (kind == "ifmodule" and popped == "envmodule"):
                    problems.append(f"unbalanced section {line[:60]}")
                elif kind == "location":
                    if current.get("uri") != location:
                        problems.append(f"Location {q(str(location))} is not the PassengerBaseURI of its application")
                    location, armed = None, True
            elif re.fullmatch(r"<IfModule[ \t]+mod_env\.c>", line, re.I) and stack and stack[-1] == "location":
                stack.append("envmodule")
            elif re.fullmatch(r"<IfModule(?:[ \t]+[^<>]*passenger[^<>]*)?>", line, re.I):
                if stack and stack[-1] == "directory":
                    problems.append(f"unsupported section {line[:60]}")
                else:
                    stack.append("ifmodule")
            elif re.fullmatch(r"<(Location|Directory)[ \t]+([^<>]+)>", line, re.I):
                opening = re.fullmatch(r"<(Location|Directory)[ \t]+([^<>]+)>", line, re.I)
                kind, words = opening.group(1).lower(), tokens(opening.group(2))
                if stack or words is None or len(words) != 1:
                    problems.append(f"unsupported section {line[:60]}")
                    continue
                stack.append(kind)
                if kind == "location":
                    if current:
                        groups.append(current)
                    current, location, armed, options = {}, words[0], False, []
                else:
                    if not armed or current.get("root") != words[0]:
                        problems.append(f"Directory {q(words[0])} is not the PassengerAppRoot of the preceding Location")
                    armed = False
            else:
                problems.append(f"unsupported section {line[:60]}")
            continue
        name, rest = re.fullmatch(r"([^ \t]+)[ \t]*(.*)", line).groups()
        words = tokens(rest)
        key = name.lower()
        if stack and stack[-1] == "envmodule":
            if key == "setenv" and words is not None and len(words) == 2:
                current["setenv"] = [(n, v) for n, v in current.get("setenv", []) if n != words[0]] + [(words[0], words[1])]
            else:
                problems.append(f"{name} is not supported in a mod_env section")
            continue
        if stack and stack[-1] == "directory":
            if words is None:
                ok = False
            elif key == "allow":
                ok = words == ["from", "all"]
            elif key == "require":
                ok = words == ["all", "granted"]
            elif key == "options":
                ok = (words != [] and set(words) <= {"-MultiViews", "-Indexes"} and len(set(words)) == len(words)
                      and not set(words) & set(options))
                if ok:
                    options += words
            else:
                ok = False
            if not ok:
                problems.append(f"{name} is not supported in a Directory section")
            continue
        if words is None:
            problems.append(f"{name}: unbalanced quotes")
        elif key in IGNORED:
            continue
        elif key in SINGLE:
            if len(words) != 1:
                problems.append(f"{name} needs exactly one value")
                continue
            field = SINGLE[key]
            if field == "root" and "root" in current:
                groups.append(current)
                current = {}
            current[field] = words[0]
        elif key == "passengerenabled" and words == ["on"]:
            continue
        elif key == "setenv" and len(words) == 2:
            env = [(n, v) for n, v in env if n != words[0]] + [(words[0], words[1])]
        elif key.startswith("passenger"):
            problems.append(f"{name} is not supported")
        else:
            problems.append(f"{name} is not a Passenger directive")
    if stack:
        problems.append(f"unbalanced section: {len(stack)} not closed")
    if current:
        groups.append(current)
    return groups, env, problems


def normalize(group, user, env, present):
    """The application a group describes, or (None, problem). `present(root)` lists which of the startup files Passenger
    autodetects (config.ru, passenger_wsgi.py, app.js) are regular files of the account in the application root; it is asked only
    when the type is otherwise unknown."""
    root = group.get("root", "")
    if not PATH.fullmatch(root) or "//" in root or any(p in (".", "..") for p in root.split("/")):
        return None, f"application root {q(root)} is not a plain absolute path"
    root = root.rstrip("/")
    home = cpanel_vhosts.account_home(root, user)
    if home is None or root == home:
        return None, f"application root {root} is not below the account's home"
    uri = group.get("uri", "")
    if uri == "" or uri == "/":
        return None, "an application on the site's root URI cannot be reproduced"
    uri = uri.rstrip("/")
    if not URI.fullmatch(uri) or uri.split("/")[1] in RESERVED_URI:
        return None, f"base URI {q(uri)} is not supported"
    kind = group.get("type")
    # RV-72: cPanel 11.138.0.37 and later write the names of its own interface (nodejs, python, ruby); Passenger takes both.
    kind = TYPE_ALIAS.get(kind, kind) if isinstance(kind, str) else kind
    if kind is None:
        listed = [k for k, field in (("node", "node"), ("wsgi", "python"), ("rack", "ruby")) if field in group]
        if len(listed) == 1:
            kind = listed[0]
        elif "startup" in group:
            kind = STARTUP_TYPE.get(group["startup"])
        elif len(listed) > 1:
            # Several interpreters and no hint: what Passenger's autodetection finds in the application root decides, and only
            # when it finds exactly one (which of several it would take is not something to rely on).
            found = present(root)
            if len(found) != 1:
                return None, ("application type cannot be detected: none of config.ru, passenger_wsgi.py, app.js is a file of the "
                              f"account in {root}" if not found else f"application type is ambiguous: {root} has " + " and ".join(found))
            kind = STARTUP_TYPE[found[0]]
            if {"node": "node", "wsgi": "python", "rack": "ruby"}[kind] not in group:
                return None, f"the detected {kind} application has no interpreter line"
    if kind not in DEFAULT_STARTUP:
        return None, f"application type {q(str(group.get('type'))[:40])} is not supported"
    startup = group.get("startup", DEFAULT_STARTUP[kind])
    if not FILE.fullmatch(startup) or ".." in startup.split("/") or (kind == "rack" and startup != "config.ru"):
        return None, f"startup file {q(startup)} is not supported"
    field = {"node": "node", "wsgi": "python", "rack": "ruby"}[kind]
    binary = group.get(field, "")
    if not INTERPRETER[kind].fullmatch(binary):
        return None, f"the {field} interpreter {q(binary)} is not a system interpreter the product knows"
    mode = group.get("mode", "production")
    if mode not in MODES:
        return None, f"environment {q(mode[:40])} is not supported"
    names = []
    own = group.get("setenv", [])
    env = [e for e in env if e[0] not in {n for n, _ in own}] + own
    for name, value in env:
        if not ENV_NAME.fullmatch(name) or RESERVED_ENV.fullmatch(name) or not ENV_VALUE.fullmatch(value) or ENV_FORBIDDEN & set(value):
            return None, f"environment variable {q(name[:40])} cannot be passed on"
        names.append(f"{name}={value}")
    return {"uri": uri, "root": root, "type": kind, "startup": startup, "binary": binary, "mode": mode, "env": names, "home": home}, None


def attribute(files, tenants, plan):
    """Which Passenger include files belong to which vhost: ({vhost: {scheme: [path]}}, {user: reason}, global reason or None).
    Files of an account OLS does not serve are none of our business; a file that is not of the shape one vhost's include has
    (or a vhost the account does not have) is a reason for the account, and one outside any account for every vhost."""
    by_vhost, by_user, everyone = {}, {}, None
    for path in sorted(files):
        full = INCLUDE_PATH.fullmatch(path)
        if full:
            scheme, user, domain, _ = full.groups()
            if user not in tenants:
                continue
            if domain in plan and plan[domain]["user"] == user:
                by_vhost.setdefault(domain, {}).setdefault(scheme, []).append(path)
            else:
                by_user[user] = f"Passenger include {path} belongs to no vhost of the account"
            continue
        owner = USER_INCLUDE_PATH.fullmatch(path)
        if owner:
            if owner.group(1) in tenants:
                by_user[owner.group(1)] = f"Passenger include {path} applies to every vhost of the account"
            continue
        everyone = f"Passenger include {path} applies to every vhost"
    return by_vhost, by_user, everyone


def resolve(step, name, v, files, access):
    """([applications], [reasons]) of one vhost; reasons non-empty means the vhost stays on Apache."""
    user, apps, reasons, seen = v["user"], [], [], {}
    for scheme in ("std", "ssl"):
        parsed = []
        for path in files.get(scheme, []):
            read = step("passenger-include", ["/usr/bin/cat", path])
            if read["exit_code"] != 0:
                reasons.append(f"Passenger include {path} is unreadable")
                continue
            groups, env, problems = parse(read["stdout"])
            reasons += [f"{path}: {p}" for p in problems]
            parsed.append((groups, env))
        seen[scheme] = parsed
    if not files.get("std") or not files.get("ssl"):
        reasons.append("the Passenger includes are not the same for http and https")
    if reasons:
        return [], reasons
    def detect(root):
        found = []
        for file in STARTUP_TYPE:
            probe = step("app-detect", ["/usr/sbin/runuser", "-u", user, "--", "/usr/bin/find", "-P", root + "/" + file,
                                        "-maxdepth", "0", "-type", "f", "-readable", "-printf", "%u\\0"])
            if probe["exit_code"] == 0 and probe["stdout"] == user + "\0":
                found.append(file)
        return found

    normalized = {}
    for scheme, parsed in seen.items():
        normalized[scheme] = []
        for groups, env in parsed:
            for group in groups:
                app, problem = normalize(group, user, env, detect)
                if app is None:
                    reasons.append(problem)
                else:
                    normalized[scheme].append(app)
    if reasons:
        return [], list(dict.fromkeys(reasons))
    if sorted(normalized["std"], key=lambda a: a["uri"]) != sorted(normalized["ssl"], key=lambda a: a["uri"]):
        return [], ["the Passenger includes are not the same for http and https"]
    apps = sorted(normalized["ssl"], key=lambda a: a["uri"])
    uris = [a["uri"] for a in apps]
    if not apps:
        return [], ["Passenger include without an application"]
    if len(set(uris)) != len(uris) or any(b.startswith(a + "/") for a in uris for b in uris):
        return [], ["the applications' base URIs overlap"]
    if "RewriteRule" in access:
        why = rewrite_proof(step, user, access, v["docroot"], apps)
        if why is not None:
            return [], [f"the site's .htaccess rewrite rules may apply to the application's URIs ({why})"]
    owned = step("app-docroot-" + name, ["/usr/sbin/runuser", "-u", user, "--", "/usr/bin/find", "-P", v["docroot"], "-maxdepth", "0",
                                         "-type", "d", "-readable", "-printf", "%u\\0"])
    if owned["exit_code"] != 0 or owned["stdout"] != user + "\0":
        return [], [f"the document root is not a directory of the account (the application would not run as {user})"]
    for app in apps:
        app["stderr"] = stderr_log(name, app)
        reasons += check(step, user, app)
    return ([], list(dict.fromkeys(reasons))) if reasons else (apps, [])


def rewrite_proof(step, user, access, docroot, apps):
    """RV-69: why the site's translated rewrite rules cannot be shown to miss every application URI (None: shown). OLS runs the
    vhost's rewrite rules, selects the longest matching context, then runs the rules of the nearest context at or above it that has
    any rewrite setting (HttpSession::processContextRewrite climbs from the application context to the document root's "/"
    context), so the "/" rules do run for the application's URIs; Apache applies a document root's .htaccess to every URI below the
    document root whatever Passenger serves. Both agree only when no rule can match, and that is proven only for a "/" context
    whose every RewriteRule is anchored on a literal prefix that cannot start the application's path. Fail closed: the application
    root inside the document root, a link at the application's URI below the document root, a vhost-level rewrite block, a context
    with rewrite settings on or below the application's URI path, a regex context with rules, or a rule that cannot be read."""
    docroot = docroot.rstrip("/")
    contexts, parsed, current, end = {}, 0, None, None
    for line in access.split("\n"):
        if end is not None:
            if line == end:
                end = None
            elif current is not None:
                m = re.match(r"\s*RewriteRule\s+(.*)\Z", line)
                if m:
                    contexts[current]["rules"].append(m.group(1))
                    parsed += 1
            continue
        if current is None:
            m = re.match(r"context (.+) \{\Z", line)
            if m:
                current = m.group(1)
                contexts.setdefault(current, {"rules": [], "rewrite": False})
            elif re.match(r"rewrite\s+\{\Z", line):
                return "vhost-level rewrite rules"
            continue
        if line == "}":
            current = None
            continue
        if re.match(r"\s*rewrite\s+\{\Z", line):
            contexts[current]["rewrite"] = True
        m = re.search(r"<<<(END_\w+)\Z", line)
        if m:
            end = m.group(1)
    if parsed != access.count("RewriteRule"):
        return "a rewrite rule outside a context"
    for app in apps:
        uri = app["uri"]
        root = app["root"].rstrip("/")
        if (root + "/").startswith(docroot + "/"):
            return f"the application root {root} is inside the document root"
        path = uri.lstrip("/")
        for name, c in contexts.items():
            if not c["rules"] and not c["rewrite"]:
                continue
            if name.startswith("exp:"):
                if c["rules"]:
                    return "rules in a regular-expression context"
                continue
            directory = name.rstrip("/") + "/"
            if directory != "/" and ((uri + "/").startswith(directory) or directory.startswith(uri + "/")):
                return f"a .htaccess with rewrite settings on the path of {uri}"
            if directory != "/":
                continue
            for rule in c["rules"]:
                literal = literal_prefix(rule_pattern(rule))
                if literal is None or may_start_with(literal, path):
                    return "RewriteRule " + rule[:60] + " can match " + uri
        # Below the document root every directory on the application's URI must be a real directory (not a link, which would hide a
        # .htaccess the translation did not read); an absent one is fine (find -P, exit 1).
        walk = docroot
        for part in path.split("/"):
            walk += "/" + part
            found = step("app-uri-dir", ["/usr/sbin/runuser", "-u", user, "--", "/usr/bin/find", "-P", walk, "-maxdepth", "0", "-type", "d",
                                         "-readable", "-printf", "%u\\0"])
            if found["exit_code"] == 0 and found["stdout"] != user + "\0":
                return f"{walk} is not a plain directory of the account"
    return None


def rule_pattern(rest):
    """The pattern argument of a RewriteRule line (quoted or with backslash-escaped blanks), None when it cannot be read."""
    n, out = len(rest), ""
    if n > 0 and rest[0] == '"':
        i = 1
        while i < n:
            if rest[i] == "\\" and i + 1 < n and rest[i + 1] == '"':
                out += '"'
                i += 1
            elif rest[i] == '"':
                return out
            else:
                out += rest[i]
            i += 1
        return None
    i = 0
    while i < n:
        if rest[i] == "\\" and i + 1 < n:
            out += rest[i] + rest[i + 1]
            i += 1
        elif rest[i] in " \t":
            break
        else:
            out += rest[i]
        i += 1
    return out


def literal_prefix(p):
    """The literal text every match of the pattern starts with: the pattern must begin with "^", have no alternation outside a group
    and balanced groups. A literal followed by ?, * or { is optional and dropped. None: nothing can be shown ("!" negation, no
    anchor, unreadable)."""
    if p is None or p == "" or p[0] != "^":
        return None
    n, depth, i = len(p), 0, 1
    while i < n:
        c = p[i]
        if c == "\\":
            i += 1
        elif c == "[":
            i += 1
            if i < n and p[i] == "^":
                i += 1
            if i < n and p[i] == "]":
                i += 1
            while i < n and p[i] != "]":
                i += 2 if p[i] == "\\" else 1
            if i >= n:
                return None
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth < 0:
                return None
        elif c == "|" and depth == 0:
            return None
        i += 1
    if depth != 0:
        return None
    literal, i = "", 1
    while i < n:
        c = p[i]
        if c == "\\":
            if i + 1 >= n or p[i + 1].isascii() and p[i + 1].isalnum():
                break
            i += 1
            literal += p[i]
        elif c in ".[](){}*+?|$^":
            break
        else:
            literal += c
        i += 1
    if literal != "" and i < n and p[i] in "?*{":
        literal = literal[:-1]
    return literal


def may_start_with(literal, path):
    """Whether a path "a/b" or "a/b/..." (also with a leading "/", as a rule may see it) can start with the literal, compared without
    case (fail closed)."""
    lit = literal.lower()
    for c in (path.lower(), "/" + path.lower()):
        if c.startswith(lit) if len(lit) <= len(c) else lit.startswith(c + "/"):
            return True
    return False


def stderr_log(vhost, app):
    """The file the application's stderr goes to: OLS defaults it to <approot>/log/stderr.log, which lscgid cannot open when the
    directory is missing (nothing creates it), so the application would never start. It goes to the account's own logs directory
    instead. The name is the vhost and the base URI with '/' as '+' ('+' occurs in neither), so no two applications share a file."""
    return app["home"] + "/logs/ols-app-" + vhost + app["uri"].replace("/", "+") + ".stderr.log"


def check(step, user, app):
    """Why OLS cannot run this application as the account (empty: it can). The files are examined as the account."""
    reasons, kind = [], app["type"]
    as_user = ["/usr/sbin/runuser", "-u", user, "--", "/usr/bin/find", "-P"]
    for label, path, shape in (("root", app["root"], "d"), ("startup file", app["root"] + "/" + app["startup"], "f")):
        found = step("app-" + label.split()[0], [*as_user, path, "-maxdepth", "0", "-type", shape, "-readable", "-printf", "%u\\0"])
        if found["exit_code"] != 0 or found["stdout"] != user + "\0":
            reasons.append(f"application {label} {path} is not a readable {'directory' if shape == 'd' else 'file'} of the account")
    logs = step("app-logs", [*as_user, app["home"] + "/logs", "-maxdepth", "0", "-type", "d", "-readable", "-writable", "-printf", "%u\\0"])
    if logs["exit_code"] != 0 or logs["stdout"] != user + "\0":
        reasons.append(f"the account's logs directory {app['home']}/logs (for the application's stderr) is not a writable directory of the account")
    elif not re.fullmatch(r"/[A-Za-z0-9._/@+-]+", app["stderr"]) or len(app["stderr"]) > 200:
        reasons.append("the application stderr log path is not a safe path")
    if step("app-binary", ["/usr/bin/test", "-x", app["binary"]])["exit_code"] != 0:
        reasons.append(f"interpreter {app['binary']} is not installed")
    starter = {"node": NODE_ESM_STARTER if app["startup"].endswith(".mjs") else NODE_STARTER, "rack": RACK_STARTER,
               "wsgi": WSGI_STARTER}[kind]
    if step("app-starter", ["/usr/bin/test", "-f", starter])["exit_code"] != 0:
        reasons.append(f"OpenLiteSpeed's {kind} starter {starter} is not installed")
    elif kind == "wsgi":
        # lswsgi is a compiled program linked to one libpython (the system Python): its dynamic section must name the
        # library of the application's Python version.
        program = step("app-lswsgi", ["/usr/bin/cat", WSGI_STARTER])["stdout"]
        version = re.fullmatch(r"/usr(?:/local)?/bin/python(\d+\.\d+)", app["binary"])
        if version is None or not program.startswith("\x7fELF") or not re.search(rf"libpython{re.escape(version.group(1))}m?\.so", program):
            reasons.append(f"lswsgi is not built for the application's Python {app['binary']}")
    elif kind == "rack":
        loaded = step("app-ruby-gems", ["/usr/sbin/runuser", "-u", user, "--", app["binary"], "-e", RUBY_CHECK])
        if loaded["exit_code"] != 0:
            reasons.append(f"ruby {app['binary']} cannot load the rack and lsapi gems as the account")
    return reasons


def render(apps):
    """The appserver contexts of a vhost, appended to its configuration."""
    out = ""
    for a in apps:
        kind = a["type"]
        out += (f"context {a['uri']}/ {{\n  type                    appserver\n  location                {a['root']}/\n"
                f"  binPath                 {a['binary'] if kind != 'wsgi' else WSGI_STARTER}\n"
                f"  appType                 {OLS_TYPE[kind]}\n  startupFile             {a['startup']}\n"
                f"  maxConns                {MAX_CONNS[kind]}\n  appserverEnv            {MODES[a['mode']]}\n"
                f"  env                     LS_STDERR_LOG={a['stderr']}\n"
                f"  env                     PASSENGER_APP_ENV={a['mode']}\n"
                + (f"  env                     RACK_ENV={a['mode']}\n" if kind == "rack" else "")
                + "".join(f"  env                     {e}\n" for e in a["env"]) + "}\n")
    return out


def summary(apps):
    return [{k: a[k] for k in ("uri", "type", "root", "startup", "binary", "mode")} for a in apps]
