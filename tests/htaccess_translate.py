#!/usr/bin/python3
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "build/vm-qualification"))
import htaccess_translate as ht

PPD = """
#----------------------------------------------------------------cp:ppd
# Section managed by cPanel: Password Protected Directories     -cp:ppd
# - Do not edit this section of the htaccess file!              -cp:ppd
#----------------------------------------------------------------cp:ppd
AuthType Basic
AuthName "Private"
AuthUserFile "/home/olscpa/.htpasswds/public_html/private/passwd"
Require valid-user
#----------------------------------------------------------------cp:ppd
# End section managed by cPanel: Password Protected Directories -cp:ppd
#----------------------------------------------------------------cp:ppd"""
ROOT_HT = """# BEGIN cPanel-generated php ini directives, do not edit
<IfModule php8_module>
   php_value memory_limit 321M
</IfModule>
# END cPanel-generated php ini directives, do not edit

# php -- BEGIN cPanel-generated handler, do not edit
<IfModule mime_module>
  AddHandler application/x-httpd-ea-php83 .php .php8 .phtml
</IfModule>
# php -- END cPanel-generated handler, do not edit

<Files ".env">
    Require all denied
</Files>
"""
realms, contexts, blockers = ht.translate({"": ROOT_HT, "private": PPD, "denied": "Require all denied\n"},
                                          "/home/olscpa/public_html")
assert blockers == [], blockers
assert len(realms) == 1 and "location              /home/olscpa/.htpasswds/public_html/private/passwd" in realms[0]
text = "".join(contexts)
assert "context /private/ {" in text and "required                valid-user" in text and "authName                Private" in text
assert "context /denied/ {\n  location                /home/olscpa/public_html/denied/\n  allowBrowse             0" in text
dotenv = [c for c in contexts if c.startswith("context exp:")][0]
regex = dotenv.split()[1][4:]
for path, denied in [("/.env", True), ("/sub/.env", True), ("/x.env", False), ("/.envrc", False)]:
    assert bool(re.match(regex, path)) == denied, (path, regex)
fm = ht.translate({"": '<FilesMatch "\\.(ini|log)$">\nRequire all denied\n</FilesMatch>\n'}, "/d")[1][0].split()[1][4:]
assert re.match(fm, "/a/b/error.log") and not re.match(fm, "/a.log/x")
glob = ht.translate({"logs": '<Files "*.log">\nRequire all denied\n</Files>\n'}, "/d")[1][0].split()[1][4:]
assert re.match(glob, "/logs/a.log") and re.match(glob, "/logs/x/b.log") and not re.match(glob, "/logs/a.logx")
assert not re.match(glob, "/other/a.log")
wp = "# BEGIN WordPress\n<IfModule mod_rewrite.c>\nRewriteEngine On\nRewriteBase /\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule . /index.php [L]\n</IfModule>\n# END WordPress\n"
r, blocks, b = ht.translate({"": wp}, "/d")
assert r == [] and b == [] and len(blocks) == 1
assert "rewrite  {\n    enable                1\n    base                  /\n    rules                 <<<END_rules\n" in blocks[0]
assert "RewriteRule . /index.php [L]\nEND_rules\n  }" in blocks[0]
# Apache semantics: a subdirectory with its own rules gets its own context; one without keeps none.
r, blocks, b = ht.translate({"": wp, "app": "RewriteEngine On\nRewriteRule ^go$ t.txt [L]\n", "keep": "Options -Indexes\n"}, "/d")
joined = "".join(blocks)
assert b == [] and "context /app/ {" in joined and "RewriteRule ^go$ t.txt [L]" in joined
assert "rewrite" not in joined.split("context /keep/ {")[1]
assert "enable                0" in "".join(ht.translate({"o": "RewriteEngine Off\nRewriteRule ^x$ y\n"}, "/d")[1])
for bad in ["RewriteEngine On\nRewriteRule ^(.*)$ http://127.0.0.1:2082/$1 [P]\n", "RewriteEngine On\nRewriteRule ^x$ /y [L,Proxy]\n",
            "RewriteEngine On\nRewriteRule ^x$ wss://h/ [L]\n", "RewriteEngine On\nRewriteRule ^x$ /y\nEND_rules\n",
            "RewriteRule ^x$ /y\n", "RewriteEngine On\nRewriteOptions MergeBase\n", "RewriteEngine On\nRewriteBase /a b/\n"]:
    r, blocks, b = ht.translate({"": bad}, "/d")
    # Any blocker keeps the domain on Apache (HR-D08); a heredoc terminator never reaches the output.
    assert b and all(t.splitlines().count("END_rules") <= 1 for t in blocks), bad
# mod_headers is always loaded on cPanel's Apache: its wrapper is unwrapped; a module that may be absent is still refused.
assert ht.translate({"": "<IfModule mod_headers.c>\nHeader set X 1\n</IfModule>\n"}, "/d")[2] == []
assert ht.translate({"": "<IfModule mod_unique_id.c>\nHeader set X 1\n</IfModule>\n"}, "/d")[2]
# Internal backends (review): tabs between arguments, blanks inside the flag list, any flag case,
# the cpsrvdNNNN proxy backends and every other dotless extProcessor name, handler flags, quoting,
# continuations, "|" arguments, control characters and unknown Rewrite* directives are all blockers.
INTERNAL_RULES = ["RewriteRule\t^ http://cpsrvd2082/ [P,L]", "RewriteRule ^ http://cpsrvd2082/ [P, L]",
                  "RewriteRule ^ /x [L,\tP]", "RewriteRule ^ /x [L p]", "RewriteRule ^(.*)$ /$1 [p]", "RewriteRule ^ /x [PROXY]",
                  "RewriteRule ^ http://cpsrvd2082/ [L]", "RewriteRule ^ HTTPS://CPSRVD2083:2083/x", "RewriteRule ^ http://cpsrvd2082",
                  "RewriteRule ^ http://lsphp/x [L]", "RewriteRule ^ http://u@cpsrvd2082/ [L]", "RewriteRule ^ http://2130706433/",
                  "RewriteRule ^ http://[::1]:2082/", "RewriteRule ^ http://0.0.0.0:2082/", "RewriteRule ^ unix:/run/x.sock|http://a.b/",
                  "RewriteRule ^ /x [H=cpsrvd2082]", "RewriteRule ^ /x [handler=proxy:http://cpsrvd2082/]", "RewriteRule ^ \"http://cpsrvd2082/\"",
                  "RewriteRule ^ /x [L] [P]", "RewriteRule ^ /x L,P", "RewriteRule ^ [P]", "RewriteRule ^", "RewriteRule ^a\\ b /x [L]",
                  "RewriteRule ^ /x \\", "RewriteRule ^ |/bin/x [L]", "RewriteCond |x y", "RewriteCond %{HTTP_HOST} x [NC] y",
                  "RewriteRule ^ /x\x01 [L]", "RewriteRule ^ /x [L]\x7f", "RewriteMap m prg:/bin/x", "RewriteLock /tmp/x",
                  "RewriteEngine\tYes", "RewriteCond\t%{HTTP_HOST} ^x [P]", "RewriteRule-x ^ /y"]
for rule in INTERNAL_RULES:
    r, blocks, b = ht.translate({"": "RewriteEngine On\n" + rule + "\n"}, "/d")
    assert b and rule not in "".join(blocks), rule
assert ht.translate({"": "RewriteEngine On\nRewriteRule ^ /x\x01 [L]\n"}, "/d")[2] == ["/: rewrite line with control characters"]
assert ht.translate({"": "RewriteEngine On\nRewriteRule\t^ /x [L,\tP]\n"}, "/d")[2] == [
    "/: unsupported RewriteRule 'RewriteRule\\t^ /x [L,\\tP]'"]
# Tabs and blanks inside a harmless flag list still translate, and the rule is kept verbatim.
for good in ["RewriteEngine\tOn\nRewriteCond\t%{REQUEST_FILENAME}\t!-f\nRewriteRule\t.\t/index.php\t[L, NC]\n",
             "RewriteEngine On\nRewriteCond %{HTTPS} off\nRewriteRule ^(.*)$ https://%{HTTP_HOST}%{REQUEST_URI} [R=301, L]\n",
             "RewriteEngine On\nRewriteCond %{HTTP_HOST} ^www\\.(.+)$ [NC]\nRewriteRule ^(.*)$ https://%1/$1 [R=301,L]\n",
             "RewriteEngine On\nRewriteRule ^old$ https://www.example.com/new [R=302,L]\n"]:
    r, blocks, b = ht.translate({"": good}, "/d")
    assert b == [] and len(blocks) == 1 and good.splitlines()[-1] + "\nEND_rules" in blocks[0], (good, b)
# The WordPress fixture still translates completely.
import tenant_fixtures as tf
r, blocks, b = ht.translate({"": tf.WORDPRESS}, "/home/olscpb/public_html")
assert b == [] and "RewriteRule . /index.php [L]\nEND_rules" in blocks[0], b
for bad, expect in [({"": "Options +ExecCGI\n"}, "unsupported Options"),
                    ({"": "Alias /a /tmp/b\n"}, "unsupported directive"),
                    ({"x": "Order deny,allow\nDeny from all\nAllow from 1.2.3.4\n"}, "unsupported directive"),
                    ({"sub": "ErrorDocument 404 /x.html\n"}, "unsupported directive"),
                    ({"": "<Files x>\nAllow from all\n</Files>\n"}, "unsupported body"),
                    ({"": PPD.replace("Require valid-user", "Require user bob")}, "Directory Privacy"),
                    ({"a b": "Require all denied\n"}, "unsafe path"),
                    ({"z": PPD.replace("/home/olscpa/.htpasswds/", "/home/olscpb/.htpasswds/")}, "Directory Privacy"),
                    ({"z": PPD.replace("/home/olscpa/.htpasswds/public_html/private/passwd", "/etc/shadow")}, "Directory Privacy"),
                    ({"z": PPD.replace(".htpasswds/public_html", ".htpasswds/../x")}, "Directory Privacy")]:
    assert any(expect in b for b in ht.translate(bad, "/home/olscpa/public_html")[2]), (bad, expect)
for body in ["Deny from all", "Order deny,allow\nDeny from all", "Order Allow,Deny\nDeny from all"]:
    r, blocks, b = ht.translate({"legacy": body + "\n"}, "/d")
    assert b == [] and "allowBrowse             0" in blocks[0], body
    r, blocks, b = ht.translate({"uploads": f"<Files *.php>\n{body}\n</Files>\n"}, "/d")
    assert b == [] and blocks[0].startswith("context exp:^/uploads/"), body
r, blocks, b = ht.translate({"": 'ErrorDocument 404 /404.html\nHeader set X-Frame-Options "SAMEORIGIN"\nHeader always unset X-Powered-By\n',
                             "noindex": "Options -Indexes +FollowSymLinks\n"}, "/d")
assert b == [], b
joined = "".join(blocks)
assert "errorPage 404 {\n  url                     /404.html" in joined
assert 'Header set X-Frame-Options "SAMEORIGIN"' in joined and "Header unset X-Powered-By" in joined
assert "context /noindex/ {" in joined and "autoIndex               0" in joined
assert joined.count("context / {") == 1
print("htaccess access-control translation and blocker checks passed.")

# RV-69: mod_alias Redirect, RedirectPermanent, RedirectTemp and RedirectMatch. Each generated rule is replayed against
# request paths (the path below the directory, as OLS's per-directory rewrite sees it) and compared with what Apache 2.4
# answers for the full URL path.
def alias_rules(files, docroot="/home/olscpa/public_html"):
    r, blocks, b = ht.translate(files, docroot)
    assert b == [], b
    out = {}
    for block in blocks:
        m = re.search(r"context (\S+) \{.*?rules\s+<<<END_rules\n(.*?)\nEND_rules", block, re.S)
        if m:
            out[m.group(1)] = m.group(2).splitlines()
    return out

def apply_rules(rules, rel, query=""):
    """First matching redirect RewriteRule of the list; returns (status, location) or None. [R=n] keeps the query (QSA)."""
    for rule in rules:
        if not rule.startswith("RewriteRule ") or " [" not in rule:
            continue
        _, pattern, target, flags = rule.split(" ")
        m = re.search(pattern, rel)
        if not m or not ("G" in flags or "R=" in flags):
            continue
        if "G" in flags:
            return (410, None)
        status = int(re.search(r"R=(\d+)", flags).group(1))
        assert "QSA" in flags and "L" in flags
        location = re.sub(r"\$(\d)", lambda g: m.group(int(g.group(1))) or "", target)
        return (status, location + ("?" + query if query else ""))
    return None

r = alias_rules({"": "Redirect /old /new\nRedirectPermanent /perm https://www.example.com/p\nRedirectTemp /tmp /t\nRedirect seeother /see /s\n"
                    "Redirect 308 /eight /e\nRedirect gone /gone\nRedirect 410 /gone2\nRedirectMatch 301 ^/blog/([0-9]+)/(.*)$ /posts/$1/$2\n"})["/"]
assert r[0] == "RewriteRule ^old(/.*)?$ /new$1 [R=302,L,QSA]", r
# Prefix semantics on whole path segments: /old, /old/x match, /oldx does not; the query string is kept.
assert apply_rules(r, "old") == (302, "/new") and apply_rules(r, "old/x") == (302, "/new/x")
assert apply_rules(r, "oldx") is None and apply_rules(r, "ol") is None and apply_rules(r, "x/old") is None
assert apply_rules(r, "old/x/y", "a=1&b=2") == (302, "/new/x/y?a=1&b=2")
assert apply_rules(r, "old/") == (302, "/new/")
assert apply_rules(r, "perm/a") == (301, "https://www.example.com/p/a") and apply_rules(r, "tmp") == (302, "/t")
assert apply_rules(r, "see") == (303, "/s") and apply_rules(r, "eight") == (308, "/e")
assert apply_rules(r, "gone/x") == (410, None) and apply_rules(r, "gone2") == (410, None) and apply_rules(r, "gonex") is None
assert apply_rules(r, "blog/12/a/b", "p=2") == (301, "/posts/12/a/b?p=2") and apply_rules(r, "blog/x/a") is None
# The first matching directive wins, in file order, across Redirect and RedirectMatch.
r = alias_rules({"": "Redirect /a /first\nRedirectMatch 301 ^/a(.*)$ /second$1\nRedirect /a/b /third\n"})["/"]
assert apply_rules(r, "a/b") == (302, "/first/b") and apply_rules(r, "ab") == (301, "/secondb")
r = alias_rules({"": "RedirectMatch 301 ^/a(.*)$ /second$1\nRedirect /a /first\n"})["/"]
assert apply_rules(r, "a") == (301, "/second")
# "/" redirects everything (the remainder of the path follows the target).
r = alias_rules({"": "Redirect / https://new.example.com/\n"})["/"]
assert apply_rules(r, "") == (302, "https://new.example.com/") and apply_rules(r, "a/b", "q=1") == (302, "https://new.example.com/a/b?q=1")
# Ordering with RewriteRule: the redirects lead the directory's rules; internal rewrites and conditions do not hide them
# (Apache's mod_alias fixup sees the original URL).
r = alias_rules({"": wp + "Redirect 301 /old /new\n"})["/"]
assert r[0] == "RewriteRule ^old(/.*)?$ /new$1 [R=301,L,QSA]" and r[1:] == ["RewriteCond %{REQUEST_FILENAME} !-f", "RewriteRule . /index.php [L]"], r
r = alias_rules({"": "Redirect /old /new\nRewriteEngine On\nRewriteBase /\nRewriteRule ^x$ /y [L]\n"})["/"]
assert r[0].startswith("RewriteRule ^old") and r[-1] == "RewriteRule ^x$ /y [L]"
# A subdirectory: the context of that directory, the pattern relative to it, the full path kept in the target.
rules = alias_rules({"": "Options -Indexes\n", "shop": "Redirect /shop/old /shop/new\nRedirectMatch 301 ^/shop/item-([0-9]+)$ /shop/p/$1\n"})
assert "/" not in rules and rules["/shop/"] == ["RewriteRule ^old(/.*)?$ /shop/new$1 [R=302,L,QSA]",
                                                 "RewriteRule ^item-([0-9]+)$ /shop/p/$1 [R=301,L,QSA]"]
assert apply_rules(rules["/shop/"], "item-7") == (301, "/shop/p/7") and apply_rules(rules["/shop/"], "xitem-7") is None

def blocked(text, extra=None, expect=None):
    files = {"": text, **(extra or {})}
    r, blocks, b = ht.translate(files, "/home/olscpa/public_html")
    assert b and (expect is None or any(expect in x for x in b)), (text, extra, b)
for text in ["Redirect /old", "Redirect /old /new /extra", "Redirect old /new", "Redirect /old new", "Redirect /old //evil.example.com/x",
             "Redirect /old /new?x=1", "Redirect /old /new#a", "Redirect /old http://localhost/x", "Redirect /old http://127.0.0.1/",
             "Redirect /old http://cpsrvd2082/", "Redirect /old ftp://x.example.com/", "Redirect /old $1", "Redirect /old /a$1",
             "Redirect /old/ /new", "Redirect /a/../b /c", "Redirect /a//b /c", "Redirect /a%20b /c", "Redirect /a.php? /c",
             'Redirect "/a b" /c', "Redirect /a\\ b /c", "Redirect 304 /a /b", "Redirect 404 /a /b", "Redirect teapot /a /b",
             "Redirect gone /a /b", "Redirect 301 gone /a", "RedirectPermanent /a", "RedirectTemp 301 /a /b", "RedirectPermanent gone /a",
             "RedirectMatch /a /b", "RedirectMatch 301 \\.html$ /x", "RedirectMatch 301 /old /x", "RedirectMatch 301 ^/a|^/b /x",
             "RedirectMatch 301 ^/a(.*)$ /x$2", "RedirectMatch 301 ^/a(.*)$ /x$0", "RedirectMatch 301 ^/a(?:b)(.*)$ /x$1",
             "RedirectMatch 301 ^/a\\1 /x", "RedirectMatch 301 ^/*a /x", "RedirectMatch 301 ^/a$ x", "RedirectMatch gone ^/a",
             "RedirectMatch 410 ^/a", "RedirectMatch 301 ^/(a)$ http://$1.example.com/", "RedirectMatch 301 (.*) /x",
             "RedirectMatch 301 ^/a{2}$ /x", "Redirect", "RedirectMatch"]:
    blocked(text)
# Other sections, LiteSpeed sections, rewrite rules that may redirect or change the URL, access restrictions.
blocked("<If \"%{HTTP_HOST} == 'a.example.com'\">\nRedirect /a /b\n</If>\n")
blocked("<Files x.php>\nRedirect /a /b\n</Files>\n")
blocked("<IfModule LiteSpeed>\nRedirect /a /b\n</IfModule>\n")
blocked("<Directory /x>\nRedirect /a /b\n</Directory>\n")
for rule in ["RewriteRule ^x$ /y [R=301,L]", "RewriteRule ^x$ /y [R]", "RewriteRule ^x$ - [F]", "RewriteRule ^x$ - [G]", "RewriteRule ^x$ /y [PT]",
             "RewriteRule ^x$ https://other.example.com/ [L]", "RewriteRule ^x$ /y [L,Redirect=302]", "RewriteRule ^x$ /y [L,forbidden]",
             "RewriteRule ^x$ http://other.example.com/y"]:
    blocked("Redirect /old /new\nRewriteEngine On\n" + rule + "\n", expect="Redirect next to a RewriteRule")
blocked("RewriteEngine Off\nRedirect /old /new\n", expect="RewriteEngine off")
blocked("Redirect /old /new\nRewriteRule ^x$ /y [L]\n", expect="without RewriteEngine")
blocked("Redirect /old /new\nRequire all denied\n", expect="access restriction")
r, blocks, b = ht.translate({"": "Redirect /old /new\n", "private": PPD}, "/home/olscpa/public_html")
assert b == [] and any("context /private/" in x for x in blocks)
r, blocks, b = ht.translate({"private": PPD + "\nRedirect /private/a /b\n"}, "/home/olscpa/public_html")
assert any("access restriction" in x for x in b), b
# Other .htaccess files that could take the same requests: a subdirectory below the path (or below any path a RedirectMatch
# can match), an ancestor with rewrite or redirect rules.
blocked("Redirect /old /new\n", {"old": "Options -Indexes\n"}, "has its own .htaccess")
blocked("Redirect /old /new\n", {"old/deep": "Options -Indexes\n"}, "has its own .htaccess")
blocked("Redirect / /new\n", {"x": "Options -Indexes\n"}, "has its own .htaccess")
blocked("RedirectMatch 301 ^/(.*)$ /new/$1\n", {"x": "Options -Indexes\n"}, "has its own .htaccess")
blocked("RedirectMatch 301 ^/olds?/(.*)$ /new/$1\n", {"old": "Options -Indexes\n"}, "has its own .htaccess")
r, blocks, b = ht.translate({"": "Redirect /old /new\nRedirectMatch 301 ^/abc(.*)$ /n$1\n", "wp-content/uploads": "Options -Indexes\n", "b": "Options -Indexes\n"},
                            "/home/olscpa/public_html")
assert b == [], b
for files in [{"": "RewriteEngine On\nRewriteRule ^x$ /y [L]\n", "sub": "Redirect /sub/a /b\n"},
              {"": "Redirect /sub/a /b\n", "sub": "Redirect /sub/c /d\n"}]:
    assert any("has its own .htaccess" in x for x in ht.translate(files, "/home/olscpa/public_html")[2]), files
for text in ["Redirect /other/a /b", "Redirect /sub /b", "Redirect / /b", "Redirect /sub/ /b", "RedirectMatch 301 ^/a$ /b"]:
    assert any("unsupported directive" in x for x in ht.translate({"sub": text + "\n"}, "/home/olscpa/public_html")[2]), text
print("mod_alias Redirect translation checks passed.")
