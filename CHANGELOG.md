# Changelog

## 1.0.1

Fixes for what the soak test of 1.0.0 found: less work and fewer disk writes on a busy server, and no error pages
while Apache restarts.

- Sites that stay on Apache behind OpenLiteSpeed no longer get `503 Service Unavailable` while Apache is stopped and
  started (a cPanel update, a PHP version change): OpenLiteSpeed retries a refused connection to Apache for up to
  5 seconds (OpenLiteSpeed 1.9.4-1.olscp20, product patch 0014). On the test server, 1,869 requests during an Apache
  restart and a 4-second stop all got 200.
- A busy server is not loaded further: while the load is high, compiles for changed site files and the hourly safety
  compile wait for a calmer minute (at most 10 minutes). Suspensions, removals, security settings and events never wait.
- A good configuration is no longer rolled back because the server was too busy to answer its health check in time:
  checks that only time out are asked again (up to 30 seconds) before anything is rolled back; a wrong answer still rolls
  back at once.
- The broker writes about 87% less to disk (metrics are saved every 10 minutes instead of every 10 seconds), logs
  routine calls as one summary line every 10 minutes, and removes old configuration generations (at most 20, none older
  than 7 days, never one in use).
- The full safety compile runs once an hour instead of every 15 minutes, and every compile names what changed.
- Object caches are no longer emptied together in cPanel's hourly update: the product restarts an outdated cache itself,
  one at a time and only while the server is idle.
- A configuration superseded by a newer suspension while it was compiled is compiled again at once and reported as
  `superseded` instead of `refused`.

## 1.0.0 — first stable release

The first release for production use, after soak tests since October 2026 on 25 sites (WordPress, WooCommerce,
Joomla, Drupal, Laravel and static sites, with Node.js and Python applications).

- OpenLiteSpeed 1.9.4 (was 1.9.3), with the product patches carried over and ModSecurity 3.0.17.
- Node.js and Python applications created with cPanel's Application Manager are served by OpenLiteSpeed, running as
  the account. Ruby applications stay on Apache behind OpenLiteSpeed. An application stays on OpenLiteSpeed beside
  the site's own rewrite rules when none of them can reach the application's address (a rule that can, such as
  WordPress's, keeps that site on Apache, where it behaves the same).
- New **Applications** page in WHM and in cPanel: every application, whether OpenLiteSpeed or Apache serves it, and
  why (`ols-cpanel apps status` on the command line).
- `.htaccess` redirects (`Redirect`, `RedirectPermanent`, `RedirectTemp`, `RedirectMatch`, including `gone`) are
  translated; sites that use them are no longer kept on Apache.
- cPanel's warning page for technical domains (status 428, with its "continue" cookie) is shown under OpenLiteSpeed
  exactly as under Apache.
- The generation summary records why each site or application stays on Apache.
- A refused switch lists exactly what changed since the preparation (the first 20 differences and their count), and
  the plan is refreshed after the preparation's one-time steps instead of being refused for them.
- The reconciler keeps running when the privileged broker restarts (it could stay stopped until the next reboot).
- Operating system and cPanel updates no longer close ports 80 and 443 for several seconds: cPanel's restart of services
  that use updated libraries skips OpenLiteSpeed, which the product renews itself with a graceful reload (no connection
  is refused), and a restart of the log shipper is no longer passed on to the web server.
- Applications keep running on OpenLiteSpeed with cPanel 11.138.0.37 and later, which writes the application type with
  other names (`nodejs`, `python`); they had moved to Apache.
- Sites that stay on Apache behind OpenLiteSpeed: no more occasional `421 Misdirected Request` for a site with several
  names, and no 20-second waits on a reused connection Apache had just closed.
- ModSecurity checks every request for a static file (OpenLiteSpeed skipped it after the first request for that file, so
  an attack in the address of an existing image or HTML file was answered 200; Apache refuses it with 403).
- A configuration update on a heavily loaded server no longer stops the web server when its checks only time out; the
  previous configuration keeps serving and the update is retried.
- Suspending an account no longer shows errors to visitors while the suspension is in progress: the site is refused
  from the moment the suspension starts.
- A changed .htaccess is applied faster, and unchanged ones are not read and translated again.
- Checked with the current OWASP Core Rule Set (3.3.10): it loads on OpenLiteSpeed without errors.

## 0.2.15

- Security: on sites served natively, a PHP file in a folder whose .htaccess refuses scripts with `<Files>` or
  `<FilesMatch>` could still run through a URL with path info (`/uploads/x.php/anything`). Such URLs are now refused as
  Apache refuses them. Three rarer .htaccess forms that could also let PHP run are handled the same way.
- WordPress login protection: floods of `xmlrpc.php` and `wp-login.php` POSTs from one address are refused before PHP
  runs (403 for those two paths of that site only, 15 minutes and longer on repeat). On by default; a WHM page shows
  the blocked addresses.
- A suspended account is served cPanel's suspended page as soon as the suspension finishes, and its cached pages are
  no longer served (it took up to three minutes).
- A changed .htaccess is applied within about ten seconds (it took up to a minute).
- Preview in WHM before switching: every site is checked on OpenLiteSpeed beside Apache, with nothing changed.
- Wordfence's firewall works on OpenLiteSpeed.
- HTTP/3 can be turned off per domain in WHM.
- The ModSecurity audit log is rotated by the product (the earlier logrotate rule could not run and is removed).

## 0.2.14

- A busy site gets more PHP processes at its first wait instead of after three, and the change reaches the running PHP
  within five minutes (it was up to half an hour): the morning burst of a busy site no longer waits for minutes.

## 0.2.13

From the soak test (25 sites, about two million requests a day; a seven-day run from 30 October to 6 November
2026 and a two-day confirmation run from 9 to 11 November):

- A PHP request could hang for 30 seconds when a site's PHP started again after a pause: OpenLiteSpeed kept a copy of
  every PHP process group's socket. Fixed in the bundled OpenLiteSpeed (the change upstream made in 1.9.4), and a
  site's PHP now stays ready for ten minutes after its last request instead of one, so scripts are not compiled again
  thousands of times a day.
- After a return to Apache and a new switch to OpenLiteSpeed, the page cache could show pages from before the return.
  The cache is now emptied at every switch.
- The configuration is compiled only when something it depends on changed (it was every minute, about 5 seconds of
  CPU each time); a full compile still runs every 15 minutes.
- Busy sites get more PHP processes automatically (5, 8, then 12) when they wait for one, within a memory budget, and
  go back after a quiet week. Limits set by the administrator always win.
- Static files (images, CSS, JavaScript, fonts) get a one-week browser lifetime unless the site sets its own.
- Requests for missing dumps, backups and secrets (`.env`, `.sql`, `.bak`, `debug.log`, `backup.zip` and similar) are
  refused before PHP runs, so scanners no longer load the site.
- Smaller logs (OpenLiteSpeed at NOTICE level; the ModSecurity audit log keeps relevant requests only and is rotated).
- The per-account object cache (Valkey) uses almost no CPU while idle.
- The uninstall also removes cPanel's update-check record of the WHM plugin.

## 0.2.12

- Drupal sites with LiteSpeed Cache stay on OpenLiteSpeed: the PHP setting the module writes for LiteSpeed
  (`php_value` inside `<IfModule LiteSpeed>`) is applied to that directory's PHP, as LiteSpeed does.

## 0.2.11

- Joomla, Drupal and Laravel sites are served by OpenLiteSpeed: their stock `.htaccess` files are now translated
  (they stayed on Apache before, without the page cache). Every `<IfModule>` is decided against the modules Apache really
  loads; `DirectoryIndex`, header rules for static file types, Drupal's file protection patterns and its "no scripts in
  uploads" rule, quoted rewrite rules and the pre-compressed asset rules of Joomla and Drupal are handled.
- Sites on cPanel temporary domains (`*.cpanel.site`) keep cPanel's "noindex" header under OpenLiteSpeed.
- Security: a conditional `Header` rule written with quotes is no longer applied unconditionally, and a malformed
  `<FilesMatch>` pattern in one account's `.htaccess` can no longer stop configuration updates for the whole server.

## 0.2.10

- Uninstall leaves nothing of the product behind: OpenLiteSpeed's runtime files in `/usr/local/lsws`, the state
  directory with its lock, the cutover backups (kept with `--keep-backups`), the `olscpanel` user, and the `valkey` user
  when Valkey was removed with the product.

## 0.2.9

- ModSecurity: the current OWASP Core Rule Set (3.3.x, as cPanel installs it today) loads in OpenLiteSpeed. Its rule
  901181 was refused by the ModSecurity library, and the switch returned to Apache; the library fix from the
  ModSecurity project is included until it is released upstream.
- Preparation runs OpenLiteSpeed's own configuration test on a private copy before anything is changed, so a
  configuration OpenLiteSpeed cannot load is reported there, with the file and line, instead of at the switch.
- A refused switch names the actual cause; only the last, harmless lines of the check were shown before.

## 0.2.8

- Installer: an Enter pressed while the preparation runs no longer cancels the approval; keys typed before the question
  are ignored, and an empty answer asks again.

## 0.2.7

- Installer: when an earlier installation stopped before the switch (for example a refused preparation), running the
  install command of a newer release continues with the preparation and the switch instead of stopping after the
  packages.

## 0.2.6

- ModSecurity: servers using cPanel's OWASP Core Rule Set (WHM, ModSecurity Vendors) can now be switched; the rule set
  runs on OpenLiteSpeed and blocks the same attacks as under Apache. Its commented examples and its optional
  country rule (which needs a geolocation database that is not configured) no longer stop the preparation.

## 0.2.5

- Security: the firewall that closes Apache's standby ports (behind OpenLiteSpeed) is restored at every boot, before
  Apache and OpenLiteSpeed start, and checked every 15 minutes; it was lost after a reboot. Updating repairs existing
  installations by itself.

## 0.2.4

- Installer: running the install command again for the release that is already installed and serving says so and
  changes nothing.
- Object cache: right after an installation, WordPress sites are connected within about a minute (they waited five).

## 0.2.3

- Updates from WHM: the Updates page finds a new release on GitHub, and **Update now** installs it after verifying
  it with the project's signing key; sites keep being served and the product applies the update by itself.
- Release packages are signed (rpm signatures), and the installer adds the project key to the system.
- Uninstalling also removes the project key and the installer's report.

## 0.2.2

- Object cache works out of the box: every account with WordPress and LiteSpeed Cache automatically gets its own
  private object cache (Valkey), and the plugin's default settings are switched to it by themselves. WHM shows which
  accounts use it and can turn the automatic mode off; an administrator's decision for an account always wins.
- Uninstalling leaves nothing behind.
- Guide: what to enter in LiteSpeed Cache by hand, for anyone who prefers to (docs/object-cache.md).

## 0.2.1

- Fix: on a fresh installation the cPanel plugin was disabled for every account (cPanel's plugin registration files
  were created readable by root only). Installing 0.2.1 over 0.2.0 repairs it.
- Fix: a WordPress site with the current Akismet plugin was moved to Apache (an "@" in a file name of its
  `.htaccess` was not understood); it is served by OpenLiteSpeed and its page cache works.
- Fix: the object cache engine (Valkey) is installed with the product, so turning on an account's object cache in
  WHM works without anything else.
- Installer: clear stage headings, a short summary instead of a long report, and approval by typing "yes".

## 0.2.0 — first release

- OpenLiteSpeed for cPanel & WHM on AlmaLinux 9 (x86_64): planned switch from Apache with per-site checks and
  automatic return to Apache; sites OpenLiteSpeed cannot reproduce stay on Apache behind it.
- Automatic application of cPanel changes (accounts, domains, certificates, PHP versions, suspensions) and of
  product upgrades.
- LSCache page cache, HTTP/3, OPcache, per-account object cache (Valkey) with automatic WordPress configuration,
  ModSecurity rules.
- WHM plugin and cPanel plugin (WCAG 2.1 AA checked).
- Signed one-command installer.
