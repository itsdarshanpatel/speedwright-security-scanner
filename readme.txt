=== Speedwright Security Scanner ===
Contributors: itsdarshanpatel
Tags: security, hardening, scanner, audit, site health
Requires at least: 5.8
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 1.0.1
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Free, read-only WordPress security scanner: 24 checks, a 0-100 score and plain-language fixes.

== Description ==

A read-only scan of common WordPress security weaknesses. It changes nothing on your site.

Open **Tools &rarr; Security Scanner** and press "Run the scan". You get a score from 0 to 100, every finding in plain language, and a short fix for each problem. Use "Copy report" to share the result with your developer or host.

* Read-only: nothing is changed, nothing is stored.
* No tracking, no accounts, no upsells. Scores are calculated on your own site.
* One external request: the core file integrity check downloads the official checksum list from WordPress.org (see External services).
* Runs only when an administrator presses the button.

Built by [Darshan Patel](https://itsdarshanpatel.com), WordPress developer.

== External services ==

The "WordPress core file integrity" check connects to the WordPress.org API to download the official list of checksums for your WordPress version:

* Service: WordPress.org core checksums API (https://api.wordpress.org/core/checksums/1.0/)
* Data sent: your WordPress version number and site language (locale), as part of the request URL. Your site address and scan results are not sent.
* When: only when an administrator runs the scan.
* Provider: WordPress.org. Terms of Service: https://wordpress.org/about/privacy/ . Privacy Policy: https://wordpress.org/about/privacy/

All other checks only read your own files and settings, or request pages of your own site from your own server. No scan results are sent anywhere.

== Installation ==

1. Upload the plugin folder to `/wp-content/plugins/`, or install the zip from Plugins &rarr; Add New &rarr; Upload.
2. Activate the plugin.
3. Go to Tools &rarr; Security Scanner and run the scan.

== Frequently Asked Questions ==

= Does it change my site? =
No. Every check only reads information.

= Does it send data anywhere? =
Only one request leaves your site: the core file integrity check downloads the official checksum list from api.wordpress.org, sending your WordPress version and site language. Scan results are never sent anywhere. See "External services" above.

= Who can run it? =
Administrators (the manage_options capability).

== Changelog ==

= 1.0.1 =
* Shorter readme description and WordPress coding-standards cleanup. No functional changes.

= 1.0.0 =
* First release.
