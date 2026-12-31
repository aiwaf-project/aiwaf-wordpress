=== AIWAF ===
Contributors: agauba
Tags: firewall, security, waf, brute force, rate limiting
Requires at least: 6.6
Tested up to: 7.2
Requires PHP: 8.3
Stable tag: 1.0.3
License: GPL-3.0-or-later
License URI: https://www.gnu.org/licenses/gpl-3.0.html

Web application firewall for WordPress: SQL injection and probe detection, login limits, rate limits, country rules and AI anomaly scoring.

== Description ==

AIWAF checks each request before WordPress handles it and can refuse attacks such as SQL injection, scans for well-known files, floods and forged form posts.

* Three modes: Monitor (record only), Balanced and Strict. Start in Monitor and check sign-in, editing and checkout before switching.
* Knows WordPress's own entry points, permalinks, REST routes, sub-path installs and subdirectory networks, so normal visits are not mistaken for scans.
* Editors can save posts that contain SQL examples in code blocks.
* Login limits per address and per account, without locking the owner out from another address.
* Rate limits and flood protection (PDO SQLite recommended).
* Optional country rules with the IPinfo Lite database, downloaded on request.
* Optional daily training of an anomaly model from your own access logs.
* Search engines and AI search bots (OAI-SearchBot, PerplexityBot, Claude-SearchBot) are let in only from their own addresses, and so is ChatGPT-User.
* Alerts by email, Slack or webhook, with checks that the site can actually send email.
* Detection history, IP blocking and exemptions, custom path rules and a setup wizard.

Data stays on your server, in a private folder under uploads with a random name and web access denied (Apache, LiteSpeed and IIS read the deny rules; on nginx, add the rule under Installation — the setup wizard checks this).

== Installation ==

1. Upload the plugin ZIP through Plugins → Add New → Upload Plugin, or install it from the directory.
2. Activate it. The setup wizard opens under Settings → AIWAF.
3. Keep Monitor mode until you have checked your site's sign-in, editing and checkout, then choose Balanced or Strict.

On nginx, add this to the site's server block, so the data folder isn't served: `location ~ /uploads/aiwaf-[0-9a-f]+/ { return 403; }`

If you lock yourself out, add `define('AIWAF_WP_BYPASS', true);` to wp-config.php, or run `wp plugin deactivate aiwaf`.

== Frequently Asked Questions ==

= Does it slow my site down? =

The checks run in PHP on each request and usually take a few milliseconds. PDO SQLite and APCu make rate limits and counters cheaper.

= Why is the country database not included? =

It is about 43 MB. Download it from the setup wizard or Settings → AIWAF only if you use country rules.

= What happens to my data when I delete the plugin? =

Deleting the plugin removes its settings, scheduled events and its data folder. Add `define('AIWAF_WP_KEEP_DATA', true);` to wp-config.php first to keep them.

== External services ==

The plugin contacts outside services only when an administrator turns the feature on.

* **Country database (GitHub).** When an administrator chooses to download the country database, the site fetches one file from raw.githubusercontent.com (the aiwaf-project/aiwaf-php repository). No site or visitor data is sent beyond the normal request. The data is IPinfo Lite by IPinfo, licensed under CC BY-SA 4.0. GitHub terms: https://docs.github.com/en/site-policy/github-terms/github-terms-of-service, privacy: https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement. IPinfo Lite: https://ipinfo.io/lite
* **AI search bot and assistant address lists (OpenAI, Perplexity, Anthropic).** When an administrator turns on "Update the IP lists of AI search bots and assistants daily", the site downloads five public files a day: two each from openai.com and www.perplexity.ai, and one from claude.com. They list the addresses those companies' bots use. The request carries the server's IP address and the user agent "aiwaf-bot-lists"; no site or visitor data is sent. If a filter also allows these companies' other bots, their files on the same sites are downloaded too. OpenAI terms: https://openai.com/policies/terms-of-use/, privacy: https://openai.com/policies/privacy-policy/. Perplexity terms: https://www.perplexity.ai/hub/legal/terms-of-service, privacy: https://www.perplexity.ai/hub/legal/privacy-policy. Anthropic terms: https://www.anthropic.com/legal/consumer-terms, privacy: https://www.anthropic.com/legal/privacy
* **Slack.** When a Slack incoming webhook URL is set, alerts (a category, a short message and the site address, without IP addresses or usernames) are sent to it. Slack terms: https://slack.com/terms-of-service, privacy: https://slack.com/trust/privacy/privacy-policy
* **Your webhook.** When a webhook URL is set, the same alert content is sent as JSON to the address you enter.
* **Email.** Alerts go through WordPress's own mailer, to the site's administration address.

== Changelog ==

= 1.0.3 =
* Smaller download: library code the plugin doesn't use is left out, the PHP-Parser package included.

= 1.0.2 =
* Data is now always kept in the private folder under uploads. AIWAF_WP_DATA_DIR is no longer used: its data is copied over once and the old folder is left in place.
* Fixed a PHP warning on each page load, and an empty second data folder in uploads.
* Opening /login, a missing image under uploads or a page such as /login-help no longer blocks the visitor in Balanced and Strict.
* Trusted proxies and custom rules are checked entry by entry when saved. Entries that aren't valid are left out.
* Security: a server rented from Google Cloud could pass as Googlebot and skip the header checks. It is now refused.
* Search engines are recognised by the addresses they publish, so most visits need no DNS lookup.
* Confirmed AI search bots and ChatGPT-User are now let in. AI training bots stay refused; Perplexity-User and Claude-User still pass, as before.
* New option in the setup wizard and settings, off by default: update the address lists of AI search bots and assistants daily.

= 1.0.1 =
* Corrected the contributor username.

= 1.0.0 =
* First public version.
