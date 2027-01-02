<img src="docs/banner.svg" width="100%" alt="Security Center: suspicious visits, noted down one by one">

# Security Center

[简体中文](README.md) | English

[![Version](https://img.shields.io/github/v/release/eavekit/eavekit-plugin-security?label=Version)](https://github.com/eavekit/eavekit-plugin-security/releases/latest)
[![Tests](https://img.shields.io/github/actions/workflow/status/eavekit/eavekit-plugin-security/check.yml?event=pull_request&label=Tests)](https://github.com/eavekit/eavekit-plugin-security/actions/workflows/check.yml)
[![Framework](https://img.shields.io/badge/dynamic/regex?url=https%3A%2F%2Fraw.githubusercontent.com%2Feavekit%2Feavekit-plugin-security%2Fmain%2Fpyproject.toml&search=eavekit%3E%3D%28%5B0-9.%5D%2B%29&replace=%E2%89%A5%20$1&label=Framework&color=blue)](https://github.com/eavekit/eavekit/releases)
[![Python](https://img.shields.io/python/required-version-toml?tomlFilePath=https%3A%2F%2Fraw.githubusercontent.com%2Feavekit%2Feavekit-plugin-security%2Fmain%2Fpyproject.toml&label=Python)](https://www.python.org/downloads/)
[![License](https://img.shields.io/github/license/eavekit/eavekit-plugin-security?label=License)](LICENSE)

Spots suspicious requests in your site's access logs, then scores, records and alerts by risk. Administrators decide what to do.

## What it does

- See how many suspicious requests and sources there are today, compared with yesterday, and the trend over the last 30 days.
- Lists sources by risk level. For each one, see what makes up its risk score and its suspicious requests.
- Recognizes probing for sensitive files, scans for common admin paths and scripts, path traversal, injection patterns, unusual methods, too many 404s and too many requests.
- Ban a single IP address or a whole range, for a common length of time, a custom one or permanently. Change or lift bans at any time.
- Write your own rules for automatic bans, triggered by risk level and count, each with its own length.
- Automatic bans can be set to log only or enforce on their own, separately from manual bans.
- Add trusted IP addresses or ranges to the allowlist. You can choose to keep recording them without banning.
- Reads several access logs at once. Points for the same source are added up, and every record says which log it came from.
- Before you change scores or rules for automatic bans, preview to see which sources would have been banned or not.
- Choose separately who may see full IP addresses. Everyone else sees masked ones.
- Several people can manage it together. Every ban, allowlist entry and rule change shows who made it, and people don't overwrite each other's work.
- Alerts about high-risk sources are merged. You're also alerted when too many sources are banned automatically in a day, and a summary is sent every Monday.
- Available in Simplified Chinese and English.

By default it only logs and blocks nothing. Only suspicious sources are stored, not ordinary visitors.

It doesn't support decoys and fake admin panels, CAPTCHAs, bans on the web server or firewall, or public pages. It doesn't block web pages, only the admin API.

### Detection rules

| Rule | What it recognizes | Default score |
|---|---|---|
| Path traversal | `../`, `/etc/passwd` and the like, including when encoded | 40 |
| Injection patterns | Common forms of SQL, script, command and template injection | 40 |
| Sensitive files | `.env`, `.git`, keys, database dumps, archives of the whole site and so on | 30 |
| Unusual methods | Requests with uncommon methods, or that can't be understood, and didn't succeed | 15 |
| Common admin paths | Addresses such as `/wp-admin` and `/phpmyadmin` that didn't succeed | 10 |
| Too many 404s | 20 within 10 minutes. The number can be changed | 10 |
| Too many requests | 300 within 1 minute. The number can be changed | 10 |
| Script extensions | `.php`, `.asp`, `.jsp` and so on that didn't succeed | 5 |

- “Didn't succeed” means a 4xx status other than 401, so your site's real admin panel isn't taken for a scan. If something is still flagged by mistake, add the address to “Paths to skip”.
- Requests from the same source to the same address that match the same rules count once every 60 seconds, for the total, the records and the risk score. Addresses with different parameters count separately.
- Too many 404s and too many requests are recorded once for each period, and the point above doesn't apply to them. Counts are kept separately for each log, in memory, and start again after a restart.
- When a source claims to be a search engine, its domain is looked up from the address, and the address from the domain. It's verified only if both match. Verified ones aren't scored or stored, only counted in total. These search engines are supported:

  | Search engine | Domain ends in | Source |
  |---|---|---|
  | Google | `.googlebot.com`, `.google.com` | [Official guide](https://developers.google.com/crawling/docs/crawlers-fetchers/verify-google-requests) |
  | Bing | `.search.msn.com` | [Official guide](https://blogs.bing.com/webmaster/2012/08/31/how-to-verify-that-bingbot-is-bingbot) |
  | Yandex | `.yandex.ru`, `.yandex.net`, `.yandex.com` | [Official guide](https://yandex.com/support/webmaster/en/robot-workings/check-yandex-robots.html) |
  | Apple | `.applebot.apple.com` | [Official guide](https://support.apple.com/en-ae/119829) |
  | Baidu | `.baidu.com`, `.baidu.jp` | The [official guide](https://ziyuan.baidu.com/college/articleinfo?id=1198) couldn't be opened to check. The domains are from a [third-party article](https://cloud.tencent.com/developer/article/2162543) |

- For other crawlers such as PetalBot and Sogou, no official way to verify them was found. They're treated like ordinary visitors: normal crawling isn't recorded, and only matching a rule is scored. To let one through, add its IP address to the allowlist.
- IPv6 addresses are merged into one source by `/64`. Internal addresses don't count.
- Rules look only at the access log. Content in request bodies can't be recognized.

### How risk is scored

- If a request matches several rules, only the one with the highest score counts.
- The risk score goes down over time. By default it halves every 3 days.
- 40 points is medium risk, 100 is high risk and 200 is critical risk. Below 40 is low risk.
- Too many requests can add up to at most half of the high risk threshold. That rule alone never makes a source high risk, so that several people sharing a network aren't affected by mistake.
- When the same source matches the same rule on the same day, at most 50 records are kept, and at most 50 are scored.

After you change scores, thresholds or the halving time, existing sources are scored again the next time the log is read.

### Preview

Change scores under “Risk rules”, or edit a rule under “Automatic bans”, then click “Preview”. The result shows how many sources are at each risk level before and after, and which would be banned, no longer be banned or be banned for a different time. Previewing doesn't write to the database or send alerts.

- It checks whether a source met the rule at any moment in the period you choose. Doubled lengths aren't taken into account.
- The rule you're editing always counts as enabled. Other rules count as they are now. You can also preview while “Automatic bans” is off.
- Only stored records are scored again. “Too many 404s”, “Too many requests” and “Paths to skip” decide which requests are recorded at all, so they can't be previewed.

## Install and turn on

Requires protocol 0.1, framework 0.1.33 and the Safeguards plugin 0.1.11 or later. Supports SQLite, PostgreSQL, MySQL and MariaDB. Creating the plugin takes no arguments.

```python
kit = Kit(Site(), [Safety(...), Security()])
```

1. Fill in “Access logs” (`security_log`). Reading starts once it's filled in. If you have several logs, separate them with commas, for example one for your website and one for the admin panel when they use different domains.
2. Make sure your site's program can read these files and their folders. Read-only is enough.
3. Make sure the logs are in nginx's `combined` format. Extra columns at the end of the line are fine, such as the “Owner mark” of Site Analytics. Lines with and without that column can be mixed in one file. Its content is neither stored nor shown, and the owner's requests are checked and scored like any other.
4. Make sure the log has visitors' real addresses. If there's a proxy or CDN in front of your site, restore the real address on the web server first, or bans will hit the proxy. If a log has only internal addresses, the page and alerts tell you.
5. Only log for a while, until you're sure nothing is flagged by mistake, then switch to enforcing bans. For manual bans, this is decided by “Suspicious sources” (`safety_ban`) in Safeguards. For automatic bans, choose it under “Automatic bans”.

To stop using it, remove the plugin from the list and restart. Safeguards can stay.

### Reading the logs

- Every 5 minutes, reading continues from where it left off, about 1 MB at a time and for up to 20 seconds over all logs. What isn't finished continues next time.
- Several logs are read in turn, each with its own position. If one can't be read, only that one causes an alert and the rest carry on.
- Records say which log they're from. Only the file name is stored, with the folder added if names are the same. A file entered more than once is read only once. Don't enter old logs from rotation, because they're read automatically. Paths can't contain commas.
- When a log is rotated, the old file is finished first. Both renaming and copying then emptying work. The position and records are saved together, so nothing is missed or repeated after an interruption. Compressed logs aren't read.
- The first time, it reads the current log file from the start and skips anything older than the time records are kept.
- Up to 2000 new sources and 10,000 records are stored each day. Anything beyond that only counts towards the totals.
- If a log can't be read or something goes wrong, your website and admin panel aren't affected, and an alert is sent.

### Bans

The Safeguards plugin carries out bans, and both plugins share the same records.

- “Suspicious sources” decides about manual bans: `watch` only logs and `enforce` bans. It doesn't affect automatic bans, described below. After you change it to `enforce`, bans that were only logged aren't enforced automatically. Click “Enforce” in the list of bans.
- A ban works wherever your site checks `safety.banned`, which is usually the admin API. Web pages are served directly by the web server and aren't affected.
- After you lift a ban, earlier records no longer trigger an automatic ban. Counting starts again with new suspicious requests.
- If the site provides `step_up`, lifting a ban, changing a ban and adding to the allowlist need identity verified.
- The allowlist comes before all bans. Addresses on it have access even if their IP range is banned, until you remove them. When you do, bans that haven't expired are lifted too.
- Bans, changes, lifting, the allowlist and changes to rules for automatic bans all go into the Safeguards audit log.

Allowlist:

- Enter a single address or an IP range, with the same size limits as for bans. More than 256 addresses need confirming again. Internal addresses can be added too.
- By default, they aren't recorded or scored. If you choose “Keep recording, but don't ban”, they're still recorded and scored but never banned, and no high-risk alerts are sent.
- If several entries cover an address, the one with the smallest range decides whether it's recorded.

Manual bans:

- Choose 1 hour, 1 day, 7 days, 30 days, permanent or a custom length from 1 minute to 3650 days. Permanent bans are marked in the list and can be filtered.
- You can ban a single address or an IP range such as `203.0.113.0/24`, without any suspicious requests beforehand. IPv6 is banned by `/64`.
- The largest ranges are `/16` for IPv4 and `/48` for IPv6. More than 256 addresses need confirming again. All active ranges together can have up to 262,144 addresses.
- You can't ban internal addresses, the address you're using or a range that contains it.
- You can give each ban a reason. The length and reason can be changed at any time, and a new length counts from when you change it. You can select several bans and lift them together.
- If you lift the ban on a source and it's part of a banned IP range, the whole range is lifted.

Automatic bans:

- Off by default, with no built-in rules. First add rules under “Automatic bans”, then choose “Log only” or “Enforce bans”.
- Log only: sources that meet a rule are marked in the list of bans as logged but not enforced, and still have access. Enforce bans: sources that meet a rule can't reach the admin API. Neither depends on “Suspicious sources”.
- After you change from log only to enforcing, sources that met a rule recently are banned the next time the log is read. Earlier log-only bans don't count towards the number of bans, and doubling starts from the beginning. Sources you unbanned by hand aren't banned for anything recorded before that.
- Sites upgraded from 0.1.0 that already have rules keep following “Suspicious sources” until you choose, and the page tells you so.
- Each rule can set a risk level, a count and a period. If you set several, all have to be met. The count can be limited to certain detection rules. You can add up to 20 rules and disable each one on its own.
- Each rule has its own length, which can be permanent. With “Double the length each time” on, each further ban lasts twice as long, up to the limit set in the rule, 30 days for new rules. The limit doesn't affect permanent bans.
- If several rules are met at once, the longest applies. A source that's already banned isn't banned again, and is checked again once the ban expires.
- Too many requests doesn't count as a reason for automatic bans, so that several people sharing a network aren't affected by mistake.
- Only single sources are banned automatically, never IP ranges.
- If more sources than set in `security_auto_alert` are banned automatically in a day, you're alerted once, also when only logging. The alert is resolved the next day.
- The weekly summary says how many sources were banned automatically in the last 7 days and by which rules, with log-only ones listed separately. Alerts and the summary contain no IP addresses.
- These suggested rules can be added in one go under “Automatic bans”. They're disabled when added and can be changed. All count over 24 hours and double the length each time, up to 30 days. A rule isn't added again if one of the same name exists.

  | Name | Condition | First ban |
  |---|---|---|
  | Attack patterns | Path traversal or injection patterns, 3 times | 1 day |
  | Looking for sensitive files | Sensitive files, 3 times | 1 day |
  | Mass probing | Common admin paths or script extensions, 10 times | 1 day |
  | Critical risk | Reaches critical risk, any number of times | 7 days |

### Managing it together

- Viewing, seeing full IP addresses, bans and the allowlist, and rules for automatic bans are four separate permissions. Scores and the switch for automatic bans use your site's own settings permission.
- Bans, the allowlist, rules and “Handled” show the name of who did it, if the site provides `people`. Every action is also in the Safeguards audit log, where names come from the `actor` used when creating Safeguards.
- If someone else has changed a ban or rule before you, you're asked to refresh and try again, and nothing is overwritten. The same address isn't banned twice.
- If other administrators have used Security Center from an address in the last 30 days, you're told how many and have to confirm before you can ban it. Automatic bans skip these addresses, but still score them and send alerts.
- Only people who have used Security Center can be recognized this way. For others who can sign in to the admin panel but have never opened it, add their fixed addresses to the allowlist. Bans by Safeguards itself, for example after failed sign-ins, aren't covered by this either.
- The Alerts plugin sends high-risk alerts to everyone with `alerts:read`. The weekly summary goes to everyone with `security:read`.

### Full IP addresses

People without `security:address` see only the first two parts of an IPv4 address, such as `203.0.*.*`, and the first two groups of an IPv6 address. Addresses are masked on the server before they're returned, in the list of sources, details, bans, the allowlist and previews.

- IP addresses in request paths and browser names are masked too.
- IP addresses written in ban reasons, allowlist notes and rule names are masked before they're saved, so the audit log and the Safeguards page have no full addresses either.
- With `security:edit`, these people can still ban, lift bans and add to the allowlist, but only for sources and bans already in the lists.
- Searching by IP address, and banning or allowing an address entered by hand, need `security:address`. Otherwise someone could work out the full address by trying different addresses or ranges.
- Alerts and the weekly summary contain only numbers, no IP addresses.

### Show the page

On a site with Plugin Manager, install it from the admin panel and it's ready to use. To add it yourself:

```js
import security from 'eavekit-security-web/page.js'
```

Put `security(host)` in the `plugins` of `createKit`. Today's suspicious requests can go on the home page, in the sidebar or in a dialog. Choose the place in your site. If the site provides `host.saveSetting`, settings can be saved right after previewing, and the mode of automatic bans can be switched.

Your site can adjust sizes with CSS variables:

| Variable | Default | Where it's used |
|---|---|---|
| `--ek-control-height` | `44px` | Minimum height of buttons and inputs |
| `--ek-row-space` | `12px` | Space above and below each row in lists |
| `--ek-max-width` | `860px` | Maximum width of the page |

All class names start with `ek-`, so they don't clash with your site's styles. On “Overview”, each heading and its content are in one `section`, which can sit side by side on wide screens.

## Dependencies

- Required: the Safeguards plugin 0.1.11 or later, for its `vault` (to encrypt addresses and create source marks) and `safety` (bans, allowlist and audit log).
- Optional: with the Alerts plugin, you're alerted about high-risk sources, too many automatic bans and problems with logs. Each risk level is merged into one alert, not one for each source.
- Optional: if the site provides `people`, the weekly summary is sent and the names of who did what are shown.
- For other plugins: `monitor.checks` reports problems with logs, high-risk and critical-risk sources, and too many automatic bans. With several logs, each one with a problem is reported separately.

Apart from DNS lookups by your own server, it doesn't connect to any outside service. Only addresses that claim to be a search engine and match a rule are looked up.

## Settings

| Key | Name | Default | Description |
|---|---|---|---|
| `security_log` | Access logs | Empty | Paths of the access logs on your web server, in nginx `combined` format, separated by commas. Nothing is read if it's empty |
| `security_days` | Keep records for | 30 | Suspicious requests and source addresses are deleted after this. 1 to 365 |
| `security_auto` | Automatic bans | Off | Follows the rules for automatic bans in Security Center. `security_auto_mode` decides whether they're enforced |
| `security_auto_mode` | Automatic ban mode | `default` | `watch` only logs and `enforce` bans. `default` only logs, except that sites upgraded from 0.1.0 with existing rules still follow `safety_ban` |
| `security_auto_alert` | Automatic ban alert | 20 | Alerts once when more sources than this are banned automatically in a day. 0 turns it off. Up to 10,000 |
| `security_skip` | Paths to skip | Empty | Your site's own admin and script addresses, separated by commas. `*` stands for any text, up to two in each, for example `/admin*`. Path traversal and injection are still checked |
| `security_weekly` | Weekly summary | On | Sent every Monday at 9:00 to everyone who can view Security Center |
| `security_missing` | Too many 404s | 20 | Recorded when one source reaches this many within 10 minutes. 5 to 10,000 |
| `security_fast` | Too many requests | 300 | Recorded when one source reaches this many within 1 minute. 30 to 100,000 |
| `security_p_climb` | Score for path traversal | 40 | Points per record. 0 means none, and 500 is the most. The same applies below |
| `security_p_inject` | Score for injection patterns | 40 | As above |
| `security_p_secret` | Score for sensitive files | 30 | As above |
| `security_p_method` | Score for unusual methods | 15 | As above |
| `security_p_admin` | Score for common admin paths | 10 | As above |
| `security_p_missing` | Score for too many 404s | 10 | As above |
| `security_p_script` | Score for script extensions | 5 | As above |
| `security_p_fast` | Score for too many requests | 10 | As above. Adds up to at most half of the high risk threshold |
| `security_half` | Risk score halves every | 3 | In days, 1 to 30 |
| `security_middle` | Medium risk threshold | 40 | 1 to 10,000 |
| `security_high` | High risk threshold | 100 | Must be above the medium risk threshold. 2 to 10,000 |
| `security_severe` | Critical risk threshold | 200 | Must be above the high risk threshold. 3 to 10,000 |

## Permissions

| Key | What it allows | Suggested for |
|---|---|---|
| `security:read` | View suspicious requests, bans, the allowlist and rules, preview changes and receive the weekly summary. IP addresses are masked | Administrators |
| `security:address` | See full IP addresses and search by IP address. Also needs `security:read` | The few people who need to trace sources |
| `security:edit` | Ban, lift bans, mark as handled and manage the allowlist. Also needs `security:read`. Entering an IP address by hand also needs `security:address` | People who deal with everyday problems |
| `security:rules` | Add, change and delete rules for automatic bans. Also needs `security:read` | Whoever is in charge of the rules |

Changing settings needs your site's own settings permission.

## API

| Route | Who can call it | What it does |
|---|---|---|
| `GET /security` | `security:read` | Returns the numbers for today and the last 30 days, how many sources are at each risk level, and the 5 sources with the highest risk |
| `GET /security/sources` | `security:read` | Lists sources, highest risk first, 50 at a time. `level` is the risk level and `skip` is how many to skip |
| `POST /security/find` | `security:address` | Finds a source by IP address. `address` goes in the request body, so it doesn't end up in the access log |
| `GET /security/sources/{tag}` | `security:read` | Returns what makes up a source's risk score and its last 50 records |
| `GET /security/sources/{tag}/visits` | `security:read` | Lists earlier records. `before` is the ID of the last one |
| `POST /security/sources/{tag}/ban` | `security:edit` | Bans. `seconds` is the length, or use `forever` for a permanent ban, and `reason` is why. You can't ban the address you're using |
| `POST /security/sources/{tag}/lift` | `security:edit` | Lifts a ban. If an IP range is banned, the whole range is lifted |
| `POST /security/sources/{tag}/allow` | `security:edit` | Adds the source to the allowlist and lifts existing bans. `note` is a note and `record` keeps recording it |
| `POST /security/sources/{tag}/handled` | `security:edit` | Marks it as handled. No more alerts until there are new suspicious requests |
| `GET /security/bans` | `security:read` | Lists bans that haven't been lifted, newest first, 50 at a time. `forever` shows only permanent ones and `skip` is how many to skip |
| `POST /security/bans` | `security:edit`, `security:address` | Bans an IP address or range. `address` is the address, and the rest is as above. More than 256 addresses, or other administrators using them, need `sure` |
| `POST /security/bans/check` | `security:edit`, `security:address` | Before banning, shows how many addresses are included and how many other administrators have used them in the last 30 days |
| `POST /security/bans/find` | `security:address` | Finds the bans on an IP address. `address` goes in the request body |
| `POST /security/bans/lift` | `security:edit` | Lifts several bans. `ids` are their IDs, up to 200 at a time |
| `POST /security/bans/{ban}` | `security:edit` | Changes a ban. `seconds` or `forever` is the new length, `reason` is why, `enforce` turns a log-only ban into an enforced one, and `mark` is the value from the list, used to notice changes by others |
| `GET /security/auto` | `security:read` | Lists rules for automatic bans, the current mode and the suggested rules not yet added |
| `POST /security/auto` | `security:rules` | Adds or changes a rule for automatic bans. An `id` of 0 adds one. When changing, `version` has to match the current one. `most` is the longest length after doubling, in seconds |
| `POST /security/auto/suggested` | `security:rules` | Adds the suggested rules, disabled |
| `POST /security/auto/{rule}/remove` | `security:rules` | Deletes a rule for automatic bans. Existing bans don't change |
| `GET /security/allow` | `security:read` | Lists the allowlist |
| `POST /security/allow` | `security:edit`, `security:address` | Adds to the allowlist and lifts existing bans. `address` is an IP address or range, `note` is a note and `record` keeps recording it. More than 256 addresses need `sure` |
| `POST /security/allow/{tag}` | `security:edit` | Changes whether it's recorded, with `record` as true or false |
| `POST /security/allow/{tag}/remove` | `security:edit` | Removes it from the allowlist |
| `GET /security/rules` | `security:read` | Returns the current scores and thresholds |
| `POST /security/trial` | `security:read` | Previews changes. `values` are the settings to change, `rules` are the rules for automatic bans to compare and `days` is the number of days. Read-only |

## Tables

| Table | What it stores | Personal data |
|---|---|---|
| `security_source` | Suspicious sources: source mark, IP address, first and last time, count, risk score and whether it's handled | Yes, IP addresses, stored encrypted |
| `security_hit` | Suspicious requests: time, rules matched, method, address, status, browser name and log file name | Possibly, because visitors write the address. Passwords, tokens and the like are replaced with `***` before storing |
| `security_allow` | The allowlist: source mark, IP address or range, note, when it was added and whether to keep recording | Yes, IP addresses, stored encrypted |
| `security_ban` | Bans made from Security Center: ban ID, source mark, IP address or range, the rule that triggered it and the time | Yes, IP addresses, stored encrypted |
| `security_rule` | Rules for automatic bans: name, condition, length, limit for doubling and whether it's enabled | No |
| `security_staff` | People who have used Security Center: user ID, source mark and last time | Yes, without IP addresses, deleted after 30 days |
| `security_day` | Daily totals: suspicious requests, sources, each rule, verified search engines and automatic bans | No, without sources |
| `security_mark` | Positions in the logs | No |
| `security_state` | Whether automatic bans still work the way they did in 0.1.0 | No |

- Sources and records are deleted after `security_days`, 30 days by default. Allowlist entries stay until you remove them. Daily totals are kept for 400 days.
- IP addresses of active bans don't depend on `security_days`: permanent bans stay until lifted and timed bans until they expire. After that, Safeguards cleans them up after its own number of days, and the address is deleted with them.
- Safeguards keeps the encryption key, which isn't in the database. When the key is changed, addresses are encrypted again together with Safeguards.
- Before storing, addresses are decoded, and then the values of parameters whose names look like a password, token, key, session or verification code are replaced, as are long random strings. Parameters with unusual names can't be recognized and may be stored as they are.
- Addresses and browser names are only ever shown as plain text. They never become links, and code in them is never run.
- The access log file itself contains visitors' addresses. Your site decides how long to keep it.

## Disable and remove

The tables are kept after you disable the plugin, and existing bans and allowlist entries still apply in Safeguards. If you don't want that, lift the bans and remove the allowlist entries first, then disable it. When you install it again, it continues from where it left off. If that log has been compressed in the meantime, it reads the current log from the start.

If you no longer need it, back up first, then drop the nine tables above.

## Resource use

Measured in a 4-core x86 cloud container with Python 3.13, SQLite and generated logs. Memory is the highest value for the whole process, framework and plugins included:

| Situation | CPU time | Memory |
|---|---|---|
| After starting, before reading logs | | 85 MB |
| First read of 50 MB, about 250,000 lines, 2% suspicious | About 3 seconds | Up to 91 MB |
| The same size, 60% suspicious | About 9 seconds | Up to 93 MB |
| Every 5 minutes with nothing new in the log | About 0.03 seconds | No increase |
| Every 5 minutes with 300,000 records and 60,000 sources stored | About 1 second | Up to 123 MB |
| The same, with 5 rules for automatic bans and all sources to be checked | About 3 seconds | Up to 123 MB |
| The same, a preview over 30 days | About 3 seconds | Up to 123 MB |
| Banning a `/16`, 65,536 addresses | About 1 second | Up to 123 MB |

300,000 records and 60,000 sources are the most that the default 30 days can reach. Reading uses only one CPU core. It hasn't been measured on a server with 2 cores and 2 GB. On a slower CPU it takes longer, and memory stays about the same. With PostgreSQL, what the database itself uses isn't included.

To measure it again, run `python tests/measure.py 50 2`. The two numbers are the size of the log in MB and the percentage of suspicious requests.

## Upgrade notes

For what changed in each version, how to upgrade and whether you can roll back, see [CHANGELOG.md](CHANGELOG.md) (Chinese).

## Development

```bash
pip install vendor/*.whl
pip install --find-links vendor -e '.[dev]'
pytest && (cd web && node --test)
```

The tests run first with the stand-in for Safeguards that comes with them, then with the released version in `vendor/`. If that isn't installed, the second run is skipped, and in the automated checks this counts as a failure. The hashes of the packages in `vendor/` are in `vendor/SHA256SUMS`, and the tests check them.

Testing on PostgreSQL, MySQL or MariaDB wipes the target database, so point it only at an empty one kept for testing:

```bash
EAVEKIT_TEST_DB=postgresql+psycopg://user:password@127.0.0.1/empty pytest
```

[Testing](https://github.com/eavekit/eavekit/blob/main/docs/en/test-a-plugin.md) · [Releasing](https://github.com/eavekit/eavekit/blob/main/docs/release.md) (Chinese)

## License

[Apache-2.0](LICENSE)
