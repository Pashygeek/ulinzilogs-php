# UlinziLogs for PHP

Watches a Laravel or plain PHP site for attacks and errors. Attacks are recorded, and blocked if you ask for that. Errors arrive with the file, the line, the reason and what to try first.

Needs PHP 8.1 or newer with the curl extension.

## Laravel

```bash
composer require ulinzilogs/ulinzilogs
vendor/bin/ulinzi-init
```

The second command prints a key. Put it in `.env`:

```
ULINZI_API_KEY=your-key-here
```

Then add a project with the same key at [ulinzilogs.com](https://ulinzilogs.com). That is all. Laravel finds the package by itself. If you cache your settings, run `php artisan config:cache` again.

## Plain PHP

Install it and make a key the same way, then add this to the top of `index.php`:

```php
require __DIR__ . '/vendor/autoload.php';

\UlinziLogs\Ulinzi::watch();
```

It reads `ULINZI_API_KEY` from the environment. PHP does not read `.env` files by itself, so set the key on your server, load the file with `vlucas/phpdotenv` first, or pass it in with `watch(['api_key' => $key])`.

Every page a visitor can open has to run those lines. If your site has many entry files, put them in the one they all include.

If your code catches its own errors, tell us about them so the reason is reported too:

```php
try {
    chargeCustomer();
} catch (Throwable $error) {
    \UlinziLogs\Ulinzi::report($error);
    http_response_code(500);
}
```

## Check that it works

Open any page with `?q=' OR '1'='1` at the end of the address. It should be on your dashboard a few seconds later.

## Watching and blocking

New projects only watch. Turn blocking on in Manage Projects when you trust what you see.

| | Watching | Blocking |
|---|---|---|
| When the report is sent | After the visitor has their page | Before your code runs |
| What a visitor waits | Nothing, on PHP-FPM or LiteSpeed | One quick call to our server |
| An attack gets | Your normal page, and a record | A 403, and the address is blocked |

With Apache's own PHP module (`mod_php`) there is no way to finish a page early, so the connection stays open until the report is sent. PHP-FPM is the better choice.

**If UlinziLogs is down**, your site stays up. A call never waits more than two seconds, and after three failures in a row the package stops trying for 30 seconds.

## Settings

All optional. Put them in `.env`, or pass the lowercase name to `watch()`.

| `.env` | `watch()` | What it does |
|---|---|---|
| `ULINZI_APP_NAME` | `app_name` | The name on your records |
| `ULINZI_SEND_SOURCE` | `send_source` | Send the line of code that failed and three on either side. On by default |
| `ULINZI_SEND_LOGS` | `send_logs` | Send the last log lines before an error, with emails, long numbers and secrets hidden. On by default |
| `ULINZI_RELEASE` | `release` | The version that is running, so you see which one an error started in |
| `ULINZI_EXPLAIN` | `explain` | Print the reason and the fix in your terminal too. Follows `APP_DEBUG` in Laravel, and is on with `php -S` |
| `ULINZI_TRUSTED_PROXIES` | `trusted_proxies` | Addresses or ranges of your proxies, separated by commas |
| `ULINZI_TIMEOUT` | `timeout` | Longest wait for our server, in seconds. 2 by default |
| | `storage_path` | Folder for the block list. In Laravel it is inside `storage` |

In Laravel you can also publish the file with `php artisan vendor:publish --tag=ulinzilogs-config`.

**Behind Cloudflare or a load balancer with a public address?** Set `ULINZI_TRUSTED_PROXIES`, or every visitor will seem to come from the proxy. A proxy on the same machine or private network needs nothing.

## Explain an error

Works offline and without an account:

```bash
vendor/bin/ulinzi-explain 'Call to a member function save() on null'
vendor/bin/ulinzi-explain 419
```

### What happened just before

The last 20 log lines of the failed request are sent with the error. Emails, long
numbers and secrets are hidden first. Requests that end well send no log lines.
Laravel log lines are picked up by themselves. In plain PHP, or for an extra line,
use `Ulinzi::note()`:

```php
\UlinziLogs\Ulinzi::note("asking M-Pesa for order $id");
```

Set `ULINZI_SEND_LOGS=false` to keep log lines on your server. Set `ULINZI_RELEASE`
to your version, such as `1.4.2`, and the dashboard shows which version an error
started in. Many hosts tell us the commit by themselves.

## Limits, robots and signup emails

Switch these on in Manage Projects, under Protection. There is nothing to add to
your code, and they work with blocking on or off:

- **Request limits.** So many requests per visitor on a path. The next one gets a
  429 with a `Retry-After` header.
- **Unwanted robots.** Turn away AI crawlers, scripts and scrapers. Search engines
  and link previews always get in.
- **Signup emails.** Refuse throwaway addresses and domains that cannot receive
  mail. Only the part after the @ is sent to us.

Your app picks up new rules within a minute and checks them itself. If UlinziLogs
cannot be reached, it keeps using the last rules it got.

## What leaves your server

The address, path, browser, headers and a trimmed copy of the body. These are removed first:

- anything named like a password, token, key, card or PIN, however deep it is
- cookies, `Authorization` and other headers that may hold a secret
- the values in database queries that Laravel adds to its error messages
- the values passed to functions in a stack trace

Bodies over 64 KB are not sent. For uploads we send the name, the type and the first few bytes, never the file, to catch a program dressed up as a photo.

## Robot check for login and signup

Put a small "not a robot" box in your forms. Your site key and the exact lines are in the dashboard, in Manage Projects under Protection, where you also switch it on and list the paths to guard.

```html
<script src="https://ulinzilogs-backend-production.up.railway.app/v1/shield.js" async></script>
<div class="ulinzi-check" data-key="your-site-key"></div>
```

There is nothing to add in your backend. A request to a guarded path without a good answer gets a 403 before your code runs. If your frontend has a different address than your backend, send `await window.UlinziCheck.token()` as `ulinzi-check` in the JSON body. If UlinziLogs cannot be reached, visitors are let through.

## Licence

MIT
