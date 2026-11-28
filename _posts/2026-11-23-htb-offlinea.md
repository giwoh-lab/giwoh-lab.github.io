---
title: "Hack The Box: Offlinea"
date: 2026-11-23 12:00:00 +0700
categories: [CTF Writeup, Web]
tags: [Hack The Box, PHP, Flask, SSRF, JWT]
image:
  path: /assets/img/htb-offlinea/bartender.jpg
  alt: The bartender at the neon-lit bar in Offlinea
render_with_liquid: false
---

## Challenge Summary

In a world without internet, information has a new price. One secret. One look. What are you willing to trade?

The flag lives in a SQLite `secrets` table, readable only through `/bartender` on an **internal** Flask service (`127.0.0.1:5000`) that requires a JWT signed with `os.urandom(32).hex()`.

[Offlinea on Hack The Box](https://app.hackthebox.com/challenges/Offlinea) · [Download Source Code (web_offlinea.zip)](/assets/files/web_offlinea.zip)

## gate 0x01 — `bartender.php`

```php
$urlunsanitized = $_GET['url'];
if (!no_way_trick_me($urlunsanitized)) {
    header('location: /pdfs/no_way.pdf');
    exit();
}
$t = time();
$final_url = $api_scraper.$_SERVER['QUERY_STRING']."&time=".$t;
```

`no_way_trick_me()` enforces:

- `$ip = gethostbyname($host)` must not fall inside `$private_ranges`
- `url_check($url)` must observe HTTP **200**
- if `$host` is a literal IP, it must not be private
- scheme must be `http` or `https`
- `preg_match('/[{}]/', $url)` must not match (not allowed `{` and `}`)

**Fact 1 — the two parsers disagree on which duplicate wins.**

**Fact 2 — PHP forwards the raw query string, not a re-serialised one.**

It concatenates `$_SERVER['QUERY_STRING']` verbatim, so **both** `url` values travel to Flask — including the one `$_GET` discarded and therefore never validated.

### Root cause

> Validate the **parsed and decoded** value, forward the **raw** string.

## gate 0x02 — `/generate` route

```python
@app.route('/generate', methods=['GET'])
def scrape():
    name = escape(request.args.get('name'))
    timestamp = request.args.get('time')
    url = request.args.get('url')
    secret = escape(request.args.get('secret'))
    if not validate_url(url): ...
    if not name or not secret: ...
    if(peek_website(url, timestamp) == True): ...
```

`validate_url()` only checks the scheme. The real work is in `peek_website()` 

| line | operation |
| --- | --- |
| 80 | `is_request_safe(url)` |
| 82 | `driver.get(url)` — headless Chrome loads the page |
| 87 | `driver.print_page()` — render to PDF |
| 102 | `check_equiv(driver.current_url, url)` |
| 105 | write `../service/pdfs/results-<time>.pdf` |
| **108** | **`INSERT INTO history (url) VALUES (?)`** |

### `check_equiv()`

```python
def check_equiv(url1, url2):
    def normalize(url):
        decoded = unquote(url)
        p = urlparse(decoded)
        return (p.scheme.lower(), p.netloc.lower(), p.path.rstrip('/'), p.query)
    return normalize(url1) == normalize(url2)
```

### The off-by-one that makes everything confusing

`driver.get()` is line 82; the `INSERT` is line 108. Chrome renders `/logs` **before** your URL reaches the database.

## `str.format()` injection

### It is not SSTI

`SECRET_KEY` lives in `app.config`, which is exactly what you would reach for in a Jinja SSTI — so SSTI is the natural first guess. It is wrong. The template is:

```html
<pre>{{log_data}}</pre>
```

### It is `str.format()` injection

```python
def logify(rec):
    row_separator = '\n'
    history = [f"ID:{row[0]} | URL:{row[1]} | Timestamp:{row[2]}" for row in rec]
    history_1 = row_separator.join(history)
    log = history_1.format(logify=logify)     # <-- line 59
    return log
```

The tell is that `.format()` is called **on the data**, not on a literal:

```python
"literal {x}".format(x=data)   # safe   — template is a constant
data.format(x=...)             # vuln   — the template IS the data
```

## JWT authorization

The guard is **broken**, and not in the way it looks:

```python
if not data.get('is_admin') and data.get('username') == 'bartender':
    return jsonify({'message': 'Admin access required!'}), 403
```

It rejects only when *both* conditions hold, so almost everything gets through. The signature is still verified, though, which is why the key leak is unavoidable.
