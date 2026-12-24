# Browser ClientHellos

TLS ClientHellos of real browsers, to check the impersonate backend's profiles
against (bn-3ezv6, bn-z11rw). `hellos.txt` holds 35 of them, captured on
2026-12-23: Chrome for Testing 147, 159 and 160 with its field trials on, 147
and 160 with them off, and Firefox 162, each for an `https://` page and for a new
`wss://` connection. There is no Safari: it does not run here.

They hold nothing of the machine or its user: the only name in them is
`sni.test`, and there is no session ticket or pre-shared key. The rest is what
the browser sends to everyone, and random bytes.

## Add a browser

Both scripts need Python 3 and `ip` only. The capture runs in a network
namespace without a route out, and stops if anything but loopback can be
reached, since a browser also calls its maker's servers.

```sh
cd notes/browser-hellos
unshare -Urn python3 capture.py browser "Chrome for Testing 161.0.1.2 | on" /path/to/chrome >> hellos.txt
unshare -Urn python3 capture.py browser "Chrome for Testing 161.0.1.2 | off" /path/to/chrome --disable-field-trial-config >> hellos.txt
```

The label is the exact version, then the field trials: `on` as the browser
starts, `off` with `--disable-field-trial-config`, `-` for Firefox. What only
`on` sends is an experiment, not the browser's normal hello.

## Compare

What teapot sends under a profile, against the browser:

```sh
unshare -Urn python3 capture.py teapot "teapot chrome-149" "$(which teapot)" "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36" > /tmp/ours.txt
python3 compare.py hellos.txt /tmp/ours.txt -- "teapot chrome-149 | https" "Chrome for Testing 160.0.8195.19 | off | https"
```

`compare.py FILE ...` without labels lists them and what each one sends.

- No difference that stays: a profile for the new version can copy the newest
  one. The TLS hello is not all of it: HTTP/2 settings need a check too.
- A difference: the version needs its own profile. Never present an older hello
  under a newer `User-Agent`.

The hello teapot sends here offers only `http/1.1`, so `alpn` differs from the
browser's, and `alps` is missing: Chrome leaves it out of such a hello too
(bn-3ezv6). Those two are expected.

The size of Chrome's ECH extension is random within a few values, and so is the
order of its extensions; the script does not call these a difference. Firefox's
order is fixed: look at it by hand.
