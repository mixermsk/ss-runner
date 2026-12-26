# ss-runner

ss-runner runs multiple [shadowsocks-libev](https://github.com/shadowsocks/shadowsocks-libev)
`ss-server` instances behind [sslh](https://github.com/yrutschle/sslh) or
[HAProxy](https://www.haproxy.org/), routing by TLS SNI:

1. Client connections look like HTTPS connections (TLS via
   [v2ray-plugin](https://github.com/shadowsocks/v2ray-plugin)).
2. Several accounts share one public endpoint, distinguished by SNI hostname.

## How it works

For each user in the config, ss-runner generates an `ss-server` config in a
temporary directory (mode `0600`, removed on exit) and starts one `ss-server`
process per user. With `-S` / `-H` it also generates an sslh / HAProxy config
mapping SNI hostnames to the local `ss-server` ports (or to `services` backends).
ss-runner does **not** start sslh or HAProxy — start them yourself with the
generated config, listening on port 443.

## Requirements

- Python 3.8+
- `pip install -r requirements.txt` (PyYAML)
- `ss-server` and `v2ray-plugin` in `$PATH`
- `sslh` and/or `HAProxy` in `$PATH`, if you use `-S` / `-H`
- A wildcard TLS certificate for your hostnames (e.g. from
  [Let's Encrypt](https://letsencrypt.org/)) and root access to open port 443

## Usage

```sh
pip install -r requirements.txt
cp ss-runner.example.conf ss-runner.conf   # edit it; it contains passwords
./ss-runner.py -c ss-runner.conf -H /etc/haproxy/haproxy.conf
```

`-S/--sslh` and `-H/--haproxy` are independent: pass either, both, or neither.
`-D/--debug` enables debug logging.

Exit codes: `0` — all `ss-server` processes exited cleanly; `1` — at least one
`ss-server` failed; `2` — invalid config or generation error.

## Config

See `ss-runner.example.conf`. Top level: `cert`, `key`, `users`, optional
`services`.

`users` entries require `port`, `password`, `method`; optional `host`
(default `127.0.0.1`), `tls`, `sni`. With `tls: true`, `sni` is required and
the server uses `v2ray-plugin` (`server;tls;host=<sni>;cert=...;key=...`).
`services` entries require `port` and `sni`; they are plain TLS backends for
the generated sslh/HAProxy config (the special `sni: default` becomes the
`default_backend`). Ports must be unique across users, and SNI hostnames
unique across users and services (case-insensitive). Unknown fields, duplicate
YAML keys, and malformed values are rejected with an error instead of being
silently ignored.

Clients use `v2ray-plugin` with TLS and `host` set to the user's `sni`.

`ss-runner.conf` contains passwords and is listed in `.gitignore` — do not
commit it.
