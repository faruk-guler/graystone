<div align="center">
  <img src="build/appicon.png" width="100">
  <h1>Graystone</h1>
  <img src="about/home.png" width="500">
</div>

Terminal, files, transfers and tunnels for Linux servers, in one small Windows app.

## Getting started

Run `Graystone.exe`, type the server's address and press **Connect**. There is nothing to install; Windows only needs WebView2, which Windows 11 and most Windows 10 computers have.

## Features

- **Terminal** — tabs, select to copy, right-click to paste, automatic reconnect.
- **Files** — browse, upload, download and edit beside the terminal; drop files in from Explorer.
- **Transfers** — a queue with pause, resume and retry.
- **Tunnels** — local, reverse and SOCKS5, saved per server.
- **SSH keys** — create a key and add it to a server; `.ppk` files and `ssh-agent` work too.
- **Jump servers** — reach a server through another one.
- **Saved servers** — import them from a list or from PuTTY.
- **Saving output** — right-click a tab to keep what the terminal shows in a file.

## Security

- Passwords and passphrases are never stored.
- A server whose host key has changed is reported before you log in.
- No telemetry and no cloud. Everything is in `%APPDATA%\Graystone`.

## Building

Needs Go 1.26.12+, Node.js 24 and the [Wails](https://wails.io) CLI 2.12.

```sh
wails build -trimpath   # -> build/bin/Graystone.exe
```
