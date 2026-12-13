# YubiKey touch detector

This is a tool that can detect when YubiKey is waiting for your touch. It is designed to be integrated with other UI components to display a visible indicator.

For example, an integration with [i3wm](https://i3wm.org/) and [py3status](https://github.com/ultrabug/py3status) looks like this:

![demo](https://user-images.githubusercontent.com/1177900/46533233-2bcf5580-c8a4-11e8-99e7-1418e89615f5.gif)

_See also: [Wiki: Which UI components are already integrated with this app?](https://github.com/maximbaz/yubikey-touch-detector/wiki)_

## Installation

This tool works on Linux and macOS.

On Arch Linux, you can install it with `pacman -S yubikey-touch-detector`

The package also installs a systemd service and socket. If you want the app to launch on startup, just enable the service like so:

```
$ systemctl --user daemon-reload
$ systemctl --user enable --now yubikey-touch-detector.service
```

If you want the service to be started only when there is a listener on Unix socket, enable the socket instead like so:

```
$ systemctl --user daemon-reload
$ systemctl --user enable --now yubikey-touch-detector.socket
```

Alternatively you can download the latest release from the [GitHub releases](https://github.com/maximbaz/yubikey-touch-detector/releases) page. All releases are signed with [my PGP key](https://keybase.io/maximbaz).

Finally you can install the app with `go`:

### Prerequisites for building locally

Building from source requires Go 1.26 or later. On Linux, install gpgme:

```
sudo apt install libgpgme-dev
```

Install the latest release with:

```
go install github.com/maximbaz/yubikey-touch-detector@latest
```

This places the binary in your `$GOBIN` directory, which defaults to `$GOPATH/bin`.

## Usage

#### Command line

To test how the app works, run it in verbose mode to print every event on STDERR:

```
$ yubikey-touch-detector -v
```

Now try different commands that require a physical touch and see if the app can successfully detect them.

#### Desktop notifications

You can make the app show desktop notifications using the freedesktop notification service on Linux or Notification Center on macOS:

```
$ yubikey-touch-detector --notify
```

The built-in title and body can be overridden independently:

```
$ yubikey-touch-detector --notify --notify-title "Security key required: {{.Reasons}}" --notify-body "Touch your YubiKey to continue."
```

The title and body are Go templates. `{{.Reasons}}` expands to a sorted, comma-separated list of the active event types (`gpg`, `hmac`, and `u2f`). `{{.Details}}` describes what the touch is for, as set up under [Touch details](#touch-details), and is empty when unknown. The default body is `Touch your YubiKey to continue ({{.Reasons}}).` followed by the details on a new line, allowing notification daemons such as dunst to match the event type.

The notification urgency can also be set to `low`, `normal` (default), or `critical`. Most notification daemons keep `critical` notifications on screen until they are dismissed, and the app closes its notification as soon as the touch is registered, making this useful when the default banner is too easy to miss:

```
$ yubikey-touch-detector --notify --notify-urgency critical
```

#### Touch dialog

For a stronger prompt than a notification, the app can show a dialog window that stays on screen until the YubiKey is touched:

```
$ yubikey-touch-detector --popup
```

The dialog is built into the binary (Linux only) and shows what the touch is for, e.g. the SSH host that requested it. Press Escape or click it to dismiss it early, e.g. after a falsely detected touch.

It appears in the middle of the monitor under the pointer and stays above other windows. Choose another place with `--popup-position`: `center` (default), `top`, `bottom`, `left`, `right`, `top-left`, `top-right`, `bottom-left`, `bottom-right`, or `auto` to let the window manager decide:

```
$ yubikey-touch-detector --popup --popup-position top-right
```

Wayland does not let windows choose their position, so in a Wayland session the dialog runs through XWayland unless the position is `auto`. Without XWayland it falls back to Wayland, where the window manager places it. The service usually starts with your login, before the desktop has published its display settings, so the detector reads them from the session when it first shows the dialog and remembers them from then on.

#### Touch details

Desktop notifications (as `{{.Details}}`) and the touch dialog describe what each touch is for, e.g. `SSH to git@github.com (140.82.121.4:22) from Cursor` or `requested by Brave Web Browser`. The description uses one template per kind of request, so no template needs conditionals. Set only the ones you want to change:

| Kind | Used for | Option | Default | Fields |
| ---- | -------- | ------ | ------- | ------ |
| SSH | an `ssh` client | `--ssh-details` | `SSH to {{.Target}} ({{.Address}}) {{.FromApp}}` | `{{.Target}}` (`user@host`), `{{.Address}}` (`ip:port`), `{{.App}}`, `{{.FromApp}}` (`from {{.App}}`), `{{.User}}`, `{{.Host}}`, `{{.IP}}`, `{{.Port}}` |
| Ansible | ssh clients started by `ansible` or `ansible-playbook` | `--ansible-details` | `Ansible · {{.Target}}` | `{{.Target}}` for a compact summary, `{{.Hosts}}` for the full IP list |
| App | any other program | `--app-details` | `requested by {{.Requester}}` | `{{.Requester}}`, `{{.Process}}`, `{{.PID}}`, `{{.Via}}` |

For example, to show the SSH address in square brackets:

```
$ yubikey-touch-detector --popup --ssh-details "SSH to {{.Target}} [{{.Address}}] {{.FromApp}}"
```

Traces of missing values are tidied away: empty brackets are dropped and the spaces around them collapsed, e.g. `SSH to host () from Cursor` becomes `SSH to host from Cursor` when the address is unknown, and a trailing `{{.FromApp}}` disappears when no application is known.

`{{.App}}` names the application that started an ssh client, so an IDE fetching from git shows e.g. `SSH to git@github.com (140.82.121.4:22) from Cursor`. The detector walks up from ssh past `git`, shells, and similar helpers to the first other program, and names it after its desktop entry, e.g. `GoLand 2026.2.3` or `Visual Studio Code`; programs without an entry are named after the application they run inside, then after their process name. If a detached SSH client is adopted by systemd, the detector checks the client’s own desktop scope. Commands typed in a terminal name no application, while those run in an IDE's built-in terminal name the IDE.

`{{.Requester}}` names the program that asked for the touch, the same way: `Brave Web Browser` for a browser WebAuthn request, `Cursor via gpg` when an application has git run a signing tool (`gpg`, `gpg2`, `gpgsm`, or `ssh-keygen`) to sign a commit, `git via gpg` for the same command typed in a terminal, or `PID 12345` when the name cannot be read, e.g. because the process already exited. A signing tool typed in a terminal is named on its own, e.g. `gpg`. `{{.Process}}`, `{{.PID}}`, and `{{.Via}}` hold the parts separately. Requesting programs, applications, and SSH details are detected on Linux only.

For a single Ansible destination, the dialog shows the SSH target and its IP if different. For parallel workers sharing an agent, Linux uses `ss` when available to match socket queues to workers. A single destination inferred from queues is marked `likely`. If several destinations remain possible, the dialog shows a count such as `Ansible · one of 12 hosts`. The dialog displays up to four lines of details, even with a custom template. All candidates must be Ansible workers for the Ansible template to apply. For other concurrent SSH authentications, `{{.Target}}` lists the possible addresses prefixed with `one of`; the individual user, host, IP, port, and address fields remain empty.

For full control, `--details-template` describes every kind with a single template instead, and takes precedence over the options above. It accepts all of the fields above, plus `{{.Ansible}}`, which is true for Ansible requests.

#### Configuring the app

The app supports the following environment variables and CLI arguments (CLI args take precedence):

| Environment var                    | CLI arg       |
| ---------------------------------- | ------------- |
| `YUBIKEY_TOUCH_DETECTOR_VERBOSE`   | `-v`          |
| `YUBIKEY_TOUCH_DETECTOR_NOTIFY`    | `--notify`    |
| `YUBIKEY_TOUCH_DETECTOR_NOTIFY_TITLE` | `--notify-title` |
| `YUBIKEY_TOUCH_DETECTOR_NOTIFY_BODY` | `--notify-body` |
| `YUBIKEY_TOUCH_DETECTOR_NOTIFY_URGENCY` | `--notify-urgency` |
| `YUBIKEY_TOUCH_DETECTOR_POPUP` | `--popup` |
| `YUBIKEY_TOUCH_DETECTOR_POPUP_POSITION` | `--popup-position` |
| `YUBIKEY_TOUCH_DETECTOR_SSH_DETAILS` | `--ssh-details` |
| `YUBIKEY_TOUCH_DETECTOR_ANSIBLE_DETAILS` | `--ansible-details` |
| `YUBIKEY_TOUCH_DETECTOR_APP_DETAILS` | `--app-details` |
| `YUBIKEY_TOUCH_DETECTOR_DETAILS_TEMPLATE` | `--details-template` |
| `YUBIKEY_TOUCH_DETECTOR_STDOUT`    | `--stdout`    |
| `YUBIKEY_TOUCH_DETECTOR_NOSOCKET`  | `--no-socket` |
| `YUBIKEY_TOUCH_DETECTOR_DBUS`      | `--dbus`      |

You can configure the systemd service by defining any of these environment variables in `$XDG_CONFIG_HOME/yubikey-touch-detector/service.conf` - see [`service.conf.example`](service.conf.example) for a commented example. Restart the service to apply changes:

```
$ systemctl --user restart yubikey-touch-detector.service
```

#### Integrating with other UI components

First of all, make sure the app is always running (e.g. start a provided systemd user service or socket on Linux, or a launch agent on macOS).

Next, in order to integrate the app with other UI components to display a visible indicator, use any of the available notifiers in the `notifier` subpackage.

##### notifier/unix_socket

`unix_socket` notifier allows anyone to connect to `$XDG_RUNTIME_DIR/yubikey-touch-detector.socket` on Linux or `$TMPDIR/yubikey-touch-detector.socket` on macOS and receive the following events:

| event   | description                                         |
| ------- | --------------------------------------------------- |
| `GPG_1` | when a `gpg` operation started waiting for a touch  |
| `GPG_0` | when a `gpg` operation stopped waiting for a touch  |
| `U2F_1` | when a `u2f` operation started waiting for a touch  |
| `U2F_0` | when a `u2f` operation stopped waiting for a touch  |
| `MAC_1` | when a `hmac` operation started waiting for a touch |
| `MAC_0` | when a `hmac` operation stopped waiting for a touch |

All messages have a fixed length of 5 bytes to simplify the code on the receiving side.

##### notifier/dbus

`dbus` notifier registers a dbus server at the interface name `com.github.maximbaz.YubikeyTouchDetector` and path `/com/github/maximbaz/YubikeyTouchDetector`.

Properties on this dbus interface are discoverable through introspection. Properties also emit PropertiesChanged signals to indicate updates and support gobject binding.

## How it works

On Linux, the detector uses `hidraw`, inotify, and GPG agent checks as described below. On macOS, it watches the unified log for FIDO queue events and CryptoTokenKit time-extension events, verifying FIDO devices against Yubico's USB vendor ID through the I/O Registry.

Your YubiKey may require a physical touch to confirm these operations:

- `sudo` request (via `pam-u2f`)
- [WebAuthn](https://webauthn.io/)
- `gpg --sign`
- `gpg --decrypt`
- `ssh` to a remote host (and related operations, such as `scp`, `rsync`, etc.)
- `ssh` on a remote host to a different remote host (via forwarded `ssh-agent`)
- `HMAC` operations

_See also: [FAQ: How do I configure my YubiKey to require a physical touch?](#faq-configure-yubikey-require-touch)_

### Detecting u2f operations

In order to detect whether a U2F/FIDO2 operation requests a touch on YubiKey, the app is listening on the appropriate `/dev/hidraw*` device for corresponding messages as per FIDO spec.

See `detector/u2f_linux.go` for more info on implementation details, the source code is documented and contains relevant links to the spec.

The current desktop session owns the device: right after logging in, it can take a moment until the session is allowed to open it. The detector then waits and starts watching the key as soon as its permissions allow.

### Detecting gpg operations

The detector runs as a transparent proxy on the normal `gpg-agent` socket and observes Assuan operations using private keys stored on a smartcard. It does not retain or log operation payloads.

Only the oldest active smartcard operation is checked. Operations queued behind it begin their check only after reaching the front of the queue, preventing a burst of cached signing operations from being mistaken for multiple touch requests. Time spent in a Pinentry prompt is excluded when the agent reports the Pinentry process.

A notification is shown when the front operation remains pending after this filtering. This is still a heuristic because `gpg-agent` does not expose the card's actual touch state, but it avoids issuing additional card commands and distinguishes a stalled operation from queued activity.

The proxy preserves Unix file descriptor passing and restores the original agent socket when the detector exits. Shadowed private keys are discovered inside `$GNUPGHOME/private-keys-v1.d/*`.

> If the path to your `private-keys-v1.d` folder differs, define `$GNUPGHOME` environment variable, globally or in `$XDG_CONFIG_HOME/yubikey-touch-detector/service.conf`.

### Detecting ssh operations

The requests performed on a local host will be captured by the `gpg` detector. However, in order to detect the use of forwarded `ssh-agent` on a remote host, an additional detector was introduced.

This detector runs as a proxy on the `$SSH_AUTH_SOCK`, listens to communications with that socket, and starts an independent card busy check when an event is captured.

FIDO keys (`ed25519-sk` and `ecdsa-sk`) ask for a touch through the security key itself, so they are detected by the u2f detector whichever agent holds them, e.g. `ssh-agent` or GNOME Keyring.

### Describing the request

To fill in the [touch details](#touch-details), the detector identifies the process behind each request through `/proc`: the client connected to the agent socket, the program holding the FIDO device open, or the client of `gpg-agent`. For ssh it reads the destination from the command line and the open TCP connection. It then walks up the process tree past `git`, shells, and similar helpers to the application that started the request, and names it after its desktop entry, or after the application whose systemd scope it runs in.

### Detecting HMAC operations

This detection is based on the observation that a certain `/dev/hidraw*` device will disappear when YubiKey will start waiting for a HMAC, and reappear when it stops waiting for a touch.

## FAQ

<a name="faq-configure-yubikey-require-touch"></a>

#### How do I configure my YubiKey to require a physical touch?

For `sudo` requests with `pam-u2f`, please refer to the documentation on [Yubico/pam-u2f](https://github.com/Yubico/pam-u2f) and online guides (e.g. [official one](https://support.yubico.com/support/solutions/articles/15000011356-ubuntu-linux-login-guide-u2f)).

For `gpg` and `ssh` operations, install [ykman](https://github.com/Yubico/yubikey-manager) and use the following commands:

```
$ ykman openpgp keys set-touch sig on   # For sign operations
$ ykman openpgp keys set-touch enc on   # For decrypt operations
$ ykman openpgp keys set-touch aut on   # For ssh operations
```

If you are going to frequently use OpenPGP operations, `cached` or `cached-fixed` may be better for you. See more details [here](https://github.com/drduh/YubiKey-Guide#require-touch).

Make sure to unplug and plug back in your YubiKey after changing any of the options above.
