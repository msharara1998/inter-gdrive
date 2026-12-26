# inter-gdrive (`igd`)

Copy files from one Google Drive account to another, from the command line.

Google copies the data on its own servers. Your files do not pass through your computer, so your internet speed does not limit the transfer.

## Install

Needs [Rust](https://rustup.rs):

```bash
cargo install --path .
```

## Choose how to sign in

| | Your own client file | `--gcloud` (experimental) |
|---|---|---|
| Set up | About six steps, once | Install Google's `gcloud` program |
| Supported by Google | Yes | No promise. Google may block it at any time |
| Who keeps the login | `igd` | `gcloud` |

Transfers work the same way with both. You can use a different method for each account.

### Method 1: your own client file

Google requires an "OAuth client", which is a free ID for the program. You create it yourself, so nobody else has access.

1. Open the [Google Cloud Console](https://console.cloud.google.com/) and create a project.
2. Turn on the [Google Drive API](https://console.cloud.google.com/apis/library/drive.googleapis.com).
3. Open [Google Auth Platform](https://console.cloud.google.com/auth/overview). Choose the audience **External**. Add both Gmail addresses under **Audience > Test users**.
4. Under **Clients**, create a client of type **Desktop app** and download its JSON file.

In "Testing" status, Google ends each login after 7 days and you must sign in again. To avoid this, press **Publish app** on the Audience page. Google then shows an "unverified app" warning when you sign in. Because it is your own app, choose **Advanced** and continue.

Sign in to both accounts. The browser opens one time for each:

```bash
igd login first@gmail.com second@gmail.com --client-secret ~/Downloads/client_secret.json
```

### Method 2: gcloud (experimental)

[Install gcloud](https://cloud.google.com/sdk/docs/install), then sign in to both accounts:

```bash
igd login --gcloud first@gmail.com second@gmail.com
```

- This gives `gcloud` itself access to your Drive and your Google Cloud projects. If `gcloud` already has a login for that account, it is replaced.
- `igd` saves no password or token. It asks `gcloud` for a short-lived token when it needs one.
- If Google shows "This app is blocked", use method 1.
- If the browser cannot finish the sign-in, add `--no-browser` and paste the code from the web page into the terminal.
- `igd logout` does not sign you out of `gcloud`. For that, run `gcloud auth revoke EMAIL`.

## Use

Look first, then copy:

```bash
igd transfer first@gmail.com:Photos second@gmail.com:Backup/Photos --dry-run
igd transfer first@gmail.com:Photos second@gmail.com:Backup/Photos
```

Leave out the path to copy all of My Drive: `igd transfer first@gmail.com second@gmail.com:Old-Drive`.

The source is never changed or deleted, apart from the temporary sharing described below. If a transfer stops, run the same command again. It continues with what is missing.

### Main options

| Option | Default | Meaning |
|---|---|---|
| `-c, --concurrency N` | 16 | Files copied at the same time |
| `--listers N` | 16 | Folder listings at the same time |
| `-m, --mode` | `auto` | `auto`, `server` (only Google-side copies) or `stream` (through this computer) |
| `--on-conflict` | `skip` | `skip`, `overwrite` (the old file goes to the trash) or `keep-both` |
| `--include`, `--exclude` | | Globs, repeatable, e.g. `--exclude '*.tmp'` |
| `--min-size`, `--max-size` | | e.g. `10K`, `5M`, `2G` |
| `--tps N` | 50 | Highest API requests per second |
| `--retries N` | 8 | Retries for each request |
| `-n, --dry-run` | | Show the plan, change nothing |
| `-v`, `-vv`, `-vvv` | | More detail |
| `-q` | | Errors only |
| `--log-file FILE` | | Also write a log file |
| `--no-bars` | | Plain status lines |

Other commands: `igd accounts`, `igd logout EMAIL`, `igd cleanup`.

## How it works

1. It lists both drives, up to 50 folders in one request.
2. It gives the second account temporary read access to the source folder. No email is sent.
3. The second account asks Google to copy each file. Google Docs, Sheets and Slides stay in their own format.
4. It checks the checksum of each copied file, then removes the temporary access.

If Google refuses a copy, that file is streamed: downloaded and uploaded at the same time, without using the disk. With `--mode stream` the program never changes sharing.

If the program is killed during a transfer, the temporary access can remain. `igd cleanup` removes it.

## Limits

- Google allows each account to upload **or copy** about 750 GB per day. No tool can avoid this. Run the command again the next day to continue.
- Google limits how many files per second one account can create. Very many small files are therefore limited by Google, not by your connection.
- Shortcuts, comments, version history and sharing settings are not copied. "Shared with me" items are copied only if you name them with `id:`.
- Google Docs cannot be streamed. They need the Google-side copy.

Logins are stored in `~/.config/inter-gdrive`, readable only by you.
