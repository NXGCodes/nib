# Nib

A file manager and code editor in **one PHP file**, by [NXG Codes](https://nxgcodes.com). Formerly called Server Editor. Upload it, set a password, fix what you need, delete it.

No Composer, no database, no external requests. PHP 7.4 or newer.

![Nib editing a config file](docs/editor.png)

## Install

1. Open `nib.php` and set the password near the top (at least 10 characters):
   ```php
   const PASSWORD = 'choose-a-long-password';
   ```
   Or paste a hash, so the password is not readable in the file:
   ```sh
   php -r "echo password_hash('your password', PASSWORD_DEFAULT);"
   ```
2. Upload the file to your server. Renaming it to something hard to guess is a good idea.
3. Open it in your browser over HTTPS.
4. When you finish, press the bin icon to remove it from the server.

It does nothing until a password is set.

## What it does

- Browse, filter, create, rename and delete files and folders
- Edit text files with line numbers, word wrap and Ctrl+S; line endings are kept
- Warns before overwriting a file that changed on the server
- Upload several files, by button or drag and drop; download files
- Change permissions
- Light and dark, on desktop and phone
- Removes itself from the server when you are done

## Settings

| Setting | Meaning |
|---|---|
| `PASSWORD` | Required |
| `ROOT` | Folder it may work in. Empty means its own folder |
| `ALLOWED_IPS` | Only these addresses may connect |
| `MAX_EDIT_BYTES` | Largest file opened in the editor (2 MB) |
| `IDLE_MINUTES` | Sign out after inactivity (30) |

## Security

- Sign-in attempts are limited per IP address
- Every change needs a session token
- Paths and links that lead outside `ROOT` are refused
- It will not overwrite, move or delete itself by accident

Anyone who signs in can change your site's code, including PHP files. Treat the password like your server password, and do not leave the file on a server.

**Version 1.x users:** remove the old file from your servers. It accepted the word `password` as a login even after a password was set.

## Test

```sh
python3 tests/test.py
```

## Licence and disclaimer

GPL-3.0, see [LICENSE](LICENSE). Provided as is, without warranty. You use it at your own risk and are responsible for how you use it: read the [disclaimer](DISCLAIMER.md).
