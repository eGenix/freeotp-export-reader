# Security

- The backup password is never accepted on the command line, since other users could see it in the process list.
- Only the token secrets in a FreeOTP backup are encrypted and authenticated. The token parameters (name, digits, period, ...) are stored in plain text, so anyone with access to the backup file can change them without knowing the password. Keep your backup files in a safe place.
- The output contains your OTP secrets in plain text. Output files are created with owner-only permissions and are never overwritten without `--force`.
- Please report security issues privately, as described in the [security policy](https://github.com/eGenix/freeotp-export-reader/blob/main/SECURITY.md).
