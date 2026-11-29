# Importing into KeePass

Each token in the output has a `keepass` section with ready-to-use fields and an `otpauth_uri`.

## KeePass

KeePass 2.47 or later: open the entry, go to the **Advanced** tab and add each item of `keepass.fields` as a string field (name and value). KeePass then shows codes via the `{TIMEOTP}` / `{HMACOTP}` placeholders. KeePass does not support SHA224/SHA384 TOTP tokens, HOTP tokens other than SHA1 with 6 digits, or Steam tokens. For these, `keepass.fields` is left empty and `keepass.warnings` explains why, so you can't import settings that would produce wrong codes.

## KeePassXC

Add an attribute named `otp` with the value of `otpauth_uri`, or paste the secret and settings into **Entry → TOTP → Set up TOTP**. The `otpauth_uri` also works with most other OTP apps.
