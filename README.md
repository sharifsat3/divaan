# divaan

Aggregate V2RAY configurations from Telegram channels and public GitHub aggregators.

Based on [Pasimand/v2ray-config-agg](https://github.com/Pasimand/v2ray-config-agg) (GPL-3.0).

## How to use

1. Install any v2ray client supporting subscriptions
2. Add one of these URLs as subscription:

   ```
   https://raw.githubusercontent.com/sharifsat3/divaan/main/config.txt
   ```

   or **divaan checked** - the fastest 100 configs that passed a full Xray
   handshake + throughput test, re-verified every 4 hours and numbered by
   measured speed (fastest = -1, speed shown in each label):

   ```
   https://raw.githubusercontent.com/sharifsat3/divaan/main/config_checked.txt
   ```

3. Update the subscription in your client to get a fresh set of configs

## Notices

- config.txt is rebuilt every 12 hours (02:00 and 14:00 UTC), capped at 600
- config_checked.txt is rebuilt every 4 hours: max 100 configs, each
  verified (dial + handshake + data transfer) at build time, sorted
  fastest-first
- Not all servers may respond, some might be outdated
